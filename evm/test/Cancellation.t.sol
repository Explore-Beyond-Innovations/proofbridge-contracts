// SPDX-License-Identifier: MIT
pragma solidity ^0.8.34;

import {adIdOf, adSalt} from "./utils/AdIds.sol";
import {TestField} from "test/utils/TestField.sol";

import {IEscrow} from "src/interfaces/IEscrow.sol";
import {IAdManager} from "src/interfaces/IAdManager.sol";
import {IOrderPortal} from "src/interfaces/IOrderPortal.sol";
import {IVerifier} from "src/interfaces/IVerifier.sol";
import {IMerkleManager} from "src/interfaces/IMerkleManager.sol";
import {IwNativeToken} from "src/wNativeToken.sol";
import {RouteTiming} from "src/libraries/RouteTiming.sol";
import {Pausable} from "@openzeppelin/contracts/utils/Pausable.sol";
import {AdManagerTest, MockAdManager} from "./Admanager.t.sol";
import {OrderPortalTest} from "./OrderPortal.t.sol";
import {statusOf} from "test/utils/OrderStatus.sol";
import {Genesis} from "../src/libraries/Genesis.sol";

/*//////////////////////////////////////////////////////////////
        Termination: each chain ends its own leg on its own clock
//////////////////////////////////////////////////////////////*/

/*//////////////////////////////////////////////////////////////
                        THE AD CHAIN (AdManager)
//////////////////////////////////////////////////////////////*/

contract AdManagerCancellationTest is AdManagerTest {
    RouteTiming.Timing internal baseTiming = RouteTiming.Timing(25 minutes, 1 hours, 25 minutes, 0);

    /*//////////////////////////// helpers ////////////////////////////*/

    function _setTiming(RouteTiming.Timing memory t) internal {
        vm.prank(admin);
        adManager.setRouteTiming(orderChainId, t);
    }

    /// A funded ad and one lock on it (60 ether of a 100 + 300 ether ad).
    function _lock(uint256 salt) internal returns (IAdManager.OrderParams memory p, bytes32 h) {
        test_fundAd_makerOnly();
        (p, h) = _openOrder(lastAdId, address(adToken), 60 ether, salt, bridger, recipient);
    }

    function _claim(IAdManager.OrderParams memory p) internal {
        vm.warp(p.deadline);
        adManager.claimCancel(p);
    }

    function _locked() internal view returns (uint256 locked) {
        (,,,,,,,, locked,) = adManager.ads(lastAdId);
    }

    function _balance() internal view returns (uint256 balance) {
        (,,,,,,, balance,,) = adManager.ads(lastAdId);
    }

    /*//////////////////////////// admin ////////////////////////////*/

    function test_setRouteTiming_validationMatrix() public {
        vm.startPrank(admin);
        // Field 3 is retired with the follower's backstop: a tuple only it refused is accepted now.
        adManager.setRouteTiming(orderChainId, RouteTiming.Timing(25 minutes, 2 hours, 25 minutes, 0));
        vm.expectRevert(abi.encodeWithSelector(RouteTiming.RouteTiming__Invalid.selector, uint8(1)));
        adManager.setRouteTiming(orderChainId, RouteTiming.Timing(25 minutes, 59 minutes, 25 minutes, 0));
        vm.expectRevert(abi.encodeWithSelector(RouteTiming.RouteTiming__Invalid.selector, uint8(2)));
        adManager.setRouteTiming(orderChainId, RouteTiming.Timing(1 hours, 1 hours, 1 hours, 0));
        vm.expectRevert(abi.encodeWithSelector(RouteTiming.RouteTiming__Invalid.selector, uint8(4)));
        adManager.setRouteTiming(orderChainId, RouteTiming.Timing(30 minutes, 1 hours, 25 minutes, 30 minutes));
        vm.expectRevert(abi.encodeWithSelector(RouteTiming.RouteTiming__Invalid.selector, uint8(5)));
        adManager.setRouteTiming(orderChainId, RouteTiming.Timing(25 minutes, 1 hours, 26 minutes, 0));
        // RouteClock: the margin has a floor, the admin's included.
        vm.expectRevert(abi.encodeWithSelector(RouteTiming.RouteTiming__Invalid.selector, uint8(2)));
        adManager.setRouteTiming(orderChainId, RouteTiming.Timing(1 hours, 1 hours, 25 minutes - 1, 0));

        // The D6 defaults, and the stagger switched off with a zero window. Each write is a new
        // version; setUp wrote version 1.
        uint32 v1 = adManager.timingVersion(orderChainId);
        RouteTiming.Timing memory live = RouteTiming.Timing(1 hours, 2 hours, 25 minutes, 30 minutes);
        vm.expectEmit(true, true, true, true);
        emit IEscrow.RouteTimingSet(orderChainId, v1 + 1, live);
        adManager.setRouteTiming(orderChainId, live);
        adManager.setRouteTiming(orderChainId, RouteTiming.Timing(25 minutes, 1 hours, 25 minutes, 0));
        vm.stopPrank();

        assertEq(adManager.timingVersion(orderChainId), v1 + 2);
        (uint64 minWindow, uint64 buffer, uint64 margin, uint64 stagger) = adManager.routeTimingAt(orderChainId, v1 + 2);
        assertEq(minWindow, 25 minutes);
        assertEq(buffer, 1 hours);
        assertEq(margin, 25 minutes);
        assertEq(stagger, 0);
        // The earlier version is never edited in place.
        (minWindow, buffer, margin, stagger) = adManager.routeTimingAt(orderChainId, v1 + 1);
        assertEq(minWindow, 1 hours);
        assertEq(buffer, 2 hours);
        assertEq(margin, 25 minutes);
        assertEq(stagger, 30 minutes);
        (, buffer,,) = adManager.routeTimingAt(orderChainId, 0);
        assertEq(buffer, 0, "version 0 is unset");

        vm.prank(nonAdmin);
        vm.expectRevert();
        adManager.setRouteTiming(orderChainId, live);
    }

    /// A lock fails closed on a route with no timing: the NoRootVerifier posture.
    function test_timing_unset_failsClosed() public {
        MockAdManager bare = new MockAdManager(
            admin,
            IVerifier(address(verifier)),
            IMerkleManager(address(merkleManager)),
            IwNativeToken(address(_wNativeToken))
        );
        vm.startPrank(admin);
        merkleManager.setManager(address(bare), true);
        bare.setPeerEscrow(orderChainId, _b32(orderPortal));
        bare.setTokenRoute(address(adToken), orderChainId, _b32(orderToken));
        bare.setKeyRegistry(keyRegistry);
        vm.stopPrank();

        vm.startPrank(maker);
        adToken.approve(address(bare), initAmt);
        bare.createAd(adSalt("bare"), address(adToken), initAmt, orderChainId, _b32(adRecipient), _b32(maker));
        IAdManager.OrderParams memory p = _defaultParams(adIdOf(maker, "bare"));
        vm.expectRevert(abi.encodeWithSelector(RouteTiming.RouteTiming__NotSet.selector, orderChainId));
        bare.lockForOrder(p, 0);
        vm.stopPrank();
    }

    /*//////////////////////////// T-45: the window bound ////////////////////////////*/

    function test_T45_lock_refusesDeadlineInsideMinWindow() public {
        _setTiming(RouteTiming.Timing(1 hours, 1 hours, 25 minutes, 0));
        test_fundAd_makerOnly();
        IAdManager.OrderParams memory p = _defaultParams(lastAdId);
        p.deadline = block.timestamp + 30 minutes;
        vm.prank(maker);
        vm.expectRevert(
            abi.encodeWithSelector(IEscrow.Escrow__DeadlineTooSoon.selector, p.deadline, block.timestamp + 1 hours)
        );
        adManager.lockForOrder(p, 0);

        p.deadline = block.timestamp + 1 hours;
        vm.prank(maker);
        adManager.lockForOrder(p, 0);
    }

    /// #453: a lock accepts a deadline at most `MAX_ORDER_WINDOW` out, to the second.
    function test_453_lock_refusesDeadlinePastTheOrderWindow() public {
        test_fundAd_makerOnly();
        IAdManager.OrderParams memory p = _defaultParams(lastAdId);
        uint256 maxAllowed = block.timestamp + RouteTiming.MAX_ORDER_WINDOW;
        p.deadline = maxAllowed + 1;
        vm.prank(maker);
        vm.expectRevert(abi.encodeWithSelector(IEscrow.Escrow__DeadlineTooFar.selector, p.deadline, maxAllowed));
        adManager.lockForOrder(p, 0);

        p.deadline = maxAllowed;
        vm.prank(maker);
        adManager.lockForOrder(p, 0);
    }

    /// #453: the buffer and the minimum window have ceilings; each cap itself is accepted.
    function test_453_setRouteTiming_upperBounds() public {
        uint64 maxBuffer = RouteTiming.MAX_BUFFER;
        uint64 maxWindow = RouteTiming.MAX_ORDER_WINDOW;
        vm.startPrank(admin);
        vm.expectRevert(abi.encodeWithSelector(RouteTiming.RouteTiming__Invalid.selector, uint8(1)));
        adManager.setRouteTiming(orderChainId, RouteTiming.Timing(25 minutes, maxBuffer + 1, 25 minutes, 0));
        vm.expectRevert(abi.encodeWithSelector(RouteTiming.RouteTiming__Invalid.selector, uint8(5)));
        adManager.setRouteTiming(orderChainId, RouteTiming.Timing(maxWindow / 2 + 1, 1 hours, 25 minutes, 0));
        adManager.setRouteTiming(orderChainId, RouteTiming.Timing(25 minutes, maxBuffer, 25 minutes, 0));
        // #457-2: at most half the order window, so a deadline at twice it still fits the cap.
        adManager.setRouteTiming(orderChainId, RouteTiming.Timing(maxWindow / 2, 1 hours, 25 minutes, 0));
        vm.stopPrank();
    }

    /*//////////////////////////// claim → window → finalize ////////////////////////////*/

    function test_claimCancel_atDeadline_opensWindow_movesNoFunds() public {
        (IAdManager.OrderParams memory p, bytes32 h) = _lock(3);
        uint256 lockedBefore = _locked();

        vm.warp(p.deadline - 1);
        vm.expectRevert(abi.encodeWithSelector(IEscrow.Escrow__TooEarly.selector, p.deadline));
        adManager.claimCancel(p);

        vm.warp(p.deadline);
        vm.expectEmit(true, true, true, true);
        emit IEscrow.ClaimOpened(h, uint64(p.deadline + 1 hours));
        adManager.claimCancel(p);

        (uint64 openedAt, uint64 finalizeAt) = adManager.claims(h);
        assertEq(openedAt, p.deadline);
        assertEq(finalizeAt, p.deadline + 1 hours, "deadline-anchored");
        assertEq(uint256(statusOf(address(adManager), h)), uint256(IEscrow.Status.Claimed));
        assertEq(_locked(), lockedBefore, "a claim moves nothing");
        assertEq(adManager.inFlightOf(p.adSettlementSigner), 1, "still in flight");

        vm.expectRevert(abi.encodeWithSelector(IEscrow.Escrow__NotClaimable.selector, h, IEscrow.Status.Claimed));
        adManager.claimCancel(p);
    }

    /// A late claim does not shorten the window: finalizeAt is `deadline + buffer` whenever the claim lands.
    function test_claimCancel_late_isStillDeadlineAnchored() public {
        (IAdManager.OrderParams memory p, bytes32 h) = _lock(4);
        vm.warp(p.deadline + 25 minutes);
        adManager.claimCancel(p);
        (, uint64 finalizeAt) = adManager.claims(h);
        assertEq(finalizeAt, p.deadline + 1 hours);
        vm.expectRevert(abi.encodeWithSelector(IEscrow.Escrow__TooEarly.selector, p.deadline + 1 hours));
        adManager.finalizeCancel(p);
    }

    /// T-50 (the Open entry): the window is the full buffer.
    function test_T50_finalizeCancel_revertsOneSecondBeforeTheWindowEnds() public {
        (IAdManager.OrderParams memory p,) = _lock(5);
        _claim(p);
        vm.warp(p.deadline + 1 hours - 1);
        vm.expectRevert(abi.encodeWithSelector(IEscrow.Escrow__TooEarly.selector, p.deadline + 1 hours));
        adManager.finalizeCancel(p);
        vm.warp(p.deadline + 1 hours);
        adManager.finalizeCancel(p);
    }

    /// T-39 + T-44: the lock returns to the ad, the counter clears, and no leaf is appended: nothing
    /// on the order chain reads this cancel.
    function test_T39_finalizeCancel_releasesLock_appendsNoLeaf_clearsCounter() public {
        (IAdManager.OrderParams memory p, bytes32 h) = _lock(6);
        uint256 balanceBefore = _balance();
        uint256 leaves = adManager.getMerkleLeafCount();
        assertEq(leaves, 2, "the genesis entry and the ORDER leaf");

        // From Open: nothing to finalize.
        vm.expectRevert(abi.encodeWithSelector(IEscrow.Escrow__NotClaimed.selector, h));
        adManager.finalizeCancel(p);

        _claim(p);
        vm.warp(p.deadline + 1 hours);
        vm.expectEmit(true, true, true, true);
        emit IEscrow.OrderCancelled(h, false);
        vm.expectEmit(true, true, true, true);
        emit IAdManager.LockCancelled(lastAdId, h, 60 ether, lastAdId);
        adManager.finalizeCancel(p);

        assertEq(uint256(statusOf(address(adManager), h)), uint256(IEscrow.Status.Cancelled));
        assertEq(_locked(), 0, "lock released");
        assertEq(_balance(), balanceBefore, "the ad keeps its funds");
        assertEq(adManager.getMerkleLeafCount(), leaves, "a cancel appends no leaf");
        assertEq(adManager.inFlightOf(p.adSettlementSigner), 0, "T-44");
        (, uint64 finalizeAt) = adManager.claims(h);
        assertEq(finalizeAt, 0, "claim record cleared");

        // Terminal: nothing else appends or moves.
        vm.expectRevert(abi.encodeWithSelector(IEscrow.Escrow__NotClaimed.selector, h));
        adManager.finalizeCancel(p);
        vm.expectRevert(abi.encodeWithSelector(IEscrow.Escrow__NotClaimable.selector, h, IEscrow.Status.Cancelled));
        adManager.claimCancel(p);
        // Back inside the unlock window, so the status (not the cutoff) is what refuses.
        vm.warp(p.deadline);
        vm.expectRevert(abi.encodeWithSelector(IEscrow.Escrow__OrderNotOpen.selector, h));
        adManager.unlock(p, TestField.fe("C1"), bytes32(0), Genesis.ROOT, hex"", hex"");
        assertEq(adManager.getMerkleLeafCount(), leaves, "still only the ORDER leaf");
    }

    /*//////////////////////////// T-45a / T-45b: the co-signed unlock is the presentation ////////////////////////////*/

    function test_T45a_fastUnlockRace_bridgerUnlocksInsideTheWindow() public {
        (IAdManager.OrderParams memory p, bytes32 h) = _lock(7);
        _claim(p);
        uint256 leaves = adManager.getMerkleLeafCount();

        vm.warp(p.deadline + 15 minutes);
        vm.expectEmit(true, true, true, true);
        emit IEscrow.OrderSettled(h, false);
        adManager.unlock(p, TestField.fe("R1"), bytes32(uint256(1)), Genesis.ROOT, hex"", hex"");

        assertEq(uint256(statusOf(address(adManager), h)), uint256(IEscrow.Status.Filled));
        assertEq(adManager.getMerkleLeafCount(), leaves, "a fill appends nothing");
        (, uint64 finalizeAt) = adManager.claims(h);
        assertEq(finalizeAt, 0, "window closed");
        assertEq(adManager.inFlightOf(p.adSettlementSigner), 0);

        vm.warp(p.deadline + 1 hours);
        vm.expectRevert(abi.encodeWithSelector(IEscrow.Escrow__NotClaimed.selector, h));
        adManager.finalizeCancel(p);
    }

    function test_T45b_primaryUnlock_validBeforeBufferMinusMargin() public {
        _setTiming(RouteTiming.Timing(25 minutes, 1 hours, 25 minutes, 0));
        (IAdManager.OrderParams memory p,) = _lock(8);
        uint256 cutoff = p.deadline + 1 hours - 25 minutes;

        // Strict: the cutoff itself is refused.
        vm.warp(cutoff);
        vm.expectRevert(abi.encodeWithSelector(IEscrow.Escrow__OrderExpired.selector, cutoff));
        adManager.unlock(p, TestField.fe("M1"), bytes32(0), Genesis.ROOT, hex"", hex"");

        vm.warp(cutoff - 1);
        adManager.unlock(p, TestField.fe("M1"), bytes32(0), Genesis.ROOT, hex"", hex"");
    }

    /// The unlock and the cancel never share a second: the unlock stops a margin before the window's
    /// end, the cancel is too early until the end, and at the end a filing is refused and the cancel
    /// finalizes.
    function test_noSharedLastSecond_unlockBeforeTheEnd_cancelAtIt() public {
        (IAdManager.OrderParams memory p, bytes32 h) = _lock(9);
        (IAdManager.OrderParams memory q, bytes32 hq) =
            _openOrder(lastAdId, address(adToken), 60 ether, 10, bridger, recipient);
        _claim(p);
        _claim(q);
        uint256 end = p.deadline + 1 hours;

        uint256 cutoff = end - 25 minutes;

        vm.warp(cutoff - 1);
        vm.expectRevert(abi.encodeWithSelector(IEscrow.Escrow__TooEarly.selector, end));
        adManager.finalizeCancel(q);
        adManager.unlock(q, TestField.fe("S1"), bytes32(0), Genesis.ROOT, hex"", hex"");
        assertEq(uint256(statusOf(address(adManager), hq)), uint256(IEscrow.Status.Filled));

        vm.warp(cutoff);
        vm.expectRevert(abi.encodeWithSelector(IEscrow.Escrow__OrderExpired.selector, cutoff));
        adManager.unlock(p, TestField.fe("S2"), bytes32(0), Genesis.ROOT, hex"", hex"");
        vm.warp(end - 1);
        vm.expectRevert(abi.encodeWithSelector(IEscrow.Escrow__TooEarly.selector, end));
        adManager.finalizeCancel(p);

        vm.warp(end);
        vm.expectRevert(abi.encodeWithSelector(IEscrow.Escrow__OrderExpired.selector, cutoff));
        adManager.unlock(p, TestField.fe("S2"), bytes32(0), Genesis.ROOT, hex"", hex"");
        vm.expectRevert(abi.encodeWithSelector(IEscrow.Escrow__DisputeWindowClosed.selector, h, end));
        vm.prank(maker);
        adManager.dispute(p, bytes32("evidence"));
        adManager.finalizeCancel(p);
        assertEq(uint256(statusOf(address(adManager), h)), uint256(IEscrow.Status.Cancelled));
    }

    /// The margin is at most half the buffer, so the bridger always keeps half the window.
    function test_setRouteTiming_marginCappedAtHalfTheBuffer() public {
        vm.startPrank(admin);
        vm.expectRevert(abi.encodeWithSelector(RouteTiming.RouteTiming__Invalid.selector, uint8(2)));
        adManager.setRouteTiming(orderChainId, RouteTiming.Timing(1 hours, 1 hours, 30 minutes + 1, 0));
        adManager.setRouteTiming(orderChainId, RouteTiming.Timing(1 hours, 1 hours, 30 minutes, 0));
        // An odd buffer rounds the cap down.
        vm.expectRevert(abi.encodeWithSelector(RouteTiming.RouteTiming__Invalid.selector, uint8(2)));
        adManager.setRouteTiming(orderChainId, RouteTiming.Timing(1 hours, 1 hours + 1, 30 minutes + 1, 0));
        vm.stopPrank();
    }

    /*//////////////////////////// T-41: a filled lock can never be cancelled ////////////////////////////*/

    function test_T41_filledLock_noCancelIsReachable() public {
        (IAdManager.OrderParams memory p, bytes32 h) = _lock(13);
        adManager.unlock(p, TestField.fe("F1"), bytes32(0), Genesis.ROOT, hex"", hex"");
        uint256 leaves = adManager.getMerkleLeafCount();
        assertEq(leaves, 2, "the genesis entry and the ORDER leaf only");

        vm.warp(p.deadline + 10 days);
        vm.expectRevert(abi.encodeWithSelector(IEscrow.Escrow__NotClaimable.selector, h, IEscrow.Status.Filled));
        adManager.claimCancel(p);
        vm.expectRevert(abi.encodeWithSelector(IEscrow.Escrow__NotClaimed.selector, h));
        adManager.finalizeCancel(p);
        assertEq(adManager.getMerkleLeafCount(), leaves, "no leaf");
    }

    /*//////////////////////////// pause: entries only ////////////////////////////*/

    /// Each entry refuses while paused.
    function test_pause_refusesEveryEntry() public {
        test_fundAd_makerOnly();
        IAdManager.OrderParams memory p = _defaultParams(lastAdId);
        vm.prank(admin);
        adManager.pause();

        vm.startPrank(maker);
        vm.expectRevert(Pausable.EnforcedPause.selector);
        adManager.createAd(adSalt("paused"), address(adToken), 1 ether, orderChainId, _b32(adRecipient), _b32(maker));
        vm.expectRevert(Pausable.EnforcedPause.selector);
        adManager.fundAd(lastAdId, 1 ether);
        vm.expectRevert(Pausable.EnforcedPause.selector);
        adManager.lockForOrder(p, 0);
        vm.stopPrank();

        vm.prank(admin);
        adManager.unpause();
        vm.prank(maker);
        adManager.lockForOrder(p, 0);
    }

    /// Every exit works while paused, the maker's free liquidity included.
    function test_pause_leavesEveryExitOpen() public {
        (IAdManager.OrderParams memory a, bytes32 ha) = _lock(30);
        (IAdManager.OrderParams memory c, bytes32 hc) =
            _openOrder(lastAdId, address(adToken), 60 ether, 32, bridger, recipient);
        vm.prank(admin);
        adManager.pause();

        adManager.unlock(a, TestField.fe("X1"), bytes32(uint256(1)), Genesis.ROOT, hex"", hex"");
        vm.warp(c.deadline);
        adManager.claimCancel(c);
        vm.warp(c.deadline + 1 hours);
        adManager.finalizeCancel(c);
        assertEq(uint256(statusOf(address(adManager), ha)), uint256(IEscrow.Status.Filled));
        assertEq(uint256(statusOf(address(adManager), hc)), uint256(IEscrow.Status.Cancelled));

        // No trade holds the maker's free liquidity, so it leaves during a pause too.
        vm.startPrank(maker);
        adManager.withdrawFromAd(lastAdId, 1 ether, maker);
        adManager.closeAd(lastAdId, maker);
        vm.stopPrank();
        assertEq(_balance(), 0);
    }

    /// A pause across the deadline moves no window: the co-signed unlock cutoff and the cancel window
    /// read the same before, during and after it.
    function test_pause_acrossTheDeadline_movesNoWindow() public {
        (IAdManager.OrderParams memory p, bytes32 h) = _lock(34);
        (IAdManager.OrderParams memory q, bytes32 hq) =
            _openOrder(lastAdId, address(adToken), 60 ether, 35, bridger, recipient);
        uint256 end = p.deadline + 1 hours;

        vm.warp(p.deadline - 5 minutes);
        vm.prank(admin);
        adManager.pause();
        vm.warp(p.deadline);
        adManager.claimCancel(p);
        (, uint64 finalizeAt) = adManager.claims(h);
        assertEq(finalizeAt, end, "during the pause");
        // The unlock is accepted before the cutoff, and not at it, while paused.
        uint256 cutoff = end - 25 minutes;
        vm.warp(cutoff);
        vm.expectRevert(abi.encodeWithSelector(IEscrow.Escrow__OrderExpired.selector, cutoff));
        adManager.unlock(q, TestField.fe("W1"), bytes32(0), Genesis.ROOT, hex"", hex"");
        vm.warp(cutoff - 1);
        adManager.unlock(q, TestField.fe("W1"), bytes32(0), Genesis.ROOT, hex"", hex"");
        assertEq(uint256(statusOf(address(adManager), hq)), uint256(IEscrow.Status.Filled));

        vm.warp(end + 1 hours);
        vm.prank(admin);
        adManager.unpause();
        assertEq(adManager.cancelFinalizesAt(p), end, "after the pause");
        vm.expectRevert(abi.encodeWithSelector(IEscrow.Escrow__OrderExpired.selector, cutoff));
        adManager.unlock(p, TestField.fe("W2"), bytes32(0), Genesis.ROOT, hex"", hex"");
        adManager.finalizeCancel(p);
    }

    /// A retiming moves no locked order: buffer, margin and stagger change together, and the order
    /// keeps its own version's cutoff and window; a lock after the retiming reads the new version.
    function test_retiming_movesNoLockedOrder() public {
        _setTiming(RouteTiming.Timing(1 hours, 1 hours, 25 minutes, 30 minutes));
        (IAdManager.OrderParams memory p, bytes32 h) = _lock(40);
        (, uint32 v,,) = adManager.orders(h);
        assertEq(v, adManager.timingVersion(orderChainId), "the lock keeps the current version");
        _setTiming(RouteTiming.Timing(1 hours, 2 hours, 1 hours, 50 minutes));

        uint256 cutoff = p.deadline + 1 hours - 25 minutes;
        vm.warp(cutoff);
        vm.expectRevert(abi.encodeWithSelector(IEscrow.Escrow__OrderExpired.selector, cutoff));
        adManager.unlock(p, TestField.fe("G3"), bytes32(0), Genesis.ROOT, hex"", hex"");
        adManager.claimCancel(p);
        (, uint64 finalizeAt) = adManager.claims(h);
        assertEq(finalizeAt, p.deadline + 1 hours, "the window is the order's own");
        vm.warp(p.deadline + 1 hours);
        adManager.finalizeCancel(p);

        // A lock after the retiming reads the new version: a 2-hour window, a 1-hour margin.
        (IAdManager.OrderParams memory q, bytes32 hq) =
            _openOrder(lastAdId, address(adToken), 60 ether, 41, bridger, recipient);
        (, uint32 vq,,) = adManager.orders(hq);
        assertEq(vq, v + 1);
        uint256 cutoffQ = q.deadline + 2 hours - 1 hours;
        vm.warp(cutoffQ);
        vm.expectRevert(abi.encodeWithSelector(IEscrow.Escrow__OrderExpired.selector, cutoffQ));
        adManager.unlock(q, TestField.fe("G3b"), bytes32(0), Genesis.ROOT, hex"", hex"");
        vm.warp(cutoffQ - 1);
        adManager.unlock(q, TestField.fe("G3b"), bytes32(0), Genesis.ROOT, hex"", hex"");
    }
}

/*//////////////////////////////////////////////////////////////
                      THE ORDER CHAIN (OrderPortal)
//////////////////////////////////////////////////////////////*/

contract OrderPortalCancellationTest is OrderPortalTest {
    /*//////////////////////////// helpers ////////////////////////////*/

    function _setTiming(RouteTiming.Timing memory t) internal {
        vm.prank(admin);
        portal.setRouteTiming(adChainId, t);
    }

    /// Wire the peer + route lazily: the inherited suite has tests that need them absent.
    function _wireRoute() internal {
        if (portal.peerEscrow(adChainId) != bytes32(0)) return;
        vm.startPrank(admin);
        portal.setPeerEscrow(adChainId, _b32(adManager));
        portal.setTokenRoute(address(orderToken), adChainId, adToken);
        vm.stopPrank();
    }

    function _create(uint256 salt) internal returns (IOrderPortal.OrderParams memory p, bytes32 h) {
        _wireRoute();
        p = _defaultParams();
        p.salt = salt;
        vm.startPrank(bridger);
        orderToken.approve(address(portal), p.amount);
        h = portal.createOrder(p);
        vm.stopPrank();
    }

    /*//////////////////////////// T-45 / T-45b: the bounds on this leg ////////////////////////////*/

    function test_T45_create_refusesDeadlineInsideMinWindow() public {
        _setTiming(RouteTiming.Timing(1 hours, 1 hours, 25 minutes, 0));
        _wireRoute();
        IOrderPortal.OrderParams memory p = _defaultParams();
        p.deadline = block.timestamp + 30 minutes;
        vm.startPrank(bridger);
        orderToken.approve(address(portal), p.amount);
        vm.expectRevert(
            abi.encodeWithSelector(IEscrow.Escrow__DeadlineTooSoon.selector, p.deadline, block.timestamp + 1 hours)
        );
        portal.createOrder(p);
        vm.stopPrank();
    }

    /// #453: the order chain caps the same way, so a bridger cannot create an order the maker can
    ///      never lock.
    function test_453_create_refusesDeadlinePastTheOrderWindow() public {
        _wireRoute();
        IOrderPortal.OrderParams memory p = _defaultParams();
        uint256 maxAllowed = block.timestamp + RouteTiming.MAX_ORDER_WINDOW;
        p.deadline = maxAllowed + 1;
        vm.startPrank(bridger);
        orderToken.approve(address(portal), p.amount);
        vm.expectRevert(abi.encodeWithSelector(IEscrow.Escrow__DeadlineTooFar.selector, p.deadline, maxAllowed));
        portal.createOrder(p);
        p.deadline = maxAllowed;
        portal.createOrder(p);
        vm.stopPrank();
    }

    function test_T45b_orderLegUnlock_stopsAtDeadlineMinusStagger() public {
        _setTiming(RouteTiming.Timing(1 hours, 1 hours, 25 minutes, 30 minutes));
        (IOrderPortal.OrderParams memory p,) = _create(1);
        uint256 cutoff = p.deadline - 30 minutes;

        vm.warp(cutoff + 1);
        vm.expectRevert(abi.encodeWithSelector(IEscrow.Escrow__OrderExpired.selector, cutoff));
        portal.unlock(p, TestField.fe("S1"), bytes32(0), Genesis.ROOT, hex"", hex"");
        vm.warp(cutoff);
        portal.unlock(p, TestField.fe("S1"), bytes32(0), Genesis.ROOT, hex"", hex"");
    }

    function test_T45b_zeroStagger_restoresThePlainDeadline() public {
        (IOrderPortal.OrderParams memory p,) = _create(2);
        vm.warp(p.deadline + 1);
        vm.expectRevert(abi.encodeWithSelector(IEscrow.Escrow__OrderExpired.selector, p.deadline));
        portal.unlock(p, TestField.fe("S2"), bytes32(0), Genesis.ROOT, hex"", hex"");
        vm.warp(p.deadline);
        portal.unlock(p, TestField.fe("S2"), bytes32(0), Genesis.ROOT, hex"", hex"");
    }

    /// A retiming moves no created order: the maker's unlock keeps the order's own stagger.
    function test_retiming_movesNoCreatedOrder() public {
        _setTiming(RouteTiming.Timing(1 hours, 1 hours, 25 minutes, 30 minutes));
        (IOrderPortal.OrderParams memory p, bytes32 h) = _create(10);
        (, uint32 v,,) = portal.orders(h);
        assertEq(v, portal.timingVersion(adChainId));
        _setTiming(RouteTiming.Timing(2 hours, 2 hours, 1 hours, 90 minutes));

        uint256 cutoff = p.deadline - 30 minutes;
        vm.warp(cutoff + 1);
        vm.expectRevert(abi.encodeWithSelector(IEscrow.Escrow__OrderExpired.selector, cutoff));
        portal.unlock(p, TestField.fe("RT1"), bytes32(0), Genesis.ROOT, hex"", hex"");

        // An order created after the retiming reads the new stagger.
        (IOrderPortal.OrderParams memory q, bytes32 hq) = _create(15);
        (, uint32 vq,,) = portal.orders(hq);
        assertEq(vq, v + 1);
        uint256 cutoffQ = q.deadline - 90 minutes;
        vm.warp(cutoffQ + 1);
        vm.expectRevert(abi.encodeWithSelector(IEscrow.Escrow__OrderExpired.selector, cutoffQ));
        portal.unlock(q, TestField.fe("RT2"), bytes32(0), Genesis.ROOT, hex"", hex"");
        vm.warp(cutoffQ);
        portal.unlock(q, TestField.fe("RT2"), bytes32(0), Genesis.ROOT, hex"", hex"");
    }

    /*//////////////////////////// the leg's two ends ////////////////////////////*/

    /// The co-signed unlock appends nothing and closes the refund for good.
    function test_cosignedUnlock_appendsNothing_thenNothingRefunds() public {
        (IOrderPortal.OrderParams memory p, bytes32 h) = _create(11);
        assertEq(portal.getMerkleLeafCount(), 2, "the genesis entry and the AD leaf");
        vm.expectEmit(true, true, true, true);
        emit IEscrow.OrderSettled(h, false);
        portal.unlock(p, TestField.fe("U1"), bytes32(0), Genesis.ROOT, hex"", hex"");
        assertEq(portal.getMerkleLeafCount(), 2, "a fill appends nothing");

        vm.warp(p.deadline + 1 hours);
        vm.expectRevert(abi.encodeWithSelector(IEscrow.Escrow__NotClaimable.selector, h, IEscrow.Status.Filled));
        portal.refund(p);
    }

    /// The clock refund appends nothing either: the ad chain never reads it.
    function test_refund_appendsNoLeaf() public {
        (IOrderPortal.OrderParams memory p, bytes32 h) = _create(12);
        vm.warp(p.deadline + 1 hours);
        portal.refund(p);
        assertEq(uint256(statusOf(address(portal), h)), uint256(IEscrow.Status.Cancelled));
        assertEq(portal.getMerkleLeafCount(), 2, "the genesis entry and the AD leaf only");
    }

    /*//////////////////////////// pause: entries only ////////////////////////////*/

    /// The deposit refuses while paused; every exit on this leg works while paused.
    function test_pause_refusesTheEntry_leavesEveryExitOpen() public {
        (IOrderPortal.OrderParams memory a, bytes32 ha) = _create(13);
        (IOrderPortal.OrderParams memory c, bytes32 hc) = _create(17);
        vm.prank(admin);
        portal.pause();

        IOrderPortal.OrderParams memory e = _defaultParams();
        e.salt = 22;
        vm.startPrank(bridger);
        orderToken.approve(address(portal), e.amount);
        vm.expectRevert(Pausable.EnforcedPause.selector);
        portal.createOrder(e);
        vm.stopPrank();

        portal.unlock(a, TestField.fe("PX"), bytes32(0), Genesis.ROOT, hex"", hex"");
        vm.warp(c.deadline + 1 hours);
        portal.refund(c);
        assertEq(uint256(statusOf(address(portal), ha)), uint256(IEscrow.Status.Filled));
        assertEq(uint256(statusOf(address(portal), hc)), uint256(IEscrow.Status.Cancelled));
    }

    /*//////////// the doors that read the other chain are gone ////////////*/

    /// No door on this leg settles or refunds on a proof of the ad chain's outcome any more.
    function test_orderLegExposesNoCrossChainDoor() public {
        string memory params =
            "(bytes32,bytes32,uint256,bytes32,bytes32,uint256,bytes32,string,bytes32,bytes32,uint256,uint8,uint8,uint256,bytes32,uint16,uint16)";
        IOrderPortal.OrderParams memory p = _defaultParams();
        // The tuple above is the live one: `refund` is built from it and answers.
        assertEq(IOrderPortal.refund.selector, bytes4(keccak256(bytes(string.concat("refund(", params, ")")))), "tuple");
        string[3] memory proofDoors = ["refundByCancel(", "presentSettled(", "payMakerByForfeit("];
        for (uint256 i = 0; i < proofDoors.length; i++) {
            bytes4 sel = bytes4(keccak256(bytes(string.concat(proofDoors[i], params, ",bytes32,bytes)"))));
            (bool ok,) = address(portal).call(abi.encodeWithSelector(sel, p, bytes32(0), bytes("")));
            assertFalse(ok, proofDoors[i]);
        }
        (bool recorded,) = address(portal)
            .call(abi.encodeWithSelector(bytes4(keccak256(bytes(string.concat("recordSettled(", params, ")")))), p));
        assertFalse(recorded, "recordSettled");
        vm.prank(admin);
        (bool wired,) = address(portal).call(abi.encodeWithSignature("setRootAnchor(address)", address(this)));
        assertFalse(wired, "setRootAnchor");
    }

    /*//////////// disputes live on the ad chain only ////////////*/

    /// The order leg has no dispute. It held `dispute`, `respondToDispute` and `finalizeDispute`
    /// in the first build — with no test on any of them, which is why it shipped — and every one of
    /// them moved funds reading only a local module, with no proof from the ad chain at all.
    function test_2_3g_orderLegExposesNoDisputeEntryPoint() public {
        string[4] memory gone = [
            "dispute((bytes32,bytes32,uint256,bytes32,bytes32,uint256,bytes32,string,bytes32,bytes32,uint256,uint8,uint8,uint256,bytes32),bytes32)",
            "finalizeDispute((bytes32,bytes32,uint256,bytes32,bytes32,uint256,bytes32,string,bytes32,bytes32,uint256,uint8,uint8,uint256,bytes32))",
            "respondToDispute((bytes32,bytes32,uint256,bytes32,bytes32,uint256,bytes32,string,bytes32,bytes32,uint256,uint8,uint8,uint256,bytes32),bytes32)",
            "setDisputeManager(address)"
        ];
        for (uint256 i = 0; i < gone.length; i++) {
            (bool ok,) = address(portal).call(abi.encodeWithSelector(bytes4(keccak256(bytes(gone[i])))));
            assertFalse(ok, "the order leg must expose no dispute entry point");
        }
    }
}
