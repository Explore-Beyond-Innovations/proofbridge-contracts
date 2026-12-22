// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.34;

import {OrderPortalTest} from "./OrderPortal.t.sol";
import {IEscrow} from "src/interfaces/IEscrow.sol";
import {IOrderPortal} from "src/interfaces/IOrderPortal.sol";
import {RootVerifierRegistry} from "src/libraries/RootVerifierRegistry.sol";
import {RouteTiming} from "src/libraries/RouteTiming.sol";
import {TestField} from "test/utils/TestField.sol";
import {statusOf} from "test/utils/OrderStatus.sol";
import {refundBoth} from "test/utils/RefundSteps.sol";
import {Genesis} from "../src/libraries/Genesis.sol";

/// The order chain's own-clock refund, in two steps like the ad chain's cancel: a request from the
/// deadline (`claimRefund`), then the payment `buffer` after the request (`finalizeRefund`). No root, no
/// proof, no other chain. Only the refund waits on the request: the maker's unlock limit never moves.
contract ClockRefundTest is OrderPortalTest {
    uint64 internal constant BUFFER = 1 hours;
    uint64 internal constant STAGGER = 10 minutes;

    /// Wired per test, not in `setUp`: the inherited suite expects the route unset.
    function _open() internal returns (IOrderPortal.OrderParams memory p, bytes32 orderHash) {
        vm.startPrank(admin);
        portal.setPeerEscrow(adChainId, _b32(adManager));
        portal.setTokenRoute(address(orderToken), adChainId, adToken);
        portal.setTokenRoute(NATIVE_TOKEN_ADDRESS, adChainId, adToken);
        // minWindow 1 h, buffer 30 min, no margin, the maker's unlock stops 10 min before the deadline.
        portal.setRouteTiming(adChainId, RouteTiming.Timing(1 hours, BUFFER));
        vm.stopPrank();
        return _openOrder(80 ether, 4242);
    }

    /// Request (if `Open`), wait out the buffer from the request, finalize.
    function _refund(IOrderPortal.OrderParams memory p) internal {
        refundBoth(portal, p);
    }

    function test_refund_twoSteps_paysTheBridgerAtDeadlinePlusBuffer_byAnyone() public {
        (IOrderPortal.OrderParams memory p, bytes32 orderHash) = _open();
        uint256 opensAt = p.deadline + BUFFER;
        assertEq(portal.refundOpensAt(p), opensAt);
        uint256 before = orderToken.balanceOf(bridger);

        // The request: from the deadline, by anyone. It is the notice the other party watches for.
        vm.warp(p.deadline);
        vm.expectEmit(true, true, true, true);
        emit IEscrow.ClaimOpened(orderHash, uint64(opensAt));
        vm.prank(other);
        portal.claimRefund(p);
        assertEq(uint256(statusOf(address(portal), orderHash)), uint256(IEscrow.Status.Claimed));
        assertEq(portal.refundOpensAt(p), opensAt, "a request at the deadline ends at deadline + buffer");
        assertEq(orderToken.balanceOf(bridger), before, "the request pays nobody");

        vm.warp(opensAt);
        vm.expectEmit(true, true, true, true);
        emit IEscrow.OrderCancelled(orderHash);
        vm.expectEmit(true, true, true, true);
        emit IOrderPortal.OrderRefunded(orderHash, p.bridger, p.amount);
        vm.prank(other); // a stranger sends it; the money still goes to the bridger
        portal.finalizeRefund(p);

        assertEq(orderToken.balanceOf(bridger), before + p.amount);
        assertEq(orderToken.balanceOf(other), 0);
        assertEq(orderToken.balanceOf(address(portal)), 0);
        assertEq(uint256(statusOf(address(portal), orderHash)), uint256(IEscrow.Status.Cancelled));
        assertEq(portal.inFlightOf(p.bridger), 0);
        assertEq(portal.refundOpensAt(p), 0);
    }

    function test_claimRefund_isRefusedOneSecondBeforeTheDeadline() public {
        (IOrderPortal.OrderParams memory p,) = _open();
        vm.warp(p.deadline - 1);
        vm.expectRevert(abi.encodeWithSelector(IEscrow.Escrow__TooEarly.selector, p.deadline));
        portal.claimRefund(p);
        vm.warp(p.deadline);
        portal.claimRefund(p);
    }

    function test_finalizeRefund_isRefusedOneSecondEarly() public {
        (IOrderPortal.OrderParams memory p,) = _open();
        uint256 opensAt = p.deadline + BUFFER;
        vm.warp(p.deadline);
        portal.claimRefund(p);
        vm.warp(opensAt - 1);
        vm.expectRevert(abi.encodeWithSelector(IEscrow.Escrow__TooEarly.selector, opensAt));
        portal.finalizeRefund(p);
    }

    /// The finalize needs a request first: the request is the notice.
    function test_finalizeRefund_withNoRequest_isRefused() public {
        (IOrderPortal.OrderParams memory p, bytes32 orderHash) = _open();
        vm.warp(p.deadline + BUFFER + 1 days);
        vm.expectRevert(abi.encodeWithSelector(IEscrow.Escrow__NotClaimed.selector, orderHash));
        portal.finalizeRefund(p);
    }

    /// The wait starts at the request and lasts the buffer the order opened under, however late the
    /// request is; so the earliest any refund can land is `deadline + buffer`.
    function testFuzz_theRefundWaitsTheBufferFromItsRequest(uint256 requestAt, uint256 finalizeAt) public {
        (IOrderPortal.OrderParams memory p, bytes32 orderHash) = _open();
        requestAt = bound(requestAt, p.deadline, p.deadline + 30 days);
        finalizeAt = bound(finalizeAt, requestAt, requestAt + 2 * BUFFER);
        uint256 end = requestAt + BUFFER;
        vm.warp(requestAt);
        portal.claimRefund(p);
        assertEq(portal.refundOpensAt(p), end, "the view");
        (, uint64 claimEnd) = portal.claims(orderHash);
        assertEq(claimEnd, end, "the stored end");
        assertGe(end, p.deadline + BUFFER, "never before deadline + buffer");

        vm.warp(finalizeAt);
        if (finalizeAt < end) vm.expectRevert(abi.encodeWithSelector(IEscrow.Escrow__TooEarly.selector, end));
        portal.finalizeRefund(p);
    }

    function test_refund_once() public {
        (IOrderPortal.OrderParams memory p, bytes32 orderHash) = _open();
        vm.warp(p.deadline + BUFFER);
        _refund(p);
        vm.expectRevert(
            abi.encodeWithSelector(IEscrow.Escrow__NotClaimable.selector, orderHash, IEscrow.Status.Cancelled)
        );
        portal.claimRefund(p);
        vm.expectRevert(abi.encodeWithSelector(IEscrow.Escrow__NotClaimed.selector, orderHash));
        portal.finalizeRefund(p);
    }

    function test_claimRefund_twice_isRefused() public {
        (IOrderPortal.OrderParams memory p, bytes32 orderHash) = _open();
        vm.warp(p.deadline);
        portal.claimRefund(p);
        vm.expectRevert(
            abi.encodeWithSelector(IEscrow.Escrow__NotClaimable.selector, orderHash, IEscrow.Status.Claimed)
        );
        portal.claimRefund(p);
    }

    function test_refund_refusesAnOrderThatNeverOpened() public {
        IOrderPortal.OrderParams memory p = _defaultParams();
        bytes32 orderHash = portal.hashOrderPublic(p);
        vm.warp(p.deadline + BUFFER);
        vm.expectRevert(abi.encodeWithSelector(IEscrow.Escrow__NotClaimable.selector, orderHash, IEscrow.Status.None));
        portal.claimRefund(p);
        vm.expectRevert(abi.encodeWithSelector(IEscrow.Escrow__NotClaimed.selector, orderHash));
        portal.finalizeRefund(p);
    }

    function test_refund_afterTheMakerWasPaid_isRefused() public {
        (IOrderPortal.OrderParams memory p, bytes32 orderHash) = _open();
        portal.unlock(p, TestField.fe("N"), bytes32(0), Genesis.ROOT, hex"AA", hex"");
        vm.warp(p.deadline + BUFFER);
        vm.expectRevert(abi.encodeWithSelector(IEscrow.Escrow__NotClaimable.selector, orderHash, IEscrow.Status.Filled));
        portal.claimRefund(p);
        vm.expectRevert(abi.encodeWithSelector(IEscrow.Escrow__NotClaimed.selector, orderHash));
        portal.finalizeRefund(p);
        assertEq(orderToken.balanceOf(address(portal)), 0); // paid once, to the maker
    }

    function test_unlock_afterTheRefund_isRefused() public {
        (IOrderPortal.OrderParams memory p, bytes32 orderHash) = _open();
        vm.warp(p.deadline + BUFFER);
        _refund(p);
        vm.expectRevert(abi.encodeWithSelector(IEscrow.Escrow__OrderNotOpen.selector, orderHash));
        portal.unlock(p, TestField.fe("N"), bytes32(0), Genesis.ROOT, hex"AA", hex"");
    }

    /// A requested refund does not re-open the maker's unlock, and the unlock was already closed by the
    /// time a request can be made.
    function test_unlock_afterTheRequest_isRefused() public {
        (IOrderPortal.OrderParams memory p, bytes32 orderHash) = _open();
        vm.warp(p.deadline);
        portal.claimRefund(p);
        vm.expectRevert(abi.encodeWithSelector(IEscrow.Escrow__OrderNotOpen.selector, orderHash));
        portal.unlock(p, TestField.fe("N"), bytes32(0), Genesis.ROOT, hex"AA", hex"");
    }

    /// The maker's last second is `deadline - 1`; the refund's first, with the earliest possible request,
    /// is `deadline + buffer`. At no moment can both land.
    function testFuzz_unlockAndRefundNeverShareAMoment(uint256 at) public {
        (IOrderPortal.OrderParams memory p,) = _open();
        at = bound(at, block.timestamp, p.deadline + 2 days);
        uint256 snap = vm.snapshotState();

        vm.warp(at);
        bool unlocks;
        try portal.unlock(p, TestField.fe("N"), bytes32(0), Genesis.ROOT, hex"AA", hex"") {
            unlocks = true;
        } catch {}
        vm.revertToState(snap);
        // The best case for the refund: requested the moment it could be.
        bool refunds;
        if (at >= p.deadline) {
            vm.warp(p.deadline);
            portal.claimRefund(p);
            vm.warp(at);
            try portal.finalizeRefund(p) {
                refunds = true;
            } catch {}
        }

        assertEq(unlocks, at < p.deadline, "unlock window");
        assertEq(refunds, at >= p.deadline + BUFFER, "refund window");
        assertFalse(unlocks && refunds);
    }

    function refundExternal(IOrderPortal.OrderParams memory p) external {
        _refund(p);
    }

    function test_refund_keepsTheBufferTheOrderOpenedUnder() public {
        (IOrderPortal.OrderParams memory p,) = _open();
        vm.prank(admin);
        portal.setRouteTiming(adChainId, RouteTiming.Timing(1 hours, 1 days));
        // A retiming to a one-day buffer does not move this order.
        assertEq(portal.refundOpensAt(p), p.deadline + BUFFER);
        vm.warp(p.deadline + BUFFER);
        _refund(p);
    }

    /// The contract's pause stops entries only: a refund still goes through.
    function test_refund_worksWhilePaused() public {
        (IOrderPortal.OrderParams memory p,) = _open();
        vm.prank(admin);
        portal.pause();
        vm.warp(p.deadline + BUFFER);
        _refund(p);
        assertEq(orderToken.balanceOf(bridger), minted);
    }

    /// With the route's root verifier removed the refund is held: requested, but not finalized.
    function test_refund_heldWhileTheRouteHasNoRootVerifier() public {
        (IOrderPortal.OrderParams memory p,) = _open();
        vm.prank(admin);
        portal.setRootVerifier(adChainId, address(0), bytes32(0), "");
        vm.warp(p.deadline);
        portal.claimRefund(p);
        vm.warp(p.deadline + BUFFER);
        vm.expectRevert(abi.encodeWithSelector(RootVerifierRegistry.RoutePaused.selector, adChainId));
        portal.finalizeRefund(p);
    }

    function test_refund_native() public {
        _open();
        (IOrderPortal.OrderParams memory p,) = _openOrderWithNativeToken(3 ether, 77);
        vm.warp(p.deadline + BUFFER);
        _refund(p);
        assertEq(bridger.balance, 3 ether);
    }
}
