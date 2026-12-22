// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.34;

import {Vm} from "forge-std/Vm.sol";
import {IEscrow} from "src/interfaces/IEscrow.sol";
import {IAdManager} from "src/interfaces/IAdManager.sol";
import {IDisputeManager} from "src/interfaces/IDisputeManager.sol";
import {IwNativeToken} from "src/wNativeToken.sol";
import {DisputeManager} from "src/DisputeManager.sol";
import {Dispute} from "src/libraries/Dispute.sol";
import {RouteTiming} from "src/libraries/RouteTiming.sol";
import {AdManagerTest} from "./Admanager.t.sol";
import {statusOf} from "test/utils/OrderStatus.sol";
import {TestField} from "test/utils/TestField.sol";
import {Genesis} from "../src/libraries/Genesis.sol";

/*//////////////////////////////////////////////////////////////
       2.3g — disputes, with the lifecycle in its own contract
//////////////////////////////////////////////////////////////*/

/// A recipient that refuses native value, to prove a resolution cannot be bricked by one.
contract RefusingRecipient {
    receive() external payable {
        revert("no");
    }
}

/// Refuses native value until opened.
contract ToggleRecipient {
    bool internal accepting;

    function open() external {
        accepting = true;
    }

    receive() external payable {
        require(accepting, "closed");
    }
}

contract DisputeTest is AdManagerTest {
    DisputeManager internal dm;
    address internal arbiter = makeAddr("arbiter");
    address internal feePool = makeAddr("feePool");
    /// The bridger-side party as the *ad* leg knows them: `orderRecipient`, the address this chain
    /// would pay. Only the order's two parties may file (D11), so a dispute fixture that files as a
    /// bystander is testing a path that no longer exists.
    address internal filer;
    address internal stranger = makeAddr("stranger");

    uint64 internal constant CHALLENGE = 2 hours;
    uint128 internal constant BOND_FLOOR = 1 ether;

    function setUp() public virtual override {
        super.setUp();
        dm = new DisputeManager(admin, IwNativeToken(address(_wNativeToken)));
        vm.startPrank(admin);
        dm.setEscrow(address(adManager), true);
        dm.setArbiter(arbiter);
        dm.setDisputeParams(orderChainId, Dispute.Params(CHALLENGE, BOND_FLOOR));
        adManager.setDisputeManager(IDisputeManager(address(dm)));
        adManager.setRouteTiming(orderChainId, RouteTiming.Timing(25 minutes, 1 hours));
        vm.stopPrank();
        filer = recipient;
    }

    /// Settle `p` by the co-signed unlock: the one payout, which must close any open dispute along
    /// with the order.
    function _settleByUnlock(IAdManager.OrderParams memory p, bytes32 h) internal {
        adManager.unlock(p, TestField.fe(string(abi.encodePacked("close", h))), bytes32(0), Genesis.ROOT, hex"", hex"");
    }

    /// The only way an unlock meets a dispute: the arbiter grants the extension, the dispute period
    /// ends, and the objector presents the package.
    function _extendAndUnlock(IAdManager.OrderParams memory p, bytes32 h) internal {
        DisputeManager m = DisputeManager(payable(address(adManager.disputeModuleOf(h))));
        vm.prank(arbiter);
        m.resolveDispute(h, Dispute.Outcome.TradeProceeds);
        (uint256 from,) = m.extensionWindow(h);
        vm.warp(from);
        _settleByUnlock(p, h);
    }

    /*//////////////////////////// helpers ////////////////////////////*/

    function _lockedOrder(uint256 salt) internal returns (IAdManager.OrderParams memory p, bytes32 h) {
        test_fundAd_makerOnly();
        (p, h) = _openOrder(lastAdId, address(adToken), 60 ether, salt, bridger, recipient);
        // A dispute objects to a cancel request, and a request exists only from the deadline.
        vm.warp(p.deadline);
    }

    function _lockedOrderTo(uint256 salt, address orderRecipient)
        internal
        returns (IAdManager.OrderParams memory p, bytes32 h)
    {
        test_fundAd_makerOnly();
        (p, h) = _openOrder(lastAdId, address(adToken), 60 ether, salt, bridger, orderRecipient);
        vm.warp(p.deadline);
    }

    /// Past the window the module actually enforces, rather than past the challenge period alone.
    /// Those are different numbers whenever the order's deadline is further out than the challenge
    /// period — which is the normal case, and was the hole that let a dispute finalize early.
    function _warpPastWindow(bytes32 h) internal {
        uint256 end = dm.effectiveChallengeDeadline(h) + 1;
        // The cancel request's own wait must be over too: a "no" does not shorten it.
        (, uint64 requestEnds) = adManager.claims(h);
        vm.warp(end > requestEnds ? end : requestEnds);
    }

    function _file(IAdManager.OrderParams memory p, address who) internal returns (uint256 bond) {
        bond = BOND_FLOOR;
        vm.deal(who, bond);
        // A dispute objects to a cancel request, and a request exists only from the deadline.
        if (block.timestamp < p.deadline) vm.warp(p.deadline);
        vm.prank(who);
        adManager.dispute{value: bond}(p, bytes32("evidence"));
    }

    /*//////////////////////// the boundary ////////////////////////*/

    /// The property I most wanted to be wrong about: the escrow and the module must agree, and a
    /// failure on either side of the call must leave neither half-updated.
    function test_boundary_filingIsAtomicAcrossBothContracts() public {
        (IAdManager.OrderParams memory p, bytes32 h) = _lockedOrder(1);
        uint256 bond = BOND_FLOOR;

        // Under-funding fails inside the *module*, after the escrow has already written Disputed.
        vm.deal(filer, bond);
        vm.prank(filer);
        vm.expectRevert(
            abi.encodeWithSelector(DisputeManager.DisputeManager__NativeAmountMismatch.selector, bond - 1, bond)
        );
        adManager.dispute{value: bond - 1}(p, bytes32(0));

        // Neither side kept anything: the escrow's status rolled back with the module's record.
        assertEq(uint8(statusOf(address(adManager), h)), uint8(IEscrow.Status.Open), "escrow rolled back");
        assertFalse(dm.isDisputed(h), "module rolled back");
    }

    /// The module holds the bond; the escrow never does. That is what keeps "the escrow's balance
    /// is its order escrow" a single-contract invariant for 2.3h.
    function test_boundary_bondNeverRestsInTheEscrow() public {
        (IAdManager.OrderParams memory p,) = _lockedOrder(2);
        uint256 before = address(adManager).balance;
        uint256 bond = _file(p, filer);
        assertEq(address(adManager).balance, before, "escrow took no native value");
        assertEq(_wNativeToken.balanceOf(address(dm)), bond, "the module holds it, wrapped");
    }

    /// The module cannot write escrow state: there is no function for it to call.
    function test_boundary_moduleHasNoWriteAccessToTheEscrow() public {
        (IAdManager.OrderParams memory p, bytes32 h) = _lockedOrder(3);
        _file(p, filer);
        assertEq(uint8(statusOf(address(adManager), h)), uint8(IEscrow.Status.Disputed));
        // The escrow exposes no dispute-status setter at all, to the module or anyone else.
        (bool ok,) = address(adManager).call(abi.encodeWithSignature("setDisputeOpen(bytes32,bool)", h, false));
        assertFalse(ok, "no such entry point exists");
    }

    /*//////////////////////// the rules ////////////////////////*/

    /// T-51: the arbiter can never rule that the trade went through — evidence alone reaches that.
    function test_t51_arbiterCannotSettle() public {
        (IAdManager.OrderParams memory p, bytes32 h) = _lockedOrder(4);
        _file(p, filer);
        vm.prank(arbiter);
        vm.expectRevert(DisputeManager.DisputeManager__ArbiterCannotSettle.selector);
        dm.resolveDispute(h, Dispute.Outcome.None);

        // "The trade proceeds" grants an extension and nothing else: no status, no balance moves.
        (,,,,,,, uint256 balance, uint256 locked,) = adManager.ads(p.adId);
        vm.prank(arbiter);
        dm.resolveDispute(h, Dispute.Outcome.TradeProceeds);
        (,,,,,,, uint256 balanceAfter, uint256 lockedAfter,) = adManager.ads(p.adId);
        assertEq(balanceAfter, balance);
        assertEq(lockedAfter, locked);
        assertEq(adToken.balanceOf(recipient), 0);
        assertEq(uint8(statusOf(address(adManager), h)), uint8(IEscrow.Status.Disputed));
    }

    /// Only the arbiter rules, and the arbiter is not the admin.
    function test_onlyArbiterRules_andAdminIsNotArbiter() public {
        (IAdManager.OrderParams memory p, bytes32 h) = _lockedOrder(5);
        _file(p, filer);
        vm.prank(admin);
        vm.expectRevert(DisputeManager.DisputeManager__NotArbiter.selector);
        dm.resolveDispute(h, Dispute.Outcome.MutualRefund);
    }

    /// #454: a ruling moves the end of a dispute once. A second one, the same or different, by the same
    /// arbiter or a new one, is refused and moves nothing.
    function test_454_aDisputeIsRuledOnce() public {
        (IAdManager.OrderParams memory p, bytes32 h) = _lockedOrder(6);
        _file(p, filer);
        vm.prank(arbiter);
        dm.resolveDispute(h, Dispute.Outcome.TradeProceeds);
        uint256 end = dm.effectiveChallengeDeadline(h);

        address replacement = makeAddr("replacement arbiter");
        for (uint256 i = 0; i < 2; i++) {
            vm.startPrank(i == 0 ? arbiter : replacement);
            vm.expectRevert(abi.encodeWithSelector(DisputeManager.DisputeManager__AlreadyRuled.selector, h));
            dm.resolveDispute(h, Dispute.Outcome.MutualRefund);
            vm.expectRevert(abi.encodeWithSelector(DisputeManager.DisputeManager__AlreadyRuled.selector, h));
            dm.resolveDispute(h, Dispute.Outcome.TradeProceeds);
            vm.stopPrank();
            vm.prank(admin);
            dm.setArbiter(replacement);
        }
        assertEq(dm.effectiveChallengeDeadline(h), end, "the end never moved");

        vm.warp(end);
        adManager.finalizeDispute(p);
        assertEq(uint8(statusOf(address(adManager), h)), uint8(IEscrow.Status.Cancelled));
    }

    /*//////////////////////// a stolen arbiter key ////////////////////////*/

    function test_aSuspendedArbiterCannotRule_andARefundStands() public {
        test_fundAd_makerOnly();
        (IAdManager.OrderParams memory p, bytes32 h) =
            _openOrder(lastAdId, address(adToken), 20 ether, 705, bridger, recipient);
        (IAdManager.OrderParams memory q, bytes32 r) =
            _openOrder(lastAdId, address(adToken), 20 ether, 706, bridger, recipient);
        _file(p, filer);
        _file(q, filer);
        vm.prank(arbiter);
        dm.resolveDispute(h, Dispute.Outcome.MutualRefund);

        vm.prank(arbiter);
        vm.expectRevert(abi.encodeWithSignature("NotAdmin()"));
        dm.suspendArbiter();
        vm.expectEmit(true, false, false, true, address(dm));
        emit DisputeManager.ArbiterSuspended(arbiter);
        vm.prank(admin);
        dm.suspendArbiter();
        assertEq(dm.arbiter(), address(0));

        (Dispute.Outcome outcome,,) = dm.outcomeOf(h);
        assertEq(uint8(outcome), uint8(Dispute.Outcome.MutualRefund), "a refund stands");
        vm.prank(arbiter);
        vm.expectRevert(DisputeManager.DisputeManager__NotArbiter.selector);
        dm.resolveDispute(r, Dispute.Outcome.TradeProceeds);

        // A new arbiter's ruling stands, and the first suspension doesn't touch it.
        address next = makeAddr("next arbiter");
        vm.prank(admin);
        dm.setArbiter(next);
        vm.prank(next);
        dm.resolveDispute(r, Dispute.Outcome.TradeProceeds);
        (outcome,,) = dm.outcomeOf(r);
        assertEq(uint8(outcome), uint8(Dispute.Outcome.TradeProceeds));
    }

    /// The stop is instant with the delay on, and a thief's waiting proposal can't land after it.
    function test_suspendingIsInstantAndVoidsAWaitingArbiter() public {
        address thief = makeAddr("thief");
        bytes memory name = abi.encodeCall(dm.setArbiter, (thief));
        vm.startPrank(admin);
        dm.activateTimelock();
        dm.proposeAction(name);
        vm.warp(vm.getBlockTimestamp() + 1 hours);
        dm.suspendArbiter();
        vm.warp(vm.getBlockTimestamp() + 24 hours);
        vm.expectPartialRevert(bytes4(keccak256("Timelock__CancelledByBrake(bytes32)")));
        dm.setArbiter(thief);
        assertEq(dm.arbiter(), address(0));

        address next = makeAddr("next arbiter");
        dm.proposeAction(abi.encodeCall(dm.setArbiter, (next)));
        vm.warp(vm.getBlockTimestamp() + 24 hours);
        dm.setArbiter(next);
        vm.stopPrank();
        assertEq(dm.arbiter(), next);
    }

    /// 123-1: a suspended key can never be named again — even a fresh, un-braked proposal (a deploy
    /// re-run that keeps naming the suspended arbiter) cannot put it back.
    function test_123_1_aSuspendedArbiterCannotBeNamedAgain() public {
        vm.startPrank(admin);
        dm.activateTimelock();
        address old = dm.arbiter();
        dm.suspendArbiter();
        assertTrue(dm.suspendedArbiter(old), "recorded as suspended");

        // A later-block proposal is not brake-voided, yet naming the suspended key still fails.
        vm.warp(vm.getBlockTimestamp() + 1);
        dm.proposeAction(abi.encodeCall(dm.setArbiter, (old)));
        vm.warp(vm.getBlockTimestamp() + 24 hours);
        vm.expectRevert(DisputeManager.DisputeManager__ArbiterSuspended.selector);
        dm.setArbiter(old);
        vm.stopPrank();
    }

    /// 123-2: a replacement proposed in the SAME block as the suspension is voided by the brake and reads
    /// as a stuck proposal; the admin clears it with cancelAction, then re-proposes in a later block.
    function test_123_2_sameBlockProposalIsVoided_cancelRecovers() public {
        address next = makeAddr("next arbiter");
        bytes memory name = abi.encodeCall(dm.setArbiter, (next));
        bytes32 id = keccak256(name);
        vm.startPrank(admin);
        dm.activateTimelock();
        dm.suspendArbiter();
        dm.proposeAction(name); // same block as the suspension
        vm.warp(vm.getBlockTimestamp() + 24 hours);
        vm.expectPartialRevert(bytes4(keccak256("Timelock__CancelledByBrake(bytes32)")));
        dm.setArbiter(next);
        // the stale proposal blocks re-proposing until it is cancelled
        vm.expectRevert(abi.encodeWithSignature("Timelock__AlreadyProposed(bytes32)", id));
        dm.proposeAction(name);
        dm.cancelAction(id);
        dm.proposeAction(name);
        vm.warp(vm.getBlockTimestamp() + 24 hours);
        dm.setArbiter(next);
        vm.stopPrank();
        assertEq(dm.arbiter(), next);
    }

    /// T-23: the bond is the route's flat floor; nothing else sizes it.
    function test_t23_bondIsTheRouteFloor() public pure {
        assertEq(Dispute.bondFor(Dispute.Params(2 hours, 1 ether)), 1 ether);
        assertEq(Dispute.bondFor(Dispute.Params(2 hours, 1)), 1, "the smallest legal floor");
        assertEq(Dispute.bondFor(Dispute.Params(3 days, 250 ether)), 250 ether, "a large-order route");
    }

    /// The bond is the floor for any order amount and any order-token decimals: a dust order and
    /// orders that together lock half the ad, in 6-, 18- and 30-decimal order units, all pay exactly
    /// `bondFor(peerChainId)`, which is the floor. One wei more is refused.
    function test_bondIsTheFloorForAnyAmountAndDecimals() public {
        test_fundAd_makerOnly();
        (,,,,,,, uint256 balance,,) = adManager.ads(lastAdId);
        uint8[3] memory decimals = [uint8(6), 18, 30];
        // In order-token units; the ad token has 18 decimals.
        uint256[3] memory amounts = [uint256(1), balance / 4, (balance / 4) * 1e12];
        for (uint256 i = 0; i < 3; i++) {
            IAdManager.OrderParams memory p = _defaultParams(lastAdId);
            p.orderDecimals = decimals[i];
            p.amount = amounts[i];
            p.salt = 9_000 + i;
            vm.prank(maker);
            bytes32 h = adManager.lockForOrder(p, 0);
            vm.warp(p.deadline);

            assertEq(dm.bondFor(orderChainId), BOND_FLOOR, "the quote is the floor");
            vm.deal(filer, BOND_FLOOR + 1);
            vm.prank(filer);
            vm.expectRevert(
                abi.encodeWithSelector(
                    DisputeManager.DisputeManager__NativeAmountMismatch.selector, BOND_FLOOR + 1, BOND_FLOOR
                )
            );
            adManager.dispute{value: BOND_FLOOR + 1}(p, bytes32("evidence"));
            vm.prank(filer);
            adManager.dispute{value: BOND_FLOOR}(p, bytes32("evidence"));
            (,,, uint128 bond,,) = dm.disputes(h);
            assertEq(bond, BOND_FLOOR, "filing took the floor");
        }
    }

    /// The parameters fail closed: an unconfigured route cannot be disputed for free.
    function test_unconfiguredRouteCannotBeDisputed() public {
        (IAdManager.OrderParams memory p,) = _lockedOrder(6);
        vm.prank(admin);
        // A different peer chain has no params.
        dm.setDisputeParams(orderChainId + 1, Dispute.Params(CHALLENGE, BOND_FLOOR));
        vm.startPrank(admin);
        vm.expectRevert(abi.encodeWithSelector(Dispute.Dispute__InvalidParams.selector, 1));
        dm.setDisputeParams(orderChainId, Dispute.Params(1 minutes, BOND_FLOOR));
        vm.stopPrank();
        // And the validated one is still in force.
        _file(p, filer);
    }

    /// T-50 (disputed half): the no-ruling fallback cannot finalize before the challenge period is
    /// really over, and "really" counts paused seconds.
    function test_t50_fallbackWaitsOutTheChallengePeriod() public {
        (IAdManager.OrderParams memory p, bytes32 h) = _lockedOrder(7);
        _file(p, filer);

        vm.expectRevert(abi.encodeWithSelector(IEscrow.Escrow__DisputeNotResolved.selector, h));
        adManager.finalizeDispute(p);

        vm.warp(block.timestamp + CHALLENGE - 1);
        vm.expectRevert(abi.encodeWithSelector(IEscrow.Escrow__DisputeNotResolved.selector, h));
        adManager.finalizeDispute(p);

        _warpPastWindow(h);
        adManager.finalizeDispute(p); // now allowed: the fallback applies
        assertEq(uint8(statusOf(address(adManager), h)), uint8(IEscrow.Status.Cancelled));
    }

    /// A pause stops entries only: filing, answering and finalizing all work while paused, and a pause
    /// before or after the filing moves no deadline.
    function test_pause_movesNoDisputeDeadline_andEveryDisputeDoorStaysOpen() public {
        (IAdManager.OrderParams memory p, bytes32 h) = _lockedOrder(30);
        vm.prank(admin);
        adManager.pause();
        vm.warp(block.timestamp + 3 hours);
        _file(p, filer);
        uint256 until_ = dm.effectiveChallengeDeadline(h);
        assertEq(until_, block.timestamp + CHALLENGE, "the period is plain time");
        vm.warp(until_ - 1);
        vm.prank(admin);
        adManager.unpause();
        assertEq(dm.effectiveChallengeDeadline(h), until_, "an unpause moves nothing");

        vm.prank(admin);
        adManager.pause();
        vm.expectRevert(abi.encodeWithSelector(IEscrow.Escrow__DisputeNotResolved.selector, h));
        adManager.finalizeDispute(p);
        vm.warp(until_);
        adManager.finalizeDispute(p);
        assertEq(uint256(statusOf(address(adManager), h)), uint256(IEscrow.Status.Cancelled));
    }

    /// One deadline per record, in plain time: filing writes max(now + challenge, deadline + buffer),
    /// a ruling writes max(now, deadline) + buffer, and the buffer is the order's own timing version's,
    /// not the live one. `windowOver` and the finalize check flip on the same second.
    function test_plainTime_filingAndRulingDeadlines() public {
        (IAdManager.OrderParams memory p, bytes32 h) = _lockedOrder(70);
        (IAdManager.OrderParams memory q, bytes32 hq) =
            _openOrder(lastAdId, address(adToken), 60 ether, 71, bridger, recipient);
        (IAdManager.OrderParams memory r, bytes32 hr) =
            _openOrder(lastAdId, address(adToken), 60 ether, 72, bridger, recipient);

        // Filing: one dispute period from the filing, whatever the order's own clock.
        _file(p, filer);
        uint256 end = vm.getBlockTimestamp() + CHALLENGE;
        assertEq(dm.effectiveChallengeDeadline(h), end, "filing");
        vm.warp(end - 1);
        (, bool windowOver,) = dm.outcomeOf(h);
        assertFalse(windowOver, "open in its last second");
        vm.expectRevert(abi.encodeWithSelector(IEscrow.Escrow__DisputeNotResolved.selector, h));
        adManager.finalizeDispute(p);
        vm.warp(end);
        (, windowOver,) = dm.outcomeOf(h);
        assertTrue(windowOver, "over at its end");
        assertEq(adManager.disputeFinalizesAt(p), end, "the view");
        adManager.finalizeDispute(p);
        assertEq(uint256(statusOf(address(adManager), h)), uint256(IEscrow.Status.Cancelled));

        // A "no" ends the dispute at the ruling.
        vm.warp(r.deadline + 5 minutes);
        _file(r, filer);
        vm.prank(arbiter);
        dm.resolveDispute(hr, Dispute.Outcome.MutualRefund);
        assertEq(dm.effectiveChallengeDeadline(hr), vm.getBlockTimestamp(), "ruling: no");
        assertEq(adManager.disputeFinalizesAt(r), vm.getBlockTimestamp() + 1 hours, "the request's wait still holds");
        // A "yes" ends the arbiter's time too, and the fixed extension runs from the answer.
        _file(q, filer);
        vm.warp(vm.getBlockTimestamp() + 7 minutes);
        vm.prank(arbiter);
        dm.resolveDispute(hq, Dispute.Outcome.TradeProceeds);
        assertEq(dm.effectiveChallengeDeadline(hq), vm.getBlockTimestamp() + Dispute.EXTENSION_PERIOD, "ruling: yes");
    }

    /// T-13: `inFlightOf` returns to zero on `Resolved`, as on every other terminal.
    function test_t13_inFlightClearsOnResolved() public {
        (IAdManager.OrderParams memory p, bytes32 h) = _lockedOrder(8);
        _file(p, filer);
        assertEq(adManager.inFlightOf(p.adSettlementSigner), 1);

        vm.prank(arbiter);
        dm.resolveDispute(h, Dispute.Outcome.MutualRefund);
        _warpPastWindow(h);
        adManager.finalizeDispute(p);

        assertEq(uint8(statusOf(address(adManager), h)), uint8(IEscrow.Status.Cancelled));
        assertEq(adManager.inFlightOf(p.adSettlementSigner), 0);
    }

    /// D7: a mutual refund returns the bond to whoever filed.
    function test_d7_anUnruledDisputeReturnsTheBond() public {
        (IAdManager.OrderParams memory p, bytes32 h) = _lockedOrder(9);
        uint256 bond = _file(p, filer);

        _warpPastWindow(h);
        adManager.finalizeDispute(p);

        assertEq(filer.balance, bond, "bond came back");
        assertFalse(dm.isDisputed(h), "record closed");
    }

    /// A "no" releases the cancel and pays the bond to the maker, whose request was held up.
    function test_d7_aNoPaysTheBondToTheMaker() public {
        (IAdManager.OrderParams memory p, bytes32 h) = _lockedOrder(109);
        uint256 bond = _file(p, filer);
        uint256 makerBefore = maker.balance;

        vm.prank(arbiter);
        dm.resolveDispute(h, Dispute.Outcome.MutualRefund);
        assertEq(dm.effectiveChallengeDeadline(h), block.timestamp, "a no ends the dispute at once");
        _warpPastWindow(h);
        adManager.finalizeDispute(p);

        assertEq(maker.balance, makerBefore + bond, "to the maker");
        assertEq(filer.balance, 0);
        assertFalse(dm.isDisputed(h), "record closed");
    }

    /// T-18: a filer that refuses native value cannot brick the resolution — the bond lands as a
    /// credit and is claimable afterwards.
    function test_t18_refusingFilerCannotBrickTheResolution() public {
        // The refuser has to be a party to file at all, so it is the order's recipient here.
        address refuser = address(new RefusingRecipient());
        (IAdManager.OrderParams memory p, bytes32 h) = _lockedOrderTo(10, refuser);
        _file(p, refuser);

        _warpPastWindow(h);
        adManager.finalizeDispute(p); // must not revert

        assertEq(uint8(statusOf(address(adManager), h)), uint8(IEscrow.Status.Cancelled));
        assertGt(dm.claimable(refuser), 0, "credited instead of pushed");
    }

    /// The escrow refuses to finalize while the module's window is still open.
    function test_finalizeWaitsForTheModulesWindow() public {
        (IAdManager.OrderParams memory p, bytes32 h) = _lockedOrder(11);
        _file(p, filer);

        vm.expectRevert(abi.encodeWithSelector(IEscrow.Escrow__DisputeNotResolved.selector, h));
        adManager.finalizeDispute(p);
    }

    /*//////////////////// review pass 1 — the holes ////////////////////*/

    /// Anyone may object with the bond: the stranger, the maker itself, the bridger's side.
    function test_anyoneMayFile_withTheBond() public {
        test_fundAd_makerOnly();
        address[3] memory who = [stranger, maker, filer];
        for (uint256 i = 0; i < who.length; i++) {
            (IAdManager.OrderParams memory p, bytes32 h) =
                _openOrder(lastAdId, address(adToken), 20 ether, 900 + i, bridger, recipient);
            _file(p, who[i]);
            assertEq(dm.initiatorOf(h), who[i], "the objector is the caller");
            assertEq(uint8(statusOf(address(adManager), h)), uint8(IEscrow.Status.Disputed));
        }
    }

    /// B1, the half that matters most: a dispute filed on an order with a week still to run cannot
    /// finalize after the challenge period. The window floors at `deadline + buffer`.
    function test_b1_noDisputeBeforeTheOrdersOwnDeadline() public {
        test_fundAd_makerOnly();
        (IAdManager.OrderParams memory p, bytes32 h) =
            _openOrder(lastAdId, address(adToken), 60 ether, 21, bridger, recipient);
        vm.warp(p.deadline - 1);
        vm.deal(filer, BOND_FLOOR);
        vm.prank(filer);
        vm.expectRevert(abi.encodeWithSelector(IEscrow.Escrow__TooEarly.selector, p.deadline));
        adManager.dispute{value: BOND_FLOOR}(p, bytes32("evidence"));
        assertFalse(dm.isDisputed(h));
        assertEq(uint8(statusOf(address(adManager), h)), uint8(IEscrow.Status.Open));
    }

    /// B2: the unlock settles a disputed order, and the dispute has to end with it — otherwise the
    /// status leaves `Disputed`, `finalizeDispute` can never run, and the bond is stranded forever.
    function test_b2_unlockClosesTheDisputeAndReleasesTheBond() public {
        (IAdManager.OrderParams memory p, bytes32 h) = _lockedOrder(22);
        uint256 bond = _file(p, filer);
        assertTrue(dm.isDisputed(h), "filed");

        // With no extension granted, the unlock stays closed.
        vm.expectRevert(abi.encodeWithSelector(IEscrow.Escrow__OrderExpired.selector, p.deadline));
        _settleByUnlock(p, h);
        _extendAndUnlock(p, h);

        assertEq(uint8(statusOf(address(adManager), h)), uint8(IEscrow.Status.Filled), "the unlock settled it");
        assertFalse(dm.isDisputed(h), "and closed the dispute with it");
        assertEq(_wNativeToken.balanceOf(address(dm)), 0, "no bond left stranded in the module");
        assertEq(filer.balance, bond, "the objector was right: the bond is back");
        assertEq(_wNativeToken.balanceOf(feePool) + feePool.balance, 0);
    }

    /// A halt no longer denies a locked order's payout, so it changes nothing about the bond: the
    /// unlock still pays while the maker is halted, and either filer's bond goes to the fee pool.
    function test_unlockClose_haltedMaker_stillPays_bondBack() public {
        (IAdManager.OrderParams memory p, bytes32 h) = _lockedOrder(30);
        vm.prank(maker);
        adManager.haltSettlement();
        uint256 bond = _file(p, filer);
        _extendAndUnlock(p, h);
        assertEq(uint8(statusOf(address(adManager), h)), uint8(IEscrow.Status.Filled));
        assertEq(filer.balance, bond, "the bridger's bond is returned");
        assertEq(_wNativeToken.balanceOf(feePool) + feePool.balance, 0, "the fee pool took nothing");
    }

    /*//////////////// SANDBOX (operator): the ad's operator stands in for the maker ////////////////*/

    /*//////////////// D5: one answer, inside the window, never empty ////////////////*/

    /// S4, tightened by C-17: the bond is paid exactly. An overpaid or underpaid bond is refused,
    /// so no surplus is ever wrapped and nothing needs refunding.
    /// 49E-2: the bond is exact, so the amount is quoted by the contract, not re-derived by clients.
    function test_49e2_bondForQuotesWhatTheFilingRequires() public {
        assertEq(dm.bondFor(orderChainId), BOND_FLOOR);
        vm.expectRevert(abi.encodeWithSelector(Dispute.Dispute__NoParams.selector, orderChainId + 7));
        dm.bondFor(orderChainId + 7);
    }

    /// 49E-2: the quote follows the route's floor when the admin retunes it.
    function test_49e2_bondForFollowsTheRouteFloor() public {
        vm.prank(admin);
        dm.setDisputeParams(orderChainId, Dispute.Params(CHALLENGE, 3 ether));
        assertEq(dm.bondFor(orderChainId), 3 ether);
    }

    function test_c17_bondMustBeExact() public {
        (IAdManager.OrderParams memory p, bytes32 h) = _lockedOrder(26);
        uint256 bond = BOND_FLOOR;
        vm.deal(filer, bond * 2);

        vm.prank(filer);
        vm.expectRevert(
            abi.encodeWithSelector(DisputeManager.DisputeManager__NativeAmountMismatch.selector, bond + 1, bond)
        );
        adManager.dispute{value: bond + 1}(p, bytes32("evidence"));

        vm.prank(filer);
        vm.expectRevert(
            abi.encodeWithSelector(DisputeManager.DisputeManager__NativeAmountMismatch.selector, bond - 1, bond)
        );
        adManager.dispute{value: bond - 1}(p, bytes32("evidence"));

        vm.prank(filer);
        adManager.dispute{value: bond}(p, bytes32("evidence"));
        assertTrue(dm.isDisputed(h), "the exact bond files");
        assertEq(_wNativeToken.balanceOf(address(dm)), bond, "the module holds exactly the bond");
    }

    /// S5: `Claimed → Disputed → Resolved` used to leave a live claim with a past `finalizeAt`,
    /// breaking "terminal implies no open claim" for #345's sweep and the relayer's projections.
    function test_s5_resolvingClearsTheClaim() public {
        (IAdManager.OrderParams memory p, bytes32 h) = _lockedOrder(27);
        vm.warp(p.deadline);
        adManager.claimCancel(p);
        _file(p, filer);
        vm.prank(arbiter);
        dm.resolveDispute(h, Dispute.Outcome.MutualRefund);
        _warpPastWindow(h);
        adManager.finalizeDispute(p);

        (, uint64 finalizeAt) = adManager.claims(h);
        assertEq(finalizeAt, 0, "the claim record is cleared on the dispute terminal too");
    }

    /// Filing on a `Claimed` leg ends its cancel window, so the claim record goes at the filing,
    /// not only at the terminal: while disputed, `claims(h)` reads empty.
    function test_filingOnAClaimedLeg_keepsTheRequestsOwnWait() public {
        (IAdManager.OrderParams memory p, bytes32 h) = _lockedOrder(30);
        vm.warp(p.deadline);
        adManager.claimCancel(p);
        (, uint64 before) = adManager.claims(h);
        assertGt(before, 0, "the claim is open");
        _file(p, filer);
        (, uint64 finalizeAt) = adManager.claims(h);
        assertEq(finalizeAt, before, "the request's wait still stands while disputed");
    }

    /// S6: de-authorising an escrow mid-incident must not strand the bonds it already opened.
    function test_s6_deauthorisedEscrowCanStillCloseItsDisputes() public {
        (IAdManager.OrderParams memory p, bytes32 h) = _lockedOrder(28);
        uint256 bond = _file(p, filer);
        vm.prank(admin);
        dm.setEscrow(address(adManager), false);

        _warpPastWindow(h);
        adManager.finalizeDispute(p); // must not revert

        assertEq(filer.balance, bond, "the bond still found its way out");
    }

    /*//////////////// a dispute broadcasts nothing ////////////////*/

    /// No outcome appends a leaf: the order chain reads nothing from this chain, and refunds the
    /// bridger on its own clock. Every ruled outcome and the unruled fallback are driven.
    function test_noDisputeOutcomeAppendsALeaf() public {
        test_fundAd_makerOnly();
        Dispute.Outcome[3] memory ruled =
            [Dispute.Outcome.None, Dispute.Outcome.MutualRefund, Dispute.Outcome.TradeProceeds];
        bytes32 topic = keccak256("DepositHashAppended(uint256,bytes32,uint256,bytes32)");
        for (uint256 i = 0; i < ruled.length; i++) {
            (IAdManager.OrderParams memory p, bytes32 h) =
                _openOrder(lastAdId, address(adToken), 60 ether, 100 + i, bridger, recipient);
            _file(p, filer);
            if (ruled[i] != Dispute.Outcome.None) {
                vm.prank(arbiter);
                dm.resolveDispute(h, ruled[i]);
            }
            _warpPastWindow(h);
            uint256 leaves = adManager.getMerkleLeafCount();
            vm.recordLogs();
            adManager.finalizeDispute(p);
            Vm.Log[] memory logs = vm.getRecordedLogs();
            for (uint256 k = 0; k < logs.length; k++) {
                assertTrue(logs[k].topics[0] != topic, "a dispute appended a leaf");
            }
            assertEq(adManager.getMerkleLeafCount(), leaves, "the MMR grew on a dispute");
            assertEq(uint8(statusOf(address(adManager), h)), uint8(IEscrow.Status.Cancelled));
        }
    }

    /// The bond's destination per ending, read from the shared vector and driven as real scenarios:
    /// the Soroban contracts run the same rows.
    function test_bondRoutingMatchesTheSharedVector() public {
        test_fundAd_makerOnly();
        string memory v = vm.readFile("../test-vectors/dispute.json");
        uint256 n = vm.parseJsonUint(v, ".counts.bondRouting");
        assertEq(n, 5, "used, unused, no, silent, suspended after a yes");

        for (uint256 i = 0; i < n; i++) {
            string memory at = string.concat(".bondRouting[", vm.toString(i), "]");
            (IAdManager.OrderParams memory p, bytes32 h) =
                _openOrder(lastAdId, address(adToken), 10 ether, 800 + i, bridger, recipient);
            address objector = makeAddr(string.concat("objector", vm.toString(i)));
            uint256 bond = _file(p, objector);
            uint256 makerBefore = maker.balance;

            uint256 ruling = vm.parseJsonUint(v, string.concat(at, ".rulingValue"));
            if (ruling != 0) {
                vm.prank(arbiter);
                dm.resolveDispute(h, Dispute.Outcome(ruling));
            }
            if (vm.parseJsonBool(v, string.concat(at, ".suspendedInExtension"))) {
                vm.startPrank(admin);
                dm.suspendArbiter();
                vm.warp(block.timestamp + 1);
                dm.setArbiter(arbiter = makeAddr(string.concat("arbiter", vm.toString(i))));
                vm.stopPrank();
            }
            if (vm.parseJsonBool(v, string.concat(at, ".unlocked"))) {
                (uint256 from,) = dm.extensionWindow(h);
                vm.warp(from);
                _settleByUnlock(p, h);
            } else {
                _warpPastWindow(h);
                vm.expectEmit(true, false, false, true, address(adManager));
                emit IAdManager.DisputeFinalized(
                    h, Dispute.Outcome(vm.parseJsonUint(v, string.concat(at, ".finalOutcomeValue")))
                );
                adManager.finalizeDispute(p);
            }
            bool toObjector =
                keccak256(bytes(vm.parseJsonString(v, string.concat(at, ".bondTo")))) == keccak256("objector");
            assertEq(objector.balance, toObjector ? bond : 0, "the objector's side of the shared vector");
            assertEq(maker.balance - makerBefore, toObjector ? 0 : bond, "the beneficiary's side");
            assertEq(_wNativeToken.balanceOf(address(dm)), 0, "no bond left in the module");
        }
    }

    /// The enum discriminants are ABI and are pinned by the same file.
    function test_outcomeDiscriminantsMatchTheSharedVector() public view {
        string memory v = vm.readFile("../test-vectors/dispute.json");
        assertEq(vm.parseJsonUint(v, ".outcomes[0].value"), uint256(Dispute.Outcome.None));
        assertEq(vm.parseJsonUint(v, ".outcomes[1].value"), uint256(Dispute.Outcome.MutualRefund));
        assertEq(vm.parseJsonUint(v, ".outcomes[2].value"), uint256(Dispute.Outcome.TradeProceeds));
        assertEq(uint256(type(Dispute.Outcome).max), 2, "three rulings: none, no, yes");
        assertEq(vm.parseJsonUint(v, ".constants.extensionPeriod"), Dispute.EXTENSION_PERIOD);
    }

    /// Bond sizing, likewise: the cases live in the vector, not in each chain's head. Each row's
    /// order amount and decimals differ; the bond is the row's floor regardless.
    function test_bondSizingMatchesTheSharedVector() public {
        string memory v = vm.readFile("../test-vectors/dispute.json");
        uint256 n = vm.parseJsonUint(v, ".counts.bondSizing");
        for (uint256 i = 0; i < n; i++) {
            string memory at = string.concat(".bondSizing[", vm.toString(i), "]");
            Dispute.Params memory p = Dispute.Params({
                challengePeriod: CHALLENGE, bondFloor: uint128(vm.parseJsonUint(v, string.concat(at, ".bondFloor")))
            });
            uint256 want = vm.parseJsonUint(v, string.concat(at, ".bond"));
            assertEq(Dispute.bondFor(p), want, "bond sizing disagrees with the shared vector");
            // And the module's quote, which is what a filing on the route charges.
            vm.prank(admin);
            dm.setDisputeParams(orderChainId, p);
            assertEq(dm.bondFor(orderChainId), want, "the module's quote disagrees with the shared vector");
        }
    }

    /// A second dispute on the same order is refused: the escrow sees `Disputed` before the module.
    function test_oneDisputePerOrder() public {
        (IAdManager.OrderParams memory p, bytes32 h) = _lockedOrder(12);
        _file(p, filer);
        vm.expectRevert(abi.encodeWithSelector(IEscrow.Escrow__NotDisputable.selector, h, IEscrow.Status.Disputed));
        _file(p, filer);
    }

    /*//////////////// batch B (soak): filing window, module pinning, events ////////////////*/

    /// C-10: filing is allowed up to the last second before the primary's window end.
    function test_c10_filingBeforeTheWindowEndIsAllowed() public {
        (IAdManager.OrderParams memory p, bytes32 h) = _lockedOrder(60);
        vm.warp(p.deadline + 1 hours - 1);
        _file(p, filer);
        assertTrue(dm.isDisputed(h));
    }

    /// C-10: at the window end, filing is refused: that second belongs to `finalizeCancel` alone, so
    /// a filing can never race the cancel it would block.
    function test_c10_filingAtTheWindowEndIsRefused() public {
        (IAdManager.OrderParams memory p, bytes32 h) = _lockedOrder(61);
        adManager.claimCancel(p);
        uint256 windowEnd = p.deadline + 1 hours;
        vm.warp(windowEnd);
        uint256 bond = BOND_FLOOR;
        vm.deal(filer, bond);
        vm.prank(filer);
        vm.expectRevert(abi.encodeWithSelector(IEscrow.Escrow__DisputeWindowClosed.selector, h, windowEnd));
        adManager.dispute{value: bond}(p, bytes32("evidence"));
    }

    /// C-10: a pause after the lock leaves the filing window where it was; filing works while paused.
    function test_c10_aPauseLeavesTheFilingWindow() public {
        (IAdManager.OrderParams memory p, bytes32 h) = _lockedOrder(62);
        adManager.claimCancel(p);
        vm.prank(admin);
        adManager.pause();
        vm.warp(block.timestamp + 1 hours);
        uint256 windowEnd = p.deadline + 1 hours;
        vm.warp(windowEnd);
        uint256 bond = BOND_FLOOR;
        vm.deal(filer, bond);
        vm.prank(filer);
        vm.expectRevert(abi.encodeWithSelector(IEscrow.Escrow__DisputeWindowClosed.selector, h, windowEnd));
        adManager.dispute{value: bond}(p, bytes32("evidence"));
        vm.warp(windowEnd - 1);
        _file(p, filer);
        assertTrue(dm.isDisputed(h));
    }

    /// C-10: a `Claimed` order uses its frozen claimed window end, not one rebuilt from the route's
    /// current buffer. A retiming after the claim must not reopen filing.
    function test_c10_aClaimedOrderUsesItsClaimedWindowEnd() public {
        (IAdManager.OrderParams memory p, bytes32 h) = _lockedOrder(63);
        vm.warp(p.deadline);
        adManager.claimCancel(p);
        uint256 claimedEnd = p.deadline + 1 hours;
        // The route's buffer grows after the claim; the claim's own end does not move.
        vm.prank(admin);
        adManager.setRouteTiming(orderChainId, RouteTiming.Timing(25 minutes, 2 hours));

        vm.warp(claimedEnd);
        uint256 bond = BOND_FLOOR;
        vm.deal(filer, bond);
        vm.prank(filer);
        vm.expectRevert(abi.encodeWithSelector(IEscrow.Escrow__DisputeWindowClosed.selector, h, claimedEnd));
        adManager.dispute{value: bond}(p, bytes32("evidence"));

        // One second before the claimed end, filing still goes through.
        vm.warp(claimedEnd - 1);
        vm.prank(filer);
        adManager.dispute{value: bond}(p, bytes32("evidence"));
        assertTrue(dm.isDisputed(h));
    }

    /// C-36: the challenge period has a ceiling of 3 days.
    function test_c36_challengePeriodCeiling() public {
        vm.startPrank(admin);
        dm.setDisputeParams(orderChainId, Dispute.Params(3 days, BOND_FLOOR));
        vm.expectRevert(abi.encodeWithSelector(Dispute.Dispute__InvalidParams.selector, 1));
        dm.setDisputeParams(orderChainId, Dispute.Params(3 days + 1, BOND_FLOOR));
        vm.stopPrank();
        (uint64 period,) = dm.disputeParams(orderChainId);
        assertEq(period, 3 days, "the refused write left the accepted one in force");
    }

    /// Parameter validation, from the shared vector both chains loop over: every row either writes or
    /// fails naming the field the vector expects (C-36 put the challenge-period ceiling there).
    function test_paramValidationMatchesTheSharedVector() public {
        string memory v = vm.readFile("../test-vectors/dispute.json");
        uint256 n = vm.parseJsonUint(v, ".counts.paramValidation");
        assertGt(n, 0, "the vector holds no validation rows");
        vm.startPrank(admin);
        for (uint256 i = 0; i < n; i++) {
            string memory at = string.concat(".paramValidation[", vm.toString(i), "]");
            Dispute.Params memory p = Dispute.Params({
                challengePeriod: uint64(vm.parseJsonUint(v, string.concat(at, ".challengePeriod"))),
                bondFloor: uint128(vm.parseUint(vm.parseJsonString(v, string.concat(at, ".bondFloor"))))
            });
            uint256 field = vm.parseJsonUint(v, string.concat(at, ".validField"));
            if (field != 0) {
                vm.expectRevert(abi.encodeWithSelector(Dispute.Dispute__InvalidParams.selector, uint8(field)));
            }
            dm.setDisputeParams(orderChainId, p);
        }
        vm.stopPrank();
    }

    /// A second module, wired for this escrow like the first.
    function _secondModule() internal returns (DisputeManager b) {
        b = new DisputeManager(admin, IwNativeToken(address(_wNativeToken)));
        vm.startPrank(admin);
        b.setEscrow(address(adManager), true);
        b.setArbiter(arbiter);
        b.setDisputeParams(orderChainId, Dispute.Params(CHALLENGE, BOND_FLOOR));
        adManager.setDisputeManager(IDisputeManager(address(b)));
        vm.stopPrank();
    }

    /// C-11: a dispute filed under module A is ruled, finalized and bond-settled in A after
    /// the escrow is repointed at B; a new filing then goes to B.
    function test_c11_aSwappedModuleDoesNotStrandOpenDisputes() public {
        (IAdManager.OrderParams memory p, bytes32 h) = _lockedOrder(64);
        uint256 bond = _file(p, filer);
        assertEq(address(adManager.disputeModuleOf(h)), address(dm), "pinned to A at filing");

        DisputeManager b = _secondModule();

        vm.prank(arbiter);
        vm.expectRevert(abi.encodeWithSelector(DisputeManager.DisputeManager__NotDisputed.selector, h));
        b.resolveDispute(h, Dispute.Outcome.MutualRefund);
        _warpPastWindow(h);
        adManager.finalizeDispute(p);

        assertEq(uint8(statusOf(address(adManager), h)), uint8(IEscrow.Status.Cancelled));
        assertFalse(dm.isDisputed(h), "A's record closed");
        assertEq(filer.balance, bond, "and A paid the bond back");

        // A fresh filing goes to the module wired now.
        (IAdManager.OrderParams memory p2, bytes32 h2) =
            _openOrder(lastAdId, address(adToken), 60 ether, 65, bridger, recipient);
        _file(p2, filer);
        assertEq(address(adManager.disputeModuleOf(h2)), address(b), "the new filing pins B");
        assertTrue(b.isDisputed(h2));
        assertFalse(dm.isDisputed(h2));
    }

    /// C-11: the unlock closes the dispute in the module it was filed under, after a swap.
    function test_c11_unlockClosesTheDisputeInItsOwnModule() public {
        (IAdManager.OrderParams memory p, bytes32 h) = _lockedOrder(66);
        uint256 bond = _file(p, filer);
        _secondModule();

        _extendAndUnlock(p, h);

        assertEq(uint8(statusOf(address(adManager), h)), uint8(IEscrow.Status.Filled));
        assertFalse(dm.isDisputed(h), "A's record closed by the unlock");
        assertEq(_wNativeToken.balanceOf(address(dm)), 0, "no bond stranded in A");
        assertEq(filer.balance, bond, "A paid the bond back");
    }

    /// C-11: a never-disputed order has no module.
    function test_c11_neverDisputedHasNoModule() public {
        (, bytes32 h) = _lockedOrder(67);
        assertEq(address(adManager.disputeModuleOf(h)), address(0));
    }

    /// C-14: `finalizeDispute` emits the settled outcome, per outcome class.
    function test_c14_finalizeEmitsTheOutcome() public {
        test_fundAd_makerOnly();
        Dispute.Outcome[2] memory rulings = [Dispute.Outcome.MutualRefund, Dispute.Outcome.TradeProceeds];
        for (uint256 i = 0; i < 2; i++) {
            (IAdManager.OrderParams memory p, bytes32 h) =
                _openOrder(lastAdId, address(adToken), 60 ether, 70 + i, bridger, recipient);
            _file(p, filer);
            vm.prank(arbiter);
            dm.resolveDispute(h, rulings[i]);
            _warpPastWindow(h);
            vm.expectEmit(true, false, false, true, address(adManager));
            emit IAdManager.DisputeFinalized(h, rulings[i]);
            adManager.finalizeDispute(p);
        }
    }

    /// C-14: no ruling finalizes as the refund, and the event says `None`: the bond went back.
    function test_c14_noRulingEmitsNone() public {
        (IAdManager.OrderParams memory p, bytes32 h) = _lockedOrder(75);
        _file(p, filer);
        _warpPastWindow(h);
        vm.expectEmit(true, false, false, true, address(adManager));
        emit IAdManager.DisputeFinalized(h, Dispute.Outcome.None);
        adManager.finalizeDispute(p);
    }

    /// C-14: the filing event carries the filer's evidence hash.
    function test_c14_filingEventCarriesTheEvidence() public {
        (IAdManager.OrderParams memory p, bytes32 h) = _lockedOrder(76);
        uint256 bond = BOND_FLOOR;
        uint64 challengeDeadline = uint64(block.timestamp) + CHALLENGE;
        if (p.deadline + 1 hours > challengeDeadline) challengeDeadline = uint64(p.deadline + 1 hours);
        vm.deal(filer, bond);
        vm.expectEmit(true, true, false, true, address(dm));
        emit DisputeManager.DisputeFiled(h, filer, uint128(bond), challengeDeadline, bytes32("the evidence"));
        vm.prank(filer);
        adManager.dispute{value: bond}(p, bytes32("the evidence"));
    }

    /// C-16 + C-34: a filer that refuses native is credited; `claimTo` sends its own credit
    /// elsewhere, and both claims emit `BondClaimed` (its own topic, apart from the escrows' PayoutClaimed).
    function test_c16_claimToRedirectsARefusedCredit() public {
        address refuser = address(new RefusingRecipient());
        (IAdManager.OrderParams memory p, bytes32 h) = _lockedOrderTo(77, refuser);
        uint256 bond = _file(p, refuser);
        _warpPastWindow(h);
        adManager.finalizeDispute(p);
        assertEq(dm.claimable(refuser), bond, "credited");

        // `claim` to the refuser still fails; the credit stays put.
        vm.expectRevert(bytes("no"));
        dm.claim(refuser);

        vm.prank(refuser);
        vm.expectRevert(DisputeManager.DisputeManager__ZeroAddress.selector);
        dm.claimTo(address(0));

        address wallet = makeAddr("wallet");
        vm.expectEmit(true, true, false, true, address(dm));
        emit DisputeManager.BondClaimed(refuser, wallet, bond);
        vm.prank(refuser);
        dm.claimTo(wallet);
        assertEq(wallet.balance, bond, "paid to the address the recipient chose");
        assertEq(dm.claimable(refuser), 0);

        // Only the credited account's own credit moves: a stranger has nothing to claim.
        vm.prank(stranger);
        vm.expectRevert(DisputeManager.DisputeManager__NothingToClaim.selector);
        dm.claimTo(wallet);
    }

    /// C-34: the permissionless `claim` emits too.
    function test_c34_claimEmits() public {
        ToggleRecipient r = new ToggleRecipient();
        (IAdManager.OrderParams memory p, bytes32 h) = _lockedOrderTo(78, address(r));
        uint256 bond = _file(p, address(r));
        _warpPastWindow(h);
        adManager.finalizeDispute(p);
        assertEq(dm.claimable(address(r)), bond, "credited");

        r.open();
        vm.expectEmit(true, true, false, true, address(dm));
        emit DisputeManager.BondClaimed(address(r), address(r), bond);
        dm.claim(address(r));
        assertEq(address(r).balance, bond);
    }

    /// C-17: a plain native send to the module is refused; unwraps from the wrapper still land.
    function test_c17_moduleRefusesStrayNative() public {
        vm.deal(stranger, 1 ether);
        vm.prank(stranger);
        vm.expectRevert(abi.encodeWithSelector(DisputeManager.DisputeManager__NativeNotAccepted.selector, stranger));
        (bool ok,) = address(dm).call{value: 1 ether}("");
        assertTrue(ok, "expectRevert consumed the revert");
        assertEq(address(dm).balance, 0);
        // The bond exits unwrap through this contract's `receive`, so a bond round trip proves it.
        test_d7_anUnruledDisputeReturnsTheBond();
    }

    /*//////////////// C-19: every module error named ////////////////*/

    /// C-19: the arbiter cannot rule once the challenge window has closed.
    function test_c19_noRulingAfterTheWindow() public {
        (IAdManager.OrderParams memory p, bytes32 h) = _lockedOrder(71);
        _file(p, filer);
        uint256 until = dm.effectiveChallengeDeadline(h);
        vm.warp(until);
        vm.prank(arbiter);
        vm.expectRevert(abi.encodeWithSelector(DisputeManager.DisputeManager__ChallengeClosed.selector, until));
        dm.resolveDispute(h, Dispute.Outcome.MutualRefund);
        // One second earlier it would have landed.
        vm.warp(until - 1);
        vm.prank(arbiter);
        dm.resolveDispute(h, Dispute.Outcome.MutualRefund);
    }

    /// C-19: ruling an order that holds no dispute names the order.
    function test_c19_noDisputeNoRecord() public {
        bytes32 none = keccak256("never filed");
        vm.prank(arbiter);
        vm.expectRevert(abi.encodeWithSelector(DisputeManager.DisputeManager__NotDisputed.selector, none));
        dm.resolveDispute(none, Dispute.Outcome.MutualRefund);
    }

    /// C-19: only an allowed escrow opens a dispute, and the module holds one per order even if an
    /// escrow asks twice.
    function test_c19_moduleEdgeRefusesStrangersAndDoubles() public {
        bytes32 h = keccak256("direct");
        uint256 bond = BOND_FLOOR;
        vm.deal(stranger, 2 * bond);
        vm.prank(stranger);
        vm.expectRevert(DisputeManager.DisputeManager__NotEscrow.selector);
        dm.openDispute{value: bond}(h, orderChainId, stranger, bytes32(0), address(0), 0);

        vm.prank(admin);
        dm.setEscrow(stranger, true);
        vm.prank(stranger);
        dm.openDispute{value: bond}(h, orderChainId, filer, bytes32(0), address(0), 0);
        vm.prank(stranger);
        vm.expectRevert(abi.encodeWithSelector(DisputeManager.DisputeManager__DisputeExists.selector, h));
        dm.openDispute{value: bond}(h, orderChainId, filer, bytes32(0), address(0), 0);

        // Settling a bond is for the escrow that opened it, nobody else: not even another allowed escrow.
        vm.expectRevert(DisputeManager.DisputeManager__NotEscrow.selector);
        dm.settleBond(h, address(this));
        vm.prank(address(adManager));
        vm.expectRevert(DisputeManager.DisputeManager__NotEscrow.selector);
        dm.settleBond(h, address(this));
    }

    /// C-19: a module with no parameters for the route refuses the filing and names the chain.
    function test_c19_aRouteWithNoParamsCannotBeFiled() public {
        DisputeManager bare = new DisputeManager(admin, IwNativeToken(address(_wNativeToken)));
        vm.startPrank(admin);
        bare.setEscrow(address(adManager), true);
        adManager.setDisputeManager(IDisputeManager(address(bare)));
        vm.stopPrank();
        (IAdManager.OrderParams memory p, bytes32 h) = _lockedOrder(72);
        vm.deal(filer, 1 ether);
        vm.prank(filer);
        vm.expectRevert(abi.encodeWithSelector(Dispute.Dispute__NoParams.selector, orderChainId));
        adManager.dispute{value: 1 ether}(p, bytes32("evidence"));
        assertEq(uint8(statusOf(address(adManager), h)), uint8(IEscrow.Status.Open), "nothing changed");
    }
}

/*//////////////////////////////////////////////////////////////
        The correspondence, over arbitrary call sequences
//////////////////////////////////////////////////////////////*/

/// Drives the dispute surface with whatever the fuzzer picks, swallowing reverts so that only
/// *successful* paths shape the state. Anything that gets through here has to leave the two
/// contracts agreeing.
