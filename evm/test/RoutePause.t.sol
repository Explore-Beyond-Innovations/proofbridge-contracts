// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.34;

import {BearerPackageTest} from "./BearerPackage.t.sol";
import {Artifacts} from "test/utils/Artifacts.sol";
import {IEscrow} from "src/interfaces/IEscrow.sol";
import {IAdminTimelock} from "src/interfaces/IAdminTimelock.sol";
import {IDisputeManager} from "src/interfaces/IDisputeManager.sol";
import {IwNativeToken, wNativeToken} from "src/wNativeToken.sol";
import {DisputeManager} from "src/DisputeManager.sol";
import {RootVerifierRegistry} from "src/libraries/RootVerifierRegistry.sol";
import {RouteTiming} from "src/libraries/RouteTiming.sol";
import {Dispute} from "src/libraries/Dispute.sol";
import {Genesis} from "src/libraries/Genesis.sol";
import {Timelock} from "src/libraries/Timelock.sol";
import {refundBoth} from "./utils/RefundSteps.sol";
import {MockRootVerifier} from "./mocks/MockRootVerifier.sol";

/*//////////////////////////////////////////////////////////////
     The admin's brakes never hand one side both sides' money
//////////////////////////////////////////////////////////////*/

/// Removing a route's root verifier pauses the route: no payout, nothing finalizes, and once a verifier
/// is back everyone gets a fresh period to collect. Suspending the arbiter stops new answers only. A
/// key killed in the lock's own second still settles. Each scenario ends with who holds the money.
contract RoutePauseTest is BearerPackageTest {
    DisputeManager internal dmO; // the order chain's module: each chain has its own
    address objector = makeAddr("objector");
    uint256 internal constant EXT = 24 hours;
    uint256 internal constant PAUSED = type(uint256).max;

    function setUp() public override {
        super.setUp();
        dmO = new DisputeManager(admin, IwNativeToken(address(new wNativeToken("Wrapped Native Token", "WNATIVE", 18))));
        vm.startPrank(admin);
        dmO.setEscrow(address(portal), true);
        dmO.setArbiter(arbiter);
        dmO.setDisputeParams(block.chainid, Dispute.Params(CHALLENGE, BOND));
        portal.setDisputeManager(IDisputeManager(address(dmO)));
        vm.stopPrank();
        vm.deal(objector, 100 ether);
        vm.deal(recipient, 100 ether);
        vm.deal(adRecipient, 100 ether);
    }

    /*//////////////////////////// helpers ////////////////////////////*/

    function _objectAd(Trade memory t, address who) internal {
        vm.prank(who);
        adManager.dispute{value: BOND}(t.a, bytes32("paid"));
    }

    function _objectOrder(Trade memory t, address who) internal {
        vm.prank(who);
        portal.dispute{value: BOND}(t.o, bytes32("paid"));
    }

    /// The ad chain's arbiter answers.
    function _yes(Trade memory t) internal {
        vm.prank(arbiter);
        dm.resolveDispute(t.h, Dispute.Outcome.TradeProceeds);
    }

    function _no(Trade memory t) internal {
        vm.prank(arbiter);
        dm.resolveDispute(t.h, Dispute.Outcome.MutualRefund);
    }

    /// The order chain's arbiter answers.
    function _yesOrder(Trade memory t) internal {
        vm.prank(arbiter);
        dmO.resolveDispute(t.h, Dispute.Outcome.TradeProceeds);
    }

    function _noOrder(Trade memory t) internal {
        vm.prank(arbiter);
        dmO.resolveDispute(t.h, Dispute.Outcome.MutualRefund);
    }

    function _notResolved(Trade memory t) internal {
        vm.expectRevert(abi.encodeWithSelector(IEscrow.Escrow__DisputeNotResolved.selector, t.h));
    }

    function _noVerifier() internal {
        vm.expectRevert(abi.encodeWithSelector(RootVerifierRegistry.NoRootVerifier.selector, block.chainid));
    }

    function _paused() internal {
        vm.expectRevert(abi.encodeWithSelector(RootVerifierRegistry.RoutePaused.selector, block.chainid));
    }

    function _tooEarly(uint256 at) internal {
        vm.expectRevert(abi.encodeWithSelector(IEscrow.Escrow__TooEarly.selector, at));
    }

    function _expired(Trade memory t) internal {
        vm.expectRevert(abi.encodeWithSelector(IEscrow.Escrow__OrderExpired.selector, t.a.deadline));
    }

    /// The envelope the AdManager built when it paid `t`: what its sample check is shown again.
    function _adEnvelope(Trade memory t, bytes memory package) internal pure returns (bytes memory) {
        return abi.encode(
            uint8(1),
            t.a.adSettlementSigner,
            t.a.bridger,
            t.h,
            uint32(0),
            uint32(0),
            t.lockedAt,
            t.adNf,
            uint8(1),
            Genesis.ROOT,
            package
        );
    }

    /// The same for the OrderPortal's unlock of `t`.
    function _orderEnvelope(Trade memory t, bytes memory package) internal pure returns (bytes memory) {
        return abi.encode(
            uint8(1),
            t.o.adSettlementSigner,
            t.o.bridger,
            t.h,
            type(uint32).max,
            type(uint32).max,
            t.createdAt,
            t.orderNf,
            uint8(0),
            Genesis.ROOT,
            package
        );
    }

    /// One whole trade, paid on both chains: each escrow's book now holds a root a trade paid under.
    function _paidTrade(uint256 salt) internal returns (Trade memory t, bytes memory package) {
        t = _open(salt, 0);
        package = _package(t, SK_M0, 0);
        _unlockOrder(t, package);
        _unlockAd(t, package);
    }

    function _activate() internal {
        vm.startPrank(admin);
        adManager.activateTimelock();
        portal.activateTimelock();
        vm.stopPrank();
    }

    /// The brake, then one second on: a re-wire proposed in the brake's own second is void.
    function _brake(IEscrow escrow) internal {
        vm.prank(admin);
        escrow.setRootVerifier(block.chainid, address(0), bytes32(0), "");
        vm.warp(vm.getBlockTimestamp() + 1);
    }

    function _propose(IEscrow escrow, address v, bytes32 root, bytes memory env) internal returns (uint256 eta) {
        bytes memory call = abi.encodeCall(IEscrow.setRootVerifier, (block.chainid, v, root, env));
        vm.prank(admin);
        IAdminTimelock(address(escrow)).proposeAction(call);
        eta = IAdminTimelock(address(escrow)).timelockEta(keccak256(call));
    }

    /// Propose the verifier with its sample, wait the delay it was given, and execute as anyone.
    function _rewire(IEscrow escrow, address v, bytes32 root, bytes memory env) internal {
        uint256 eta = _propose(escrow, v, root, env);
        if (vm.getBlockTimestamp() < eta) vm.warp(eta);
        escrow.setRootVerifier(block.chainid, v, root, env);
    }

    function _adLocked() internal view returns (uint256 locked) {
        (,,,,,,,, locked,) = adManager.ads(adId);
    }

    /*//////////////////////////////////////////////////////////////
          THE REVIEW'S SCENARIOS, EACH NOW ENDING THE RIGHT WAY
    //////////////////////////////////////////////////////////////*/

    /// The maker is paid, then the admin removes the ad chain's verifier. The route pauses: the cancel
    /// cannot finalize, a verifier is back after 24 hours, and the bridger collects in the fresh period.
    function test_unwireBrake_theBridgerIsPaidOnceAVerifierIsBack() public {
        (Trade memory t0, bytes memory package0) = _paidTrade(1000);
        Trade memory t = _open(1001, 0);
        bytes memory package = _package(t, SK_M0, 0);
        _unlockOrder(t, package); // the maker is paid

        _activate();
        _brake(adManager);
        _noVerifier();
        _unlockAd(t, package);

        vm.warp(t.a.deadline);
        _objectAd(t, recipient); // opens the request and objects to it
        bytes memory sample = _adEnvelope(t0, package0);
        uint256 eta = _propose(adManager, cVerifier, t0.orderRoot, sample);
        assertEq(eta, t.a.deadline + Timelock.DELAY, "a paused route's verifier waits 24 hours, not 7 days");
        _yes(t);
        _noVerifier();
        _unlockAd(t, package); // inside the extension, still no verifier
        _notResolved(t);
        adManager.finalizeDispute(t.a);

        // The extension's own end: the maker still cannot take the lock back.
        vm.warp(t.a.deadline + EXT);
        assertEq(adManager.disputeFinalizesAt(t.a), PAUSED);
        _paused();
        adManager.finalizeDispute(t.a);

        adManager.setRootVerifier(block.chainid, cVerifier, t0.orderRoot, sample);
        uint256 held = vm.getBlockTimestamp() + EXT;
        assertEq(adManager.routeHeldUntil(block.chainid), held);
        assertEq(adManager.disputeFinalizesAt(t.a), held);
        _tooEarly(held);
        adManager.finalizeDispute(t.a);

        vm.warp(held - 1);
        _tooEarly(held);
        adManager.finalizeDispute(t.a);
        uint256 before = adToken.balanceOf(recipient);
        _unlockAd(t, package);
        _assertBridgerPaid(t, before);
        assertEq(_adLocked(), 0, "the lock went to the bridger, not back to the maker");
        vm.expectRevert(abi.encodeWithSelector(IEscrow.Escrow__NotClaimable.selector, t.h, IEscrow.Status.Filled));
        adManager.finalizeDispute(t.a);
    }

    /// The same story on the long path: no sample is given, so the verifier is back only after 7 days.
    /// The route stays paused all that time and the bridger still collects in the fresh period.
    function test_unwireBrake_longPath_theBridgerIsPaidAfterTheSevenDayRewire() public {
        Trade memory t = _open(1050, 0);
        bytes memory package = _package(t, SK_M0, 0);
        _unlockOrder(t, package); // the maker is paid

        _activate();
        _brake(adManager);
        vm.warp(t.a.deadline);
        _objectAd(t, recipient);
        uint256 eta = _propose(adManager, cVerifier, bytes32(0), "");
        assertEq(eta, t.a.deadline + Timelock.TRUST_DELAY);
        _yes(t);

        vm.warp(eta - 1);
        _paused();
        adManager.finalizeDispute(t.a); // days past the extension's own end, still paused
        vm.warp(eta);
        adManager.setRootVerifier(block.chainid, cVerifier, bytes32(0), "");
        uint256 held = eta + EXT;
        _tooEarly(held);
        adManager.finalizeDispute(t.a);

        vm.warp(held - 1);
        uint256 before = adToken.balanceOf(recipient);
        _unlockAd(t, package);
        _assertBridgerPaid(t, before);
        assertEq(_adLocked(), 0, "the lock went to the bridger, not back to the maker");
    }

    /// The mirror: the bridger is paid, then the order chain's verifier is removed. The refund cannot
    /// finalize while the route is paused or in the fresh period, and the maker collects.
    function test_unwireBrake_orderChain_aPaidBridgerIsNotRefunded() public {
        (Trade memory t0, bytes memory package0) = _paidTrade(1100);
        Trade memory t = _open(1101, 0);
        bytes memory package = _package(t, SK_M0, 0);
        _unlockAd(t, package); // the bridger is paid

        _activate();
        _brake(portal);
        _noVerifier();
        _unlockOrder(t, package);

        vm.warp(t.o.deadline);
        portal.claimRefund(t.o);
        vm.warp(t.o.deadline + BUFFER);
        _paused();
        portal.finalizeRefund(t.o); // the wait is over, the route is paused
        _objectOrder(t, adRecipient); // and the request is still open to objection
        _yesOrder(t);
        _notResolved(t);
        portal.finalizeDispute(t.o);

        vm.warp(t.o.deadline + 3 days); // the extension is long over
        _paused();
        portal.finalizeDispute(t.o);
        uint256 bridgerBefore = orderToken.balanceOf(bridger);
        _rewire(portal, cVerifier, t0.adRoot, _orderEnvelope(t0, package0));
        uint256 held = vm.getBlockTimestamp() + EXT;
        assertEq(portal.refundOpensAt(t.o), held);
        _tooEarly(held);
        portal.finalizeDispute(t.o);

        _unlockOrder(t, package);
        assertEq(orderToken.balanceOf(adRecipient), 2 * AMOUNT, "the maker collected both trades");
        assertEq(orderToken.balanceOf(bridger), bridgerBefore, "the paid bridger was not refunded");
        assertEq(uint256(_orderStatus(t)), uint256(IEscrow.Status.Filled));
    }

    /// Suspending the arbiter stops new answers only: the extension its "yes" granted runs on, and the
    /// bridger collects inside it.
    function test_suspendArbiter_doesNotCutAGrantedExtension_theBridgerIsPaid() public {
        Trade memory t = _open(1002, 0);
        bytes memory package = _package(t, SK_M0, 0);
        _unlockOrder(t, package);
        vm.warp(t.a.deadline); // the bridger missed the deadline
        _objectAd(t, recipient);
        _yes(t);
        vm.prank(admin);
        dm.suspendArbiter();
        (uint256 from, uint256 until) = dm.extensionWindow(t.h);
        assertEq(until, from + EXT, "the suspension did not shorten the extension");
        vm.expectRevert(abi.encodeWithSelector(IEscrow.Escrow__DisputeNotResolved.selector, t.h));
        adManager.finalizeDispute(t.a);

        vm.warp(until - 1);
        uint256 before = adToken.balanceOf(recipient);
        _unlockAd(t, package);
        _assertBridgerPaid(t, before);
        assertEq(_adLocked(), 0);
    }

    /// A suspension still stops the arbiter: it cannot answer afterwards, and its address stays barred.
    function test_suspendArbiter_stopsNewAnswers_andBarsTheAddress() public {
        Trade memory t = _open(1013, 0);
        vm.warp(t.a.deadline);
        _objectAd(t, recipient);
        vm.prank(admin);
        dm.suspendArbiter();
        vm.prank(arbiter);
        vm.expectRevert(abi.encodeWithSignature("DisputeManager__NotArbiter()"));
        dm.resolveDispute(t.h, Dispute.Outcome.TradeProceeds);
        vm.prank(admin);
        vm.expectRevert(abi.encodeWithSignature("DisputeManager__ArbiterSuspended()"));
        dm.setArbiter(arbiter);
    }

    /// Control: without a brake, a "yes" lets the bridger collect inside the extension; bond back to objector.
    function test_control_yes_extensionUnlockPays_bondToObjector() public {
        Trade memory t = _open(1003, 0);
        bytes memory package = _package(t, SK_M0, 0);
        _unlockOrder(t, package);
        vm.warp(t.a.deadline);
        uint256 ob0 = objector.balance;
        _objectAd(t, objector);
        _yes(t);
        vm.warp(block.timestamp + Dispute.EXTENSION_PERIOD - 1);
        uint256 before = adToken.balanceOf(recipient);
        _unlockAd(t, package);
        _assertBridgerPaid(t, before);
        assertEq(objector.balance + dm.claimable(objector), ob0, "bond back to the objector");
    }

    /// The maker kills the pinned key in the lock's own second. The key was good when the order
    /// opened, so the package still pays the bridger, before the deadline and without the arbiter.
    function test_sameSecondKill_theBridgerIsStillPaid() public {
        Trade memory t = _params(1004);
        vm.prank(bridger);
        portal.createOrder(t.o);
        vm.warp(block.timestamp + 1);
        vm.prank(maker);
        adManager.lockForOrder(t.a, 0);
        _kill(makerKey, SK_M0);
        t.orderRoot = mmO.getRoot();
        t.adRoot = mmA.getRoot();
        bytes memory package = _package(t, SK_M0, 0);
        _unlockOrder(t, package);
        uint256 before = adToken.balanceOf(recipient);
        _unlockAd(t, package);
        _assertBridgerPaid(t, before);
        assertEq(_adLocked(), 0, "the lock did not go back to the maker");
    }

    /// The package is complete only at the deadline. Both unlocks refused; an honest "no" on the
    /// bridger's objection: both refunded, nobody paid twice.
    function test_lateCompletion_honestNo_noDoublePay() public {
        Trade memory t = _open(1005, 0);
        bytes memory package = _package(t, SK_M0, 0);
        vm.warp(t.o.deadline);
        vm.expectRevert(abi.encodeWithSelector(IEscrow.Escrow__OrderExpired.selector, t.o.deadline));
        _unlockOrder(t, package);
        _expired(t);
        _unlockAd(t, package);
        _objectAd(t, recipient);
        _no(t);
        vm.warp(adManager.disputeFinalizesAt(t.a));
        adManager.finalizeDispute(t.a);
        refundBoth(portal, t.o);
        assertEq(uint256(_adStatus(t)), uint256(IEscrow.Status.Cancelled));
        assertEq(uint256(_orderStatus(t)), uint256(IEscrow.Status.Cancelled));
    }

    /// A known limit: a wrong "yes" pays the counterparty twice. The bridger is paid on the ad chain
    /// and refunded on the order chain, where nobody objected.
    function test_knownLimit_aWrongYesPaysTheCounterpartyTwice() public {
        Trade memory t = _open(1006, 0);
        bytes memory package = _package(t, SK_M0, 0);
        vm.warp(t.o.deadline);
        _objectAd(t, recipient);
        _yes(t);
        uint256 before = adToken.balanceOf(recipient);
        _unlockAd(t, package);
        _assertBridgerPaid(t, before);
        uint256 b0 = orderToken.balanceOf(bridger);
        refundBoth(portal, t.o);
        assertEq(orderToken.balanceOf(bridger) - b0, AMOUNT, "and refunded");
    }

    /// Different waits per chain do not matter: the ad unlock closes at the deadline.
    function test_bufferMismatch_adUnlockClosesAtTheDeadline() public {
        vm.startPrank(admin);
        adManager.setRouteTiming(block.chainid, RouteTiming.Timing(1 hours, 2 hours));
        portal.setRouteTiming(block.chainid, RouteTiming.Timing(1 hours, 1 hours));
        vm.stopPrank();
        Trade memory t = _open(1007, 0);
        bytes memory package = _package(t, SK_M0, 0);
        vm.warp(t.o.deadline);
        refundBoth(portal, t.o);
        vm.warp(block.timestamp + 1);
        _expired(t);
        _unlockAd(t, package);
    }

    /// Unlock at deadline-1 ok, at the deadline refused; request at deadline-1 refused, at the deadline
    /// ok; finalize at request+wait-1 refused; double finalize and refund after unlock refused.
    function test_boundaries_and_refundGuards() public {
        Trade memory t = _open(1008, 0);
        bytes memory package = _package(t, SK_M0, 0);
        uint256 snap = vm.snapshotState();

        vm.warp(t.o.deadline - 1);
        _tooEarly(t.o.deadline);
        portal.claimRefund(t.o);
        _unlockOrder(t, package); // last second ok
        vm.warp(t.o.deadline);
        vm.expectRevert();
        portal.claimRefund(t.o);

        vm.revertToState(snap);
        vm.warp(t.o.deadline);
        vm.prank(makeAddr("stranger"));
        portal.claimRefund(t.o);
        vm.expectRevert();
        portal.claimRefund(t.o); // replay
        vm.expectRevert(abi.encodeWithSelector(IEscrow.Escrow__OrderNotOpen.selector, t.h));
        _unlockOrder(t, package); // after the request, without extension
        vm.warp(t.o.deadline + BUFFER - 1);
        _tooEarly(t.o.deadline + BUFFER);
        portal.finalizeRefund(t.o);
        vm.warp(t.o.deadline + BUFFER);
        uint256 b0 = orderToken.balanceOf(bridger);
        portal.finalizeRefund(t.o);
        assertEq(orderToken.balanceOf(bridger) - b0, AMOUNT);
        vm.expectRevert();
        portal.finalizeRefund(t.o);
    }

    /// Order-chain objection: a second objection is refused; silence → refund after the period, bond back;
    /// a "no" → bond to the bridger.
    function test_orderChain_objection_rules() public {
        Trade memory t = _open(1009, 0);
        vm.warp(t.o.deadline);
        _objectOrder(t, objector);
        vm.deal(address(this), BOND);
        vm.expectRevert(abi.encodeWithSelector(IEscrow.Escrow__NotDisputable.selector, t.h, IEscrow.Status.Disputed));
        portal.dispute{value: BOND}(t.o, bytes32("again"));
        uint256 ob0 = objector.balance + dmO.claimable(objector);
        vm.warp(portal.refundOpensAt(t.o));
        portal.finalizeDispute(t.o);
        assertEq(objector.balance + dmO.claimable(objector) - ob0, BOND, "silence: bond back");

        Trade memory u = _open(1010, 0);
        vm.warp(u.o.deadline);
        _objectOrder(u, objector);
        _noOrder(u);
        uint256 bb = bridger.balance + dmO.claimable(bridger);
        vm.warp(portal.refundOpensAt(u.o));
        portal.finalizeDispute(u.o);
        assertEq(bridger.balance + dmO.claimable(bridger) - bb, BOND, "no: bond to the bridger");
    }

    /// By ruling there is no limit on how late a refund can be requested. A trade left open past the
    /// trust delay is judged by the verifier in force when it settles: here a stricter one refuses it.
    function test_knownLimit_aVeryLateRequestIsJudgedByTheVerifierInForce() public {
        Trade memory t = _open(1011, 0);
        bytes memory package = _package(t, SK_M0, 0);
        _unlockOrder(t, package);
        vm.prank(admin);
        adManager.activateTimelock();
        vm.warp(t.a.deadline + 1); // proposed after the order's deadline
        address stricter = address(new MockRootVerifier(false));
        uint256 eta = _propose(adManager, stricter, bytes32(0), "");
        assertEq(eta, vm.getBlockTimestamp() + Timelock.TRUST_DELAY, "a live route's change waits 7 days");
        vm.warp(eta);
        adManager.setRootVerifier(block.chainid, stricter, bytes32(0), "");

        vm.warp(t.a.deadline + 10 days); // the bridger's side objects late; nothing refuses it
        _objectAd(t, recipient);
        _yes(t);
        _expectRootRefused(t.orderRoot);
        _unlockAd(t, package);
        vm.warp(vm.getBlockTimestamp() + Dispute.EXTENSION_PERIOD);
        adManager.finalizeDispute(t.a);
        assertEq(uint256(_adStatus(t)), uint256(IEscrow.Status.Cancelled));
    }

    /// Naming a new arbiter and then suspending it leaves the earlier arbiter's "yes" alone: the
    /// extension runs its full length and the bridger collects.
    function test_suspendingAReplacementArbiter_leavesTheEarlierYes_theBridgerIsPaid() public {
        Trade memory t = _open(1012, 0);
        bytes memory package = _package(t, SK_M0, 0);
        _unlockOrder(t, package);
        address arbiter2 = makeAddr("arbiter2");
        bytes memory name = abi.encodeCall(dm.setArbiter, (arbiter2));
        vm.startPrank(admin);
        dm.activateTimelock();
        dm.proposeAction(name);
        vm.stopPrank();
        vm.warp(t.a.deadline);
        _objectAd(t, recipient);
        _yes(t); // the first arbiter's honest yes
        vm.warp(block.timestamp + 2 hours);
        if (block.timestamp < dm.timelockEta(keccak256(name))) vm.warp(dm.timelockEta(keccak256(name)));
        dm.setArbiter(arbiter2); // routine rotation, no suspension
        vm.prank(admin);
        dm.suspendArbiter(); // suspends arbiter2 only
        (uint256 from, uint256 until) = dm.extensionWindow(t.h);
        assertEq(until, from + Dispute.EXTENSION_PERIOD, "the first arbiter's yes was not cut");
        uint256 before = adToken.balanceOf(recipient);
        _unlockAd(t, package);
        _assertBridgerPaid(t, before);
        assertEq(_adLocked(), 0);
    }

    /*//////////////////////////////////////////////////////////////
                         THE PAUSE, RULE BY RULE
    //////////////////////////////////////////////////////////////*/

    /// A route wired for the first time is not paused and starts no hold; one never wired is not paused.
    function test_pause_firstWiringStartsNoHold() public view {
        assertFalse(adManager.routePaused(block.chainid));
        assertEq(adManager.rootVerifierBackAt(block.chainid), 0);
        assertEq(adManager.routeHeldUntil(block.chainid), 0);
        assertFalse(adManager.routePaused(4242), "a route never wired is not paused");
        assertEq(adManager.routeHeldUntil(4242), 0);
    }

    /// A plain request (no objection) cannot finalize while the route is paused, nor in the fresh
    /// period after; it can at the period's end. The view reports the same times.
    function test_pause_aPlainCancelWaitsOutThePauseAndTheFreshPeriod() public {
        Trade memory t = _open(1200, 0);
        vm.warp(t.a.deadline);
        adManager.claimCancel(t.a);
        vm.warp(t.a.deadline + BUFFER);
        _brake(adManager);
        assertTrue(adManager.routePaused(block.chainid));
        assertEq(adManager.routeHeldUntil(block.chainid), PAUSED);
        assertEq(adManager.cancelFinalizesAt(t.a), PAUSED);
        _paused();
        adManager.finalizeCancel(t.a);

        vm.warp(t.a.deadline + 5 days);
        _paused();
        adManager.finalizeCancel(t.a);
        vm.prank(admin);
        adManager.setRootVerifier(block.chainid, cVerifier, bytes32(0), "");
        uint256 back = vm.getBlockTimestamp();
        assertEq(adManager.rootVerifierBackAt(block.chainid), back);
        assertEq(adManager.cancelFinalizesAt(t.a), back + EXT);

        vm.warp(back + EXT - 1);
        _tooEarly(back + EXT);
        adManager.finalizeCancel(t.a);
        vm.warp(back + EXT);
        adManager.finalizeCancel(t.a);
        assertEq(uint256(_adStatus(t)), uint256(IEscrow.Status.Cancelled));
    }

    /// The same on the order chain's plain refund.
    function test_pause_aPlainRefundWaitsOutThePauseAndTheFreshPeriod() public {
        Trade memory t = _open(1201, 0);
        vm.warp(t.o.deadline);
        portal.claimRefund(t.o);
        vm.warp(t.o.deadline + BUFFER);
        _brake(portal);
        assertEq(portal.refundOpensAt(t.o), PAUSED);
        _paused();
        portal.finalizeRefund(t.o);
        vm.prank(admin);
        portal.setRootVerifier(block.chainid, cVerifier, bytes32(0), "");
        uint256 back = vm.getBlockTimestamp();
        vm.warp(back + EXT - 1);
        _tooEarly(back + EXT);
        portal.finalizeRefund(t.o);
        vm.warp(back + EXT);
        uint256 before = orderToken.balanceOf(bridger);
        portal.finalizeRefund(t.o);
        assertEq(orderToken.balanceOf(bridger) - before, AMOUNT);
    }

    /// A request whose own wait ran out during the pause can still be objected to until the fresh
    /// period ends, and not in the second it ends.
    function test_pause_anObjectionIsStillAcceptedUntilTheFreshPeriodEnds() public {
        Trade memory t = _open(1202, 0);
        vm.warp(t.a.deadline);
        adManager.claimCancel(t.a);
        _brake(adManager);
        vm.warp(t.a.deadline + 2 days);
        vm.prank(admin);
        adManager.setRootVerifier(block.chainid, cVerifier, bytes32(0), "");
        uint256 held = vm.getBlockTimestamp() + EXT;

        uint256 snap = vm.snapshotState();
        vm.warp(held);
        vm.deal(address(this), BOND);
        vm.expectRevert(abi.encodeWithSelector(IEscrow.Escrow__DisputeWindowClosed.selector, t.h, held));
        adManager.dispute{value: BOND}(t.a, bytes32("late"));
        vm.revertToState(snap);

        vm.warp(held - 1);
        _objectAd(t, recipient);
        assertEq(uint256(_adStatus(t)), uint256(IEscrow.Status.Disputed));
    }

    /// The hold stretches a granted extension to its own end and no further: the unlock lands in the
    /// hold's last second and is refused at its end, when the cancel goes ahead.
    function test_pause_aYesIsUsableUntilTheHoldEnds_notAfter() public {
        Trade memory t = _open(1203, 0);
        bytes memory package = _package(t, SK_M0, 0);
        vm.warp(t.a.deadline);
        _objectAd(t, recipient);
        _yes(t);
        (, uint256 until) = dm.extensionWindow(t.h);
        _brake(adManager);
        vm.warp(until + 6 hours); // the extension ran out during the pause
        vm.prank(admin);
        adManager.setRootVerifier(block.chainid, cVerifier, bytes32(0), "");
        uint256 held = vm.getBlockTimestamp() + EXT;

        uint256 snap = vm.snapshotState();
        vm.warp(held - 1);
        uint256 before = adToken.balanceOf(recipient);
        _unlockAd(t, package);
        _assertBridgerPaid(t, before);
        vm.revertToState(snap);

        vm.warp(held);
        _expired(t);
        _unlockAd(t, package);
        adManager.finalizeDispute(t.a);
        assertEq(uint256(_adStatus(t)), uint256(IEscrow.Status.Cancelled));
    }

    /// The hold re-opens the unlock only for an order with a standing "yes". With no answer, or a
    /// "no", a disputed order stays closed to its package through the pause and the fresh period.
    function test_pause_withoutAYes_theHoldOpensNoUnlock_bothEscrows() public {
        Trade memory t = _open(1204, 0);
        Trade memory u = _open(1205, 0);
        bytes memory pt = _package(t, SK_M0, 0);
        bytes memory pu = _package(u, SK_M0, 0);
        vm.warp(t.a.deadline);
        _objectAd(t, recipient); // never answered
        _objectOrder(t, adRecipient);
        _objectAd(u, recipient);
        _objectOrder(u, adRecipient);
        _no(u);
        _noOrder(u);
        _brake(adManager);
        _brake(portal);
        _expired(t);
        _unlockAd(t, pt); // paused: refused on the clock, before the verifier is even asked
        vm.expectRevert(abi.encodeWithSelector(IEscrow.Escrow__OrderExpired.selector, t.o.deadline));
        _unlockOrder(t, pt);

        vm.startPrank(admin);
        adManager.setRootVerifier(block.chainid, cVerifier, bytes32(0), "");
        portal.setRootVerifier(block.chainid, cVerifier, bytes32(0), "");
        vm.stopPrank();
        _expired(t);
        _unlockAd(t, pt);
        vm.expectRevert(abi.encodeWithSelector(IEscrow.Escrow__OrderExpired.selector, t.o.deadline));
        _unlockOrder(t, pt);
        _expired(u);
        _unlockAd(u, pu);
        vm.expectRevert(abi.encodeWithSelector(IEscrow.Escrow__OrderExpired.selector, u.o.deadline));
        _unlockOrder(u, pu);
    }

    /*//////////////////////////////////////////////////////////////
                 THE DELAY: 24 HOURS PAUSED, 7 DAYS LIVE
    //////////////////////////////////////////////////////////////*/

    /// A verifier change on a live route waits the trust delay, sample or none; putting one back on a
    /// paused route with a passing sample waits 24 hours, to the second.
    function test_delay_liveRouteWaitsTheTrustDelay_pausedRouteWithASampleWaits24Hours() public {
        (Trade memory t0, bytes memory package0) = _paidTrade(1200);
        bytes memory env = _adEnvelope(t0, package0);
        _activate();
        address v2 = address(new MockRootVerifier(true));
        uint256 eta = _propose(adManager, v2, bytes32(0), "");
        assertEq(eta, vm.getBlockTimestamp() + Timelock.TRUST_DELAY);
        assertEq(_propose(adManager, v2, t0.orderRoot, env), eta, "a sample buys nothing on a live route");

        _brake(adManager);
        vm.warp(vm.getBlockTimestamp() + 1);
        eta = _propose(adManager, cVerifier, t0.orderRoot, env);
        assertEq(eta, vm.getBlockTimestamp() + Timelock.DELAY);
        vm.warp(eta - 1);
        vm.expectRevert(abi.encodeWithSelector(IAdminTimelock.Timelock__TooEarly.selector, eta));
        adManager.setRootVerifier(block.chainid, cVerifier, t0.orderRoot, env);
        vm.warp(eta);
        adManager.setRootVerifier(block.chainid, cVerifier, t0.orderRoot, env);
        assertEq(address(adManager.rootVerifier(block.chainid)), cVerifier);

        // The change proposed while the route was live died with the brake.
        vm.warp(eta + Timelock.TRUST_DELAY);
        vm.expectRevert(
            abi.encodeWithSelector(
                IAdminTimelock.Timelock__CancelledByBrake.selector,
                keccak256(abi.encodeCall(IEscrow.setRootVerifier, (block.chainid, v2, bytes32(0), "")))
            )
        );
        adManager.setRootVerifier(block.chainid, v2, bytes32(0), "");
    }

    /// Two verifiers proposed with a sample while the route is paused both get 24 hours. Once the first
    /// is in, the route is live, and the second must be 7 days old before it can replace it.
    function test_delay_aProposalMadeWhilePausedCannotChangeALiveRouteEarly() public {
        (Trade memory t0, bytes memory package0) = _paidTrade(1201);
        bytes memory env = _adEnvelope(t0, package0);
        _activate();
        _brake(adManager);
        vm.warp(vm.getBlockTimestamp() + 1);
        uint256 proposedAt = vm.getBlockTimestamp();
        address v2 = address(new MockRootVerifier(true));
        address v3 = address(new MockRootVerifier(true));
        uint256 eta = _propose(adManager, v2, t0.orderRoot, env);
        assertEq(eta, proposedAt + Timelock.DELAY);
        assertEq(_propose(adManager, v3, t0.orderRoot, env), eta);
        vm.warp(eta);
        adManager.setRootVerifier(block.chainid, v2, t0.orderRoot, env);

        uint256 ripe = proposedAt + Timelock.TRUST_DELAY;
        vm.expectRevert(abi.encodeWithSelector(IAdminTimelock.Timelock__TooEarly.selector, ripe));
        adManager.setRootVerifier(block.chainid, v3, t0.orderRoot, env);
        vm.warp(ripe - 1);
        vm.expectRevert(abi.encodeWithSelector(IAdminTimelock.Timelock__TooEarly.selector, ripe));
        adManager.setRootVerifier(block.chainid, v3, t0.orderRoot, env);
        vm.warp(ripe);
        adManager.setRootVerifier(block.chainid, v3, t0.orderRoot, env);
        assertEq(address(adManager.rootVerifier(block.chainid)), v3);
        assertEq(adManager.rootVerifierBackAt(block.chainid), eta, "a change on a live route starts no hold");
    }

    /// No sample on a paused route: the proposal is given the long delay.
    function test_noSample_pausedRoute_theProposalIsGivenTheLongDelay_bothEscrows() public {
        _paidTrade(1202);
        _activate();
        _brake(adManager);
        _brake(portal);
        address v = address(new MockRootVerifier(true));
        assertEq(_propose(adManager, v, bytes32(0), ""), vm.getBlockTimestamp() + Timelock.TRUST_DELAY);
        assertEq(_propose(portal, v, bytes32(0), ""), vm.getBlockTimestamp() + Timelock.TRUST_DELAY);
        // An envelope with no root is still no sample.
        assertEq(_propose(adManager, v, bytes32(0), hex"01"), vm.getBlockTimestamp() + Timelock.TRUST_DELAY);
    }

    /// No sample on a paused route cannot run at 24 hours, nor one second short of 7 days. At 7 days
    /// it runs with no sample check: here a verifier no past package would pass. The hold starts then.
    function test_noSample_pausedRoute_refusedAt24Hours_runsAt7Days_bothEscrows() public {
        _paidTrade(1203);
        _activate();
        _brake(adManager);
        _brake(portal);
        uint256 madeAt = vm.getBlockTimestamp();
        address v = address(new MockRootVerifier(false));
        _propose(adManager, v, bytes32(0), "");
        _propose(portal, v, bytes32(0), "");
        uint256 ripe = madeAt + Timelock.TRUST_DELAY;
        IEscrow[2] memory escrows = [IEscrow(address(adManager)), IEscrow(address(portal))];
        for (uint256 i = 0; i < 2; i++) {
            vm.warp(madeAt + Timelock.DELAY);
            vm.expectRevert(abi.encodeWithSelector(IAdminTimelock.Timelock__TooEarly.selector, ripe));
            escrows[i].setRootVerifier(block.chainid, v, bytes32(0), "");
            vm.warp(ripe - 1);
            vm.expectRevert(abi.encodeWithSelector(IAdminTimelock.Timelock__TooEarly.selector, ripe));
            escrows[i].setRootVerifier(block.chainid, v, bytes32(0), "");
            assertTrue(RootVerifierRegistry(address(escrows[i])).routePaused(block.chainid));
            vm.warp(ripe);
            escrows[i].setRootVerifier(block.chainid, v, bytes32(0), "");
            assertEq(address(RootVerifierRegistry(address(escrows[i])).rootVerifier(block.chainid)), v);
            assertEq(RootVerifierRegistry(address(escrows[i])).routeHeldUntil(block.chainid), ripe + EXT);
        }
    }

    /// The setter checks the wait itself. A no-sample proposal that somehow carried a 24-hour eta
    /// (written here straight into storage) still cannot run before 7 days.
    function test_noSample_aProposalCarryingA24HourEta_stillWaits7Days_bothEscrows() public {
        _activate();
        _brake(adManager);
        _brake(portal);
        address v = address(new MockRootVerifier(true));
        uint256 madeAt = vm.getBlockTimestamp();
        bytes32 id = keccak256(abi.encodeCall(IEscrow.setRootVerifier, (block.chainid, v, bytes32(0), "")));
        // `_timelock` sits at slot 2 on both escrows; its proposals mapping is the struct's second slot.
        bytes32 slot = keccak256(abi.encode(id, uint256(3)));
        IEscrow[2] memory escrows = [IEscrow(address(adManager)), IEscrow(address(portal))];
        for (uint256 i = 0; i < 2; i++) {
            _propose(escrows[i], v, bytes32(0), "");
            uint256 word = uint256(vm.load(address(escrows[i]), slot));
            assertEq(uint64(word), madeAt + Timelock.TRUST_DELAY, "the slot read is the proposal");
            word = ((word >> 64) << 64) | (madeAt + Timelock.DELAY);
            vm.store(address(escrows[i]), slot, bytes32(word));
            assertEq(IAdminTimelock(address(escrows[i])).timelockEta(id), madeAt + Timelock.DELAY);
        }
        uint256 ripe = madeAt + Timelock.TRUST_DELAY;
        for (uint256 i = 0; i < 2; i++) {
            vm.warp(madeAt + Timelock.DELAY);
            vm.expectRevert(abi.encodeWithSelector(IAdminTimelock.Timelock__TooEarly.selector, ripe));
            escrows[i].setRootVerifier(block.chainid, v, bytes32(0), "");
            vm.warp(ripe - 1);
            vm.expectRevert(abi.encodeWithSelector(IAdminTimelock.Timelock__TooEarly.selector, ripe));
            escrows[i].setRootVerifier(block.chainid, v, bytes32(0), "");
            vm.warp(ripe);
            escrows[i].setRootVerifier(block.chainid, v, bytes32(0), "");
        }
    }

    /// No sample on a live route: 7 days, and no sample check runs.
    function test_noSample_liveRoute_runsAt7Days_notBefore() public {
        _paidTrade(1204);
        _activate();
        address v = address(new MockRootVerifier(false));
        uint256 eta = _propose(portal, v, bytes32(0), "");
        assertEq(eta, vm.getBlockTimestamp() + Timelock.TRUST_DELAY);
        vm.warp(eta - 1);
        vm.expectRevert(abi.encodeWithSelector(IAdminTimelock.Timelock__TooEarly.selector, eta));
        portal.setRootVerifier(block.chainid, v, bytes32(0), "");
        vm.warp(eta);
        portal.setRootVerifier(block.chainid, v, bytes32(0), "");
        assertEq(address(portal.rootVerifier(block.chainid)), v);
        assertEq(portal.routeHeldUntil(block.chainid), 0, "a change on a live route starts no hold");
    }

    /// A 24-hour proposal is for its exact arguments: the same verifier with the sample left out, with
    /// or another verifier with the same sample or another paid root, was never proposed.
    function test_delay_a24HourProposalCannotRunWithOtherArguments() public {
        (Trade memory t0, bytes memory package0) = _paidTrade(1205);
        (Trade memory t1,) = _paidTrade(1206);
        bytes memory env = _adEnvelope(t0, package0);
        _activate();
        _brake(adManager);
        address other = address(new MockRootVerifier(true));
        uint256 eta = _propose(adManager, cVerifier, t0.orderRoot, env);
        vm.warp(eta);
        _notProposed(abi.encodeCall(IEscrow.setRootVerifier, (block.chainid, cVerifier, bytes32(0), "")));
        adManager.setRootVerifier(block.chainid, cVerifier, bytes32(0), "");
        _notProposed(abi.encodeCall(IEscrow.setRootVerifier, (block.chainid, cVerifier, bytes32(0), env)));
        adManager.setRootVerifier(block.chainid, cVerifier, bytes32(0), env);
        _notProposed(abi.encodeCall(IEscrow.setRootVerifier, (block.chainid, other, t1.orderRoot, env)));
        adManager.setRootVerifier(block.chainid, other, t1.orderRoot, env);
        _notProposed(abi.encodeCall(IEscrow.setRootVerifier, (block.chainid, other, t0.orderRoot, env)));
        adManager.setRootVerifier(block.chainid, other, t0.orderRoot, env);
        assertTrue(adManager.routePaused(block.chainid));
        adManager.setRootVerifier(block.chainid, cVerifier, t0.orderRoot, env);
    }

    function _notProposed(bytes memory call) internal {
        vm.expectRevert(abi.encodeWithSelector(IAdminTimelock.Timelock__NotProposed.selector, keccak256(call)));
    }

    /// Removing the verifier stays instant once the timelock is active, and only the admin can.
    function test_delay_theBrakeStaysInstant_adminOnly() public {
        _activate();
        vm.expectRevert(abi.encodeWithSignature("NotAdmin()"));
        adManager.setRootVerifier(block.chainid, address(0), bytes32(0), "");
        _brake(adManager);
        assertEq(address(adManager.rootVerifier(block.chainid)), address(0));
    }

    /*//////////////////////////////////////////////////////////////
          THE SAMPLE: A NEW VERIFIER MUST ACCEPT A REAL PAST PACKAGE
    //////////////////////////////////////////////////////////////*/

    /// During setup, before the timelock is active, nothing is checked. After it, a route no trade has
    /// paid on has no sample to give: any root offered is refused, and only the long path is open.
    function test_sample_notCheckedDuringSetup_andARouteWithNoPaidTradeHasOnlyTheLongPath() public {
        uint256 snap = vm.snapshotState();
        _paidTrade(1300);
        _brake(adManager);
        address never = address(new MockRootVerifier(false));
        vm.prank(admin);
        adManager.setRootVerifier(block.chainid, never, keccak256("anything"), "");
        assertEq(address(adManager.rootVerifier(block.chainid)), never);
        vm.revertToState(snap);

        _activate();
        _brake(adManager);
        address v = address(new MockRootVerifier(true));
        bytes32 made = keccak256("made up");
        uint256 eta = _propose(adManager, v, made, "");
        vm.warp(eta);
        vm.expectRevert(abi.encodeWithSelector(RootVerifierRegistry.RootNotAccepted.selector, block.chainid, made));
        adManager.setRootVerifier(block.chainid, v, made, "");
        _rewire(adManager, v, bytes32(0), "");
        assertEq(adManager.rootVerifierBackAt(block.chainid), eta + Timelock.TRUST_DELAY);
    }

    /// Once a trade has paid, the sample root must be one the book holds. The genesis root, an unknown
    /// root, and a root only the other escrow paid under are all refused.
    function test_sample_theRootMustBeOneATradePaidUnderHere() public {
        (Trade memory t0, bytes memory package0) = _paidTrade(1301);
        _activate();
        _brake(adManager);
        bytes memory env = _adEnvelope(t0, package0);
        address v = address(new MockRootVerifier(true));
        bytes32[3] memory bad = [Genesis.ROOT, keccak256("unknown"), t0.adRoot];
        uint256 eta;
        for (uint256 i = 0; i < bad.length; i++) {
            eta = _propose(adManager, v, bad[i], env);
        }
        vm.warp(eta);
        for (uint256 i = 0; i < bad.length; i++) {
            vm.expectRevert(
                abi.encodeWithSelector(RootVerifierRegistry.RootNotAccepted.selector, block.chainid, bad[i])
            );
            adManager.setRootVerifier(block.chainid, v, bad[i], env);
        }
        assertTrue(adManager.routePaused(block.chainid), "nothing was wired");
    }

    /// A verifier that does not accept the real package is refused: one that says no to everything,
    /// and the real verifier reading another key registry. The real one, shown a wrong envelope, too.
    function test_sample_aVerifierThatRefusesTheRealPackageIsRefused() public {
        (Trade memory t0, bytes memory package0) = _paidTrade(1302);
        _activate();
        _brake(adManager);
        bytes memory env = _adEnvelope(t0, package0);
        address never = address(new MockRootVerifier(false));
        address otherRegistry = Artifacts.counterpartyVerifier(Artifacts.blsKeyRegistry(admin, "local"));
        bytes memory wrongEnv = _orderEnvelope(t0, package0);

        uint256 eta = _propose(adManager, never, t0.orderRoot, env);
        _propose(adManager, otherRegistry, t0.orderRoot, env);
        _propose(adManager, cVerifier, t0.orderRoot, wrongEnv);
        _propose(adManager, cVerifier, t0.orderRoot, env);
        vm.warp(eta);
        bytes memory refused =
            abi.encodeWithSelector(RootVerifierRegistry.SampleRefused.selector, block.chainid, t0.orderRoot);
        vm.expectRevert(refused);
        adManager.setRootVerifier(block.chainid, never, t0.orderRoot, env);
        vm.expectRevert(refused);
        adManager.setRootVerifier(block.chainid, otherRegistry, t0.orderRoot, env);
        vm.expectRevert(refused);
        adManager.setRootVerifier(block.chainid, cVerifier, t0.orderRoot, wrongEnv);
        assertTrue(adManager.routePaused(block.chainid));

        // A failing sample is never treated as the long path: still refused once 7 days have passed.
        uint256 snap = vm.snapshotState();
        vm.warp(eta + Timelock.TRUST_DELAY);
        vm.expectRevert(refused);
        adManager.setRootVerifier(block.chainid, never, t0.orderRoot, env);
        vm.revertToState(snap);

        adManager.setRootVerifier(block.chainid, cVerifier, t0.orderRoot, env);
        assertEq(address(adManager.rootVerifier(block.chainid)), cVerifier);
    }

    /// The check also guards a change on a live route, and the order portal's own book.
    function test_sample_alsoOnALiveRouteChange_andOnTheOrderPortal() public {
        (Trade memory t0, bytes memory package0) = _paidTrade(1303);
        _activate();
        address never = address(new MockRootVerifier(false));
        bytes memory env = _orderEnvelope(t0, package0);
        uint256 eta = _propose(portal, never, t0.adRoot, env);
        assertEq(eta, vm.getBlockTimestamp() + Timelock.TRUST_DELAY);
        vm.warp(eta);
        vm.expectRevert(abi.encodeWithSelector(RootVerifierRegistry.SampleRefused.selector, block.chainid, t0.adRoot));
        portal.setRootVerifier(block.chainid, never, t0.adRoot, env);
        _rewire(portal, Artifacts.counterpartyVerifier(address(registry)), t0.adRoot, env);
    }

    /*//////////////////////////////////////////////////////////////
          THE THREE REFUND AND DISPUTE CLOCKS, AT THE BOUNDARY SECOND
    //////////////////////////////////////////////////////////////*/

    /// The unlock is refused in the deadline's own second on both escrows, and accepted one second before.
    function test_boundary_unlockAtTheDeadlineSecond_refused_bothEscrows() public {
        Trade memory t = _open(1400, 0);
        bytes memory package = _package(t, SK_M0, 0);
        uint256 snap = vm.snapshotState();
        vm.warp(t.a.deadline);
        _expired(t);
        _unlockAd(t, package);
        vm.expectRevert(abi.encodeWithSelector(IEscrow.Escrow__OrderExpired.selector, t.o.deadline));
        _unlockOrder(t, package);
        vm.revertToState(snap);
        vm.warp(t.a.deadline - 1);
        _unlockAd(t, package);
        _unlockOrder(t, package);
        assertEq(uint256(_adStatus(t)), uint256(IEscrow.Status.Filled));
        assertEq(uint256(_orderStatus(t)), uint256(IEscrow.Status.Filled));
    }

    /// An objection is refused in the second the request's wait ends, on both escrows, and accepted
    /// one second before.
    function test_boundary_objectionAtTheWaitsEnd_refused_bothEscrows() public {
        Trade memory t = _open(1401, 0);
        vm.warp(t.a.deadline);
        adManager.claimCancel(t.a);
        portal.claimRefund(t.o);
        uint256 ends = t.a.deadline + BUFFER;
        uint256 snap = vm.snapshotState();
        vm.warp(ends);
        vm.deal(address(this), 2 * BOND);
        vm.expectRevert(abi.encodeWithSelector(IEscrow.Escrow__DisputeWindowClosed.selector, t.h, ends));
        adManager.dispute{value: BOND}(t.a, bytes32("late"));
        vm.expectRevert(abi.encodeWithSelector(IEscrow.Escrow__DisputeWindowClosed.selector, t.h, ends));
        portal.dispute{value: BOND}(t.o, bytes32("late"));
        vm.revertToState(snap);
        vm.warp(ends - 1);
        _objectAd(t, recipient);
        _objectOrder(t, adRecipient);
        assertEq(uint256(_adStatus(t)), uint256(IEscrow.Status.Disputed));
        assertEq(uint256(_orderStatus(t)), uint256(IEscrow.Status.Disputed));
    }

    /// A "no" given at once ends the dispute, yet the refund still waits for the request's own wait:
    /// refused one second before it ends, paid when it ends. Both escrows.
    function test_boundary_disputedRefund_notBeforeTheRequestsWaitEnds_bothEscrows() public {
        Trade memory t = _open(1402, 0);
        vm.warp(t.a.deadline);
        _objectAd(t, recipient);
        _objectOrder(t, adRecipient);
        _no(t);
        _noOrder(t);
        uint256 ends = t.a.deadline + BUFFER;
        vm.warp(ends - 1);
        _tooEarly(ends);
        adManager.finalizeDispute(t.a);
        _tooEarly(ends);
        portal.finalizeDispute(t.o);
        vm.warp(ends);
        adManager.finalizeDispute(t.a);
        uint256 before = orderToken.balanceOf(bridger);
        portal.finalizeDispute(t.o);
        assertEq(uint256(_adStatus(t)), uint256(IEscrow.Status.Cancelled));
        assertEq(orderToken.balanceOf(bridger) - before, AMOUNT);
    }

    /*//////////////////////////////////////////////////////////////
          A PAUSED ROUTE TAKES NO NEW MONEY
    //////////////////////////////////////////////////////////////*/

    /// The order chain's route is paused: a new order is refused, so no deposit enters a route it could not leave.
    function test_pausedRoute_refusesANewOrder() public {
        _activate();
        _brake(portal);
        Trade memory t = _params(1500);
        uint256 before = orderToken.balanceOf(bridger);
        _paused();
        vm.prank(bridger);
        portal.createOrder(t.o);
        assertEq(orderToken.balanceOf(bridger), before, "no deposit was taken");
    }

    /// The ad chain's route is paused after the bridger's deposit: the maker's lock is refused, and the
    /// bridger takes the deposit back by the refund they already have.
    function test_pausedRoute_refusesANewLock_theBridgerIsRefunded() public {
        _activate();
        Trade memory t = _params(1501);
        vm.prank(bridger);
        portal.createOrder(t.o);
        _brake(adManager);
        _paused();
        vm.prank(maker);
        adManager.lockForOrder(t.a, 0);
        assertEq(_adLocked(), 0, "nothing was reserved");

        vm.warp(t.o.deadline);
        uint256 before = orderToken.balanceOf(bridger);
        refundBoth(portal, t.o);
        assertEq(orderToken.balanceOf(bridger) - before, AMOUNT);
    }

    /// Once a verifier is back, new orders and locks go through at once, inside the fresh period.
    function test_pausedRoute_entryOpensAsSoonAsAVerifierIsBack() public {
        (Trade memory t0, bytes memory package0) = _paidTrade(1502);
        _activate();
        _brake(adManager);
        _brake(portal);
        bytes memory adSample = _adEnvelope(t0, package0);
        bytes memory orderSample = _orderEnvelope(t0, package0);
        _propose(adManager, cVerifier, t0.orderRoot, adSample);
        vm.warp(_propose(portal, cVerifier, t0.adRoot, orderSample));
        adManager.setRootVerifier(block.chainid, cVerifier, t0.orderRoot, adSample);
        portal.setRootVerifier(block.chainid, cVerifier, t0.adRoot, orderSample);
        assertGt(adManager.routeHeldUntil(block.chainid), vm.getBlockTimestamp(), "still in the fresh period");
        assertGt(portal.routeHeldUntil(block.chainid), vm.getBlockTimestamp(), "still in the fresh period");
        Trade memory t = _open(1503, 0);
        assertEq(uint256(_adStatus(t)), uint256(IEscrow.Status.Open));
        assertEq(uint256(_orderStatus(t)), uint256(IEscrow.Status.Open));
    }

    /// A route never wired is not paused: an order for it fails as it always did, not as "paused".
    function test_neverWiredRoute_isNotPaused() public {
        uint256 other = block.chainid + 1;
        assertFalse(portal.routePaused(other));
        Trade memory t = _params(1504);
        t.o.adChainId = other;
        vm.expectRevert(abi.encodeWithSelector(IEscrow.Escrow__ChainNotSupported.selector, other));
        vm.prank(bridger);
        portal.createOrder(t.o);
    }
}
