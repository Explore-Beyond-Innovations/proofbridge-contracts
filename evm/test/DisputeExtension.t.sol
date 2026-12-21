// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.34;

import {BearerPackageTest} from "./BearerPackage.t.sol";
import {IEscrow} from "src/interfaces/IEscrow.sol";
import {IOrderPortal} from "src/interfaces/IOrderPortal.sol";
import {IDisputeManager} from "src/interfaces/IDisputeManager.sol";
import {IwNativeToken, wNativeToken} from "src/wNativeToken.sol";
import {DisputeManager} from "src/DisputeManager.sol";
import {Dispute} from "src/libraries/Dispute.sol";
import {Genesis} from "src/libraries/Genesis.sol";
import {CoSign} from "test/utils/CoSign.sol";

/*//////////////////////////////////////////////////////////////
          A dispute is an extension, not a judgement
//////////////////////////////////////////////////////////////*/

/// Three phases, the same on both chains.
/// 1. Trade: either side collects with the co-signed package, strictly before the deadline. One limit.
/// 2. Wait: from the deadline anyone requests the money back; the wait starts at the request and lasts
///    `buffer`; with no objection anyone finalizes.
/// 3. Objection: during a wait anyone may object with a bond ("the beneficiary was already paid on the
///    other chain"). The arbiter's only power is an extension: a yes opens a fixed period, from the
///    dispute period's end, in which the package unlocks again. It pays nobody and blocks nothing for
///    longer. No, no answer, or an unused extension: the refund goes ahead.
///
/// The real `CounterpartyVerifier` and `BLSKeyRegistry` (the parent's fixture), so "a real package" is
/// one both parties' keys signed. One EVM holds both legs, so each leg has its own dispute module here,
/// as each chain has its own in production.
contract DisputeExtensionTest is BearerPackageTest {
    DisputeManager internal dmO; // the order chain's module
    address internal stranger = makeAddr("stranger");

    function setUp() public virtual override {
        super.setUp();
        dmO = new DisputeManager(admin, IwNativeToken(address(new wNativeToken("Wrapped Native Token", "WNATIVE", 18))));
        vm.startPrank(admin);
        dmO.setEscrow(address(portal), true);
        dmO.setArbiter(arbiter);
        dmO.setDisputeParams(block.chainid, Dispute.Params(CHALLENGE, BOND));
        portal.setDisputeManager(IDisputeManager(address(dmO)));
        vm.stopPrank();
        vm.deal(recipient, 10 ether);
        vm.deal(adRecipient, 10 ether);
        vm.deal(maker, 10 ether);
    }

    /*//////////////////////////// helpers ////////////////////////////*/

    /// The earliest any refund can finalize: a request at the deadline.
    function _end(Trade memory t) internal pure returns (uint256) {
        return t.a.deadline + BUFFER;
    }

    uint256 internal constant EXT = 24 hours;

    /// The bridger's side objects to the maker's cancel request.
    function _bridgerObjects(Trade memory t) internal {
        vm.prank(recipient);
        adManager.dispute{value: BOND}(t.a, bytes32("the maker was paid"));
    }

    /// The maker's side objects to the bridger's refund request.
    function _makerObjects(Trade memory t) internal {
        vm.prank(adRecipient);
        portal.dispute{value: BOND}(t.o, bytes32("the bridger was paid"));
    }

    function _notDisputable(Trade memory t, IEscrow.Status s) internal {
        vm.expectRevert(abi.encodeWithSelector(IEscrow.Escrow__NotDisputable.selector, t.h, s));
    }

    function _expired(Trade memory t) internal {
        vm.expectRevert(abi.encodeWithSelector(IEscrow.Escrow__OrderExpired.selector, t.a.deadline));
    }

    function _tooEarly(uint256 at) internal {
        vm.expectRevert(abi.encodeWithSelector(IEscrow.Escrow__TooEarly.selector, at));
    }

    function _notResolved(Trade memory t) internal {
        vm.expectRevert(abi.encodeWithSelector(IEscrow.Escrow__DisputeNotResolved.selector, t.h));
    }

    /// Every balance a ruling could move: both escrows' holdings, both payouts, the ad's lock, the bonds.
    function _money() internal view returns (bytes32) {
        return keccak256(
            abi.encode(
                orderToken.balanceOf(address(portal)),
                orderToken.balanceOf(adRecipient),
                orderToken.balanceOf(bridger),
                adToken.balanceOf(address(adManager)),
                adToken.balanceOf(recipient),
                _adLocked(),
                address(dm).balance,
                address(dmO).balance
            )
        );
    }

    function _rule(DisputeManager m, Trade memory t, Dispute.Outcome o) internal {
        vm.prank(arbiter);
        m.resolveDispute(t.h, o);
    }

    /// A package whose "bridger" half is signed by `skOther`, not the bridger's registered key.
    function _packageSignedBy(Trade memory t, uint256 skMaker, uint256 skOther) internal view returns (bytes memory) {
        bytes memory pkMaker = _pk(skMaker);
        CoSign.SettlementAuth memory auth = CoSign.SettlementAuth({
            orderChainId: block.chainid,
            adChainId: block.chainid,
            orderHash: t.h,
            orderChainRoot: t.orderRoot,
            adChainRoot: t.adRoot,
            makerKeyCommitment: keccak256(pkMaker),
            adLegNullifier: t.adNf,
            orderLegNullifier: t.orderNf
        });
        bytes memory m = CoSign.messagePoint(auth);
        bytes memory agg = CoSign.add(CoSign.sign(m, skMaker), CoSign.sign(m, skOther));
        return abi.encode(uint8(4), auth, uint32(0), uint32(0), pkMaker, _pk(skOther), agg);
    }

    function _adLocked() internal view returns (uint256 locked) {
        (,,,,,,,, locked,) = adManager.ads(adId);
    }

    /*//////////////////////////////////////////////////////////////
                    PHASE 1: TRADE, ONE LIMIT FOR BOTH
    //////////////////////////////////////////////////////////////*/

    /// Both sides collect up to the last second before the deadline and not at it. No stagger, no margin.
    function test_trade_oneLimit_bothCollectAtTheLastSecond_neitherAtTheDeadline() public {
        Trade memory t = _open(100, 0);
        bytes memory package = _package(t, SK_M0, 0);
        uint256 snap = vm.snapshotState();

        vm.warp(t.a.deadline - 1);
        _unlockAd(t, package);
        _unlockOrder(t, package);
        assertEq(adToken.balanceOf(recipient), AMOUNT);
        assertEq(orderToken.balanceOf(adRecipient), AMOUNT);
        assertEq(uint256(_adStatus(t)), uint256(IEscrow.Status.Filled));
        assertEq(uint256(_orderStatus(t)), uint256(IEscrow.Status.Filled));
        // Nothing is left to request or object to.
        vm.warp(t.a.deadline);
        vm.expectRevert(abi.encodeWithSelector(IEscrow.Escrow__NotClaimable.selector, t.h, IEscrow.Status.Filled));
        adManager.claimCancel(t.a);
        vm.expectRevert(abi.encodeWithSelector(IEscrow.Escrow__NotClaimable.selector, t.h, IEscrow.Status.Filled));
        portal.claimRefund(t.o);
        _notDisputable(t, IEscrow.Status.Filled);
        _bridgerObjects(t);
        _notDisputable(t, IEscrow.Status.Filled);
        _makerObjects(t);

        vm.revertToState(snap);
        // And never without an objection: not at the deadline, not in the old margin or buffer.
        for (uint256 at = t.a.deadline; at < _end(t) + 2 hours; at += 10 minutes) {
            vm.warp(at);
            _expired(t);
            _unlockAd(t, package);
            _expired(t);
            _unlockOrder(t, package);
        }
    }

    /// Before the deadline there is no request, and so no dispute, on either chain.
    function test_trade_noRequestAndNoDisputeBeforeTheDeadline() public {
        Trade memory t = _open(101, 0);
        vm.warp(t.a.deadline - 1);
        _tooEarly(t.a.deadline);
        adManager.claimCancel(t.a);
        _tooEarly(t.o.deadline);
        portal.claimRefund(t.o);
        vm.prank(recipient);
        _tooEarly(t.a.deadline);
        adManager.dispute{value: BOND}(t.a, bytes32("e"));
        vm.prank(adRecipient);
        _tooEarly(t.o.deadline);
        portal.dispute{value: BOND}(t.o, bytes32("e"));
        assertEq(uint256(_adStatus(t)), uint256(IEscrow.Status.Open));
        assertEq(uint256(_orderStatus(t)), uint256(IEscrow.Status.Open));
    }

    /*//////////////////////////////////////////////////////////////
               PHASE 2: THE WAIT STARTS AT THE REQUEST
    //////////////////////////////////////////////////////////////*/

    /// Nobody collected, nobody objects: each side requests, waits the buffer, and goes home. No arbiter.
    function test_wait_noObjection_bothGoHome() public {
        Trade memory t = _open(102, 0);
        vm.warp(t.a.deadline);
        vm.prank(stranger);
        adManager.claimCancel(t.a);
        vm.prank(stranger);
        portal.claimRefund(t.o);
        vm.warp(_end(t) - 1);
        _tooEarly(_end(t));
        adManager.finalizeCancel(t.a);
        _tooEarly(_end(t));
        portal.finalizeRefund(t.o);
        vm.warp(_end(t));
        adManager.finalizeCancel(t.a);
        portal.finalizeRefund(t.o);
        assertEq(uint256(_adStatus(t)), uint256(IEscrow.Status.Cancelled));
        assertEq(uint256(_orderStatus(t)), uint256(IEscrow.Status.Cancelled));
        assertEq(orderToken.balanceOf(bridger), 10_000 ether);
        assertEq(_adLocked(), 0);
    }

    /// A request made hours after `deadline + buffer` still gives the other party the whole buffer to
    /// object, on both chains.
    function test_wait_aLateRequestStillGivesTheFullWait() public {
        Trade memory t = _open(103, 0);
        uint256 late = _end(t) + 5 hours;
        vm.warp(late);
        adManager.claimCancel(t.a);
        portal.claimRefund(t.o);
        assertEq(adManager.cancelFinalizesAt(t.a), late + BUFFER);
        assertEq(portal.refundOpensAt(t.o), late + BUFFER);

        vm.warp(late + BUFFER - 1);
        _tooEarly(late + BUFFER);
        adManager.finalizeCancel(t.a);
        _tooEarly(late + BUFFER);
        portal.finalizeRefund(t.o);
        // The last second of the wait still takes an objection.
        uint256 snap = vm.snapshotState();
        _bridgerObjects(t);
        _makerObjects(t);
        assertEq(uint256(_adStatus(t)), uint256(IEscrow.Status.Disputed));
        assertEq(uint256(_orderStatus(t)), uint256(IEscrow.Status.Disputed));

        // The first second after it takes none: the finalize owns it.
        vm.revertToState(snap);
        vm.warp(late + BUFFER);
        vm.prank(recipient);
        vm.expectRevert(abi.encodeWithSelector(IEscrow.Escrow__DisputeWindowClosed.selector, t.h, late + BUFFER));
        adManager.dispute{value: BOND}(t.a, bytes32("e"));
        vm.prank(adRecipient);
        vm.expectRevert(abi.encodeWithSelector(IEscrow.Escrow__DisputeWindowClosed.selector, t.h, late + BUFFER));
        portal.dispute{value: BOND}(t.o, bytes32("e"));
        adManager.finalizeCancel(t.a);
        portal.finalizeRefund(t.o);
    }

    /// Whenever the requests are made, the refunds wait `buffer` from them (so never before
    /// `deadline + buffer`), and no request re-opens a collection: the limit stays the deadline.
    function testFuzz_wait_fromTheRequest_andNoLimitMoves(uint256 refundRequestAt, uint256 cancelRequestAt) public {
        Trade memory t = _open(104, 0);
        bytes memory package = _package(t, SK_M0, 0);
        refundRequestAt = bound(refundRequestAt, t.o.deadline, _end(t) + 1 days);
        cancelRequestAt = bound(cancelRequestAt, t.a.deadline, _end(t) + 1 days);
        bool refundFirst = refundRequestAt < cancelRequestAt;
        vm.warp(refundFirst ? refundRequestAt : cancelRequestAt);
        if (refundFirst) portal.claimRefund(t.o);
        else adManager.claimCancel(t.a);
        vm.warp(refundFirst ? cancelRequestAt : refundRequestAt);
        if (refundFirst) adManager.claimCancel(t.a);
        else portal.claimRefund(t.o);

        assertEq(portal.refundOpensAt(t.o), refundRequestAt + BUFFER, "the refund waits from its request");
        assertEq(adManager.cancelFinalizesAt(t.a), cancelRequestAt + BUFFER, "the cancel waits from its request");
        assertGe(portal.refundOpensAt(t.o), _end(t));
        assertGe(adManager.cancelFinalizesAt(t.a), _end(t));

        _expired(t);
        _unlockAd(t, package);
        vm.expectRevert(abi.encodeWithSelector(IEscrow.Escrow__OrderNotOpen.selector, t.h));
        _unlockOrder(t, package);

        // Each refund at its first second; then the package still pays nobody.
        vm.warp(refundFirst ? refundRequestAt + BUFFER : cancelRequestAt + BUFFER);
        if (refundFirst) portal.finalizeRefund(t.o);
        else adManager.finalizeCancel(t.a);
        vm.warp(refundFirst ? cancelRequestAt + BUFFER : refundRequestAt + BUFFER);
        if (refundFirst) adManager.finalizeCancel(t.a);
        else portal.finalizeRefund(t.o);
        _expired(t);
        _unlockAd(t, package);
        vm.expectRevert(abi.encodeWithSelector(IEscrow.Escrow__OrderNotOpen.selector, t.h));
        _unlockOrder(t, package);
        assertEq(adToken.balanceOf(recipient) + orderToken.balanceOf(adRecipient), 0);
    }

    /// A second request is refused, and a finalize needs a request.
    function test_wait_oneRequest_andNoFinalizeWithoutOne() public {
        Trade memory t = _open(105, 0);
        vm.warp(_end(t) + 1 days);
        vm.expectRevert(abi.encodeWithSelector(IEscrow.Escrow__NotClaimed.selector, t.h));
        adManager.finalizeCancel(t.a);
        vm.expectRevert(abi.encodeWithSelector(IEscrow.Escrow__NotClaimed.selector, t.h));
        portal.finalizeRefund(t.o);
        adManager.claimCancel(t.a);
        portal.claimRefund(t.o);
        vm.expectRevert(abi.encodeWithSelector(IEscrow.Escrow__NotClaimable.selector, t.h, IEscrow.Status.Claimed));
        adManager.claimCancel(t.a);
        vm.expectRevert(abi.encodeWithSelector(IEscrow.Escrow__NotClaimable.selector, t.h, IEscrow.Status.Claimed));
        portal.claimRefund(t.o);
    }

    /*//////////////////////////////////////////////////////////////
      STORY A: THE MAKER WAS PAID, THE BRIDGER LEFT BEHIND (ad chain)
    //////////////////////////////////////////////////////////////*/

    /// The maker collected at the last second; nobody posted the bridger's side. The maker requests its
    /// cancel, the bridger objects, the arbiter answers yes, and from that moment the bridger collects
    /// with the real package. Bond back.
    function test_storyA_makerPaid_bridgerObjects_yes_collectsInTheExtension_bondBack() public {
        Trade memory t = _open(110, 0);
        bytes memory package = _package(t, SK_M0, 0);
        vm.warp(t.o.deadline - 1);
        _unlockOrder(t, package); // the maker has the deposit, one second before the limit
        vm.warp(t.a.deadline);
        vm.prank(maker);
        adManager.claimCancel(t.a); // and asks for its lock back too
        uint256 bondBefore = recipient.balance;
        vm.warp(t.a.deadline + 10 minutes);
        _bridgerObjects(t);
        assertEq(recipient.balance, bondBefore - BOND);

        // The cancel is refused while the objection stands.
        vm.warp(_end(t));
        vm.expectRevert(abi.encodeWithSelector(IEscrow.Escrow__NotClaimed.selector, t.h));
        adManager.finalizeCancel(t.a);

        // Before the answer even the real package is refused.
        _expired(t);
        _unlockAd(t, package);

        bytes32 money = _money();
        uint256 answeredAt = vm.getBlockTimestamp();
        _rule(dm, t, Dispute.Outcome.TradeProceeds);
        assertEq(_money(), money, "the ruling moved nothing");
        (uint256 from, uint256 until) = dm.extensionWindow(t.h);
        assertEq(from, answeredAt, "it takes effect at once");
        assertEq(until, answeredAt + EXT, "and lasts a fixed time from the answer");

        // In the very second of the answer the package is accepted.
        _unlockAd(t, package);
        assertEq(uint256(_adStatus(t)), uint256(IEscrow.Status.Filled));
        assertEq(adToken.balanceOf(recipient), AMOUNT, "the bridger was paid");
        assertEq(recipient.balance, bondBefore, "the bond is back");
        assertEq(feePool.balance, 0);
        assertFalse(dm.isDisputed(t.h));
        assertEq(orderToken.balanceOf(adRecipient), AMOUNT, "each party holds one side");
        assertEq(_adLocked(), 0);
    }

    /// The extension's bounds on the ad chain: its last second pays; at its end the package is dead, the
    /// cancel goes ahead, and the bond goes back to the objector: the bond follows the answer.
    function test_storyA_extension_bounds_thenTheCancelGoesAhead_bondBackToTheObjector() public {
        Trade memory t = _open(111, 0);
        bytes memory package = _package(t, SK_M0, 0);
        vm.warp(t.a.deadline);
        adManager.claimCancel(t.a);
        _bridgerObjects(t);
        _rule(dm, t, Dispute.Outcome.TradeProceeds);
        (, uint256 until) = dm.extensionWindow(t.h);
        assertEq(adManager.disputeFinalizesAt(t.a), until, "the view names the extension's end");

        uint256 snap = vm.snapshotState();
        vm.warp(until - 1);
        _notResolved(t);
        adManager.finalizeDispute(t.a);
        _unlockAd(t, package);
        assertEq(adToken.balanceOf(recipient), AMOUNT);

        vm.revertToState(snap);
        vm.warp(until);
        _expired(t);
        _unlockAd(t, package);
        uint256 makerBefore = maker.balance;
        uint256 filerBefore = recipient.balance;
        adManager.finalizeDispute(t.a);
        assertEq(uint256(_adStatus(t)), uint256(IEscrow.Status.Cancelled));
        assertEq(_adLocked(), 0, "the lock is back in the ad");
        assertEq(maker.balance, makerBefore, "a yes never pays the bond to the maker");
        assertEq(recipient.balance, filerBefore + BOND, "the answer was yes: the bond is back with the objector");
    }

    /// The arbiter answers no: the cancel goes ahead at once if the request's wait is over, and never
    /// before it. The bond pays the maker.
    function test_storyA_no_cancelGoesAhead_notBeforeTheWait_bondToTheMaker() public {
        Trade memory t = _open(112, 0);
        vm.warp(t.a.deadline);
        adManager.claimCancel(t.a);
        _bridgerObjects(t);
        _rule(dm, t, Dispute.Outcome.MutualRefund); // at once
        assertEq(adManager.disputeFinalizesAt(t.a), _end(t), "the view: a no leaves the request's own wait");
        uint256 makerBefore = maker.balance;
        uint256 filerBefore = recipient.balance;
        vm.warp(_end(t) - 1);
        _tooEarly(_end(t));
        adManager.finalizeDispute(t.a);
        vm.warp(_end(t));
        adManager.finalizeDispute(t.a);
        assertEq(uint256(_adStatus(t)), uint256(IEscrow.Status.Cancelled));
        assertEq(_adLocked(), 0);
        assertEq(adToken.balanceOf(recipient), 0);
        assertEq(maker.balance, makerBefore + BOND, "to the requester's side");
        assertEq(recipient.balance, filerBefore);
        assertEq(feePool.balance, 0);
    }

    /// A no after the wait is over releases the cancel in the same second.
    function test_storyA_no_afterTheWait_finalizesRightAway() public {
        Trade memory t = _open(113, 0);
        vm.warp(t.a.deadline);
        adManager.claimCancel(t.a);
        vm.warp(_end(t) - 1);
        _bridgerObjects(t);
        vm.warp(_end(t) + 10 minutes);
        _notResolved(t);
        adManager.finalizeDispute(t.a);
        _rule(dm, t, Dispute.Outcome.MutualRefund);
        adManager.finalizeDispute(t.a);
        assertEq(_adLocked(), 0);
    }

    /// No answer by the dispute period's end: the cancel goes ahead and the objector's bond is returned.
    function test_storyA_noRuling_cancelGoesAhead_bondBackToTheObjector() public {
        Trade memory t = _open(114, 0);
        vm.warp(t.a.deadline);
        adManager.claimCancel(t.a);
        uint256 filerBefore = recipient.balance;
        _bridgerObjects(t);
        uint256 makerBefore = maker.balance;
        uint256 periodEnd = block.timestamp + CHALLENGE;
        vm.warp(periodEnd - 1);
        _notResolved(t);
        adManager.finalizeDispute(t.a);
        vm.warp(periodEnd);
        adManager.finalizeDispute(t.a);
        assertEq(_adLocked(), 0);
        assertEq(recipient.balance, filerBefore, "back to the objector");
        assertEq(maker.balance, makerBefore);
    }

    /*//////////////////////////////////////////////////////////////
     STORY B: THE BRIDGER WAS PAID, THE MAKER LEFT BEHIND (order chain)
    //////////////////////////////////////////////////////////////*/

    /// The bridger collected at the last second on the ad chain and then asks for the refund on the
    /// order chain. The maker objects, the arbiter answers yes, and the maker collects in the extension.
    function test_storyB_bridgerPaid_makerObjects_yes_collectsInTheExtension_bondBack() public {
        Trade memory t = _open(120, 0);
        bytes memory package = _package(t, SK_M0, 0);
        vm.warp(t.a.deadline - 1);
        _unlockAd(t, package); // the bridger has the ad side, one second before the limit

        vm.warp(t.o.deadline);
        vm.prank(bridger);
        portal.claimRefund(t.o); // the refund path on the other chain
        uint256 bondBefore = adRecipient.balance;
        _makerObjects(t);
        assertEq(uint256(_orderStatus(t)), uint256(IEscrow.Status.Disputed));

        // The refund is refused while the objection stands, whoever asks and whenever.
        vm.warp(_end(t) + 1);
        vm.expectRevert(abi.encodeWithSelector(IEscrow.Escrow__NotClaimed.selector, t.h));
        portal.finalizeRefund(t.o);
        vm.expectRevert(abi.encodeWithSelector(IEscrow.Escrow__NotClaimable.selector, t.h, IEscrow.Status.Disputed));
        portal.claimRefund(t.o);

        // Before the answer even the real package is refused.
        _expired(t);
        _unlockOrder(t, package);
        bytes32 money = _money();
        _rule(dmO, t, Dispute.Outcome.TradeProceeds);
        assertEq(_money(), money, "the ruling moved nothing");
        assertEq(uint256(_orderStatus(t)), uint256(IEscrow.Status.Disputed));
        (uint256 from, uint256 until) = dmO.extensionWindow(t.h);
        assertEq(from, vm.getBlockTimestamp(), "from the answer");
        assertEq(until, vm.getBlockTimestamp() + EXT);

        vm.warp(from + 3 hours);
        _unlockOrder(t, package);
        assertEq(uint256(_orderStatus(t)), uint256(IEscrow.Status.Filled));
        assertEq(orderToken.balanceOf(adRecipient), AMOUNT, "the maker was paid");
        assertEq(orderToken.balanceOf(bridger), 10_000 ether - AMOUNT, "the bridger was not refunded");
        assertEq(adToken.balanceOf(recipient), AMOUNT);
        assertEq(adRecipient.balance, bondBefore, "the bond is back");
        assertFalse(dmO.isDisputed(t.h));
        vm.expectRevert(abi.encodeWithSelector(IEscrow.Escrow__NotClaimable.selector, t.h, IEscrow.Status.Filled));
        portal.finalizeDispute(t.o);
    }

    /// A yes with no valid package pays nobody: a package for another order, an empty one. Then the
    /// extension lapses, the refund goes ahead and the bond goes back to the maker. The arbiter blocked
    /// nothing for longer than the extension.
    function test_storyB_yes_withNoValidPackage_paysNobody_thenTheRefundGoesAhead() public {
        Trade memory t = _open(121, 0);
        Trade memory other = _params(122);
        other.orderRoot = t.orderRoot;
        other.adRoot = t.adRoot;
        vm.warp(t.o.deadline);
        portal.claimRefund(t.o);
        uint256 bondBefore = adRecipient.balance;
        _makerObjects(t);
        _rule(dmO, t, Dispute.Outcome.TradeProceeds);
        (uint256 from, uint256 until) = dmO.extensionWindow(t.h);
        bytes32 money = _money();

        vm.warp(from);
        bytes memory forOther = _package(other, SK_M0, 0);
        _expectRootRefused(t.adRoot);
        _unlockOrder(t, forOther);
        vm.expectRevert();
        _unlockOrder(t, hex"");
        // Through the whole extension, with nobody presenting the package, not one balance moves and
        // the refund is held.
        for (uint256 at = from; at < until; at += 4 hours) {
            vm.warp(at);
            _notResolved(t);
            portal.finalizeDispute(t.o);
            assertEq(_money(), money);
        }
        vm.warp(until - 1);
        _notResolved(t);
        portal.finalizeDispute(t.o);
        assertEq(portal.refundOpensAt(t.o), until, "the view names the extension's end");

        // At its end the unlock is gone, even with the real package, and the refund goes ahead.
        vm.warp(until);
        bytes memory package = _package(t, SK_M0, 0);
        _expired(t);
        _unlockOrder(t, package);
        uint256 before = orderToken.balanceOf(bridger);
        uint256 bridgerNative = bridger.balance;
        vm.expectEmit(true, true, true, true);
        emit IOrderPortal.DisputeFinalized(t.h, Dispute.Outcome.TradeProceeds);
        portal.finalizeDispute(t.o);
        assertEq(orderToken.balanceOf(bridger), before + AMOUNT, "the bridger is refunded");
        assertEq(uint256(_orderStatus(t)), uint256(IEscrow.Status.Cancelled));
        assertEq(bridger.balance, bridgerNative, "ruled yes: the bond never pays the bridger");
        assertEq(adRecipient.balance, bondBefore, "ruled yes, never collected: the bond is back all the same");
        assertEq(address(dmO).balance, 0);
    }

    /// The last second of the extension still pays.
    function test_storyB_extension_lastSecond() public {
        Trade memory t = _open(123, 0);
        bytes memory package = _package(t, SK_M0, 0);
        vm.warp(t.o.deadline);
        portal.claimRefund(t.o);
        _makerObjects(t);
        _rule(dmO, t, Dispute.Outcome.TradeProceeds);
        (, uint256 until) = dmO.extensionWindow(t.h);
        vm.warp(until - 1);
        _unlockOrder(t, package);
        assertEq(orderToken.balanceOf(adRecipient), AMOUNT);
    }

    /// An answer in the last second of the dispute period still gets the whole extension; one second
    /// later the arbiter's time is over.
    function test_aYesInTheLastSecondOfThePeriod_getsTheFullExtension() public {
        Trade memory t = _open(126, 0);
        bytes memory package = _package(t, SK_M0, 0);
        vm.warp(t.o.deadline);
        portal.claimRefund(t.o);
        _makerObjects(t);
        uint256 periodEnd = vm.getBlockTimestamp() + CHALLENGE;

        uint256 snap = vm.snapshotState();
        vm.warp(periodEnd);
        vm.expectRevert(abi.encodeWithSelector(DisputeManager.DisputeManager__ChallengeClosed.selector, periodEnd));
        _rule(dmO, t, Dispute.Outcome.TradeProceeds);
        vm.revertToState(snap);

        vm.warp(periodEnd - 1);
        _rule(dmO, t, Dispute.Outcome.TradeProceeds);
        (uint256 from, uint256 until) = dmO.extensionWindow(t.h);
        assertEq(from, periodEnd - 1);
        assertEq(until, periodEnd - 1 + EXT, "a full extension, past the period's own end");
        assertEq(portal.refundOpensAt(t.o), until);
        vm.warp(until - 1);
        _notResolved(t);
        portal.finalizeDispute(t.o); // the refund is held while the extension runs
        _unlockOrder(t, package);
        assertEq(orderToken.balanceOf(adRecipient), AMOUNT);
    }

    /// Suspending the arbiter ends an extension that is still running, from that moment, on both chains:
    /// the unlock is closed, the refunds go ahead at once, and each bond goes back to its objector.
    function test_suspendedMidExtension_endsItFromThatMoment_bothChains() public {
        Trade memory t = _open(124, 0);
        bytes memory package = _package(t, SK_M0, 0);
        vm.warp(t.a.deadline);
        portal.claimRefund(t.o);
        adManager.claimCancel(t.a);
        uint256 makerBond = adRecipient.balance;
        uint256 bridgerBond = recipient.balance;
        _makerObjects(t);
        _bridgerObjects(t);
        _rule(dmO, t, Dispute.Outcome.TradeProceeds);
        _rule(dm, t, Dispute.Outcome.TradeProceeds);
        uint256 answeredAt = vm.getBlockTimestamp();

        uint256 cutAt = answeredAt + 5 hours;
        vm.warp(cutAt - 1);
        _notResolved(t);
        portal.finalizeDispute(t.o); // still running one second before
        vm.warp(cutAt);
        vm.startPrank(admin);
        dmO.suspendArbiter();
        dm.suspendArbiter();
        vm.stopPrank();
        (uint256 f1, uint256 u1) = dmO.extensionWindow(t.h);
        (uint256 f2, uint256 u2) = dm.extensionWindow(t.h);
        assertEq(f1, answeredAt);
        assertEq(f2, answeredAt);
        assertEq(u1, cutAt, "the extension ended at the suspension");
        assertEq(u2, cutAt);
        assertEq(portal.refundOpensAt(t.o), cutAt);
        assertEq(adManager.disputeFinalizesAt(t.a), cutAt);

        uint256 snap = vm.snapshotState();
        for (uint256 at = cutAt; at < answeredAt + EXT + 1 hours; at += 5 hours) {
            vm.warp(at);
            _expired(t);
            _unlockOrder(t, package);
            _expired(t);
            _unlockAd(t, package);
        }
        vm.revertToState(snap);

        uint256 before = orderToken.balanceOf(bridger);
        vm.expectEmit(true, true, true, true);
        emit IOrderPortal.DisputeFinalized(t.h, Dispute.Outcome.TradeProceeds);
        portal.finalizeDispute(t.o);
        adManager.finalizeDispute(t.a);
        assertEq(orderToken.balanceOf(bridger), before + AMOUNT);
        assertEq(orderToken.balanceOf(adRecipient) + adToken.balanceOf(recipient), 0);
        assertEq(_adLocked(), 0);
        assertEq(adRecipient.balance, makerBond, "cut short: the maker's bond is returned");
        assertEq(recipient.balance, bridgerBond, "and the bridger's");
    }

    /// A collection made before the suspension stands.
    function test_suspendedMidExtension_aCollectionAlreadyMadeStands() public {
        Trade memory t = _open(127, 0);
        bytes memory package = _package(t, SK_M0, 0);
        vm.warp(t.o.deadline);
        portal.claimRefund(t.o);
        uint256 bondBefore = adRecipient.balance;
        _makerObjects(t);
        _rule(dmO, t, Dispute.Outcome.TradeProceeds);
        vm.warp(vm.getBlockTimestamp() + 1 hours);
        _unlockOrder(t, package);
        vm.warp(vm.getBlockTimestamp() + 1 hours);
        vm.prank(admin);
        dmO.suspendArbiter();
        assertEq(uint256(_orderStatus(t)), uint256(IEscrow.Status.Filled));
        assertEq(orderToken.balanceOf(adRecipient), AMOUNT, "the maker keeps what it collected");
        assertEq(adRecipient.balance, bondBefore, "and its bond");
        vm.expectRevert(abi.encodeWithSelector(IEscrow.Escrow__NotClaimable.selector, t.h, IEscrow.Status.Filled));
        portal.finalizeDispute(t.o);
    }

    /// The last second of the extension is still inside it: a suspension there cuts it. At the
    /// extension's own end, or later, a suspension changes nothing: the ruling stands as a yes.
    function test_suspendedAtTheExtensionsEnd_changesNothing_oneSecondEarlierCutsIt() public {
        Trade memory t = _open(125, 0);
        bytes memory package = _package(t, SK_M0, 0);
        vm.warp(t.o.deadline);
        portal.claimRefund(t.o);
        uint256 bondBefore = adRecipient.balance;
        _makerObjects(t);
        _rule(dmO, t, Dispute.Outcome.TradeProceeds);
        (uint256 from, uint256 until) = dmO.extensionWindow(t.h);

        uint256 snap = vm.snapshotState();
        vm.warp(until - 1);
        vm.prank(admin);
        dmO.suspendArbiter();
        (, uint256 cut) = dmO.extensionWindow(t.h);
        assertEq(cut, until - 1);
        _expired(t);
        _unlockOrder(t, package);
        portal.finalizeDispute(t.o);
        assertEq(adRecipient.balance, bondBefore, "cut short, even by a second: the bond goes back");
        vm.revertToState(snap);

        vm.warp(until);
        vm.prank(admin);
        dmO.suspendArbiter();
        (uint256 from2, uint256 until2) = dmO.extensionWindow(t.h);
        assertEq(from2, from);
        assertEq(until2, until, "the extension was already over");
        uint256 bridgerBefore = bridger.balance;
        vm.expectEmit(true, true, true, true);
        emit IOrderPortal.DisputeFinalized(t.h, Dispute.Outcome.TradeProceeds);
        portal.finalizeDispute(t.o);
        assertEq(bridger.balance, bridgerBefore, "a yes never pays the bond to the bridger");
        assertEq(adRecipient.balance, bondBefore, "a full, unused extension: the bond is back with the objector");
    }

    /// A suspension reaches only the suspended arbiter's own answers: a yes from the next arbiter runs.
    function test_aSuspensionDoesNotTouchTheNextArbitersYes() public {
        Trade memory t = _open(128, 0);
        bytes memory package = _package(t, SK_M0, 0);
        address next = makeAddr("nextArbiter");
        vm.startPrank(admin);
        dmO.suspendArbiter();
        dmO.setArbiter(next);
        vm.stopPrank();
        vm.warp(t.o.deadline);
        portal.claimRefund(t.o);
        _makerObjects(t);
        vm.prank(next);
        dmO.resolveDispute(t.h, Dispute.Outcome.TradeProceeds);
        (uint256 from, uint256 until) = dmO.extensionWindow(t.h);
        assertEq(until, from + EXT);
        vm.warp(until - 1);
        _unlockOrder(t, package);
        assertEq(orderToken.balanceOf(adRecipient), AMOUNT);
    }

    /*//////////////////////////////////////////////////////////////
                  STORY C: A BASELESS OBJECTION (order chain)
    //////////////////////////////////////////////////////////////*/

    /// The bridger was never paid. The maker objects anyway; the arbiter answers no, at once; the
    /// refund waits only for the request's own buffer; the bridger gets the deposit and the maker's bond.
    function test_storyC_baselessObjection_no_refundAndBondToTheBridger() public {
        Trade memory t = _open(130, 0);
        vm.warp(t.o.deadline);
        portal.claimRefund(t.o);
        uint256 makerBond = adRecipient.balance;
        _makerObjects(t);
        _rule(dmO, t, Dispute.Outcome.MutualRefund); // the same second
        (uint256 from, uint256 until) = dmO.extensionWindow(t.h);
        assertEq(from + until, 0, "no extension");
        assertEq(portal.refundOpensAt(t.o), _end(t), "the view: a no leaves the request's own wait");
        assertEq(adManager.disputeFinalizesAt(t.a), 0, "nothing is disputed on the ad chain");

        vm.warp(_end(t) - 1);
        _tooEarly(_end(t));
        portal.finalizeDispute(t.o);
        vm.warp(_end(t));
        uint256 before = orderToken.balanceOf(bridger);
        uint256 bridgerNative = bridger.balance;
        vm.expectEmit(true, true, true, true);
        emit IOrderPortal.DisputeFinalized(t.h, Dispute.Outcome.MutualRefund);
        vm.prank(stranger);
        portal.finalizeDispute(t.o);

        assertEq(orderToken.balanceOf(bridger), before + AMOUNT, "refunded");
        assertEq(bridger.balance, bridgerNative + BOND, "and paid the maker's bond");
        assertEq(adRecipient.balance, makerBond - BOND);
        assertEq(uint256(_orderStatus(t)), uint256(IEscrow.Status.Cancelled));
        bytes memory package = _package(t, SK_M0, 0);
        vm.expectRevert(abi.encodeWithSelector(IEscrow.Escrow__OrderNotOpen.selector, t.h));
        _unlockOrder(t, package);
    }

    /// The old worry is gone: a no given the moment the objection is filed cannot be followed by the
    /// requester collecting on the other chain, because a request only exists after the one limit.
    function test_storyC_anEarlyNoIsSafe_theRequesterCannotCollectAfterTheDeadline() public {
        Trade memory t = _open(131, 0);
        bytes memory package = _package(t, SK_M0, 0);
        vm.warp(t.o.deadline); // the earliest a request, an objection and a no can all be
        portal.claimRefund(t.o);
        _makerObjects(t);
        _rule(dmO, t, Dispute.Outcome.MutualRefund);
        // From here to long after the refund, the bridger's package pays nothing on the ad chain.
        for (uint256 at = t.o.deadline; at < _end(t) + 2 hours; at += 15 minutes) {
            vm.warp(at);
            _expired(t);
            _unlockAd(t, package);
        }
        portal.finalizeDispute(t.o);
        adManager.claimCancel(t.a);
        vm.warp(block.timestamp + BUFFER);
        adManager.finalizeCancel(t.a);
        assertEq(orderToken.balanceOf(bridger), 10_000 ether);
        assertEq(adToken.balanceOf(recipient), 0);
        assertEq(_adLocked(), 0);
    }

    /// No answer by the dispute period's end: the refund goes ahead and the maker's bond is returned.
    function test_storyC_noRuling_refundGoesAhead_makersBondReturned() public {
        Trade memory t = _open(132, 0);
        vm.warp(t.o.deadline);
        portal.claimRefund(t.o);
        uint256 makerBond = adRecipient.balance;
        _makerObjects(t);
        uint256 periodEnd = block.timestamp + CHALLENGE;
        assertEq(dmO.effectiveChallengeDeadline(t.h), periodEnd);
        vm.warp(periodEnd - 1);
        _notResolved(t);
        portal.finalizeDispute(t.o);
        // The arbiter is too late after the period.
        vm.warp(periodEnd);
        vm.prank(arbiter);
        vm.expectRevert(abi.encodeWithSelector(DisputeManager.DisputeManager__ChallengeClosed.selector, periodEnd));
        dmO.resolveDispute(t.h, Dispute.Outcome.TradeProceeds);
        uint256 before = orderToken.balanceOf(bridger);
        portal.finalizeDispute(t.o);
        assertEq(orderToken.balanceOf(bridger), before + AMOUNT);
        assertEq(adRecipient.balance, makerBond, "the arbiter never showed up: the bond is not taken");
        assertEq(bridger.balance, 0);
    }

    /*//////////////////////////////////////////////////////////////
          THE LEFT-BEHIND PARTY DOES NOT WAIT FOR A REQUEST
    //////////////////////////////////////////////////////////////*/

    /// The party that was paid simply never asks for its money back. The left-behind party opens the
    /// request and objects to it in ONE call, on either chain, and collects after a yes.
    function test_leftBehind_oneCall_requestsAndObjects_bothChains() public {
        Trade memory t = _open(140, 0);
        Trade memory u = _open(141, 0);
        bytes memory pt = _package(t, SK_M0, 0);
        bytes memory pu = _package(u, SK_M0, 0);
        vm.warp(t.a.deadline - 1);
        _unlockAd(t, pt); // t: the bridger was paid, the maker left behind
        _unlockOrder(u, pu); // u: the maker was paid, the bridger left behind

        vm.warp(t.a.deadline + 3 hours); // nobody has requested anything
        assertEq(uint256(_orderStatus(t)), uint256(IEscrow.Status.Open));
        assertEq(uint256(_adStatus(u)), uint256(IEscrow.Status.Open));
        vm.expectEmit(true, true, true, true);
        emit IEscrow.ClaimOpened(t.h, uint64(block.timestamp + BUFFER));
        _makerObjects(t); // one call
        vm.expectEmit(true, true, true, true);
        emit IEscrow.ClaimOpened(u.h, uint64(block.timestamp + BUFFER));
        _bridgerObjects(u); // one call
        assertEq(uint256(_orderStatus(t)), uint256(IEscrow.Status.Disputed));
        assertEq(uint256(_adStatus(u)), uint256(IEscrow.Status.Disputed));

        _rule(dmO, t, Dispute.Outcome.TradeProceeds);
        _rule(dm, u, Dispute.Outcome.TradeProceeds);
        (uint256 from,) = dmO.extensionWindow(t.h);
        vm.warp(from);
        _unlockOrder(t, pt);
        _unlockAd(u, pu);
        assertEq(orderToken.balanceOf(adRecipient), 2 * AMOUNT);
        assertEq(adToken.balanceOf(recipient), 2 * AMOUNT);
    }

    /// The same in two calls: anyone may request, so the left-behind party requests on the other's
    /// behalf and then objects.
    function test_leftBehind_twoCalls_requestOnTheOthersBehalf_thenObject() public {
        Trade memory t = _open(142, 0);
        bytes memory package = _package(t, SK_M0, 0);
        vm.warp(t.a.deadline - 1);
        _unlockAd(t, package);
        vm.warp(t.a.deadline);
        vm.prank(adRecipient);
        portal.claimRefund(t.o); // the maker asks for the BRIDGER's refund
        _makerObjects(t); // and objects to it
        _rule(dmO, t, Dispute.Outcome.TradeProceeds);
        (uint256 from,) = dmO.extensionWindow(t.h);
        vm.warp(from);
        _unlockOrder(t, package);
        assertEq(orderToken.balanceOf(adRecipient), AMOUNT);
    }

    /// A one-call filing that fails (wrong bond) leaves the order untouched: no request was opened.
    function test_leftBehind_aFailedOneCallFilingOpensNoRequest() public {
        Trade memory t = _open(143, 0);
        vm.warp(t.o.deadline);
        vm.prank(adRecipient);
        vm.expectRevert();
        portal.dispute{value: BOND - 1}(t.o, bytes32("e"));
        assertEq(uint256(_orderStatus(t)), uint256(IEscrow.Status.Open));
        assertEq(address(portal.disputeModuleOf(t.h)), address(0));
        // And one on a requested order leaves the request standing: it still finalizes on time.
        portal.claimRefund(t.o);
        vm.prank(adRecipient);
        vm.expectRevert();
        portal.dispute{value: BOND - 1}(t.o, bytes32("e"));
        assertEq(uint256(_orderStatus(t)), uint256(IEscrow.Status.Claimed));
        vm.warp(_end(t));
        portal.finalizeRefund(t.o);
    }

    /*//////////////////////////////////////////////////////////////
                        WHO MAY OBJECT, AND HOW OFTEN
    //////////////////////////////////////////////////////////////*/

    /// Anyone may object with the bond, on either chain: a stranger, or either party. Once per order.
    function test_objection_anyone_withTheBond_once() public {
        address[4] memory who = [stranger, bridger, maker, adRecipient];
        for (uint256 i = 0; i < who.length; i++) {
            Trade memory t = _open(150 + i, 0);
            vm.warp(t.o.deadline);
            portal.claimRefund(t.o);
            adManager.claimCancel(t.a);
            vm.deal(who[i], 4 * BOND);

            // Not without the exact bond.
            vm.startPrank(who[i]);
            vm.expectRevert();
            portal.dispute{value: BOND - 1}(t.o, bytes32("e"));
            vm.expectRevert();
            adManager.dispute{value: 0}(t.a, bytes32("e"));

            portal.dispute{value: BOND}(t.o, bytes32("e"));
            adManager.dispute{value: BOND}(t.a, bytes32("e"));
            assertEq(dmO.initiatorOf(t.h), who[i], "the objector is the caller");
            assertEq(dm.initiatorOf(t.h), who[i]);

            // One objection per order, whoever sends the second.
            _notDisputable(t, IEscrow.Status.Disputed);
            portal.dispute{value: BOND}(t.o, bytes32("e"));
            _notDisputable(t, IEscrow.Status.Disputed);
            adManager.dispute{value: BOND}(t.a, bytes32("e"));
            vm.stopPrank();
            _notDisputable(t, IEscrow.Status.Disputed);
            _makerObjects(t);
            _notDisputable(t, IEscrow.Status.Disputed);
            _bridgerObjects(t);
        }
    }

    /// A request is open to anyone, so its sender may be a stranger. On a no the bond pays the party
    /// whose refund was delayed (the bridger here, the ad's maker there): never the request's sender,
    /// the finalize's sender, or the objector.
    function test_stranger_requestsAndObjects_aNoPaysTheBeneficiary_notTheSender() public {
        address requester = makeAddr("request sender");
        address finalizer = makeAddr("finalize sender");
        Trade memory t = _open(155, 0); // two calls: one stranger requests, another objects
        Trade memory u = _open(156, 0); // one call: the stranger requests and objects
        vm.deal(stranger, 4 * BOND);
        vm.warp(t.o.deadline);
        vm.startPrank(requester);
        portal.claimRefund(t.o);
        adManager.claimCancel(t.a);
        vm.stopPrank();
        vm.startPrank(stranger);
        portal.dispute{value: BOND}(t.o, bytes32("e"));
        adManager.dispute{value: BOND}(t.a, bytes32("e"));
        portal.dispute{value: BOND}(u.o, bytes32("e"));
        adManager.dispute{value: BOND}(u.a, bytes32("e"));
        vm.stopPrank();
        assertEq(stranger.balance, 0);
        _rule(dmO, t, Dispute.Outcome.MutualRefund);
        _rule(dm, t, Dispute.Outcome.MutualRefund);
        _rule(dmO, u, Dispute.Outcome.MutualRefund);
        _rule(dm, u, Dispute.Outcome.MutualRefund);

        uint256 bridgerNative = bridger.balance;
        uint256 makerNative = maker.balance;
        uint256 deposit = orderToken.balanceOf(bridger);
        vm.warp(_end(t));
        vm.startPrank(finalizer);
        portal.finalizeDispute(t.o);
        adManager.finalizeDispute(t.a);
        portal.finalizeDispute(u.o);
        adManager.finalizeDispute(u.a);
        vm.stopPrank();

        assertEq(bridger.balance, bridgerNative + 2 * BOND, "order chain: the bonds pay the bridger");
        assertEq(maker.balance, makerNative + 2 * BOND, "ad chain: the bonds pay the ad's maker");
        assertEq(orderToken.balanceOf(bridger), deposit + 2 * AMOUNT, "both deposits are back");
        assertEq(_adLocked(), 0, "both locks are back in the ad");
        assertEq(requester.balance + finalizer.balance + stranger.balance, 0, "no sender was paid");
        assertEq(orderToken.balanceOf(stranger) + adToken.balanceOf(stranger), 0);
    }

    /// A stranger's objection cannot redirect a payout. After a yes the package pays the order's own
    /// recipients, whoever submits it; the stranger gets its bond back and nothing else.
    function test_stranger_objector_cannotRedirectAnyPayout() public {
        Trade memory t = _open(157, 0);
        bytes memory package = _package(t, SK_M0, 0);
        vm.deal(stranger, 2 * BOND);
        vm.warp(t.o.deadline);
        vm.startPrank(stranger);
        portal.dispute{value: BOND}(t.o, bytes32("e"));
        adManager.dispute{value: BOND}(t.a, bytes32("e"));
        vm.stopPrank();
        _rule(dmO, t, Dispute.Outcome.TradeProceeds);
        _rule(dm, t, Dispute.Outcome.TradeProceeds);
        (uint256 from,) = dmO.extensionWindow(t.h);
        vm.warp(from);

        // The stranger holds no package: a forged one is refused inside the extension.
        bytes memory forged = _packageSignedBy(t, SK_M1, SK_M1);
        vm.startPrank(stranger);
        vm.expectRevert();
        portal.unlock(t.o, t.orderNf, t.adRoot, Genesis.ROOT, hex"", forged);
        vm.expectRevert();
        adManager.unlock(t.a, t.adNf, t.orderRoot, Genesis.ROOT, hex"", forged);
        // With the real one, the stranger is only the sender.
        portal.unlock(t.o, t.orderNf, t.adRoot, Genesis.ROOT, hex"", package);
        adManager.unlock(t.a, t.adNf, t.orderRoot, Genesis.ROOT, hex"", package);
        vm.stopPrank();
        assertEq(orderToken.balanceOf(adRecipient), AMOUNT, "the deposit went to the maker's recipient");
        assertEq(adToken.balanceOf(recipient), AMOUNT, "the lock went to the bridger's recipient");
        assertEq(orderToken.balanceOf(stranger) + adToken.balanceOf(stranger), 0, "nothing to the objector");
        assertEq(stranger.balance, 2 * BOND, "but its bonds, back");
    }

    /// Objecting to every refund costs a bond each time the arbiter answers, and delays nothing past the
    /// request's own wait.
    function test_griefing_objectingToEveryRefund_costsABondEachTime() public {
        uint256 n = 3;
        vm.deal(stranger, n * BOND);
        uint256 bridgerNative = bridger.balance;
        Trade[] memory ts = new Trade[](n);
        for (uint256 i = 0; i < n; i++) {
            ts[i] = _open(180 + i, 0);
        }
        vm.warp(ts[0].o.deadline);
        for (uint256 i = 0; i < n; i++) {
            vm.prank(stranger);
            portal.dispute{value: BOND}(ts[i].o, bytes32("grief")); // requests and objects at the first second
            _rule(dmO, ts[i], Dispute.Outcome.MutualRefund);
            assertEq(portal.refundOpensAt(ts[i].o), _end(ts[i]), "no later than an unobjected refund");
        }
        vm.warp(_end(ts[0]));
        for (uint256 i = 0; i < n; i++) {
            portal.finalizeDispute(ts[i].o);
        }
        assertEq(stranger.balance, 0, "every bond is gone");
        assertEq(bridger.balance, bridgerNative + n * BOND, "to the bridger it held up");
    }

    /// FINDING (griefing): with a silent arbiter an objection is free. The refund waits the whole dispute
    /// period instead of the buffer, and the bond returns. The cost is the locked bond and gas.
    function test_FINDING_aSilentArbiter_makesAnObjectionFree_theRefundWaitsTheDisputePeriod() public {
        Trade memory t = _open(185, 0);
        vm.deal(stranger, BOND);
        vm.warp(t.o.deadline);
        vm.prank(stranger);
        portal.dispute{value: BOND}(t.o, bytes32("grief"));
        uint256 periodEnd = block.timestamp + CHALLENGE;
        assertGt(periodEnd, _end(t), "this route's dispute period is longer than its buffer");
        assertEq(portal.refundOpensAt(t.o), periodEnd);
        vm.warp(periodEnd - 1);
        _notResolved(t);
        portal.finalizeDispute(t.o);
        vm.warp(periodEnd);
        uint256 deposit = orderToken.balanceOf(bridger);
        portal.finalizeDispute(t.o);
        assertEq(orderToken.balanceOf(bridger), deposit + AMOUNT, "refunded, late");
        assertEq(stranger.balance, BOND, "and the objector paid nothing");
        assertEq(bridger.balance, 0);
    }

    /// After a no there is no second request and no second objection, before or after the refund lands.
    function test_objection_afterANo_noSecondRequest_noSecondObjection() public {
        Trade memory t = _open(151, 0);
        vm.warp(t.o.deadline);
        portal.claimRefund(t.o);
        adManager.claimCancel(t.a);
        _makerObjects(t);
        _bridgerObjects(t);
        _rule(dmO, t, Dispute.Outcome.MutualRefund);
        _rule(dm, t, Dispute.Outcome.MutualRefund);

        _notDisputable(t, IEscrow.Status.Disputed);
        _makerObjects(t);
        _notDisputable(t, IEscrow.Status.Disputed);
        _bridgerObjects(t);
        vm.expectRevert(abi.encodeWithSelector(IEscrow.Escrow__NotClaimable.selector, t.h, IEscrow.Status.Disputed));
        portal.claimRefund(t.o);
        vm.expectRevert(abi.encodeWithSelector(IEscrow.Escrow__NotClaimable.selector, t.h, IEscrow.Status.Disputed));
        adManager.claimCancel(t.a);
        vm.prank(arbiter);
        vm.expectRevert(abi.encodeWithSelector(DisputeManager.DisputeManager__AlreadyRuled.selector, t.h));
        dmO.resolveDispute(t.h, Dispute.Outcome.TradeProceeds);

        vm.warp(_end(t));
        portal.finalizeDispute(t.o);
        adManager.finalizeDispute(t.a);
        _notDisputable(t, IEscrow.Status.Cancelled);
        _makerObjects(t);
        _notDisputable(t, IEscrow.Status.Cancelled);
        _bridgerObjects(t);
        vm.expectRevert(abi.encodeWithSelector(IEscrow.Escrow__NotClaimable.selector, t.h, IEscrow.Status.Cancelled));
        portal.claimRefund(t.o);
        vm.expectRevert(abi.encodeWithSelector(IEscrow.Escrow__NotClaimable.selector, t.h, IEscrow.Status.Cancelled));
        adManager.claimCancel(t.a);
    }

    /// The arbiter has two answers and no third: nothing beyond yes and no decodes, and "none" is
    /// refused. Nobody but the opening escrow routes a bond.
    function test_module_rulings_andTheBondDoorIsTheEscrowsOnly() public {
        Trade memory t = _open(152, 0);
        vm.warp(t.o.deadline);
        _makerObjects(t);

        vm.startPrank(arbiter);
        for (uint256 v = 3; v < 6; v++) {
            (bool ok,) = address(dmO).call(abi.encodeWithSelector(DisputeManager.resolveDispute.selector, t.h, v));
            assertFalse(ok, "no ruling past yes and no exists");
        }
        vm.expectRevert(DisputeManager.DisputeManager__ArbiterCannotSettle.selector);
        dmO.resolveDispute(t.h, Dispute.Outcome.None);
        vm.stopPrank();
        (Dispute.Outcome standing,,) = dmO.outcomeOf(t.h);
        assertEq(uint8(standing), uint8(Dispute.Outcome.None));

        vm.prank(stranger);
        vm.expectRevert(DisputeManager.DisputeManager__NotEscrow.selector);
        dmO.settleBond(t.h, stranger);
        vm.prank(admin);
        dmO.setEscrow(address(adManager), true);
        vm.prank(address(adManager)); // an allowed escrow, but not the one that opened this dispute
        vm.expectRevert(DisputeManager.DisputeManager__NotEscrow.selector);
        dmO.settleBond(t.h, stranger);
    }

    /*//////////////////////////////////////////////////////////////
               THE ARBITER'S ONLY POWER IS AN EXTENSION
    //////////////////////////////////////////////////////////////*/

    /// Whatever the arbiter rules, on both chains, with nobody else acting: not one balance moves, and
    /// every refund still finalizes by the clock. It cannot pay, take, or block for good.
    function test_arbiter_alone_paysNothing_takesNothing_blocksNothingForGood() public {
        Dispute.Outcome[2] memory answers = [Dispute.Outcome.TradeProceeds, Dispute.Outcome.MutualRefund];
        for (uint256 i = 0; i < 2; i++) {
            uint256 snap = vm.snapshotState();
            Trade memory t = _open(160 + i, 0);
            vm.warp(t.o.deadline);
            _makerObjects(t);
            _bridgerObjects(t);
            bytes32 money = _money();
            _rule(dmO, t, answers[i]);
            _rule(dm, t, answers[i]);
            assertEq(_money(), money, "a ruling moves nothing");
            uint256 end = dmO.effectiveChallengeDeadline(t.h);
            assertLe(end, t.o.deadline + CHALLENGE + EXT, "the longest the arbiter can hold a refund");
            if (end > _end(t)) {
                vm.warp(end - 1);
                assertEq(_money(), money, "and nothing moves by itself while it stands");
                _notResolved(t);
                portal.finalizeDispute(t.o);
                _notResolved(t);
                adManager.finalizeDispute(t.a);
            }
            vm.warp(end > _end(t) ? end : _end(t));
            portal.finalizeDispute(t.o);
            adManager.finalizeDispute(t.a);
            assertEq(orderToken.balanceOf(bridger), 10_000 ether, "the bridger has its deposit");
            assertEq(_adLocked(), 0, "the maker has its lock");
            assertEq(orderToken.balanceOf(adRecipient) + adToken.balanceOf(recipient), 0);
            assertEq(address(dm).balance + address(dmO).balance, 0, "no bond is left in a module");
            vm.revertToState(snap);
        }
    }

    /*//////////////////////////////////////////////////////////////
                TRYING TO BREAK IT: BOTH SIDES, OR STUCK
    //////////////////////////////////////////////////////////////*/

    /// A true yes cannot be paired with a refund: the leg the requester collected on is `Filled`, and
    /// the leg the objector collects on leaves the requester nothing to finalize.
    function test_break_afterAYes_eachEndsWithExactlyOneSide() public {
        Trade memory t = _open(170, 0);
        bytes memory package = _package(t, SK_M0, 0);
        vm.warp(t.a.deadline - 1);
        _unlockAd(t, package);
        vm.warp(t.o.deadline);
        portal.claimRefund(t.o);
        _makerObjects(t);
        _rule(dmO, t, Dispute.Outcome.TradeProceeds);
        (uint256 from,) = dmO.extensionWindow(t.h);
        vm.warp(from);
        _unlockOrder(t, package);
        vm.expectRevert(abi.encodeWithSelector(IEscrow.Escrow__NotClaimable.selector, t.h, IEscrow.Status.Filled));
        adManager.claimCancel(t.a);
        vm.expectRevert(abi.encodeWithSelector(IEscrow.Escrow__NotClaimable.selector, t.h, IEscrow.Status.Filled));
        portal.finalizeDispute(t.o);
        assertEq(adToken.balanceOf(recipient), AMOUNT);
        assertEq(orderToken.balanceOf(adRecipient), AMOUNT);
        assertEq(orderToken.balanceOf(bridger), 10_000 ether - AMOUNT);
    }

    /// Objections with no cause, on both chains, with an arbiter that answers the fact: each objector
    /// collects nothing and pays the other its bond.
    function test_break_objectionsWithNoCause_collectNothing() public {
        Trade memory t = _open(171, 0);
        bytes memory package = _package(t, SK_M0, 0);
        vm.warp(t.a.deadline);
        _makerObjects(t);
        _bridgerObjects(t);
        _rule(dmO, t, Dispute.Outcome.MutualRefund);
        _rule(dm, t, Dispute.Outcome.MutualRefund);
        for (uint256 at = t.a.deadline; at < _end(t) + 3 hours; at += 30 minutes) {
            vm.warp(at);
            _expired(t);
            _unlockOrder(t, package);
            _expired(t);
            _unlockAd(t, package);
        }
        portal.finalizeDispute(t.o);
        adManager.finalizeDispute(t.a);
        assertEq(orderToken.balanceOf(bridger), 10_000 ether, "the bridger has its deposit");
        assertEq(_adLocked(), 0, "the maker has its lock");
        assertEq(orderToken.balanceOf(adRecipient) + adToken.balanceOf(recipient), 0);
        assertEq(bridger.balance, BOND, "each objector paid the other for the delay");
        assertEq(maker.balance, 10 ether + BOND);
    }

    /// FINDING (liveness): the left-behind party misses the wait. The paid requester ends with both.
    function test_FINDING_theObjectorMissesTheWait_thePaidRequesterEndsWithBoth() public {
        Trade memory t = _open(172, 0);
        bytes memory package = _package(t, SK_M0, 0);
        vm.warp(t.a.deadline - 1);
        _unlockAd(t, package); // the bridger collects at the last second
        vm.warp(t.o.deadline);
        vm.prank(bridger);
        portal.claimRefund(t.o); // and asks for the refund in the first
        vm.warp(_end(t)); // the maker had exactly `buffer` to object
        vm.prank(adRecipient);
        vm.expectRevert(abi.encodeWithSelector(IEscrow.Escrow__DisputeWindowClosed.selector, t.h, _end(t)));
        portal.dispute{value: BOND}(t.o, bytes32("too late"));
        portal.finalizeRefund(t.o);
        assertEq(adToken.balanceOf(recipient), AMOUNT);
        assertEq(orderToken.balanceOf(bridger), 10_000 ether, "both sides");
        assertEq(orderToken.balanceOf(adRecipient), 0);
    }

    /// FINDING (liveness): the objector was in time and the arbiter never answered. Same loss.
    function test_FINDING_theArbiterIsSilent_thePaidRequesterEndsWithBoth() public {
        Trade memory t = _open(173, 0);
        bytes memory package = _package(t, SK_M0, 0);
        vm.warp(t.o.deadline - 1);
        _unlockOrder(t, package); // the maker collects at the last second
        vm.warp(t.a.deadline);
        adManager.claimCancel(t.a);
        _bridgerObjects(t);
        vm.warp(block.timestamp + CHALLENGE);
        adManager.finalizeDispute(t.a);
        assertEq(orderToken.balanceOf(adRecipient), AMOUNT);
        assertEq(_adLocked(), 0, "both sides: the deposit and the lock");
        assertEq(adToken.balanceOf(recipient), 0);
    }

    /// The stated trust, order chain: an arbiter and a maker together take one deposit on a trade the
    /// bridger really co-signed, after a bonded objection and the dispute period, and keep the lock too.
    function test_TRUST_arbiterAndMakerTogether_takeADepositTheBridgerCoSigned() public {
        Trade memory t = _open(174, 0);
        bytes memory package = _package(t, SK_M0, 0);
        vm.warp(t.o.deadline);
        adManager.claimCancel(t.a);
        _makerObjects(t);
        _rule(dmO, t, Dispute.Outcome.TradeProceeds); // a false yes
        vm.warp(_end(t));
        adManager.finalizeCancel(t.a); // the bridger never collected: the lock is back
        (uint256 from,) = dmO.extensionWindow(t.h);
        vm.warp(from);
        _unlockOrder(t, package);
        assertEq(orderToken.balanceOf(adRecipient), AMOUNT, "the maker took the deposit");
        assertEq(_adLocked(), 0, "and kept its own funds");
        assertEq(adToken.balanceOf(recipient), 0);
    }

    /// The same trust on the ad chain: an arbiter and a bridger together take the maker's lock after
    /// the bridger's refund.
    function test_TRUST_arbiterAndBridgerTogether_takeTheLockAfterTheRefund() public {
        Trade memory t = _open(175, 0);
        bytes memory package = _package(t, SK_M0, 0);
        vm.warp(t.o.deadline);
        portal.claimRefund(t.o);
        _bridgerObjects(t);
        _rule(dm, t, Dispute.Outcome.TradeProceeds); // a false yes
        vm.warp(_end(t));
        portal.finalizeRefund(t.o); // the maker never collected: the deposit is back
        (uint256 from,) = dm.extensionWindow(t.h);
        vm.warp(from);
        _unlockAd(t, package);
        assertEq(adToken.balanceOf(recipient), AMOUNT, "the bridger took the lock");
        assertEq(orderToken.balanceOf(bridger), 10_000 ether, "and has its deposit");
        assertEq(orderToken.balanceOf(adRecipient), 0);
    }

    /// Without the other party's signature the same pair gets nothing: an arbiter cannot invent the
    /// package.
    function test_TRUST_arbiterAndMaker_withoutACoSignedPackage_getNothing() public {
        Trade memory t = _open(176, 0);
        vm.warp(t.o.deadline);
        _makerObjects(t);
        _rule(dmO, t, Dispute.Outcome.TradeProceeds);
        (uint256 from,) = dmO.extensionWindow(t.h);
        vm.warp(from);
        // The maker signs alone, twice, in place of the bridger.
        bytes memory forged = _packageSignedBy(t, SK_M0, SK_M1);
        vm.expectRevert();
        _unlockOrder(t, forged);
        assertEq(orderToken.balanceOf(adRecipient), 0);
    }

    /// Nothing gets stuck: a disputed leg ends even when its module is no longer allowed, another one
    /// is wired, and the arbiter is gone.
    function test_noStuckFunds_aDisputedLegEndsWhateverIsRewired() public {
        Trade memory t = _open(177, 0);
        vm.warp(t.o.deadline);
        _makerObjects(t);
        _bridgerObjects(t);
        DisputeManager fresh = new DisputeManager(admin, IwNativeToken(address(0xdead)));
        vm.startPrank(admin);
        dmO.setEscrow(address(portal), false);
        portal.setDisputeManager(IDisputeManager(address(fresh)));
        dm.setEscrow(address(adManager), false);
        dmO.suspendArbiter();
        dm.suspendArbiter();
        vm.stopPrank();

        vm.warp(block.timestamp + CHALLENGE);
        uint256 before = orderToken.balanceOf(bridger);
        portal.finalizeDispute(t.o);
        adManager.finalizeDispute(t.a);
        assertEq(orderToken.balanceOf(bridger), before + AMOUNT);
        assertEq(_adLocked(), 0);
        assertEq(address(dmO).balance + address(dm).balance, 0, "no bond is left behind");
    }

    /// Every status has an exit by the clock alone, with no arbiter and no package, however long the
    /// order was abandoned: `Open` and `Claimed` by request and finalize, `Disputed` by the dispute's
    /// end, ruled or not.
    function test_noStuckFunds_everyStatusHasAClockExit() public {
        Trade memory open_ = _open(180, 0);
        Trade memory claimed = _open(181, 0);
        Trade memory disputed = _open(182, 0);
        Trade memory ruledYes = _open(183, 0);
        vm.warp(open_.o.deadline + 30 days);
        portal.claimRefund(claimed.o);
        adManager.claimCancel(claimed.a);
        _makerObjects(disputed);
        _bridgerObjects(disputed);
        _makerObjects(ruledYes);
        _bridgerObjects(ruledYes);
        _rule(dmO, ruledYes, Dispute.Outcome.TradeProceeds);
        _rule(dm, ruledYes, Dispute.Outcome.TradeProceeds);

        vm.warp(block.timestamp + 365 days);
        portal.claimRefund(open_.o);
        adManager.claimCancel(open_.a);
        vm.warp(block.timestamp + BUFFER);
        portal.finalizeRefund(open_.o);
        adManager.finalizeCancel(open_.a);
        portal.finalizeRefund(claimed.o);
        adManager.finalizeCancel(claimed.a);
        portal.finalizeDispute(disputed.o);
        adManager.finalizeDispute(disputed.a);
        portal.finalizeDispute(ruledYes.o);
        adManager.finalizeDispute(ruledYes.a);
        assertEq(orderToken.balanceOf(bridger), 10_000 ether);
        assertEq(orderToken.balanceOf(address(portal)), 0);
        assertEq(_adLocked(), 0);
        assertEq(address(dmO).balance + address(dm).balance, 0);
    }
}
