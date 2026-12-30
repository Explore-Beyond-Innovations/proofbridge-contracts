// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.34;

import {SlitherWorld} from "./SlitherWorld.sol";
import {IAdManager} from "src/interfaces/IAdManager.sol";
import {IOrderPortal} from "src/interfaces/IOrderPortal.sol";
import {DisputeManager} from "src/DisputeManager.sol";
import {Dispute} from "src/libraries/Dispute.sol";
import {Genesis} from "src/libraries/Genesis.sol";
import {RouteTiming} from "src/libraries/RouteTiming.sol";
import {TestField} from "test/utils/TestField.sol";

/// Row L1 of test/slither/README.md: every clock rule of the two escrows and the dispute module, at the
/// exact second and one second either side. Where one door closes another opens, the test checks that no
/// second has both open and no second has neither.
contract SlitherClockTest is SlitherWorld {
    /// Would `data` succeed if sent by `from` at time `at`? Nothing is kept: the state is rolled back.
    function _okAt(address target, address from, uint256 value, bytes memory data, uint256 at)
        internal
        returns (bool ok)
    {
        uint256 snap = vm.snapshotState();
        vm.warp(at);
        if (value != 0) vm.deal(from, value);
        vm.prank(from);
        (ok,) = target.call{value: value}(data);
        vm.revertToState(snap);
    }

    function _unlock(Trade memory t, bool adLeg) internal view returns (bytes memory) {
        bytes32 nf = TestField.fe(adLeg ? "clock-ad" : "clock-order");
        return adLeg
            ? abi.encodeCall(IAdManager.unlock, (t.pP, nf, bytes32(uint256(5)), Genesis.ROOT, "", ""))
            : abi.encodeCall(IOrderPortal.unlock, (t.pF, nf, bytes32(uint256(6)), Genesis.ROOT, "", ""));
    }

    function _request(Trade memory t, bool adLeg) internal pure returns (bytes memory) {
        return adLeg ? abi.encodeCall(IAdManager.claimCancel, (t.pP)) : abi.encodeCall(IOrderPortal.claimRefund, (t.pF));
    }

    function _finalize(Trade memory t, bool adLeg) internal pure returns (bytes memory) {
        return
            adLeg
                ? abi.encodeCall(IAdManager.finalizeCancel, (t.pP))
                : abi.encodeCall(IOrderPortal.finalizeRefund, (t.pF));
    }

    function _object(Trade memory t, bool adLeg) internal pure returns (bytes memory) {
        return adLeg
            ? abi.encodeCall(IAdManager.dispute, (t.pP, bytes32("e")))
            : abi.encodeCall(IOrderPortal.dispute, (t.pF, bytes32("e")));
    }

    function _finalizeDispute(Trade memory t, bool adLeg) internal pure returns (bytes memory) {
        return adLeg
            ? abi.encodeCall(IAdManager.finalizeDispute, (t.pP))
            : abi.encodeCall(IOrderPortal.finalizeDispute, (t.pF));
    }

    function _escrow(bool adLeg) internal view returns (address) {
        return adLeg ? address(adManager) : address(portal);
    }

    /*//////////////////////////////////////////////////////////////
           the deadline: the unlock ends where the request begins
    //////////////////////////////////////////////////////////////*/

    function _deadline(bool adLeg) internal {
        _wire();
        Trade memory t = _openTrade(address(adToken), bridger, orderRecipient, adRecipient, 1);
        address e = _escrow(adLeg);
        uint256 d = t.pP.deadline;

        // One second before: the unlock is open, the request and the objection are not.
        assertTrue(_okAt(e, sender, 0, _unlock(t, adLeg), d - 1), "unlock at deadline - 1");
        assertFalse(_okAt(e, sender, 0, _request(t, adLeg), d - 1), "request at deadline - 1");
        assertFalse(_okAt(e, stranger, bondWei, _object(t, adLeg), d - 1), "objection at deadline - 1");
        // The deadline's own second and the one after: the reverse.
        for (uint256 at = d; at <= d + 1; ++at) {
            assertFalse(_okAt(e, sender, 0, _unlock(t, adLeg), at), "unlock from the deadline");
            assertTrue(_okAt(e, sender, 0, _request(t, adLeg), at), "request from the deadline");
            assertTrue(_okAt(e, stranger, bondWei, _object(t, adLeg), at), "objection from the deadline");
        }
    }

    function test_L1_deadline_adLeg_unlockEndsWhereTheRequestBegins() public {
        _deadline(true);
    }

    function test_L1_deadline_orderLeg_unlockEndsWhereTheRequestBegins() public {
        _deadline(false);
    }

    /// The re-pin shares the unlock's limit: open the second before the deadline, closed from it.
    function test_L1_deadline_repinClosesWithTheUnlock() public {
        _wire();
        Trade memory t = _openTrade(address(adToken), bridger, orderRecipient, adRecipient, 2);
        keys.setSlotExpiry(_b32(maker), 1, 0);
        keys.setRepin(_b32(maker), t.h, 0, 1);
        bytes memory repin = abi.encodeCall(IAdManager.repinOrder, (t.pP));
        assertTrue(_okAt(address(adManager), sender, 0, repin, t.pP.deadline - 1), "re-pin at deadline - 1");
        assertFalse(_okAt(address(adManager), sender, 0, repin, t.pP.deadline), "re-pin at the deadline");
        assertFalse(_okAt(address(adManager), sender, 0, repin, t.pP.deadline + 1), "re-pin after the deadline");
    }

    /*//////////////////////////////////////////////////////////////
       the request's wait: the finalize begins where objecting ends
    //////////////////////////////////////////////////////////////*/

    function _requestWait(bool adLeg) internal {
        _wire();
        Trade memory t = _openTrade(address(adToken), bridger, orderRecipient, adRecipient, 3);
        address e = _escrow(adLeg);
        uint256 requestedAt = t.pP.deadline + 11;
        vm.warp(requestedAt);
        vm.prank(sender);
        (bool ok,) = e.call(_request(t, adLeg));
        assertTrue(ok);
        uint256 end = requestedAt + buffer;

        assertFalse(_okAt(e, sender, 0, _finalize(t, adLeg), end - 1), "finalize at end - 1");
        assertTrue(_okAt(e, stranger, bondWei, _object(t, adLeg), end - 1), "objection at end - 1");
        for (uint256 at = end; at <= end + 1; ++at) {
            assertTrue(_okAt(e, sender, 0, _finalize(t, adLeg), at), "finalize from the end");
            assertFalse(_okAt(e, stranger, bondWei, _object(t, adLeg), at), "objection from the end");
        }
    }

    function test_L1_requestWait_adLeg_finalizeBeginsWhereObjectingEnds() public {
        _requestWait(true);
    }

    function test_L1_requestWait_orderLeg_finalizeBeginsWhereObjectingEnds() public {
        _requestWait(false);
    }

    /*//////////////////////////////////////////////////////////////
        the dispute period: the answer ends where the finalize begins
    //////////////////////////////////////////////////////////////*/

    function _disputePeriod(bool adLeg) internal {
        _wire();
        Trade memory t = _openTrade(address(adToken), bridger, orderRecipient, adRecipient, 4);
        address e = _escrow(adLeg);
        DisputeManager m = adLeg ? dmP : dmF;
        if (adLeg) _disputeAd(t, stranger);
        else _disputeOrder(t, stranger);
        uint256 end = block.timestamp + challenge; // filed now; the request's wait (buffer) ends earlier
        assertGt(challenge, buffer, "the period outlasts the request's wait in this world");
        bytes memory yes = abi.encodeCall(DisputeManager.resolveDispute, (t.h, Dispute.Outcome.TradeProceeds));
        bytes memory no = abi.encodeCall(DisputeManager.resolveDispute, (t.h, Dispute.Outcome.MutualRefund));

        assertTrue(_okAt(address(m), arbiter, 0, yes, end - 1), "a yes at end - 1");
        assertTrue(_okAt(address(m), arbiter, 0, no, end - 1), "a no at end - 1");
        assertFalse(_okAt(e, sender, 0, _finalizeDispute(t, adLeg), end - 1), "finalize at end - 1");
        for (uint256 at = end; at <= end + 1; ++at) {
            assertFalse(_okAt(address(m), arbiter, 0, yes, at), "a yes from the end");
            assertFalse(_okAt(address(m), arbiter, 0, no, at), "a no from the end");
            assertTrue(_okAt(e, sender, 0, _finalizeDispute(t, adLeg), at), "finalize from the end");
        }
    }

    function test_L1_disputePeriod_adLeg_theAnswerEndsWhereTheFinalizeBegins() public {
        _disputePeriod(true);
    }

    function test_L1_disputePeriod_orderLeg_theAnswerEndsWhereTheFinalizeBegins() public {
        _disputePeriod(false);
    }

    /*//////////////////////////////////////////////////////////////
         the extension: the unlock ends where the finalize begins
    //////////////////////////////////////////////////////////////*/

    function _extension(bool adLeg) internal {
        _wire();
        Trade memory t = _openTrade(address(adToken), bridger, orderRecipient, adRecipient, 5);
        address e = _escrow(adLeg);
        if (adLeg) _disputeAd(t, stranger);
        else _disputeOrder(t, stranger);
        vm.warp(block.timestamp + 17);
        uint256 answered = block.timestamp;
        vm.prank(arbiter);
        (adLeg ? dmP : dmF).resolveDispute(t.h, Dispute.Outcome.TradeProceeds);
        uint256 end = answered + extension;

        assertTrue(_okAt(e, sender, 0, _unlock(t, adLeg), answered), "unlock in the answer's own second");
        assertTrue(_okAt(e, sender, 0, _unlock(t, adLeg), end - 1), "unlock at end - 1");
        assertFalse(_okAt(e, sender, 0, _finalizeDispute(t, adLeg), end - 1), "finalize at end - 1");
        for (uint256 at = end; at <= end + 1; ++at) {
            assertFalse(_okAt(e, sender, 0, _unlock(t, adLeg), at), "unlock from the end");
            assertTrue(_okAt(e, sender, 0, _finalizeDispute(t, adLeg), at), "finalize from the end");
        }
    }

    function test_L1_extension_adLeg_unlockEndsWhereTheFinalizeBegins() public {
        _extension(true);
    }

    function test_L1_extension_orderLeg_unlockEndsWhereTheFinalizeBegins() public {
        _extension(false);
    }

    /*//////////////////////////////////////////////////////////////
               the entry window: the shortest and longest deadline
    //////////////////////////////////////////////////////////////*/

    /// A lock and a deposit are taken with a deadline from `now + minWindow` to `now + MAX_ORDER_WINDOW`, ends included.
    function test_L1_entryWindow_bothEscrows_minAndMaxAreInclusive() public {
        _wire();
        uint256 minWindow = 25 minutes; // the world's route timing
        uint256[4] memory offsets =
            [minWindow - 1, minWindow, RouteTiming.MAX_ORDER_WINDOW, RouteTiming.MAX_ORDER_WINDOW + 1];
        bool[4] memory want = [false, true, true, false];
        for (uint256 i = 0; i < 4; ++i) {
            Trade memory t = _makerAd(address(adToken), adRecipient, 10 + i);
            _params(t, address(adToken), bridger, orderRecipient, adRecipient, 10 + i);
            t.pP.deadline = block.timestamp + offsets[i];
            t.pF.deadline = block.timestamp + offsets[i];
            _fund(bridger, address(orderToken), amountWei, address(portal));
            assertEq(
                _okAt(address(portal), bridger, 0, abi.encodeCall(IOrderPortal.createOrder, (t.pF)), block.timestamp),
                want[i],
                string.concat("deposit with a deadline of now + ", vm.toString(offsets[i]))
            );
            assertEq(
                _okAt(
                    address(adManager), maker, 0, abi.encodeCall(IAdManager.lockForOrder, (t.pP, 0)), block.timestamp
                ),
                want[i],
                string.concat("lock with a deadline of now + ", vm.toString(offsets[i]))
            );
        }
    }
}
