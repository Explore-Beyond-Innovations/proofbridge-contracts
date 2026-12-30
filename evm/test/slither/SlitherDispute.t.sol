// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.34;

import {SlitherWorld} from "./SlitherWorld.sol";
import {IEscrow} from "src/interfaces/IEscrow.sol";
import {IDisputeManager} from "src/interfaces/IDisputeManager.sol";
import {DisputeManager} from "src/DisputeManager.sol";
import {Dispute} from "src/libraries/Dispute.sol";
import {IERC20Errors} from "@openzeppelin/contracts/interfaces/draft-IERC6093.sol";

/// Rows H1, H10 to H13 and H15 to H18 of test/slither/README.md: who pays a bond, what the escrow
/// drops from the module's answers, and whether a donation can move a status check.
contract SlitherDisputeTest is SlitherWorld {
    /// A plain-token route whose bond is posted in the order's own token.
    function _tokenBonds() internal {
        vm.startPrank(admin);
        dmP.setBondConfig(address(adToken), block.chainid, Dispute.BondConfig(TOKEN_BOND, 0));
        dmF.setBondConfig(address(orderToken), block.chainid, Dispute.BondConfig(TOKEN_BOND, 0));
        vm.stopPrank();
    }

    /*//////////////////////////////////////////////////////////////
                    H1: whose tokens the bond pull takes
    //////////////////////////////////////////////////////////////*/

    /// H1: a caller that is not the escrow cannot name a victim as the bond's payer.
    function test_H1_aStrangerCannotMakeTheModulePullAVictimsApproval() public {
        _wire();
        _tokenBonds();
        Trade memory t = _openTrade(address(adToken), bridger, orderRecipient, adRecipient, 1);
        address victim = makeAddr("victim");
        _fund(victim, address(adToken), 100 ether, address(dmP)); // an unlimited approval left standing
        vm.warp(t.pP.deadline);

        vm.prank(stranger);
        vm.expectRevert(DisputeManager.DisputeManager__NotEscrow.selector);
        dmP.openDispute(t.h, block.chainid, victim, bytes32("e"), address(adToken), amountWei);

        assertEq(adToken.balanceOf(victim), 100 ether, "the victim's tokens did not move");
        assertFalse(dmP.isDisputed(t.h), "no dispute was recorded");
    }

    /// H1: through the AdManager the payer is the caller, never the maker, whoever has approved the module.
    function test_H1_adLeg_theBondComesFromTheCaller_neverFromAnApprovedMaker() public {
        _wire();
        _tokenBonds();
        Trade memory t = _openTrade(address(adToken), bridger, orderRecipient, adRecipient, 2);
        _fund(maker, address(adToken), 100 ether, address(dmP)); // the maker once objected and left an approval
        uint256 makerHas = adToken.balanceOf(maker);
        vm.warp(t.pP.deadline);

        // No funds, no approval: the filing fails and the maker pays nothing.
        vm.prank(stranger);
        vm.expectRevert(
            abi.encodeWithSelector(IERC20Errors.ERC20InsufficientAllowance.selector, address(dmP), 0, TOKEN_BOND)
        );
        adManager.dispute(t.pP, bytes32("e"));
        assertEq(adToken.balanceOf(maker), makerHas, "the maker's tokens did not move");

        // With its own bond: the caller pays, and the caller is the recorded filer.
        _fund(stranger, address(adToken), TOKEN_BOND, address(dmP));
        vm.prank(stranger);
        adManager.dispute(t.pP, bytes32("e"));
        assertEq(adToken.balanceOf(maker), makerHas, "the maker's tokens did not move");
        assertEq(adToken.balanceOf(stranger), 0, "the caller paid the bond");
        assertEq(dmP.initiatorOf(t.h), stranger, "the caller is the filer");
    }

    /// H1: the same on the order leg, with the bridger as the approved party.
    function test_H1_orderLeg_theBondComesFromTheCaller_neverFromAnApprovedBridger() public {
        _wire();
        _tokenBonds();
        Trade memory t = _openTrade(address(adToken), bridger, orderRecipient, adRecipient, 3);
        vm.prank(bridger);
        orderToken.approve(address(dmF), type(uint256).max);
        uint256 bridgerHas = orderToken.balanceOf(bridger);
        assertGt(bridgerHas, TOKEN_BOND, "the bridger could pay");
        vm.warp(t.pF.deadline);

        vm.prank(stranger);
        vm.expectRevert(
            abi.encodeWithSelector(IERC20Errors.ERC20InsufficientAllowance.selector, address(dmF), 0, TOKEN_BOND)
        );
        portal.dispute(t.pF, bytes32("e"));

        _fund(stranger, address(orderToken), TOKEN_BOND, address(dmF));
        vm.prank(stranger);
        portal.dispute(t.pF, bytes32("e"));
        assertEq(orderToken.balanceOf(bridger), bridgerHas, "the bridger's tokens did not move");
        assertEq(orderToken.balanceOf(stranger), 0, "the caller paid the bond");
        assertEq(dmF.initiatorOf(t.h), stranger, "the caller is the filer");
    }

    /// H1: the written reason says the maker pays when the ad's operator files. It does not: the operator pays.
    function test_H1_anAdsOperatorFilesWithItsOwnBond_notTheMakers() public {
        _wire();
        _tokenBonds();
        Trade memory t = _openTrade(address(adToken), bridger, orderRecipient, adRecipient, 4);
        address operator = makeAddr("ad-operator");
        vm.prank(maker);
        adManager.setAdOperator(t.adId, operator);
        _fund(maker, address(adToken), 100 ether, address(dmP));
        uint256 makerHas = adToken.balanceOf(maker);
        vm.warp(t.pP.deadline);

        vm.prank(operator);
        vm.expectRevert(
            abi.encodeWithSelector(IERC20Errors.ERC20InsufficientAllowance.selector, address(dmP), 0, TOKEN_BOND)
        );
        adManager.dispute(t.pP, bytes32("e"));

        _fund(operator, address(adToken), TOKEN_BOND, address(dmP));
        vm.prank(operator);
        adManager.dispute(t.pP, bytes32("e"));
        assertEq(adToken.balanceOf(maker), makerHas, "the maker's tokens did not move");
        assertEq(adToken.balanceOf(operator), 0, "the operator paid");
        assertEq(dmP.initiatorOf(t.h), operator, "the operator is the filer, and gets the bond back");
    }

    /*//////////////////////////////////////////////////////////////
          H10 / H11: the escrow drops openDispute's returned bond
    //////////////////////////////////////////////////////////////*/

    /// H10, H11: the module's own record is what the filer paid and what comes back. The escrow holds none of it.
    function test_H10_H11_theModuleRecordsTheBond_andReturnsExactlyIt() public {
        _wire();
        Trade memory t = _openTrade(address(adToken), bridger, orderRecipient, adRecipient, 5);
        uint256 escrowsBefore = address(adManager).balance + address(portal).balance
            + wnat.balanceOf(address(adManager)) + wnat.balanceOf(address(portal));

        _disputeAd(t, stranger);
        _disputeOrder(t, stranger);
        (,,, uint128 adBond,,) = dmP.disputes(t.h);
        (,,, uint128 orderBond,,) = dmF.disputes(t.h);
        assertEq(adBond, bondWei, "the ad leg's module recorded the bond paid");
        assertEq(orderBond, bondWei, "the order leg's module recorded the bond paid");
        assertEq(wnat.balanceOf(address(dmP)), bondWei, "and holds it");
        assertEq(wnat.balanceOf(address(dmF)), bondWei, "and holds it");
        assertEq(stranger.balance, 0, "the filer paid both");
        assertEq(
            address(adManager).balance + address(portal).balance + wnat.balanceOf(address(adManager))
                + wnat.balanceOf(address(portal)),
            escrowsBefore,
            "no bond rests in an escrow"
        );

        _warpPastDispute(t, true);
        adManager.finalizeDispute(t.pP);
        portal.finalizeDispute(t.pF);
        assertEq(stranger.balance, 2 * bondWei, "both bonds came back in full");
    }

    /// H10, H11: a filing the module refuses, or a module with no code, leaves the order as it was.
    function test_H10_H11_aFailedFilingLeavesNoDisputedOrder() public {
        _wire();
        Trade memory t = _openTrade(address(adToken), bridger, orderRecipient, adRecipient, 6);
        vm.warp(t.pP.deadline);
        vm.deal(stranger, 10 * bondWei);

        // Underpaid by one wei, on both legs.
        vm.startPrank(stranger);
        vm.expectRevert(
            abi.encodeWithSelector(DisputeManager.DisputeManager__NativeAmountMismatch.selector, bondWei - 1, bondWei)
        );
        adManager.dispute{value: bondWei - 1}(t.pP, bytes32("e"));
        vm.expectRevert(
            abi.encodeWithSelector(DisputeManager.DisputeManager__NativeAmountMismatch.selector, bondWei - 1, bondWei)
        );
        portal.dispute{value: bondWei - 1}(t.pF, bytes32("e"));
        vm.stopPrank();
        assertEq(uint8(_st(address(adManager), t.h)), uint8(IEscrow.Status.Open), "ad leg unchanged");
        assertEq(uint8(_st(address(portal), t.h)), uint8(IEscrow.Status.Open), "order leg unchanged");

        // A module address with no code: the call cannot be mistaken for a filing.
        address hollow = makeAddr("hollow-module");
        vm.startPrank(admin);
        adManager.setDisputeManager(IDisputeManager(hollow));
        portal.setDisputeManager(IDisputeManager(hollow));
        vm.stopPrank();
        vm.startPrank(stranger);
        vm.expectRevert();
        adManager.dispute{value: bondWei}(t.pP, bytes32("e"));
        vm.expectRevert();
        portal.dispute{value: bondWei}(t.pF, bytes32("e"));
        vm.stopPrank();
        assertEq(uint8(_st(address(adManager), t.h)), uint8(IEscrow.Status.Open), "ad leg unchanged");
        assertEq(uint8(_st(address(portal), t.h)), uint8(IEscrow.Status.Open), "order leg unchanged");
        assertEq(stranger.balance, 10 * bondWei, "nothing was taken");
    }

    /*//////////////////////////////////////////////////////////////
       H12 / H13: finalizeDispute drops outcomeOf's third answer
    //////////////////////////////////////////////////////////////*/

    /// H12, H13: the dropped value is the filer's address. The bond still reaches the filer: the module resolves it.
    function test_H12_H13_theDroppedAnswerIsTheFiler_andTheBondStillReachesThem() public {
        _wire();
        Trade memory t = _openTrade(address(adToken), bridger, orderRecipient, adRecipient, 7);
        address filer = makeAddr("filer");
        _disputeAd(t, filer);
        _disputeOrder(t, filer);

        // The third answer is an address, the filer; the period's end is `effectiveChallengeDeadline`.
        (Dispute.Outcome outcome, bool over, address third) = dmP.outcomeOf(t.h);
        assertEq(third, filer, "outcomeOf's third answer is the filer");
        assertEq(uint8(outcome), uint8(Dispute.Outcome.None));
        assertFalse(over);
        (,, third) = dmF.outcomeOf(t.h);
        assertEq(third, filer);

        _warpPastDispute(t, true);
        vm.startPrank(sender); // a third party finalizes: nothing it sends names the filer
        adManager.finalizeDispute(t.pP);
        portal.finalizeDispute(t.pF);
        vm.stopPrank();
        assertEq(filer.balance, 2 * bondWei, "no answer: both bonds back to the filer");
        assertEq(sender.balance, 0, "the caller of finalize gets nothing");
    }

    /// H12, H13: after a "no" the bond goes to the refund's owner, read from the order, not from the module.
    function test_H12_H13_afterANo_theBondGoesToTheRefundsOwner() public {
        _wire();
        Trade memory t = _openTrade(address(adToken), bridger, orderRecipient, adRecipient, 8);
        address filer = makeAddr("filer");
        _disputeAd(t, filer);
        _disputeOrder(t, filer);
        vm.startPrank(arbiter);
        dmP.resolveDispute(t.h, Dispute.Outcome.MutualRefund);
        dmF.resolveDispute(t.h, Dispute.Outcome.MutualRefund);
        vm.stopPrank();
        _warpPastDispute(t, true);
        uint256 makerBefore = maker.balance;
        uint256 bridgerBefore = bridger.balance;

        vm.startPrank(sender);
        adManager.finalizeDispute(t.pP);
        portal.finalizeDispute(t.pF);
        vm.stopPrank();
        assertEq(maker.balance - makerBefore, bondWei, "the ad leg's bond went to the maker");
        assertEq(bridger.balance - bridgerBefore, bondWei, "the order leg's bond went to the bridger");
        assertEq(filer.balance, 0, "the filer lost both");
    }

    /*//////////////////////////////////////////////////////////////
        H15 to H18: can a donation move a status comparison
    //////////////////////////////////////////////////////////////*/

    /// Push every asset the world has into both escrows and both modules.
    function _donate(uint96 a, uint96 b, uint96 c, uint96 d) internal {
        address[4] memory to = [address(adManager), address(portal), address(dmP), address(dmF)];
        for (uint256 i = 0; i < 4; ++i) {
            adToken.mint(to[i], a);
            orderToken.mint(to[i], b);
            vm.deal(address(this), c);
            wnat.deposit{value: c}();
            wnat.transfer(to[i], c);
            vm.deal(to[i], to[i].balance + d); // forced ether, as a self-destruct would leave it
        }
    }

    /// Run `flow` in a clean world and in a donated one, from the same starting state: the results must match.
    function _sameWithDonations(function() internal returns (bytes32) flow, uint96 a, uint96 b, uint96 c, uint96 d)
        internal
    {
        _wire();
        uint256 snap = vm.snapshotState();
        bytes32 clean = flow();
        vm.revertToState(snap);
        _donate(a, b, c, d);
        bytes32 donated = flow();
        assertEq(donated, clean, "a donation changed what a status check decided");
    }

    function _bounded(uint96 a, uint96 b, uint96 c, uint96 d) internal pure returns (uint96, uint96, uint96, uint96) {
        // At least one wei of each, so every balance a check could read has moved.
        return (
            uint96(bound(a, 1, type(uint88).max)),
            uint96(bound(b, 1, type(uint88).max)),
            uint96(bound(c, 1, type(uint88).max)),
            uint96(bound(d, 1, type(uint88).max))
        );
    }

    /// H15: AdManager.dispute on an Open order opens the request and objects; on a Filled one it is refused.
    function _flowAdDispute() internal returns (bytes32) {
        Trade memory t = _openTrade(address(adToken), bridger, orderRecipient, adRecipient, 20);
        Trade memory done = _openTrade(address(adToken), bridger, orderRecipient, adRecipient, 21);
        _unlockAd(done, "h15-done");
        _disputeAd(t, stranger);
        vm.deal(stranger, bondWei);
        vm.prank(stranger);
        (bool ok, bytes memory ret) =
            address(adManager).call{value: bondWei}(abi.encodeCall(adManager.dispute, (done.pP, bytes32("e"))));
        (, uint64 finalizeAt) = adManager.claims(t.h);
        return keccak256(abi.encode(_st(address(adManager), t.h), _st(address(adManager), done.h), ok, ret, finalizeAt));
    }

    function testFuzz_H15_adDispute_statusChecksIgnoreDonations(uint96 a, uint96 b, uint96 c, uint96 d) public {
        (a, b, c, d) = _bounded(a, b, c, d);
        _sameWithDonations(_flowAdDispute, a, b, c, d);
    }

    /// H16: the same for OrderPortal.dispute.
    function _flowOrderDispute() internal returns (bytes32) {
        Trade memory t = _openTrade(address(adToken), bridger, orderRecipient, adRecipient, 22);
        Trade memory done = _openTrade(address(adToken), bridger, orderRecipient, adRecipient, 23);
        _unlockOrder(done, "h16-done");
        _disputeOrder(t, stranger);
        vm.deal(stranger, bondWei);
        vm.prank(stranger);
        (bool ok, bytes memory ret) =
            address(portal).call{value: bondWei}(abi.encodeCall(portal.dispute, (done.pF, bytes32("e"))));
        (, uint64 finalizeAt) = portal.claims(t.h);
        return keccak256(abi.encode(_st(address(portal), t.h), _st(address(portal), done.h), ok, ret, finalizeAt));
    }

    function testFuzz_H16_orderDispute_statusChecksIgnoreDonations(uint96 a, uint96 b, uint96 c, uint96 d) public {
        (a, b, c, d) = _bounded(a, b, c, d);
        _sameWithDonations(_flowOrderDispute, a, b, c, d);
    }

    /// H17: refundOpensAt at each status it tells apart. The dispute is filed from Claimed, so H16's check is not on the path.
    function _flowRefundOpensAt() internal returns (bytes32) {
        Trade memory t = _openTrade(address(adToken), bridger, orderRecipient, adRecipient, 24);
        uint256 open = portal.refundOpensAt(t.pF);
        vm.warp(t.pF.deadline + 7);
        portal.claimRefund(t.pF);
        uint256 claimed = portal.refundOpensAt(t.pF);
        _disputeOrder(t, stranger);
        uint256 disputed = portal.refundOpensAt(t.pF);
        _warpPastDispute(t, false);
        portal.finalizeDispute(t.pF);
        uint256 cancelled = portal.refundOpensAt(t.pF);
        assertEq(open, t.pF.deadline + buffer, "Open: the deadline plus the buffer");
        assertEq(claimed, t.pF.deadline + 7 + buffer, "Claimed: the request plus the buffer");
        assertEq(disputed, t.pF.deadline + 7 + challenge, "Disputed: the later of the two ends");
        assertEq(cancelled, 0, "over: zero");
        return keccak256(abi.encode(open, claimed, disputed, cancelled));
    }

    function testFuzz_H17_refundOpensAt_statusChecksIgnoreDonations(uint96 a, uint96 b, uint96 c, uint96 d) public {
        (a, b, c, d) = _bounded(a, b, c, d);
        _sameWithDonations(_flowRefundOpensAt, a, b, c, d);
    }

    /// H18: the order leg's unlock gate at Open, at Disputed without an extension, and inside one.
    function _flowUnlockGate() internal returns (bytes32) {
        Trade memory early = _openTrade(address(adToken), bridger, orderRecipient, adRecipient, 25);
        Trade memory t = _openTrade(address(adToken), bridger, orderRecipient, adRecipient, 26);
        _unlockOrder(early, "h18-early");
        vm.warp(t.pF.deadline);
        portal.claimRefund(t.pF);
        _disputeOrder(t, stranger);
        vm.prank(sender);
        (bool refusedOk, bytes memory refusedRet) = address(portal)
            .call(abi.encodeCall(portal.unlock, (t.pF, bytes32(uint256(77)), bytes32(uint256(6)), bytes32(0), "", "")));
        vm.prank(arbiter);
        dmF.resolveDispute(t.h, Dispute.Outcome.TradeProceeds);
        _unlockOrder(t, "h18-extended");
        assertFalse(refusedOk, "Disputed with no extension: refused");
        return keccak256(abi.encode(_st(address(portal), early.h), _st(address(portal), t.h), refusedOk, refusedRet));
    }

    function testFuzz_H18_orderUnlockGate_statusChecksIgnoreDonations(uint96 a, uint96 b, uint96 c, uint96 d) public {
        (a, b, c, d) = _bounded(a, b, c, d);
        _sameWithDonations(_flowUnlockGate, a, b, c, d);
    }
}
