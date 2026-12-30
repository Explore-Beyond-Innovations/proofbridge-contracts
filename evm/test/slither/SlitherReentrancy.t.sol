// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.34;

import {SlitherWorld, Reenter, EvilModule} from "./SlitherWorld.sol";
import {IEscrow} from "src/interfaces/IEscrow.sol";
import {IAdManager} from "src/interfaces/IAdManager.sol";
import {IDisputeManager} from "src/interfaces/IDisputeManager.sol";
import {DisputeManager} from "src/DisputeManager.sol";

/// Rows H4, H5, H6, L11, L12 of test/slither/README.md: a token, a dispute module and a payout
/// recipient each call back into the escrow from inside dispute, payout and finalize.
contract SlitherReentrancyTest is SlitherWorld {
    /*//////////////////////////////////////////////////////////////
              H4 / H5: dispute, re-entered through the bond token
    //////////////////////////////////////////////////////////////*/

    /// H4: the bond token calls back while AdManager.dispute is between the module call and its writes.
    function test_H4_adDispute_bondTokenReentersEveryDoor() public {
        _wire();
        Trade memory t = _openTrade(address(evil), bridger, orderRecipient, adRecipient, 1);
        evil.setHook(reenter);
        // The one unguarded order function: it must not act on an order that is being disputed.
        reenter.addExtra(address(adManager), abi.encodeCall(IAdManager.repinOrder, (t.pP)));
        reenter.set(Reenter.Mode.Attack, address(adManager), true);

        _disputeAd(t, stranger);

        _assertAllRefused(1, "ad dispute");
        assertEq(reenter.extraCount(), 1, "repinOrder was tried");
        assertFalse(reenter.extraOk(0), "repinOrder acted mid-dispute");
        assertEq(bytes4(reenter.extraRet(0)), IEscrow.Escrow__OrderNotOpen.selector, "repinOrder's own refusal");
        assertEq(uint8(_st(address(adManager), t.h)), uint8(IEscrow.Status.Disputed), "filed once");
        assertEq(evil.balanceOf(address(dmP)), TOKEN_BOND, "one bond, in the module");
        assertEq(evil.balanceOf(stranger), 0, "the filer paid exactly the bond");
        assertEq(evil.balanceOf(address(adManager)), amountWei, "the escrow holds the ad and nothing else");
    }

    /// H5: the same on the order leg.
    function test_H5_orderDispute_bondTokenReentersEveryDoor() public {
        _wire();
        Trade memory t = _openTrade(address(evil), bridger, orderRecipient, adRecipient, 2);
        evil.setHook(reenter);
        reenter.set(Reenter.Mode.Attack, address(portal), false);

        _disputeOrder(t, stranger);

        _assertAllRefused(1, "order dispute");
        assertEq(uint8(_st(address(portal), t.h)), uint8(IEscrow.Status.Disputed), "filed once");
        assertEq(evil.balanceOf(address(dmF)), TOKEN_BOND, "one bond, in the module");
        assertEq(evil.balanceOf(address(portal)), amountWei, "the escrow holds the deposit and nothing else");
    }

    /*//////////////////////////////////////////////////////////////
            H4 / H5: dispute, re-entered through the module itself
    //////////////////////////////////////////////////////////////*/

    /// H4: a hostile module calls back from openDispute and from settleBond (finalize and unlock).
    function test_H4_adDispute_hostileModuleReentersEveryDoor() public {
        _wire();
        EvilModule mod = new EvilModule(reenter);
        vm.prank(admin);
        adManager.setDisputeManager(IDisputeManager(address(mod)));
        Trade memory a = _openTrade(address(adToken), bridger, orderRecipient, adRecipient, 3);
        Trade memory b = _openTrade(address(adToken), bridger, orderRecipient, adRecipient, 4);
        reenter.set(Reenter.Mode.Attack, address(adManager), true);

        vm.warp(a.pP.deadline);
        vm.startPrank(stranger);
        adManager.dispute(a.pP, bytes32("e"));
        adManager.dispute(b.pP, bytes32("e"));
        vm.stopPrank();
        _assertAllRefused(2, "openDispute");
        assertEq(uint8(_st(address(adManager), a.h)), uint8(IEscrow.Status.Disputed));

        // settleBond from finalizeDispute: the lock comes back to the ad exactly once.
        (, uint64 requestEnds) = adManager.claims(a.h);
        vm.warp(requestEnds);
        adManager.finalizeDispute(a.pP);
        _assertAllRefused(3, "settleBond in finalizeDispute");
        assertEq(uint8(_st(address(adManager), a.h)), uint8(IEscrow.Status.Cancelled));
        assertEq(adManager.availableLiquidity(a.adId), amountWei, "the lock came back once");

        // settleBond from an unlock inside an extension: the recipient is paid exactly once.
        mod.setExtensionOpen(true);
        uint256 before = adToken.balanceOf(orderRecipient);
        _unlockAd(b, "hostile-module-unlock");
        _assertAllRefused(4, "settleBond in unlock");
        assertEq(uint8(_st(address(adManager), b.h)), uint8(IEscrow.Status.Filled));
        assertEq(adToken.balanceOf(orderRecipient) - before, amountWei, "paid once");
    }

    /// H5: the same on the order leg.
    function test_H5_orderDispute_hostileModuleReentersEveryDoor() public {
        _wire();
        EvilModule mod = new EvilModule(reenter);
        vm.prank(admin);
        portal.setDisputeManager(IDisputeManager(address(mod)));
        Trade memory a = _openTrade(address(adToken), bridger, orderRecipient, adRecipient, 5);
        Trade memory b = _openTrade(address(adToken), bridger, orderRecipient, adRecipient, 6);
        reenter.set(Reenter.Mode.Attack, address(portal), false);

        vm.warp(a.pF.deadline);
        vm.startPrank(stranger);
        portal.dispute(a.pF, bytes32("e"));
        portal.dispute(b.pF, bytes32("e"));
        vm.stopPrank();
        _assertAllRefused(2, "openDispute");

        (, uint64 requestEnds) = portal.claims(a.h);
        vm.warp(requestEnds);
        uint256 before = orderToken.balanceOf(bridger);
        portal.finalizeDispute(a.pF);
        _assertAllRefused(3, "settleBond in finalizeDispute");
        assertEq(orderToken.balanceOf(bridger) - before, amountWei, "refunded once");

        mod.setExtensionOpen(true);
        before = orderToken.balanceOf(adRecipient);
        _unlockOrder(b, "hostile-module-unlock-order");
        _assertAllRefused(4, "settleBond in unlock");
        assertEq(orderToken.balanceOf(adRecipient) - before, amountWei, "paid once");
        assertEq(orderToken.balanceOf(address(portal)), 0, "nothing left behind, nothing extra taken");
    }

    /*//////////////////////////////////////////////////////////////
                 H4 / H5: the bond's way back, to a hostile filer
    //////////////////////////////////////////////////////////////*/

    /// The filer is a contract: its bond comes back while finalizeDispute is still running.
    function test_H4_H5_bondReturn_filerReentersEveryDoor() public {
        _wire();
        Trade memory t = _openTrade(address(adToken), bridger, orderRecipient, adRecipient, 7);
        _disputeAd(t, address(reenter));
        _disputeOrder(t, address(reenter));
        _warpPastDispute(t, true);
        _warpPastDispute(t, false);

        reenter.set(Reenter.Mode.Attack, address(adManager), true);
        adManager.finalizeDispute(t.pP);
        _assertAllRefused(1, "ad bond return");
        assertEq(address(reenter).balance, bondWei, "the ad leg's bond came back, pushed");

        reenter.set(Reenter.Mode.Attack, address(portal), false);
        portal.finalizeDispute(t.pF);
        _assertAllRefused(2, "order bond return");
        assertEq(address(reenter).balance, 2 * bondWei, "both bonds back, each once");
        assertEq(wnat.balanceOf(address(dmP)) + wnat.balanceOf(address(dmF)), 0, "no bond left, none over-paid");
    }

    /*//////////////////////////////////////////////////////////////
                        H6: AdManager._payNet
    //////////////////////////////////////////////////////////////*/

    function _withFees(Reenter pool) internal {
        vm.startPrank(admin);
        adManager.setProtocolFeePool(address(pool));
        adManager.setFeeBps(50, 30);
        vm.stopPrank();
    }

    /// H6: the recipient and the fee pool both call back from inside the two payouts of one unlock.
    function test_H6_payNet_recipientAndFeePoolReenterEveryDoor() public {
        _wire();
        Reenter pool = new Reenter();
        _withFees(pool);
        Trade memory t = _openTrade(NATIVE, bridger, address(reenter), adRecipient, 8);
        reenter.set(Reenter.Mode.Attack, address(adManager), true);
        pool.set(Reenter.Mode.Attack, address(adManager), true);

        _unlockAd(t, "paynet-attack");

        uint256 lpFee = amountWei * 50 / 10_000;
        uint256 protocolFee = amountWei * 30 / 10_000;
        _assertAllRefused(1, "recipient");
        _assertAllRefusedBy(pool, 1, "fee pool");
        assertEq(address(reenter).balance, amountWei - lpFee - protocolFee, "the recipient's net, pushed once");
        assertEq(address(pool).balance, protocolFee, "the protocol fee, pushed once");
        assertEq(adManager.claimable(address(reenter), NATIVE), 0, "no credit beside the push");
        assertEq(adManager.claimable(address(pool), NATIVE), 0, "no credit beside the push");
        assertEq(wnat.balanceOf(address(adManager)), lpFee, "only the LP fee stays, in the ad");
    }

    /// H6: a payout that fails credits its own recipient and nobody else, in both orders.
    function test_H6_payNet_aFailedPayoutCreditsOnlyItsOwnRecipient() public {
        _wire();
        Reenter pool = new Reenter();
        _withFees(pool);
        uint256 net = amountWei - amountWei * 80 / 10_000;
        uint256 protocolFee = amountWei * 30 / 10_000;

        // The recipient refuses, the pool accepts.
        Trade memory a = _openTrade(NATIVE, bridger, address(reenter), adRecipient, 9);
        reenter.set(Reenter.Mode.Refuse, address(0), true);
        _unlockAd(a, "paynet-refuse-recipient");
        assertEq(adManager.claimable(address(reenter), NATIVE), net, "the recipient's own credit");
        assertEq(adManager.claimable(address(pool), NATIVE), 0, "the pool was not credited for it");
        assertEq(address(pool).balance, protocolFee, "the pool was still paid");

        // The pool refuses, the recipient accepts.
        Trade memory b = _openTrade(NATIVE, bridger, orderRecipient, adRecipient, 10);
        pool.set(Reenter.Mode.Refuse, address(0), true);
        uint256 before = orderRecipient.balance;
        _unlockAd(b, "paynet-refuse-pool");
        assertEq(orderRecipient.balance - before, net, "the recipient was still paid");
        assertEq(adManager.claimable(address(pool), NATIVE), protocolFee, "the pool's own credit");
        assertEq(adManager.claimable(orderRecipient, NATIVE), 0, "the recipient was not credited for it");

        // The credited recipient claims, calling back from the push: paid once, the pool's credit untouched.
        reenter.set(Reenter.Mode.Attack, address(adManager), true);
        adManager.claim(address(reenter), NATIVE);
        _assertAllRefused(1, "claim");
        assertEq(address(reenter).balance, net, "claimed once");
        assertEq(adManager.claimable(address(reenter), NATIVE), 0);
        assertEq(adManager.claimable(address(pool), NATIVE), protocolFee, "the pool's credit is still its own");
    }

    /*//////////////////////////////////////////////////////////////
              L11: the escrows' other calls-before-writes
    //////////////////////////////////////////////////////////////*/

    /// L11: OrderPortal.createOrder pulls the token before it appends the leaf and counts the bridger.
    function test_L11_createOrder_tokenReentersEveryDoor() public {
        _wire();
        Trade memory t = _makerAd(address(evil), adRecipient, 11);
        _params(t, address(evil), bridger, orderRecipient, adRecipient, 11);
        evil.setHook(reenter);
        reenter.set(Reenter.Mode.Attack, address(portal), false);
        uint256 width = mmF.getWidth();

        _deposit(t, bridger);

        _assertAllRefused(1, "createOrder");
        assertEq(uint8(_st(address(portal), t.h)), uint8(IEscrow.Status.Open), "opened once");
        assertEq(mmF.getWidth(), width + 1, "one leaf");
        assertEq(portal.inFlightOf(_b32(bridger)), 1, "counted once");
        assertEq(evil.balanceOf(address(portal)), amountWei, "one deposit");
    }

    /// L11: AdManager.createAd and fundAd pull the token before they write the ad.
    function test_L11_createAdAndFundAd_tokenReentersEveryDoor() public {
        _wire();
        evil.setHook(reenter);
        reenter.set(Reenter.Mode.Attack, address(adManager), true);

        Trade memory t = _makerAd(address(evil), adRecipient, 12);
        _assertAllRefused(1, "createAd");
        _fund(maker, address(evil), amountWei, address(adManager));
        vm.prank(maker);
        adManager.fundAd(t.adId, amountWei);
        _assertAllRefused(2, "fundAd");

        assertEq(adManager.availableLiquidity(t.adId), 2 * amountWei, "the ad holds what was paid in");
        assertEq(evil.balanceOf(address(adManager)), 2 * amountWei, "and the escrow holds the same");
    }

    /// L11: EscrowBase._payOrCredit in the token's own transfer: refund, unlock and a token bond's return.
    function test_L11_payouts_tokenReentersEveryDoor() public {
        _wire();
        Trade memory a = _openTrade(address(evil), bridger, orderRecipient, adRecipient, 13);
        Trade memory b = _openTrade(address(evil), bridger, orderRecipient, adRecipient, 14);
        evil.setHook(reenter);

        // The ad leg's unlock pays the recipient in the evil token.
        reenter.set(Reenter.Mode.Attack, address(adManager), true);
        _unlockAd(a, "evil-unlock");
        _assertAllRefused(1, "ad unlock payout");
        assertEq(evil.balanceOf(orderRecipient), amountWei, "pushed, not credited");

        // The order leg's refund pays the bridger in the evil token.
        reenter.set(Reenter.Mode.Attack, address(portal), false);
        vm.warp(b.pF.deadline);
        portal.claimRefund(b.pF);
        (, uint64 requestEnds) = portal.claims(b.h);
        vm.warp(requestEnds);
        uint256 before = evil.balanceOf(bridger);
        portal.finalizeRefund(b.pF);
        _assertAllRefused(2, "refund payout");
        assertEq(evil.balanceOf(bridger) - before, amountWei, "pushed, not credited");

        // A token bond's return, inside AdManager.finalizeDispute.
        reenter.set(Reenter.Mode.Accept, address(0), true);
        _disputeAd(b, stranger);
        _warpPastDispute(b, true);
        reenter.set(Reenter.Mode.Attack, address(adManager), true);
        adManager.finalizeDispute(b.pP);
        _assertAllRefused(3, "token bond return");
        assertEq(evil.balanceOf(stranger), TOKEN_BOND, "the bond came back once");
        assertEq(evil.balanceOf(address(dmP)), 0);
    }

    /*//////////////////////////////////////////////////////////////
            L12: DisputeManager has no guard, only its ordering
    //////////////////////////////////////////////////////////////*/

    /// L12: a credited filer claims and, from the push, tries to claim again and to move other bonds.
    function test_L12_module_nativeClaim_cannotBeRepeatedFromItsOwnPush() public {
        _wire();
        // A third party's bond, resting in the module on a live dispute.
        Trade memory other = _openTrade(address(adToken), bridger, orderRecipient, adRecipient, 15);
        _disputeAd(other, stranger);
        // The attacker's bond, refused at the push and so credited.
        Trade memory mine = _openTrade(address(adToken), bridger, orderRecipient, adRecipient, 16);
        _disputeAd(mine, address(reenter));
        _warpPastDispute(mine, true);
        reenter.set(Reenter.Mode.Refuse, address(0), true);
        adManager.finalizeDispute(mine.pP);
        assertEq(dmP.claimable(address(reenter)), bondWei, "credited");
        assertEq(wnat.balanceOf(address(dmP)), 2 * bondWei, "two bonds in the module");

        reenter.addExtra(address(dmP), abi.encodeCall(DisputeManager.claim, (address(reenter))));
        reenter.addExtra(address(dmP), abi.encodeCall(DisputeManager.claimTo, (address(reenter))));
        reenter.addExtra(address(dmP), abi.encodeCall(DisputeManager.settleBond, (other.h, address(reenter))));
        reenter.addExtra(address(dmP), abi.encodeCall(DisputeManager.directPayout, (address(reenter), bondWei)));
        reenter.addExtra(
            address(dmP),
            abi.encodeCall(
                DisputeManager.openDispute, (bytes32("x"), block.chainid, stranger, bytes32(0), address(adToken), 1)
            )
        );
        reenter.set(Reenter.Mode.Attack, address(0), true);
        dmP.claim(address(reenter));

        assertEq(reenter.extraCount(), 5, "the push called back");
        for (uint256 i = 0; i < 5; ++i) {
            assertFalse(reenter.extraOk(i), string.concat("a call back into the module went through: ", vm.toString(i)));
        }
        assertEq(address(reenter).balance, bondWei, "its own bond, once");
        assertEq(wnat.balanceOf(address(dmP)), bondWei, "the other bond is untouched");
        assertTrue(dmP.isDisputed(other.h), "the other dispute is untouched");
    }

    /// L12: the same for a token bond's credit.
    function test_L12_module_tokenClaim_cannotBeRepeatedFromItsOwnPush() public {
        _wire();
        Trade memory other = _openTrade(address(evil), bridger, orderRecipient, adRecipient, 17);
        _disputeAd(other, stranger);
        Trade memory mine = _openTrade(address(evil), bridger, orderRecipient, adRecipient, 18);
        _disputeAd(mine, address(reenter));
        _warpPastDispute(mine, true);
        // The attacker's bond, refused by the token's hook at the push and so credited.
        evil.setHook(reenter);
        reenter.set(Reenter.Mode.Refuse, address(0), true);
        adManager.finalizeDispute(mine.pP);
        assertEq(dmP.tokenClaimable(address(reenter), address(evil)), TOKEN_BOND, "credited");
        assertEq(evil.balanceOf(address(dmP)), 2 * TOKEN_BOND, "two bonds in the module");

        reenter.addExtra(address(dmP), abi.encodeCall(DisputeManager.claimToken, (address(reenter), address(evil))));
        reenter.addExtra(address(dmP), abi.encodeCall(DisputeManager.claimTokenTo, (address(evil), address(reenter))));
        reenter.addExtra(
            address(dmP), abi.encodeCall(DisputeManager.directTokenPayout, (address(reenter), address(evil), 1))
        );
        reenter.set(Reenter.Mode.Attack, address(0), true);
        dmP.claimToken(address(reenter), address(evil));

        assertEq(reenter.extraCount(), 3, "the transfer called back");
        for (uint256 i = 0; i < 3; ++i) {
            assertFalse(reenter.extraOk(i), string.concat("a call back into the module went through: ", vm.toString(i)));
        }
        assertEq(evil.balanceOf(address(reenter)), TOKEN_BOND, "one bond's worth, once");
        assertEq(evil.balanceOf(address(dmP)), TOKEN_BOND, "the other bond is untouched");
    }
}
