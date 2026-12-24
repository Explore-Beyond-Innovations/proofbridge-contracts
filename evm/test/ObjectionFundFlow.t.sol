// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.34;

import {Vm, VmSafe} from "forge-std/Vm.sol";
import {IERC20} from "@openzeppelin/contracts/token/ERC20/IERC20.sol";
import {BearerPackageTest} from "./BearerPackage.t.sol";
import {ObjectionFund} from "src/ObjectionFund.sol";
import {DisputeManager} from "src/DisputeManager.sol";
import {IEscrow} from "src/interfaces/IEscrow.sol";
import {IAdManager} from "src/interfaces/IAdManager.sol";
import {IOrderPortal} from "src/interfaces/IOrderPortal.sol";
import {IDisputeManager} from "src/interfaces/IDisputeManager.sol";
import {Dispute} from "src/libraries/Dispute.sol";
import {IwNativeToken, wNativeToken} from "src/wNativeToken.sol";

/// The fund objecting through the real escrows and the real dispute module, with real co-signed
/// packages: every answer (yes, no, none), on both legs, with a native bond and a token bond.
///
/// The parent's fixture: one EVM holds both legs, so each leg has its own dispute module here, as each
/// chain has its own in production.
contract ObjectionFundFlowTest is BearerPackageTest {
    uint128 internal constant MIN_TOKEN_BOND = 0.1 ether;
    /// 1% of the 60-token trade.
    uint256 internal constant TOKEN_BOND = 0.6 ether;
    bytes32 internal constant EVIDENCE = keccak256("the payout on the other chain");

    DisputeManager internal dmO; // the order chain's module
    ObjectionFund internal fund;
    address internal operator = makeAddr("fund operator");

    function setUp() public override {
        super.setUp();
        dmO = new DisputeManager(admin, IwNativeToken(address(new wNativeToken("Wrapped Native Token", "WNATIVE", 18))));
        fund = new ObjectionFund(admin, operator, IAdManager(address(adManager)), IOrderPortal(address(portal)));
        vm.startPrank(admin);
        dmO.setEscrow(address(portal), true);
        dmO.setArbiter(arbiter);
        dmO.setDisputeParams(block.chainid, Dispute.Params(CHALLENGE, BOND));
        portal.setDisputeManager(IDisputeManager(address(dmO)));
        fund.setCaps(address(0), BOND, 3 * BOND);
        fund.setCaps(address(adToken), uint128(TOKEN_BOND), uint128(3 * TOKEN_BOND));
        fund.setCaps(address(orderToken), uint128(TOKEN_BOND), uint128(3 * TOKEN_BOND));
        vm.stopPrank();
        vm.deal(address(fund), 10 ether);
        adToken.mint(address(fund), 10 ether);
        orderToken.mint(address(fund), 10 ether);
    }

    /*//////////////////////////// helpers ////////////////////////////*/

    /// Both routes ask for a bond in the order's own token: 1%, at least 0.1.
    function _tokenBonds() internal {
        vm.startPrank(admin);
        dm.setBondConfig(address(adToken), block.chainid, Dispute.BondConfig(MIN_TOKEN_BOND, 100));
        dmO.setBondConfig(address(orderToken), block.chainid, Dispute.BondConfig(MIN_TOKEN_BOND, 100));
        vm.stopPrank();
    }

    function _bal(address token, address who) internal view returns (uint256) {
        return token == address(0) ? who.balance : IERC20(token).balanceOf(who);
    }

    function _object(Trade memory t, bool adLeg, address bondToken, uint256 bond) internal {
        vm.prank(operator);
        if (adLeg) fund.objectAd(t.a, EVIDENCE, bondToken, bond);
        else fund.objectOrder(t.o, EVIDENCE, bondToken, bond);
    }

    function _status(Trade memory t, bool adLeg) internal view returns (IEscrow.Status) {
        return adLeg ? _adStatus(t) : _orderStatus(t);
    }

    /// One whole story. The ad leg: the maker asks for its lock back and the fund objects for the bridger.
    /// The order leg: the bridger asks for the deposit back and the fund objects for the maker.
    function _flow(uint256 salt, bool adLeg, bool tokenBond, Dispute.Outcome answer) internal {
        if (tokenBond) _tokenBonds();
        address bondToken = tokenBond ? (adLeg ? address(adToken) : address(orderToken)) : address(0);
        uint256 bond = tokenBond ? TOKEN_BOND : BOND;
        DisputeManager m = adLeg ? dm : dmO;
        address requester = adLeg ? maker : bridger;

        Trade memory t = _open(salt, 0);
        bytes memory package = _package(t, SK_M0, 0);
        if (answer == Dispute.Outcome.TradeProceeds) {
            // The requester really was paid on the other chain, one second before the limit.
            vm.warp(t.a.deadline - 1);
            if (adLeg) _unlockOrder(t, package);
            else _unlockAd(t, package);
        }
        vm.warp(t.a.deadline);
        vm.prank(requester);
        if (adLeg) adManager.claimCancel(t.a);
        else portal.claimRefund(t.o);

        (address quotedToken, uint256 quoted) =
            m.routeBond(block.chainid, adLeg ? address(adToken) : address(orderToken), AMOUNT);
        assertEq(quotedToken, bondToken, "the module's own quote");
        assertEq(quoted, bond);

        uint256 fundBefore = fund.balance(bondToken);
        uint256 requesterBefore = _bal(bondToken, requester);
        uint256 filedAt = block.timestamp;
        _object(t, adLeg, bondToken, bond);
        assertEq(fund.balance(bondToken), fundBefore - bond, "the bond left the fund");
        assertEq(m.initiatorOf(t.h), address(fund), "the fund is the objector");
        assertEq(uint256(_status(t, adLeg)), uint256(IEscrow.Status.Disputed));
        if (tokenBond) assertEq(IERC20(bondToken).allowance(address(fund), address(m)), 0);
        assertEq(fund.spentToday(bondToken), bond);

        if (answer == Dispute.Outcome.TradeProceeds) {
            vm.prank(arbiter);
            m.resolveDispute(t.h, answer);
            if (adLeg) {
                _unlockAd(t, package);
                assertEq(adToken.balanceOf(recipient), AMOUNT, "the left-behind bridger collected");
            } else {
                _unlockOrder(t, package);
                assertEq(orderToken.balanceOf(adRecipient), AMOUNT, "the left-behind maker collected");
            }
            assertEq(uint256(_status(t, adLeg)), uint256(IEscrow.Status.Filled));
            assertEq(fund.balance(bondToken), fundBefore, "the bond is back in the fund");
        } else {
            if (answer == Dispute.Outcome.MutualRefund) {
                vm.prank(arbiter);
                m.resolveDispute(t.h, answer);
                vm.warp(t.a.deadline + BUFFER);
            } else {
                vm.warp(filedAt + CHALLENGE);
            }
            if (adLeg) adManager.finalizeDispute(t.a);
            else portal.finalizeDispute(t.o);
            assertEq(uint256(_status(t, adLeg)), uint256(IEscrow.Status.Cancelled));
            // The order leg's refund is paid in the same token as a token bond.
            uint256 refund = (!adLeg && tokenBond) ? AMOUNT : 0;
            if (answer == Dispute.Outcome.MutualRefund) {
                assertEq(fund.balance(bondToken), fundBefore - bond, "a no: the bond is lost");
                assertEq(_bal(bondToken, requester), requesterBefore + refund + bond, "to the requester");
            } else {
                assertEq(fund.balance(bondToken), fundBefore, "no answer: the bond is back in the fund");
                assertEq(_bal(bondToken, requester), requesterBefore + refund);
            }
        }
        assertFalse(m.isDisputed(t.h));
        assertEq(m.claimable(address(fund)), 0, "pushed, not credited");
        if (tokenBond) assertEq(m.tokenClaimable(address(fund), bondToken), 0);
    }

    /*//////////////////// the ad leg (the bridger left behind) ////////////////////*/

    function test_flow_adLeg_nativeBond_yes_theBridgerCollects_bondBack() public {
        _flow(9001, true, false, Dispute.Outcome.TradeProceeds);
    }

    function test_flow_adLeg_nativeBond_no_bondToTheMaker() public {
        _flow(9002, true, false, Dispute.Outcome.MutualRefund);
    }

    function test_flow_adLeg_nativeBond_noAnswer_bondBack() public {
        _flow(9003, true, false, Dispute.Outcome.None);
    }

    function test_flow_adLeg_tokenBond_yes_theBridgerCollects_bondBack() public {
        _flow(9004, true, true, Dispute.Outcome.TradeProceeds);
    }

    function test_flow_adLeg_tokenBond_no_bondToTheMaker() public {
        _flow(9005, true, true, Dispute.Outcome.MutualRefund);
    }

    function test_flow_adLeg_tokenBond_noAnswer_bondBack() public {
        _flow(9006, true, true, Dispute.Outcome.None);
    }

    /*//////////////////// the order leg (the maker left behind) ////////////////////*/

    function test_flow_orderLeg_nativeBond_yes_theMakerCollects_bondBack() public {
        _flow(9011, false, false, Dispute.Outcome.TradeProceeds);
    }

    function test_flow_orderLeg_nativeBond_no_bondToTheBridger() public {
        _flow(9012, false, false, Dispute.Outcome.MutualRefund);
    }

    function test_flow_orderLeg_nativeBond_noAnswer_bondBack() public {
        _flow(9013, false, false, Dispute.Outcome.None);
    }

    function test_flow_orderLeg_tokenBond_yes_theMakerCollects_bondBack() public {
        _flow(9014, false, true, Dispute.Outcome.TradeProceeds);
    }

    function test_flow_orderLeg_tokenBond_no_bondToTheBridger() public {
        _flow(9015, false, true, Dispute.Outcome.MutualRefund);
    }

    function test_flow_orderLeg_tokenBond_noAnswer_bondBack() public {
        _flow(9016, false, true, Dispute.Outcome.None);
    }

    /*//////////////////////////// the rest ////////////////////////////*/

    /// With no request open, the fund's one call opens it and objects to it, on both legs.
    function test_oneCall_requestsAndObjects_bothLegs() public {
        Trade memory t = _open(9020, 0);
        vm.warp(t.a.deadline - 1);
        vm.prank(operator);
        vm.expectRevert(abi.encodeWithSelector(IEscrow.Escrow__TooEarly.selector, t.a.deadline));
        fund.objectAd(t.a, EVIDENCE, address(0), BOND);

        vm.warp(t.a.deadline);
        _object(t, true, address(0), BOND);
        _object(t, false, address(0), BOND);
        assertEq(uint256(_adStatus(t)), uint256(IEscrow.Status.Disputed));
        assertEq(uint256(_orderStatus(t)), uint256(IEscrow.Status.Disputed));
        assertEq(address(fund).balance, 10 ether - 2 * BOND);
    }

    /// The daily cap through the real escrows: the fourth bond of the day is refused, the first after
    /// midnight UTC goes through.
    function test_dailyCap_throughTheRealEscrow_acrossMidnight() public {
        Trade[4] memory t;
        for (uint256 i; i < 4; ++i) {
            t[i] = _open(9030 + i, 0);
        }
        vm.warp(t[0].a.deadline);
        for (uint256 i; i < 3; ++i) {
            _object(t[i], true, address(0), BOND);
        }
        uint256 midnight = (block.timestamp / 1 days + 1) * 1 days;
        vm.warp(midnight - 1);
        vm.prank(operator);
        vm.expectRevert(
            abi.encodeWithSelector(ObjectionFund.ObjectionFund__OverDailyCap.selector, 3 * BOND, BOND, 3 * BOND)
        );
        fund.objectAd(t[3].a, EVIDENCE, address(0), BOND);
        assertEq(uint256(_adStatus(t[3])), uint256(IEscrow.Status.Open), "a refused objection opens no request");

        vm.warp(midnight);
        _object(t[3], true, address(0), BOND);
        assertEq(address(fund).balance, 10 ether - 4 * BOND);
    }

    /// The operator is replaced while an objection is open. The answer is yes and the bond comes back to
    /// the fund, not to either key.
    function test_operatorReplacedMidFlight_theBondStillReturnsToTheFund() public {
        Trade memory t = _open(9040, 0);
        bytes memory package = _package(t, SK_M0, 0);
        vm.warp(t.a.deadline - 1);
        _unlockOrder(t, package);
        vm.warp(t.a.deadline);
        _object(t, true, address(0), BOND);

        address next = makeAddr("next operator");
        vm.prank(admin);
        fund.setOperator(next);
        vm.prank(arbiter);
        dm.resolveDispute(t.h, Dispute.Outcome.TradeProceeds);
        _unlockAd(t, package);
        assertEq(address(fund).balance, 10 ether);
        assertEq(operator.balance, 0);
        assertEq(next.balance, 0);

        Trade memory t2 = _open(9041, 0);
        vm.warp(t2.a.deadline);
        vm.prank(operator);
        vm.expectRevert(ObjectionFund.ObjectionFund__NotOperator.selector);
        fund.objectAd(t2.a, EVIDENCE, address(0), BOND);
        vm.prank(next);
        fund.objectAd(t2.a, EVIDENCE, address(0), BOND);
    }

    /// Every call the fund makes while objecting, recorded: the escrow it was built with, and for a
    /// token bond that token (its balance and the approval). Nothing else.
    function test_theFundCallsOnlyItsEscrow_andTheBondToken() public {
        _tokenBonds();
        Trade memory t = _open(9050, 0);
        vm.warp(t.a.deadline);

        vm.startStateDiffRecording();
        _object(t, false, address(orderToken), TOKEN_BOND);
        uint256 calls = _assertFundCalledOnly(address(portal), address(orderToken));
        assertGt(calls, 0);

        Trade memory t2 = _open(9051, 0);
        vm.prank(admin);
        dm.setBondConfig(address(adToken), block.chainid, Dispute.BondConfig(0, 0));
        vm.warp(t2.a.deadline);
        vm.startStateDiffRecording();
        _object(t2, true, address(0), BOND);
        calls = _assertFundCalledOnly(address(adManager), address(adManager));
        assertGt(calls, 0);
    }

    /// A callee's delegatecall keeps the fund as its `msg.sender`, so it is recorded under the fund too,
    /// one level deeper. The fund's own calls are the ones at its own depth.
    function _assertFundCalledOnly(address a, address b) internal returns (uint256 calls) {
        Vm.AccountAccess[] memory acc = vm.stopAndReturnStateDiff();
        uint64 own;
        for (uint256 i; i < acc.length; ++i) {
            if (acc[i].accessor != address(fund)) continue;
            VmSafe.AccountAccessKind k = acc[i].kind;
            if (
                k != VmSafe.AccountAccessKind.Call && k != VmSafe.AccountAccessKind.StaticCall
                    && k != VmSafe.AccountAccessKind.DelegateCall && k != VmSafe.AccountAccessKind.CallCode
                    && k != VmSafe.AccountAccessKind.Create
            ) continue;
            if (own == 0) own = acc[i].depth;
            if (acc[i].depth != own) {
                assertEq(uint256(k), uint256(VmSafe.AccountAccessKind.DelegateCall), "a deeper call in the fund's name");
                continue;
            }
            ++calls;
            assertTrue(k != VmSafe.AccountAccessKind.DelegateCall, "the fund never delegates");
            assertTrue(acc[i].account == a || acc[i].account == b, "the fund called something else");
        }
    }
}
