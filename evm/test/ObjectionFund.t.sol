// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.34;

import {Test} from "forge-std/Test.sol";
import {IERC20Errors} from "@openzeppelin/contracts/interfaces/draft-IERC6093.sol";
import {ERC20Mock} from "@openzeppelin/contracts/mocks/token/ERC20Mock.sol";
import {Pausable} from "@openzeppelin/contracts/utils/Pausable.sol";
import {ReentrancyGuardTransient} from "@openzeppelin/contracts/utils/ReentrancyGuardTransient.sol";
import {ObjectionFund} from "src/ObjectionFund.sol";
import {DisputeManager} from "src/DisputeManager.sol";
import {IAdManager} from "src/interfaces/IAdManager.sol";
import {IOrderPortal} from "src/interfaces/IOrderPortal.sol";
import {IAdminTimelock} from "src/interfaces/IAdminTimelock.sol";
import {Dispute} from "src/libraries/Dispute.sol";
import {TwoStepAdmin} from "src/libraries/TwoStepAdmin.sol";
import {IwNativeToken, wNativeToken} from "src/wNativeToken.sol";
import {BlockingERC20} from "./RouteBond.t.sol";

/// An escrow reduced to its bond door: `dispute` files with the real `DisputeManager` in the caller's
/// name, and `settle` ends the dispute. The order's token and amount come from the params.
abstract contract StubEscrow {
    uint256 public constant PEER = 777;
    DisputeManager public disputeManager;

    constructor(DisputeManager m) {
        disputeManager = m;
    }

    function setDisputeManager(DisputeManager m) external {
        disputeManager = m;
    }

    function _file(uint256 salt, bytes32 token, uint256 amount, bytes32 evidence) internal {
        disputeManager.openDispute{value: msg.value}(
            bytes32(salt), PEER, msg.sender, evidence, address(uint160(uint256(token))), amount
        );
    }

    /// `to == 0`: back to the objector (a yes, or no answer). Else the requester (a no).
    function settle(uint256 salt, address to) external {
        disputeManager.settleBond(bytes32(salt), to);
    }
}

contract StubAdEscrow is StubEscrow {
    constructor(DisputeManager m) StubEscrow(m) {}

    function dispute(IAdManager.OrderParams calldata p, bytes32 evidence) external payable {
        _file(p.salt, p.adChainToken, p.amount, evidence);
    }
}

contract StubOrderEscrow is StubEscrow {
    constructor(DisputeManager m) StubEscrow(m) {}

    function dispute(IOrderPortal.OrderParams calldata p, bytes32 evidence) external payable {
        _file(p.salt, p.orderChainToken, p.amount, evidence);
    }
}

/// An operator that, when paid, tries to object again inside the same call.
contract ReenteringOperator {
    ObjectionFund internal fund;
    bytes public caught;

    function arm(ObjectionFund fund_) external {
        fund = fund_;
    }

    receive() external payable {
        IAdManager.OrderParams memory p;
        p.salt = 4242;
        try fund.objectAd(p, bytes32(0), address(0), 1 ether) {}
        catch (bytes memory e) {
            caught = e;
        }
    }
}

/// A bond token that, while being pulled, tries to run a waiting withdrawal on the fund.
contract HookedERC20 is ERC20Mock {
    ObjectionFund internal fund;
    bytes internal call_;
    bytes public caught;

    function arm(ObjectionFund fund_, bytes calldata call__) external {
        fund = fund_;
        call_ = call__;
    }

    function _update(address from, address to, uint256 value) internal override {
        if (address(fund) != address(0) && from == address(fund)) {
            (bool ok, bytes memory e) = address(fund).call(call_);
            if (!ok) caught = e;
        }
        super._update(from, to, value);
    }
}

/// A bond token that never lowers an allowance when it is used.
contract StickyAllowanceERC20 is ERC20Mock {
    function _spendAllowance(address, address, uint256) internal override {}
}

/// The world the fund's rules are tested in: the real `DisputeManager` holds the bonds, behind two stub
/// escrows. The flows through the real escrows are in `ObjectionFundFlow.t.sol`.
abstract contract ObjectionFundWorld is Test {
    uint256 internal constant PEER = 777;
    uint128 internal constant BOND = 1 ether;
    uint128 internal constant TOKEN_BOND = 50e6;
    uint64 internal constant CHALLENGE = 2 hours;
    /// Midday UTC, so a test crosses midnight only when it means to.
    uint256 internal constant NOON = 20_000 days + 12 hours;
    bytes32 internal constant EVIDENCE = keccak256("the payout on the other chain");

    address internal admin = makeAddr("admin");
    address internal operator = makeAddr("operator");
    address internal stranger = makeAddr("stranger");
    address internal requester = makeAddr("requester");
    address internal arbiter = makeAddr("arbiter");

    wNativeToken internal wNative;
    DisputeManager internal dm;
    StubAdEscrow internal ad;
    StubOrderEscrow internal portal;
    BlockingERC20 internal token;
    ObjectionFund internal fund;
    uint256 internal nextSalt = 1;

    function _world() internal {
        vm.warp(NOON);
        wNative = new wNativeToken("Wrapped Native Token", "WNATIVE", 18);
        dm = new DisputeManager(admin, IwNativeToken(address(wNative)));
        ad = new StubAdEscrow(dm);
        portal = new StubOrderEscrow(dm);
        token = new BlockingERC20();
        fund = new ObjectionFund(admin, operator, IAdManager(address(ad)), IOrderPortal(address(portal)));

        vm.startPrank(admin);
        dm.setEscrow(address(ad), true);
        dm.setEscrow(address(portal), true);
        dm.setArbiter(arbiter);
        dm.setDisputeParams(PEER, Dispute.Params(CHALLENGE, BOND));
        dm.setBondConfig(address(token), PEER, Dispute.BondConfig(TOKEN_BOND, 0));
        fund.setCaps(address(0), BOND, 3 * BOND);
        fund.setCaps(address(token), TOKEN_BOND, 3 * TOKEN_BOND);
        vm.stopPrank();

        vm.deal(address(fund), 10 ether);
        token.mint(address(fund), 1_000e6);
    }

    function _b32(address a) internal pure returns (bytes32) {
        return bytes32(uint256(uint160(a)));
    }

    /// An ad-leg order whose bond is native (`orderToken == 0`) or in `orderToken`.
    function _adOrder(address orderToken) internal returns (IAdManager.OrderParams memory p) {
        p.salt = nextSalt++;
        p.adChainToken = _b32(orderToken);
        p.amount = 100e6;
    }

    function _portalOrder(address orderToken) internal returns (IOrderPortal.OrderParams memory p) {
        p.salt = nextSalt++;
        p.orderChainToken = _b32(orderToken);
        p.amount = 100e6;
    }

    /// The operator objects on the ad escrow with the route's own bond; returns the order's salt.
    function _object(address bondToken) internal returns (uint256 salt) {
        IAdManager.OrderParams memory p = _adOrder(bondToken);
        vm.prank(operator);
        fund.objectAd(p, EVIDENCE, bondToken, bondToken == address(0) ? BOND : TOKEN_BOND);
        return p.salt;
    }

    function _activate() internal {
        vm.prank(admin);
        fund.activateTimelock();
    }

    function _propose(bytes memory data) internal returns (bytes32 id) {
        vm.prank(admin);
        fund.proposeAction(data);
        return keccak256(data);
    }
}

contract ObjectionFundTest is ObjectionFundWorld {
    event Objected(address indexed escrow, address indexed bondToken, uint256 bond, bytes32 evidence);
    event OperatorSet(address indexed operator);
    event CapsSet(address indexed token, uint128 perObjection, uint128 perDay);
    event Withdrawn(address indexed token, address indexed to, uint256 amount);

    function setUp() public {
        _world();
    }

    /*//////////////////////////////////////////////////////////////
                              CREATION
    //////////////////////////////////////////////////////////////*/

    function test_creation_setsTheAdminTheOperatorAndTheTwoEscrows() public view {
        assertEq(fund.admin(), admin);
        assertEq(fund.operator(), operator);
        assertEq(address(fund.i_adManager()), address(ad));
        assertEq(address(fund.i_orderPortal()), address(portal));
        assertFalse(fund.paused());
        assertFalse(fund.timelockActive());
    }

    function test_creation_refusesAZeroAdminOrEscrow_orOneEscrowTwice_butAllowsNoOperatorYet() public {
        IAdManager a = IAdManager(address(ad));
        IOrderPortal o = IOrderPortal(address(portal));
        vm.expectRevert(ObjectionFund.ObjectionFund__ZeroAddress.selector);
        new ObjectionFund(address(0), operator, a, o);
        vm.expectRevert(ObjectionFund.ObjectionFund__ZeroAddress.selector);
        new ObjectionFund(admin, operator, IAdManager(address(0)), o);
        vm.expectRevert(ObjectionFund.ObjectionFund__ZeroAddress.selector);
        new ObjectionFund(admin, operator, a, IOrderPortal(address(0)));
        // One escrow in both slots is a wiring slip, and the slots are fixed for good.
        vm.expectRevert(ObjectionFund.ObjectionFund__SameEscrow.selector);
        new ObjectionFund(admin, operator, a, IOrderPortal(address(ad)));

        vm.expectEmit();
        emit OperatorSet(address(0));
        ObjectionFund f = new ObjectionFund(admin, address(0), a, o);
        assertEq(f.operator(), address(0));
    }

    /*//////////////////////////////////////////////////////////////
                          OBJECTING: WHO MAY
    //////////////////////////////////////////////////////////////*/

    function test_object_onlyTheOperator_notTheAdmin_notAStranger() public {
        IAdManager.OrderParams memory a = _adOrder(address(0));
        IOrderPortal.OrderParams memory o = _portalOrder(address(0));
        address[2] memory others = [admin, stranger];
        for (uint256 i; i < others.length; ++i) {
            vm.startPrank(others[i]);
            vm.expectRevert(ObjectionFund.ObjectionFund__NotOperator.selector);
            fund.objectAd(a, EVIDENCE, address(0), BOND);
            vm.expectRevert(ObjectionFund.ObjectionFund__NotOperator.selector);
            fund.objectOrder(o, EVIDENCE, address(0), BOND);
            vm.stopPrank();
        }
        assertEq(address(fund).balance, 10 ether, "nothing left the fund");
    }

    function test_object_native_onBothEscrows_theFundIsTheObjector() public {
        IAdManager.OrderParams memory a = _adOrder(address(0));
        vm.expectEmit();
        emit Objected(address(ad), address(0), BOND, EVIDENCE);
        vm.prank(operator);
        fund.objectAd(a, EVIDENCE, address(0), BOND);
        assertEq(dm.initiatorOf(bytes32(a.salt)), address(fund));
        assertEq(dm.disputeEscrow(bytes32(a.salt)), address(ad));
        (,,,, bytes32 adEvidence,) = dm.disputes(bytes32(a.salt));
        assertEq(adEvidence, EVIDENCE, "the operator's evidence is what the module keeps, on the ad leg too");

        IOrderPortal.OrderParams memory o = _portalOrder(address(0));
        vm.expectEmit();
        emit Objected(address(portal), address(0), BOND, EVIDENCE);
        vm.prank(operator);
        fund.objectOrder(o, EVIDENCE, address(0), BOND);
        assertEq(dm.initiatorOf(bytes32(o.salt)), address(fund));
        assertEq(dm.disputeEscrow(bytes32(o.salt)), address(portal));

        assertEq(address(fund).balance, 10 ether - 2 * BOND);
        assertEq(fund.balance(address(0)), 10 ether - 2 * BOND);
        assertEq(fund.spentToday(address(0)), 2 * BOND);
        (,,,, bytes32 evidence,) = dm.disputes(bytes32(o.salt));
        assertEq(evidence, EVIDENCE, "the operator's evidence is what the module keeps");
    }

    function test_object_token_exactApproval_andNoneLeftAfterwards() public {
        IOrderPortal.OrderParams memory o = _portalOrder(address(token));
        vm.prank(operator);
        fund.objectOrder(o, EVIDENCE, address(token), TOKEN_BOND);
        assertEq(token.balanceOf(address(fund)), 1_000e6 - TOKEN_BOND);
        assertEq(fund.balance(address(token)), 1_000e6 - TOKEN_BOND);
        assertEq(token.balanceOf(address(dm)), TOKEN_BOND);
        assertEq(token.allowance(address(fund), address(dm)), 0, "no allowance outlives the call");
        assertEq(token.allowance(address(fund), address(portal)), 0);
        assertEq(fund.spentToday(address(token)), TOKEN_BOND);
        assertEq(fund.spentToday(address(0)), 0, "each bond token has its own total");
        assertEq(address(fund).balance, 10 ether);
    }

    /// A token that does not use up an allowance still leaves none behind: the fund takes it back.
    function test_object_token_noAllowanceLeft_evenWhenTheTokenDoesNotSpendIt() public {
        StickyAllowanceERC20 sticky = new StickyAllowanceERC20();
        sticky.mint(address(fund), 1_000e6);
        vm.startPrank(admin);
        dm.setBondConfig(address(sticky), PEER, Dispute.BondConfig(TOKEN_BOND, 0));
        fund.setCaps(address(sticky), TOKEN_BOND, TOKEN_BOND);
        vm.stopPrank();
        IOrderPortal.OrderParams memory o = _portalOrder(address(sticky));
        vm.prank(operator);
        fund.objectOrder(o, EVIDENCE, address(sticky), TOKEN_BOND);
        assertEq(sticky.balanceOf(address(dm)), TOKEN_BOND);
        assertEq(sticky.allowance(address(fund), address(dm)), 0, "no allowance outlives the call");
    }

    /*//////////////////////////////////////////////////////////////
                               THE CAPS
    //////////////////////////////////////////////////////////////*/

    function test_caps_aZeroBondIsRefused() public {
        IAdManager.OrderParams memory a = _adOrder(address(0));
        vm.prank(operator);
        vm.expectRevert(ObjectionFund.ObjectionFund__ZeroBond.selector);
        fund.objectAd(a, EVIDENCE, address(0), 0);
    }

    /// A token the admin gave no cap cannot be used, whatever the operator says. It is never called.
    function testFuzz_caps_aTokenWithNoCapIsRefused(address anyToken, uint128 bond) public {
        vm.assume(anyToken != address(0) && anyToken != address(token));
        // The two addresses this very call reaches whatever the token is.
        vm.assume(anyToken != address(portal) && anyToken != address(fund));
        bond = uint128(bound(bond, 1, type(uint128).max));
        IOrderPortal.OrderParams memory o = _portalOrder(anyToken);
        vm.expectCall(anyToken, bytes(""), 0);
        vm.prank(operator);
        vm.expectRevert(abi.encodeWithSelector(ObjectionFund.ObjectionFund__OverObjectionCap.selector, bond, 0));
        fund.objectOrder(o, EVIDENCE, anyToken, bond);
    }

    function test_caps_perObjection_atTheCapPasses_oneUnderTheBondIsRefused() public {
        vm.prank(admin);
        fund.setCaps(address(0), BOND - 1, 3 * BOND);
        IAdManager.OrderParams memory a = _adOrder(address(0));
        vm.prank(operator);
        vm.expectRevert(abi.encodeWithSelector(ObjectionFund.ObjectionFund__OverObjectionCap.selector, BOND, BOND - 1));
        fund.objectAd(a, EVIDENCE, address(0), BOND);

        vm.prank(admin);
        fund.setCaps(address(0), BOND, 3 * BOND);
        vm.prank(operator);
        fund.objectAd(a, EVIDENCE, address(0), BOND);
        assertEq(fund.spentToday(address(0)), BOND);
    }

    function test_caps_perDay_exactlyTheCapPasses_oneMoreIsRefused() public {
        _object(address(0));
        _object(address(0));
        _object(address(0));
        assertEq(fund.spentToday(address(0)), 3 * BOND, "the day's cap, to the unit");

        IAdManager.OrderParams memory a = _adOrder(address(0));
        vm.prank(operator);
        vm.expectRevert(
            abi.encodeWithSelector(ObjectionFund.ObjectionFund__OverDailyCap.selector, 3 * BOND, BOND, 3 * BOND)
        );
        fund.objectAd(a, EVIDENCE, address(0), BOND);
        // The other token's day is untouched.
        _object(address(token));
    }

    function test_caps_perDay_oneUnitShortOfTheNextBondIsRefused() public {
        vm.prank(admin);
        fund.setCaps(address(0), BOND, 2 * BOND - 1);
        _object(address(0));
        IAdManager.OrderParams memory a = _adOrder(address(0));
        vm.prank(operator);
        vm.expectRevert(
            abi.encodeWithSelector(ObjectionFund.ObjectionFund__OverDailyCap.selector, BOND, BOND, 2 * BOND - 1)
        );
        fund.objectAd(a, EVIDENCE, address(0), BOND);
    }

    /// The day is the UTC day. In its last second the cap still binds; at midnight it starts again.
    function test_caps_perDay_bindsUntilTheLastSecond_andResetsAtMidnightUTC() public {
        for (uint256 i; i < 3; ++i) {
            _object(address(0));
        }
        uint256 midnight = (NOON / 1 days + 1) * 1 days;
        vm.warp(midnight - 1);
        assertEq(fund.spentToday(address(0)), 3 * BOND);
        IAdManager.OrderParams memory a = _adOrder(address(0));
        vm.prank(operator);
        vm.expectRevert(
            abi.encodeWithSelector(ObjectionFund.ObjectionFund__OverDailyCap.selector, 3 * BOND, BOND, 3 * BOND)
        );
        fund.objectAd(a, EVIDENCE, address(0), BOND);

        vm.warp(midnight);
        assertEq(fund.spentToday(address(0)), 0, "a new day starts from zero");
        vm.prank(operator);
        fund.objectAd(a, EVIDENCE, address(0), BOND);
        assertEq(fund.spentToday(address(0)), BOND);
    }

    /// The worst case, pinned: two days' caps either side of midnight, and not one bond more.
    function test_caps_worstCase_twoDailyCapsAroundMidnight_neverThree() public {
        uint256 midnight = (NOON / 1 days + 1) * 1 days;
        vm.warp(midnight - 1);
        for (uint256 i; i < 3; ++i) {
            _object(address(0));
        }
        vm.warp(midnight);
        for (uint256 i; i < 3; ++i) {
            _object(address(0));
        }
        assertEq(address(fund).balance, 10 ether - 6 * BOND, "2 x the daily cap in two seconds");
        IAdManager.OrderParams memory a = _adOrder(address(0));
        vm.warp(midnight + 1 days - 1);
        vm.prank(operator);
        vm.expectRevert(
            abi.encodeWithSelector(ObjectionFund.ObjectionFund__OverDailyCap.selector, 3 * BOND, BOND, 3 * BOND)
        );
        fund.objectAd(a, EVIDENCE, address(0), BOND);
    }

    /// The cap counts bonds posted. One that came back does not free room.
    function test_caps_aReturnedBondGivesNoCapBack() public {
        uint256 s1 = _object(address(0));
        _object(address(0));
        _object(address(0));
        ad.settle(s1, address(0));
        assertEq(address(fund).balance, 10 ether - 2 * BOND, "one bond is back");
        assertEq(fund.spentToday(address(0)), 3 * BOND);
        IAdManager.OrderParams memory a = _adOrder(address(0));
        vm.prank(operator);
        vm.expectRevert(
            abi.encodeWithSelector(ObjectionFund.ObjectionFund__OverDailyCap.selector, 3 * BOND, BOND, 3 * BOND)
        );
        fund.objectAd(a, EVIDENCE, address(0), BOND);
    }

    /*//////////////////////////////////////////////////////////////
                    THE STATED BOND MUST BE THE REAL ONE
    //////////////////////////////////////////////////////////////*/

    function test_bond_aTokenBondStatedTooHighIsRefused() public {
        vm.prank(admin);
        fund.setCaps(address(token), 2 * TOKEN_BOND, 6 * TOKEN_BOND);
        IOrderPortal.OrderParams memory o = _portalOrder(address(token));
        vm.prank(operator);
        vm.expectRevert(
            abi.encodeWithSelector(ObjectionFund.ObjectionFund__BondMismatch.selector, TOKEN_BOND + 1, TOKEN_BOND)
        );
        fund.objectOrder(o, EVIDENCE, address(token), TOKEN_BOND + 1);
        assertEq(fund.spentToday(address(token)), 0, "a refused objection counts for nothing");
    }

    function test_bond_aTokenBondStatedTooLowIsRefused() public {
        IOrderPortal.OrderParams memory o = _portalOrder(address(token));
        vm.prank(operator);
        vm.expectRevert(
            abi.encodeWithSelector(
                IERC20Errors.ERC20InsufficientAllowance.selector, address(dm), TOKEN_BOND - 1, TOKEN_BOND
            )
        );
        fund.objectOrder(o, EVIDENCE, address(token), TOKEN_BOND - 1);
    }

    function test_bond_aNativeBondStatedWrongIsRefusedByTheModule() public {
        vm.prank(admin);
        fund.setCaps(address(0), 2 * BOND, 6 * BOND);
        IAdManager.OrderParams memory a = _adOrder(address(0));
        vm.startPrank(operator);
        vm.expectRevert(
            abi.encodeWithSelector(DisputeManager.DisputeManager__NativeAmountMismatch.selector, BOND + 1, BOND)
        );
        fund.objectAd(a, EVIDENCE, address(0), BOND + 1);
        vm.expectRevert(
            abi.encodeWithSelector(DisputeManager.DisputeManager__NativeAmountMismatch.selector, BOND - 1, BOND)
        );
        fund.objectAd(a, EVIDENCE, address(0), BOND - 1);
        vm.stopPrank();
    }

    /// Naming the wrong kind of bond gets nowhere: native on a token route, a token on a native route.
    function test_bond_theWrongKindOfBondIsRefused() public {
        IAdManager.OrderParams memory tokenRoute = _adOrder(address(token));
        vm.prank(operator);
        vm.expectRevert(abi.encodeWithSelector(DisputeManager.DisputeManager__NativeAmountMismatch.selector, BOND, 0));
        fund.objectAd(tokenRoute, EVIDENCE, address(0), BOND);

        IAdManager.OrderParams memory nativeRoute = _adOrder(address(0));
        vm.prank(operator);
        vm.expectRevert(abi.encodeWithSelector(DisputeManager.DisputeManager__NativeAmountMismatch.selector, 0, BOND));
        fund.objectAd(nativeRoute, EVIDENCE, address(token), TOKEN_BOND);
        assertEq(token.allowance(address(fund), address(dm)), 0);
    }

    function test_object_twiceOnOneOrderIsRefusedByTheModule() public {
        IAdManager.OrderParams memory a = _adOrder(address(0));
        vm.startPrank(operator);
        fund.objectAd(a, EVIDENCE, address(0), BOND);
        vm.expectRevert(abi.encodeWithSelector(DisputeManager.DisputeManager__DisputeExists.selector, bytes32(a.salt)));
        fund.objectAd(a, EVIDENCE, address(0), BOND);
        vm.stopPrank();
        assertEq(fund.spentToday(address(0)), BOND);
    }

    /*//////////////////////////////////////////////////////////////
                         FAILING CLOSED
    //////////////////////////////////////////////////////////////*/

    function test_drained_native_theObjectionReverts() public {
        vm.prank(admin);
        fund.withdraw(address(0), admin, 10 ether - BOND + 1);
        IAdManager.OrderParams memory a = _adOrder(address(0));
        // The fund cannot send what it does not hold: the call itself fails, with no error data.
        vm.prank(operator);
        vm.expectRevert(bytes(""));
        fund.objectAd(a, EVIDENCE, address(0), BOND);
        assertEq(address(fund).balance, BOND - 1);
        assertEq(fund.spentToday(address(0)), 0);
    }

    function test_drained_token_theObjectionReverts() public {
        vm.prank(admin);
        fund.withdraw(address(token), admin, 1_000e6 - TOKEN_BOND + 1);
        IOrderPortal.OrderParams memory o = _portalOrder(address(token));
        vm.prank(operator);
        vm.expectRevert(
            abi.encodeWithSelector(
                IERC20Errors.ERC20InsufficientBalance.selector, address(fund), TOKEN_BOND - 1, TOKEN_BOND
            )
        );
        fund.objectOrder(o, EVIDENCE, address(token), TOKEN_BOND);
    }

    function test_noModuleOnTheEscrow_theObjectionReverts() public {
        ad.setDisputeManager(DisputeManager(payable(address(0))));
        IAdManager.OrderParams memory a = _adOrder(address(0));
        // The stub escrow calls a module that is not there: a call to no code, with no error data.
        vm.prank(operator);
        vm.expectRevert(bytes(""));
        fund.objectAd(a, EVIDENCE, address(0), BOND);
        assertEq(address(fund).balance, 10 ether);
    }

    /*//////////////////////////////////////////////////////////////
                                PAUSE
    //////////////////////////////////////////////////////////////*/

    function test_pause_onlyTheAdmin_bothWays() public {
        vm.prank(operator);
        vm.expectRevert(TwoStepAdmin.NotAdmin.selector);
        fund.pause();
        vm.prank(admin);
        vm.expectRevert(Pausable.ExpectedPause.selector);
        fund.unpause();
        vm.prank(admin);
        fund.pause();
        assertTrue(fund.paused());
        vm.prank(operator);
        vm.expectRevert(TwoStepAdmin.NotAdmin.selector);
        fund.unpause();
        vm.prank(admin);
        vm.expectRevert(Pausable.EnforcedPause.selector);
        fund.pause();
    }

    function test_pause_stopsObjectionsAtOnce_andUnpauseBringsThemBack() public {
        IAdManager.OrderParams memory a = _adOrder(address(0));
        IOrderPortal.OrderParams memory o = _portalOrder(address(0));
        vm.prank(admin);
        fund.pause();
        vm.startPrank(operator);
        vm.expectRevert(Pausable.EnforcedPause.selector);
        fund.objectAd(a, EVIDENCE, address(0), BOND);
        vm.expectRevert(Pausable.EnforcedPause.selector);
        fund.objectOrder(o, EVIDENCE, address(0), BOND);
        vm.stopPrank();
        assertEq(address(fund).balance, 10 ether);

        vm.prank(admin);
        fund.unpause();
        vm.prank(operator);
        fund.objectAd(a, EVIDENCE, address(0), BOND);
        assertEq(address(fund).balance, 10 ether - BOND);
    }

    /// A pause is a brake on the operator only: money still comes in, comes back, and the admin can take it out.
    function test_pause_leavesFundingReturnsAndWithdrawalsOpen() public {
        uint256 s = _object(address(0));
        vm.prank(admin);
        fund.pause();

        ad.settle(s, address(0));
        assertEq(address(fund).balance, 10 ether, "the bond came back while paused");
        vm.deal(stranger, 1 ether);
        vm.prank(stranger);
        (bool ok,) = address(fund).call{value: 1 ether}("");
        assertTrue(ok);
        vm.prank(admin);
        fund.withdraw(address(0), admin, 11 ether);
        assertEq(admin.balance, 11 ether);
    }

    /*//////////////////////////////////////////////////////////////
                              THE OPERATOR
    //////////////////////////////////////////////////////////////*/

    function test_operator_onlyTheAdminSetsIt() public {
        vm.prank(operator);
        vm.expectRevert(TwoStepAdmin.NotAdmin.selector);
        fund.setOperator(operator);
        vm.prank(stranger);
        vm.expectRevert(TwoStepAdmin.NotAdmin.selector);
        fund.setOperator(stranger);
    }

    /// Replaced while an objection is open: at once, even under the timelock. The old key is refused, the
    /// new one works, and the open objection's bond still comes back to the fund.
    function test_operator_replacedAtOnce_midFlight() public {
        _activate();
        uint256 s = _object(address(0));
        address next = makeAddr("next operator");
        vm.expectEmit();
        emit OperatorSet(next);
        vm.prank(admin);
        fund.setOperator(next);

        IAdManager.OrderParams memory a = _adOrder(address(0));
        vm.prank(operator);
        vm.expectRevert(ObjectionFund.ObjectionFund__NotOperator.selector);
        fund.objectAd(a, EVIDENCE, address(0), BOND);
        vm.prank(next);
        fund.objectAd(a, EVIDENCE, address(0), BOND);

        ad.settle(s, address(0));
        ad.settle(a.salt, address(0));
        assertEq(address(fund).balance, 10 ether, "both bonds are back in the fund");
        assertEq(fund.spentToday(address(0)), 2 * BOND, "the day's total follows the fund, not the key");
    }

    function test_operator_removed_nobodyCanObject() public {
        vm.prank(admin);
        fund.setOperator(address(0));
        IAdManager.OrderParams memory a = _adOrder(address(0));
        vm.prank(operator);
        vm.expectRevert(ObjectionFund.ObjectionFund__NotOperator.selector);
        fund.objectAd(a, EVIDENCE, address(0), BOND);
    }

    /*//////////////////////////////////////////////////////////////
                           SETTING THE CAPS
    //////////////////////////////////////////////////////////////*/

    function test_setCaps_beforeTheTimelock_theAdminOnly() public {
        vm.prank(operator);
        vm.expectRevert(TwoStepAdmin.NotAdmin.selector);
        fund.setCaps(address(0), 5 ether, 50 ether);
        vm.prank(operator);
        vm.expectRevert(TwoStepAdmin.NotAdmin.selector);
        fund.setCaps(address(0), 0, 0);

        vm.expectEmit();
        emit CapsSet(address(0), 5 ether, 50 ether);
        vm.prank(admin);
        fund.setCaps(address(0), 5 ether, 50 ether);
        (uint128 perObjection, uint128 perDay) = fund.caps(address(0));
        assertEq(perObjection, 5 ether);
        assertEq(perDay, 50 ether);
    }

    function test_setCaps_loweringIsInstant_evenUnderTheTimelock_adminOnly() public {
        _activate();
        vm.prank(stranger);
        vm.expectRevert(TwoStepAdmin.NotAdmin.selector);
        fund.setCaps(address(0), 0, 0);

        vm.prank(admin);
        fund.setCaps(address(0), BOND, BOND);
        _object(address(0));
        IAdManager.OrderParams memory a = _adOrder(address(0));
        vm.prank(operator);
        vm.expectRevert(abi.encodeWithSelector(ObjectionFund.ObjectionFund__OverDailyCap.selector, BOND, BOND, BOND));
        fund.objectAd(a, EVIDENCE, address(0), BOND);

        vm.prank(admin);
        fund.setCaps(address(0), 0, 0);
        vm.prank(operator);
        vm.expectRevert(abi.encodeWithSelector(ObjectionFund.ObjectionFund__OverObjectionCap.selector, BOND, 0));
        fund.objectAd(a, EVIDENCE, address(0), BOND);
    }

    /// Lowering one number and leaving the other where it is is still a brake, whichever number it is.
    function test_setCaps_loweringOneNumberOnlyIsInstant_underTheTimelock() public {
        _activate();
        vm.startPrank(admin);
        fund.setCaps(address(0), BOND - 1, 3 * BOND);
        fund.setCaps(address(0), BOND - 1, 3 * BOND - 1);
        vm.stopPrank();
        (uint128 perObjection, uint128 perDay) = fund.caps(address(0));
        assertEq(perObjection, BOND - 1);
        assertEq(perDay, 3 * BOND - 1);
    }

    /// Raising either number waits 24 hours: per objection, per day, or one up and one down.
    function test_setCaps_raisingWaitsTheTimelock() public {
        _activate();
        uint128[2][3] memory raises = [[BOND + 1, 3 * BOND], [BOND, 3 * BOND + 1], [BOND - 1, 3 * BOND + 1]];
        for (uint256 i; i < raises.length; ++i) {
            bytes memory data = abi.encodeCall(fund.setCaps, (address(0), raises[i][0], raises[i][1]));
            vm.prank(admin);
            vm.expectRevert(abi.encodeWithSelector(IAdminTimelock.Timelock__NotProposed.selector, keccak256(data)));
            fund.setCaps(address(0), raises[i][0], raises[i][1]);
        }

        bytes memory raise = abi.encodeCall(fund.setCaps, (address(0), 2 * BOND, 6 * BOND));
        _propose(raise);
        uint256 eta = block.timestamp + 24 hours;
        vm.warp(eta - 1);
        vm.expectRevert(abi.encodeWithSelector(IAdminTimelock.Timelock__TooEarly.selector, eta));
        fund.setCaps(address(0), 2 * BOND, 6 * BOND);
        (uint128 perObjection,) = fund.caps(address(0));
        assertEq(perObjection, BOND, "unchanged while it waits");

        vm.warp(eta);
        vm.prank(stranger); // a ripe proposal runs for anyone
        fund.setCaps(address(0), 2 * BOND, 6 * BOND);
        (uint128 a, uint128 b) = fund.caps(address(0));
        assertEq(a, 2 * BOND);
        assertEq(b, 6 * BOND);
    }

    /// A raise proposed before the caps were cut can never run: the cut is a brake on that token.
    function test_setCaps_aCutVoidsAWaitingRaise_forThatTokenOnly() public {
        _activate();
        bytes memory raise = abi.encodeCall(fund.setCaps, (address(0), 2 * BOND, 6 * BOND));
        bytes memory raiseToken = abi.encodeCall(fund.setCaps, (address(token), 2 * TOKEN_BOND, 6 * TOKEN_BOND));
        bytes32 id = _propose(raise);
        _propose(raiseToken);
        vm.warp(block.timestamp + 1 hours);
        vm.prank(admin);
        fund.setCaps(address(0), 0, 0);

        vm.warp(block.timestamp + 24 hours);
        vm.expectRevert(abi.encodeWithSelector(IAdminTimelock.Timelock__CancelledByBrake.selector, id));
        fund.setCaps(address(0), 2 * BOND, 6 * BOND);
        fund.setCaps(address(token), 2 * TOKEN_BOND, 6 * TOKEN_BOND);
        (uint128 perObjection,) = fund.caps(address(token));
        assertEq(perObjection, 2 * TOKEN_BOND);
    }

    /*//////////////////////////////////////////////////////////////
                              WITHDRAWING
    //////////////////////////////////////////////////////////////*/

    function test_withdraw_beforeTheTimelock_theAdminOnly() public {
        address[2] memory others = [operator, stranger];
        for (uint256 i; i < others.length; ++i) {
            vm.startPrank(others[i]);
            vm.expectRevert(TwoStepAdmin.NotAdmin.selector);
            fund.withdraw(address(0), others[i], 1 ether);
            vm.expectRevert(TwoStepAdmin.NotAdmin.selector);
            fund.withdraw(address(token), others[i], 1e6);
            vm.stopPrank();
        }

        address to = makeAddr("treasury");
        vm.expectEmit();
        emit Withdrawn(address(0), to, 4 ether);
        vm.prank(admin);
        fund.withdraw(address(0), to, 4 ether);
        vm.expectEmit();
        emit Withdrawn(address(token), to, 400e6);
        vm.prank(admin);
        fund.withdraw(address(token), to, 400e6);
        assertEq(to.balance, 4 ether);
        assertEq(address(fund).balance, 6 ether);
        assertEq(token.balanceOf(to), 400e6);
        assertEq(token.balanceOf(address(fund)), 600e6);
    }

    /// Under the timelock nobody withdraws without a 24-hour-old proposal: not the admin, not the operator.
    function test_withdraw_underTheTimelock_waits24Hours() public {
        _activate();
        address to = makeAddr("treasury");
        bytes memory data = abi.encodeCall(fund.withdraw, (address(0), to, 4 ether));
        address[3] memory callers = [admin, operator, stranger];
        for (uint256 i; i < callers.length; ++i) {
            vm.prank(callers[i]);
            vm.expectRevert(abi.encodeWithSelector(IAdminTimelock.Timelock__NotProposed.selector, keccak256(data)));
            fund.withdraw(address(0), to, 4 ether);
        }
        vm.prank(operator);
        vm.expectRevert(TwoStepAdmin.NotAdmin.selector);
        fund.proposeAction(data);

        _propose(data);
        uint256 eta = block.timestamp + 24 hours;
        assertEq(fund.timelockEta(keccak256(data)), eta);
        vm.warp(eta - 1);
        vm.expectRevert(abi.encodeWithSelector(IAdminTimelock.Timelock__TooEarly.selector, eta));
        fund.withdraw(address(0), to, 4 ether);
        vm.warp(eta);
        // Only the proposed call runs: another recipient or amount has no proposal.
        bytes memory other = abi.encodeCall(fund.withdraw, (address(0), stranger, 4 ether));
        vm.expectRevert(abi.encodeWithSelector(IAdminTimelock.Timelock__NotProposed.selector, keccak256(other)));
        fund.withdraw(address(0), stranger, 4 ether);

        fund.withdraw(address(0), to, 4 ether);
        assertEq(to.balance, 4 ether);
        vm.expectRevert(abi.encodeWithSelector(IAdminTimelock.Timelock__NotProposed.selector, keccak256(data)));
        fund.withdraw(address(0), to, 4 ether);
    }

    function test_withdraw_refusesTheZeroAddress_andAFailedSend() public {
        vm.startPrank(admin);
        vm.expectRevert(ObjectionFund.ObjectionFund__ZeroAddress.selector);
        fund.withdraw(address(0), address(0), 1 ether);
        vm.expectRevert(ObjectionFund.ObjectionFund__ZeroAddress.selector);
        fund.withdraw(address(token), address(0), 1e6);
        // The dispute module refuses plain native sends.
        vm.expectRevert(ObjectionFund.ObjectionFund__WithdrawFailed.selector);
        fund.withdraw(address(0), address(dm), 1 ether);
        vm.expectRevert(ObjectionFund.ObjectionFund__WithdrawFailed.selector);
        fund.withdraw(address(0), admin, 10 ether + 1);
        vm.stopPrank();
        assertEq(address(fund).balance, 10 ether);
    }

    /*//////////////////////////////////////////////////////////////
                       FUNDING AND BONDS COMING BACK
    //////////////////////////////////////////////////////////////*/

    function test_funding_anyoneMaySendNativeOrATokenTransfer() public {
        vm.deal(stranger, 2 ether);
        vm.prank(stranger);
        (bool ok,) = address(fund).call{value: 2 ether}("");
        assertTrue(ok);
        token.mint(stranger, 5e6);
        vm.prank(stranger);
        token.transfer(address(fund), 5e6);
        assertEq(fund.balance(address(0)), 12 ether);
        assertEq(fund.balance(address(token)), 1_005e6);
    }

    function test_bond_back_native_andToken_onAYesOrNoAnswer() public {
        uint256 n = _object(address(0));
        uint256 t = _object(address(token));
        ad.settle(n, address(0));
        ad.settle(t, address(0));
        assertEq(address(fund).balance, 10 ether);
        assertEq(token.balanceOf(address(fund)), 1_000e6);
        assertEq(dm.claimable(address(fund)), 0, "pushed, not credited");
    }

    function test_bond_lost_native_andToken_onANo_goesToTheRequester() public {
        uint256 n = _object(address(0));
        uint256 t = _object(address(token));
        ad.settle(n, requester);
        ad.settle(t, requester);
        assertEq(address(fund).balance, 10 ether - BOND);
        assertEq(token.balanceOf(address(fund)), 1_000e6 - TOKEN_BOND);
        assertEq(requester.balance, BOND);
        assertEq(token.balanceOf(requester), TOKEN_BOND);
    }

    /// A token that refuses the fund for a while: the bond is credited, and anyone can claim it for the fund.
    function test_bond_aRefusedReturnIsCredited_andAnyoneClaimsItForTheFund() public {
        uint256 t = _object(address(token));
        token.setBlocked(address(fund), true);
        ad.settle(t, address(0));
        assertEq(dm.tokenClaimable(address(fund), address(token)), TOKEN_BOND);
        assertEq(token.balanceOf(address(fund)), 1_000e6 - TOKEN_BOND);

        token.setBlocked(address(fund), false);
        vm.prank(stranger);
        dm.claimToken(address(fund), address(token));
        assertEq(token.balanceOf(address(fund)), 1_000e6);
        assertEq(token.balanceOf(stranger), 0);
    }

    /// A token that refuses the fund for good. Nobody can deliver the credit to the fund, so the admin
    /// sends it elsewhere: at once before the timelock, and only the admin.
    function test_claimCredit_aBondTheTokenNeverReturns_theAdminSendsItElsewhere() public {
        uint256 t = _object(address(token));
        token.setBlocked(address(fund), true);
        ad.settle(t, address(0));
        assertEq(dm.tokenClaimable(address(fund), address(token)), TOKEN_BOND);
        vm.expectRevert("blocked");
        dm.claimToken(address(fund), address(token));

        address to = makeAddr("treasury");
        address[2] memory others = [operator, stranger];
        for (uint256 i; i < others.length; ++i) {
            vm.prank(others[i]);
            vm.expectRevert(TwoStepAdmin.NotAdmin.selector);
            fund.claimCredit(address(dm), address(token), others[i]);
        }
        vm.startPrank(admin);
        vm.expectRevert(ObjectionFund.ObjectionFund__ZeroAddress.selector);
        fund.claimCredit(address(dm), address(token), address(0));
        fund.claimCredit(address(dm), address(token), to);
        assertEq(token.balanceOf(to), TOKEN_BOND);
        assertEq(dm.tokenClaimable(address(fund), address(token)), 0);
        vm.expectRevert(DisputeManager.DisputeManager__NothingToClaim.selector);
        fund.claimCredit(address(dm), address(token), to);
        vm.stopPrank();
    }

    /// Under the timelock it waits 24 hours like a withdrawal, and only the proposed recipient is paid.
    function test_claimCredit_underTheTimelock_waits24Hours() public {
        uint256 t = _object(address(token));
        token.setBlocked(address(fund), true);
        ad.settle(t, address(0));
        _activate();
        address to = makeAddr("treasury");
        bytes memory data = abi.encodeCall(fund.claimCredit, (address(dm), address(token), to));
        vm.prank(admin);
        vm.expectRevert(abi.encodeWithSelector(IAdminTimelock.Timelock__NotProposed.selector, keccak256(data)));
        fund.claimCredit(address(dm), address(token), to);

        _propose(data);
        uint256 eta = block.timestamp + 24 hours;
        vm.warp(eta - 1);
        vm.expectRevert(abi.encodeWithSelector(IAdminTimelock.Timelock__TooEarly.selector, eta));
        fund.claimCredit(address(dm), address(token), to);
        vm.warp(eta);
        bytes memory other = abi.encodeCall(fund.claimCredit, (address(dm), address(token), stranger));
        vm.expectRevert(abi.encodeWithSelector(IAdminTimelock.Timelock__NotProposed.selector, keccak256(other)));
        fund.claimCredit(address(dm), address(token), stranger);

        vm.prank(stranger); // a ripe proposal runs for anyone
        fund.claimCredit(address(dm), address(token), to);
        assertEq(token.balanceOf(to), TOKEN_BOND);
        assertEq(token.balanceOf(stranger), 0);
        assertEq(dm.tokenClaimable(address(fund), address(token)), 0);
    }

    /*//////////////////////////////////////////////////////////////
                               RE-ENTRY
    //////////////////////////////////////////////////////////////*/

    /// An operator that is paid by a withdrawal cannot object from inside it.
    function test_reentry_aWithdrawalCannotBeUsedToObject() public {
        ReenteringOperator op = new ReenteringOperator();
        op.arm(fund);
        vm.startPrank(admin);
        fund.setOperator(address(op));
        fund.withdraw(address(0), address(op), 1 ether);
        vm.stopPrank();
        assertEq(bytes4(op.caught()), ReentrancyGuardTransient.ReentrancyGuardReentrantCall.selector);
        assertEq(address(fund).balance, 9 ether);
        assertEq(fund.spentToday(address(0)), 0);
    }

    /// A bond token's hook cannot run a waiting withdrawal while the fund is objecting.
    function test_reentry_aBondTokenCannotRunAWithdrawalMidObjection() public {
        HookedERC20 hooked = new HookedERC20();
        hooked.mint(address(fund), 1_000e6);
        vm.startPrank(admin);
        dm.setBondConfig(address(hooked), PEER, Dispute.BondConfig(TOKEN_BOND, 0));
        fund.setCaps(address(hooked), TOKEN_BOND, TOKEN_BOND);
        vm.stopPrank();
        _activate();
        bytes memory data = abi.encodeCall(fund.withdraw, (address(0), stranger, 10 ether));
        _propose(data);
        vm.warp(block.timestamp + 24 hours);
        hooked.arm(fund, data);

        IOrderPortal.OrderParams memory o = _portalOrder(address(hooked));
        vm.prank(operator);
        fund.objectOrder(o, EVIDENCE, address(hooked), TOKEN_BOND);
        assertEq(bytes4(hooked.caught()), ReentrancyGuardTransient.ReentrancyGuardReentrantCall.selector);
        assertEq(stranger.balance, 0);
        assertEq(address(fund).balance, 10 ether);
    }

    /// Nor can it run a waiting credit claim.
    function test_reentry_aBondTokenCannotRunACreditClaimMidObjection() public {
        HookedERC20 hooked = new HookedERC20();
        hooked.mint(address(fund), 1_000e6);
        vm.startPrank(admin);
        dm.setBondConfig(address(hooked), PEER, Dispute.BondConfig(TOKEN_BOND, 0));
        fund.setCaps(address(hooked), TOKEN_BOND, TOKEN_BOND);
        vm.stopPrank();
        _activate();
        bytes memory data = abi.encodeCall(fund.claimCredit, (address(dm), address(hooked), stranger));
        _propose(data);
        vm.warp(block.timestamp + 24 hours);
        hooked.arm(fund, data);

        IOrderPortal.OrderParams memory o = _portalOrder(address(hooked));
        vm.prank(operator);
        fund.objectOrder(o, EVIDENCE, address(hooked), TOKEN_BOND);
        assertEq(bytes4(hooked.caught()), ReentrancyGuardTransient.ReentrancyGuardReentrantCall.selector);
    }

    /*//////////////////////////////////////////////////////////////
                             ADMIN HANDOVER
    //////////////////////////////////////////////////////////////*/

    function test_admin_handover_theNewAdminHoldsTheBrakes_theOldOneDoesNot() public {
        address next = makeAddr("multisig");
        vm.prank(admin);
        fund.transferAdmin(next);
        vm.prank(stranger);
        vm.expectRevert(TwoStepAdmin.NotPendingAdmin.selector);
        fund.acceptAdmin();
        vm.prank(next);
        fund.acceptAdmin();

        vm.prank(admin);
        vm.expectRevert(TwoStepAdmin.NotAdmin.selector);
        fund.pause();
        vm.prank(admin);
        vm.expectRevert(TwoStepAdmin.NotAdmin.selector);
        fund.withdraw(address(0), admin, 1 ether);
        vm.startPrank(next);
        fund.pause();
        fund.setOperator(address(0));
        fund.withdraw(address(0), next, 1 ether);
        vm.stopPrank();
        assertEq(next.balance, 1 ether);
    }
}
