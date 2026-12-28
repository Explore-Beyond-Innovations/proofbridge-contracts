// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.34;

import {TwoLegWorld} from "test/utils/TwoLegWorld.sol";
import {TestField} from "test/utils/TestField.sol";
import {IEscrow} from "src/interfaces/IEscrow.sol";
import {IAdManager} from "src/interfaces/IAdManager.sol";
import {IOrderPortal} from "src/interfaces/IOrderPortal.sol";
import {IDisputeManager} from "src/interfaces/IDisputeManager.sol";
import {Dispute} from "src/libraries/Dispute.sol";
import {Genesis} from "src/libraries/Genesis.sol";
import {ERC20Mock} from "@openzeppelin/contracts/mocks/token/ERC20Mock.sol";
import {ReentrancyGuardTransient} from "@openzeppelin/contracts/utils/ReentrancyGuardTransient.sol";
import {MockKeyRegistry} from "../mocks/MockKeyRegistry.sol";

/// The attacker: from inside a callback it calls every guarded entry point of one escrow and counts the refusals.
contract Reenter {
    enum Mode {
        Accept, // take the money, do nothing
        Refuse, // revert on receive
        Attack // call back into the escrow
    }

    Mode public mode;
    address public target;
    bool public targetIsAd;

    uint256 public fired; // callbacks that ran the attack
    uint256 public tried; // calls made back into the escrow
    uint256 public refused; // of those, refused by the re-entry guard
    bytes4 public firstOther; // the first answer that was not the guard's
    uint256 public firstOtherAt = type(uint256).max;

    // Calls made only where gas is not capped: an unguarded door, or another contract.
    address[] internal extraTo;
    bytes[] internal extraData;
    bool[] public extraOk;
    bytes[] public extraRet;

    function set(Mode mode_, address target_, bool targetIsAd_) external {
        mode = mode_;
        target = target_;
        targetIsAd = targetIsAd_;
    }

    function addExtra(address to, bytes calldata data) external {
        extraTo.push(to);
        extraData.push(data);
    }

    function extraCount() external view returns (uint256) {
        return extraOk.length;
    }

    receive() external payable {
        if (mode == Mode.Refuse) revert("refused");
        if (mode == Mode.Attack) _fire();
    }

    /// The evil token and the evil module call this from inside the escrow's own call.
    function fire() external {
        if (mode == Mode.Refuse) revert("refused");
        if (mode == Mode.Attack) _fire();
    }

    function _fire() internal {
        // One attack per outer call: the escrow's own nested transfers must not recurse here.
        uint256 busy;
        assembly ("memory-safe") {
            busy := tload(0)
            tstore(0, 1)
        }
        if (busy != 0) return;
        // No target: only the extra calls run (the callback came from outside any escrow call).
        bytes[] memory calls = target == address(0) ? new bytes[](0) : (targetIsAd ? _adCalls() : _portalCalls());
        uint256 ok;
        for (uint256 i = 0; i < calls.length; ++i) {
            (bool success, bytes memory ret) = target.call(calls[i]);
            if (!success && bytes4(ret) == ReentrancyGuardTransient.ReentrancyGuardReentrantCall.selector) {
                ++ok;
            } else if (firstOtherAt == type(uint256).max) {
                firstOtherAt = i;
                firstOther = success ? bytes4(0xffffffff) : bytes4(ret);
            }
        }
        for (uint256 i = 0; i < extraTo.length; ++i) {
            (bool success, bytes memory ret) = extraTo[i].call(extraData[i]);
            extraOk.push(success);
            extraRet.push(ret);
        }
        fired += 1;
        tried += calls.length;
        refused += ok;
        assembly ("memory-safe") {
            tstore(0, 0)
        }
    }

    /// Every `nonReentrant` function of the AdManager, as `test/reentrancy-guards.json` lists them.
    function _adCalls() internal view returns (bytes[] memory c) {
        IAdManager.OrderParams memory p;
        c = new bytes[](15);
        c[0] = abi.encodeCall(IAdManager.createAd, (bytes32(0), address(1), 1, 1, bytes32(uint256(1)), bytes32(0)));
        c[1] = abi.encodeCall(IAdManager.setSettlementSigner, ("", bytes32(0)));
        c[2] = abi.encodeCall(IAdManager.fundAd, ("", 1));
        c[3] = abi.encodeCall(IAdManager.withdrawFromAd, ("", 1, address(this)));
        c[4] = abi.encodeCall(IAdManager.haltSettlement, ());
        c[5] = abi.encodeCall(IAdManager.resumeSettlement, ());
        c[6] = abi.encodeCall(IAdManager.closeAd, ("", address(this)));
        c[7] = abi.encodeCall(IAdManager.lockForOrder, (p, 0));
        c[8] = abi.encodeCall(IAdManager.unlock, (p, bytes32(0), bytes32(0), bytes32(0), "", ""));
        c[9] = abi.encodeCall(IAdManager.claimCancel, (p));
        c[10] = abi.encodeCall(IAdManager.finalizeCancel, (p));
        c[11] = abi.encodeCall(IAdManager.dispute, (p, bytes32(0)));
        c[12] = abi.encodeCall(IAdManager.finalizeDispute, (p));
        c[13] = abi.encodeCall(IEscrow.claim, (address(this), address(1)));
        c[14] = abi.encodeCall(IEscrow.claimTo, (address(1), address(this)));
    }

    /// Every `nonReentrant` function of the OrderPortal.
    function _portalCalls() internal view returns (bytes[] memory c) {
        IOrderPortal.OrderParams memory p;
        c = new bytes[](8);
        c[0] = abi.encodeCall(IOrderPortal.createOrder, (p));
        c[1] = abi.encodeCall(IOrderPortal.unlock, (p, bytes32(0), bytes32(0), bytes32(0), "", ""));
        c[2] = abi.encodeCall(IOrderPortal.claimRefund, (p));
        c[3] = abi.encodeCall(IOrderPortal.finalizeRefund, (p));
        c[4] = abi.encodeCall(IOrderPortal.dispute, (p, bytes32(0)));
        c[5] = abi.encodeCall(IOrderPortal.finalizeDispute, (p));
        c[6] = abi.encodeCall(IEscrow.claim, (address(this), address(1)));
        c[7] = abi.encodeCall(IEscrow.claimTo, (address(1), address(this)));
    }
}

/// A route token that calls the attacker from inside every transfer.
contract EvilToken is ERC20Mock {
    Reenter public hook;

    function setHook(Reenter hook_) external {
        hook = hook_;
    }

    function _update(address from, address to, uint256 value) internal override {
        super._update(from, to, value);
        if (address(hook) != address(0) && from != address(0) && to != address(0)) hook.fire();
    }
}

/// A dispute module that calls the attacker from inside the two calls an escrow makes to it.
contract EvilModule is IDisputeManager {
    Reenter public immutable hook;
    mapping(bytes32 => address) public initiatorOf;
    bool public extensionOpen;

    constructor(Reenter hook_) {
        hook = hook_;
    }

    function setExtensionOpen(bool open) external {
        extensionOpen = open;
    }

    function openDispute(bytes32 orderHash, uint256, address filer, bytes32, address, uint256)
        external
        payable
        returns (uint128)
    {
        initiatorOf[orderHash] = filer;
        hook.fire();
        return 0;
    }

    function settleBond(bytes32 orderHash, address) external {
        delete initiatorOf[orderHash];
        hook.fire();
    }

    function outcomeOf(bytes32 orderHash) external view returns (Dispute.Outcome, bool, address) {
        return (Dispute.Outcome.None, true, initiatorOf[orderHash]);
    }

    function effectiveChallengeDeadline(bytes32) external pure returns (uint256) {
        return 0;
    }

    function isDisputed(bytes32 orderHash) external view returns (bool) {
        return initiatorOf[orderHash] != address(0);
    }

    function extensionWindow(bytes32) external view returns (uint256, uint256) {
        return extensionOpen ? (uint256(0), type(uint256).max) : (uint256(0), uint256(0));
    }
}

/// `TwoLegWorld` plus a native route, an evil-token route, and one trade opener for any token pair.
abstract contract SlitherWorld is TwoLegWorld {
    address internal constant NATIVE = address(0xEeeeeEeeeEeEeeEeEeEeeEEEeeeeEeeeeeeeEEeE);
    uint128 internal constant TOKEN_BOND = 0.05 ether;
    bytes4 internal constant GUARD = ReentrancyGuardTransient.ReentrancyGuardReentrantCall.selector;

    EvilToken internal evil;
    Reenter internal reenter;
    MockKeyRegistry internal keys;
    address internal feePool = makeAddr("fee-pool");

    struct Trade {
        IAdManager.OrderParams pP;
        IOrderPortal.OrderParams pF;
        bytes32 h;
        string adId;
    }

    function _fixture() internal view override returns (string memory) {
        return vm.readFile("../test-vectors/dispute-scenarios.json");
    }

    /// Call first in every test: the base `setUp` is not virtual.
    function _wire() internal {
        evil = new EvilToken();
        reenter = new Reenter();
        keys = MockKeyRegistry(address(adManager.keyRegistry()));
        arbiter = makeAddr("slither-arbiter");
        vm.startPrank(admin);
        adManager.setTokenRoute(NATIVE, block.chainid, _b32(NATIVE));
        portal.setTokenRoute(NATIVE, block.chainid, _b32(NATIVE));
        adManager.setTokenRoute(address(evil), block.chainid, _b32(address(evil)));
        portal.setTokenRoute(address(evil), block.chainid, _b32(address(evil)));
        // An evil-token order posts its bond in the evil token, so the bond's pull calls the hook too.
        dmP.setBondConfig(address(evil), block.chainid, Dispute.BondConfig(TOKEN_BOND, 0));
        dmF.setBondConfig(address(evil), block.chainid, Dispute.BondConfig(TOKEN_BOND, 0));
        dmP.setArbiter(arbiter);
        dmF.setArbiter(arbiter);
        vm.stopPrank();
    }

    function _peer(address adTok) internal view returns (address) {
        return adTok == address(adToken) ? address(orderToken) : adTok;
    }

    /// Fund `who` with `amount` of `token` and approve `spender` (native: deal only).
    function _fund(address who, address token, uint256 amount, address spender) internal {
        if (token == NATIVE) {
            vm.deal(who, who.balance + amount);
        } else {
            ERC20Mock(token).mint(who, amount);
            vm.prank(who);
            ERC20Mock(token).approve(spender, type(uint256).max);
        }
    }

    /// One trade in `adTok` (its peer token on the order leg), both legs opened.
    function _openTrade(address adTok, address bridger_, address orderRecipient_, address adRecipient_, uint256 salt)
        internal
        returns (Trade memory t)
    {
        t = _makerAd(adTok, adRecipient_, salt);
        _params(t, adTok, bridger_, orderRecipient_, adRecipient_, salt);
        _deposit(t, bridger_);
        vm.prank(maker);
        adManager.lockForOrder(t.pP, 0);
    }

    function _makerAd(address adTok, address adRecipient_, uint256 salt) internal returns (Trade memory t) {
        _fund(maker, adTok, amountWei, address(adManager));
        vm.prank(maker);
        t.adId = adManager.createAd{value: adTok == NATIVE ? amountWei : 0}(
            bytes32(salt), adTok, amountWei, block.chainid, _b32(adRecipient_), _b32(maker)
        );
    }

    function _deposit(Trade memory t, address bridger_) internal {
        address orderTok = address(uint160(uint256(t.pF.orderChainToken)));
        _fund(bridger_, orderTok, amountWei, address(portal));
        vm.prank(bridger_);
        portal.createOrder{value: orderTok == NATIVE ? amountWei : 0}(t.pF);
    }

    function _params(
        Trade memory t,
        address adTok,
        address bridger_,
        address orderRecipient_,
        address adRecipient_,
        uint256 salt
    ) internal view {
        (, uint16 lp, uint16 protocol) = adManager.feeConfig();
        uint256 deadline = block.timestamp + 2 days;
        t.pP = IAdManager.OrderParams({
            orderChainToken: _b32(_peer(adTok)),
            adChainToken: _b32(adTok),
            amount: amountWei,
            bridger: _b32(bridger_),
            orderChainId: block.chainid,
            srcOrderPortal: _b32(address(portal)),
            orderRecipient: _b32(orderRecipient_),
            adId: t.adId,
            adCreator: _b32(maker),
            adRecipient: _b32(adRecipient_),
            salt: salt,
            orderDecimals: 18,
            adDecimals: 18,
            deadline: deadline,
            adSettlementSigner: _b32(maker),
            lpFeeBps: lp,
            protocolFeeBps: protocol
        });
        t.pF = IOrderPortal.OrderParams({
            orderChainToken: _b32(_peer(adTok)),
            adChainToken: _b32(adTok),
            amount: amountWei,
            bridger: _b32(bridger_),
            orderRecipient: _b32(orderRecipient_),
            adChainId: block.chainid,
            adManager: _b32(address(adManager)),
            adId: t.adId,
            adCreator: _b32(maker),
            adRecipient: _b32(adRecipient_),
            salt: salt,
            orderDecimals: 18,
            adDecimals: 18,
            deadline: deadline,
            adSettlementSigner: _b32(maker),
            lpFeeBps: lp,
            protocolFeeBps: protocol
        });
        t.h = adManager.hashOrderPublic(t.pP);
        assertEq(t.h, portal.hashOrderPublic(t.pF), "one hash, two legs");
    }

    function _unlockAd(Trade memory t, string memory label) internal {
        vm.prank(sender);
        adManager.unlock(t.pP, TestField.fe(label), bytes32(uint256(5)), Genesis.ROOT, hex"", hex"");
    }

    function _unlockOrder(Trade memory t, string memory label) internal {
        vm.prank(sender);
        portal.unlock(t.pF, TestField.fe(label), bytes32(uint256(6)), Genesis.ROOT, hex"", hex"");
    }

    /// The bond `who` must post on a leg of `t`, dealt and approved, and its native part.
    function _bondFor(Trade memory t, address who, bool adLeg) internal returns (uint256 value) {
        address tok = address(uint160(uint256(adLeg ? t.pP.adChainToken : t.pF.orderChainToken)));
        (address bondToken, uint256 bond) = (adLeg ? dmP : dmF).routeBond(block.chainid, tok, amountWei);
        if (bondToken == address(0)) {
            vm.deal(who, who.balance + bond);
            return bond;
        }
        _fund(who, bondToken, bond, address(adLeg ? dmP : dmF));
    }

    function _disputeAd(Trade memory t, address who) internal {
        uint256 value = _bondFor(t, who, true);
        if (block.timestamp < t.pP.deadline) vm.warp(t.pP.deadline);
        vm.prank(who);
        adManager.dispute{value: value}(t.pP, bytes32("evidence"));
    }

    function _disputeOrder(Trade memory t, address who) internal {
        uint256 value = _bondFor(t, who, false);
        if (block.timestamp < t.pF.deadline) vm.warp(t.pF.deadline);
        vm.prank(who);
        portal.dispute{value: value}(t.pF, bytes32("evidence"));
    }

    /// Past both the request's wait and the dispute period of a leg.
    function _warpPastDispute(Trade memory t, bool adLeg) internal {
        (, uint64 requestEnds) = adLeg ? adManager.claims(t.h) : portal.claims(t.h);
        uint256 end = (adLeg ? dmP : dmF).effectiveChallengeDeadline(t.h);
        vm.warp(end > requestEnds ? end : requestEnds);
    }

    /// Every call the attacker made from its callback was refused by the guard, and it did run.
    function _assertAllRefused(uint256 firedAtLeast, string memory where) internal view {
        assertGe(reenter.fired(), firedAtLeast, string.concat(where, ": the callback never ran"));
        assertEq(
            reenter.firstOtherAt(),
            type(uint256).max,
            string.concat(where, ": a re-entry got past the guard, answer ", vm.toString(reenter.firstOther()))
        );
        assertEq(reenter.refused(), reenter.tried(), string.concat(where, ": refused == tried"));
        assertGt(reenter.tried(), 0, string.concat(where, ": nothing was tried"));
    }

    function _assertAllRefusedBy(Reenter r, uint256 firedAtLeast, string memory where) internal view {
        assertGe(r.fired(), firedAtLeast, string.concat(where, ": the callback never ran"));
        assertEq(r.firstOtherAt(), type(uint256).max, string.concat(where, ": a re-entry got past the guard"));
        assertEq(r.refused(), r.tried(), string.concat(where, ": refused == tried"));
        assertGt(r.tried(), 0, string.concat(where, ": nothing was tried"));
    }

    function _st(address escrow, bytes32 h) internal view returns (IEscrow.Status s) {
        (s,,,) = IEscrow(escrow).orders(h);
    }
}
