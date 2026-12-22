// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.34;

import {adIdOf} from "./utils/AdIds.sol";
import {Artifacts, IBLSKeyRegistryFull} from "test/utils/Artifacts.sol";
import {TestField} from "test/utils/TestField.sol";
import {OwnerAuthVectors} from "test/utils/OwnerAuthVectors.sol";

import {IEscrow} from "src/interfaces/IEscrow.sol";
import {IAdManager} from "src/interfaces/IAdManager.sol";
import {Dispute} from "src/libraries/Dispute.sol";
import {MockRootVerifier} from "./mocks/MockRootVerifier.sol";
import {AdManagerCancellationTest} from "./Cancellation.t.sol";
import {DisputeTest} from "./Dispute.t.sol";
import {stdJson} from "forge-std/StdJson.sol";
import {IKeyRegistry} from "src/interfaces/IKeyRegistry.sol";
import {IBLSKeyRegistry} from "src/interfaces/IBLSKeyRegistry.sol";
import {KeyMessages} from "src/libraries/KeyMessages.sol";
import {RouteTiming} from "src/libraries/RouteTiming.sol";
import {AdManagerTest} from "./Admanager.t.sol";
import {statusOf} from "test/utils/OrderStatus.sol";
import {Genesis} from "../src/libraries/Genesis.sol";

/*//////////////////////////////////////////////////////////////
       #422 — the maker's settlement halt, under two clocks
//////////////////////////////////////////////////////////////*/

/// One custody-key transaction stops every NEW lock against the maker's ads. It voids nothing
/// already locked: a locked order's co-signed payout still lands until its cutoff, and its cancel
/// and dispute run their ordinary clocks. (The halt used to refuse the payout too, which let a
/// maker paid on the order chain block the bridger's half; there is no evidence door to undo that.)
contract SettlementHaltTest is AdManagerCancellationTest {
    bytes32 internal constant ROOT = bytes32(uint256(5));

    function _unlock(IAdManager.OrderParams memory p, string memory nullifier) internal {
        vm.prank(bridger);
        adManager.unlock(p, TestField.fe(nullifier), ROOT, Genesis.ROOT, hex"", hex"");
    }

    function _halt() internal {
        vm.prank(maker);
        adManager.haltSettlement();
    }

    function _resume() internal {
        vm.prank(maker);
        adManager.resumeSettlement();
    }

    /// A second order on the funded ad, not yet locked.
    function _second(uint256 salt) internal view returns (IAdManager.OrderParams memory q) {
        q = _defaultParams(lastAdId);
        q.amount = 60 ether;
        q.salt = salt;
    }

    /*//////////////////////////// the switch ////////////////////////////*/

    function test_halt_refusesNewLocks_resumeAdmitsThem() public {
        _lock(1);
        IAdManager.OrderParams memory q = _second(2);

        vm.expectEmit(true, true, true, true);
        emit IAdManager.SettlementHalted(maker);
        _halt();
        assertTrue(adManager.halted(maker));

        vm.prank(maker);
        vm.expectRevert(abi.encodeWithSelector(IAdManager.AdManager__Halted.selector, maker));
        adManager.lockForOrder(q, 0);
        assertEq(uint256(statusOf(address(adManager), adManager.hashOrderPublic(q))), uint256(IEscrow.Status.None));

        vm.expectEmit(true, true, true, true);
        emit IAdManager.SettlementResumed(maker);
        _resume();
        assertFalse(adManager.halted(maker));
        vm.prank(maker);
        bytes32 hq = adManager.lockForOrder(q, 0);
        assertEq(uint256(statusOf(address(adManager), hq)), uint256(IEscrow.Status.Open));
    }

    /// The ad's operator locks in the maker's place, so the maker's halt stops it too.
    function test_halt_refusesTheOperatorsLock_resumeAdmitsIt() public {
        _lock(3);
        address operator = makeAddr("operator");
        vm.prank(maker);
        adManager.setAdOperator(lastAdId, operator);
        IAdManager.OrderParams memory q = _second(4);

        _halt();
        vm.prank(operator);
        vm.expectRevert(abi.encodeWithSelector(IAdManager.AdManager__Halted.selector, maker));
        adManager.lockForOrder(q, 0);

        _resume();
        vm.prank(operator);
        adManager.lockForOrder(q, 0);
    }

    /// The rule the two clocks rest on: an order locked before the halt still pays its bridger.
    function test_halt_aLockedOrderStillUnlocks() public {
        (IAdManager.OrderParams memory p, bytes32 h) = _lock(5);
        _halt();
        _unlock(p, "N1");
        assertEq(uint256(statusOf(address(adManager), h)), uint256(IEscrow.Status.Filled));
        assertEq(adToken.balanceOf(recipient), 60 ether, "the bridger's recipient is paid");
    }

    function test_halt_isKeyedByMaker_someoneElsesHaltChangesNothing() public {
        _lock(6);
        vm.prank(bridger);
        adManager.haltSettlement();
        IAdManager.OrderParams memory q = _second(7);
        vm.prank(maker);
        adManager.lockForOrder(q, 0);
    }

    /// A runbook that fires the halt twice is not an error, and the second halt still refuses.
    function test_halt_isIdempotent_secondHaltStillRefuses() public {
        _lock(8);
        IAdManager.OrderParams memory q = _second(9);
        _halt();
        vm.warp(block.timestamp + 100);
        _halt();
        vm.prank(maker);
        vm.expectRevert(abi.encodeWithSelector(IAdManager.AdManager__Halted.selector, maker));
        adManager.lockForOrder(q, 0);
    }

    function test_resume_refusedWhenNotHalted() public {
        vm.prank(maker);
        vm.expectRevert(IAdManager.AdManager__NotHalted.selector);
        adManager.resumeSettlement();
    }

    /// An incident lever is never pause-gated (the same rule as `setSettlementSigner`).
    function test_halt_andResume_workWhilePaused() public {
        vm.prank(admin);
        adManager.pause();
        _halt();
        _resume();
    }

    /*//////////////////////////// the clocks do not move ////////////////////////////*/

    /// A halt, at any point of the order's life, moves neither end of its window: the unlock is
    /// accepted up to the second before the cancel can finalize, and the cancel finalizes there.
    function test_halt_movesNoClock_unlockUntilTheDeadline_cancelAfterTheWait() public {
        (IAdManager.OrderParams memory p, bytes32 h) = _lock(10);
        (IAdManager.OrderParams memory q, bytes32 hq) =
            _openOrder(lastAdId, address(adToken), 60 ether, 11, bridger, recipient);
        uint256 end = p.deadline + 1 hours;
        uint256 balanceBefore = _balance();
        uint256 leaves = adManager.getMerkleLeafCount();

        _halt();
        vm.warp(p.deadline - 1);
        _unlock(q, "N1"); // the halted maker's order still pays in the last second before the deadline
        assertEq(uint256(statusOf(address(adManager), hq)), uint256(IEscrow.Status.Filled));
        _claim(p);
        _resume();
        _halt();
        assertEq(adManager.cancelFinalizesAt(p), end, "the view is the claim's end");

        vm.warp(end - 1);
        vm.expectRevert(abi.encodeWithSelector(IEscrow.Escrow__TooEarly.selector, end));
        adManager.finalizeCancel(p);

        vm.warp(end);
        vm.expectRevert(abi.encodeWithSelector(IEscrow.Escrow__OrderExpired.selector, p.deadline));
        _unlock(p, "N2");
        adManager.finalizeCancel(p);
        assertEq(uint256(statusOf(address(adManager), h)), uint256(IEscrow.Status.Cancelled));
        assertEq(adManager.getMerkleLeafCount(), leaves, "no leaf");
        assertEq(_locked(), 0);
        assertEq(adManager.inFlightOf(p.adSettlementSigner), 0);
        assertLt(_balance(), balanceBefore, "the unlocked order left the ad");
    }

    /// The mock registry's levers (a kill, a shorten, a re-pin) move no clock either.
    function test_keyLevers_moveNoClock() public {
        (IAdManager.OrderParams memory p, bytes32 h) = _lock(12);
        keyRegistry.setSlotExpiry(p.adSettlementSigner, 1, 0);
        vm.warp(block.timestamp + 10);
        keyRegistry.setRepin(p.adSettlementSigner, h, 0, 1);
        adManager.repinOrder(p);
        keyRegistry.setSlotExpiry(p.adSettlementSigner, 0, uint64(block.timestamp)); // the kill
        _claim(p);
        assertEq(adManager.cancelFinalizesAt(p), p.deadline + 1 hours);
        vm.warp(p.deadline + 1 hours);
        adManager.finalizeCancel(p);
    }
}

/// The dispute door runs the module's clock and nothing else: no lever the maker holds lengthens it.
contract SettlementHaltDisputeTest is DisputeTest {
    /// One second before `disputeFinalizesAt` finalize is refused; at it, finalize lands.
    function _finalizesExactlyAt(IAdManager.OrderParams memory p, bytes32 h) internal {
        uint256 at = adManager.disputeFinalizesAt(p);
        assertGt(at, 0, "disputed");
        assertEq(at, dm.effectiveChallengeDeadline(h), "the view is the module's deadline");
        vm.warp(at - 1);
        vm.expectRevert(abi.encodeWithSelector(IEscrow.Escrow__DisputeNotResolved.selector, h));
        adManager.finalizeDispute(p);
        vm.warp(at);
        adManager.finalizeDispute(p);
        assertEq(uint256(statusOf(address(adManager), h)), uint256(IEscrow.Status.Cancelled));
        assertEq(adManager.disputeFinalizesAt(p), 0, "terminal");
    }

    /// D4: not disputed reads 0, like `cancelFinalizesAt` off `Claimed`.
    function test_d4_disputeFinalizesAt_isZeroWhenNotDisputed() public {
        (IAdManager.OrderParams memory p,) = _lockedOrder(30);
        assertEq(adManager.disputeFinalizesAt(p), 0);
    }

    /// D4: the effective challenge deadline itself, and finalize agrees to the second.
    function test_d4_disputeFinalizesAt_isTheChallengeDeadline() public {
        (IAdManager.OrderParams memory p, bytes32 h) = _lockedOrder(31);
        _file(p, filer);
        _finalizesExactlyAt(p, h);
    }

    /// A halt in the order's life adds nothing, unruled or ruled either way.
    function test_d4_disputeFinalizesAt_halted_addsNothing() public {
        (IAdManager.OrderParams memory p, bytes32 h) = _lockedOrder(32);
        _file(p, filer);
        uint256 until_ = dm.effectiveChallengeDeadline(h);
        vm.prank(maker);
        adManager.haltSettlement();
        assertEq(adManager.disputeFinalizesAt(p), until_);
        vm.warp(block.timestamp + 30 minutes);
        vm.prank(arbiter);
        dm.resolveDispute(h, Dispute.Outcome.TradeProceeds);
        assertEq(
            adManager.disputeFinalizesAt(p),
            block.timestamp + 24 hours,
            "the extension runs from the answer; the halt adds nothing"
        );
        _finalizesExactlyAt(p, h);
    }

    /// A no ends the dispute at once: what is left is the request's own wait, halted or not.
    function test_d4_disputeFinalizesAt_aNo_halted_isTheRequestsOwnWait() public {
        (IAdManager.OrderParams memory p, bytes32 h) = _lockedOrder(33);
        vm.prank(maker);
        adManager.haltSettlement();
        _file(p, filer);
        vm.prank(arbiter);
        dm.resolveDispute(h, Dispute.Outcome.MutualRefund);
        (, uint64 requestEnds) = adManager.claims(h);
        assertEq(adManager.disputeFinalizesAt(p), requestEnds);
        uint256 before = adToken.balanceOf(recipient);
        vm.warp(requestEnds - 1);
        vm.expectRevert(abi.encodeWithSelector(IEscrow.Escrow__TooEarly.selector, requestEnds));
        adManager.finalizeDispute(p);
        vm.warp(requestEnds);
        adManager.finalizeDispute(p);
        assertEq(adToken.balanceOf(recipient), before, "no ruling pays the counterparty");
    }

    /// D4: a pause after the filing moves nothing: the time is plain.
    function test_d4_disputeFinalizesAt_aPauseMovesNothing() public {
        (IAdManager.OrderParams memory p, bytes32 h) = _lockedOrder(34);
        _file(p, filer);
        uint256 before = adManager.disputeFinalizesAt(p);
        vm.prank(admin);
        adManager.pause();
        vm.warp(block.timestamp + 2 hours);
        vm.prank(admin);
        adManager.unpause();
        assertEq(adManager.disputeFinalizesAt(p), before);
        _finalizesExactlyAt(p, h);
    }

    /// The fallback (no ruling) finalizes at the module's window, from the fixture's own constants:
    /// max(filed + CHALLENGE, deadline + buffer), halted or not.
    function test_finalizeDispute_fallback_finalizesAtTheModulesWindow_whenHalted() public {
        (IAdManager.OrderParams memory p, bytes32 h) = _lockedOrder(21);
        vm.prank(maker);
        adManager.haltSettlement();
        _file(p, filer);
        uint256 filed = block.timestamp;
        uint256 until_ = filed + CHALLENGE > p.deadline + 1 hours ? filed + CHALLENGE : p.deadline + 1 hours;
        assertEq(dm.effectiveChallengeDeadline(h), until_, "the fixture's arithmetic matches the module's");
        _finalizesExactlyAt(p, h);
    }

    /// A halted maker's disputed order still pays on the co-signed unlock.
    function test_haltedMaker_disputedOrder_stillUnlocks() public {
        (IAdManager.OrderParams memory p, bytes32 h) = _lockedOrder(22);
        _file(p, filer);
        vm.prank(maker);
        adManager.haltSettlement();
        _extendAndUnlock(p, h);
        assertEq(uint256(statusOf(address(adManager), h)), uint256(IEscrow.Status.Filled));
        assertFalse(dm.isDisputed(h));
    }
}

/*//////////////////////////////////////////////////////////////
        the escrow against the REAL key registry
//////////////////////////////////////////////////////////////*/

/// The mock above restates the registry's predicate, so it proves wiring and nothing about what the
/// registry stores. The fixture below runs an escrow against `BLSKeyRegistry` itself, with the
/// vector maker's slots, and uses the retirement the protocol actually sends: `setValidUntil(.., 1)`.
abstract contract RealRegistryFixture is AdManagerTest {
    using stdJson for string;

    uint256 constant VECTOR_CHAIN_ID = 11155111;
    address constant REGISTRY = 0x1111111111111111111111111111111111111111;

    string internal v;
    IBLSKeyRegistryFull internal registry;
    bytes32 internal account;
    bytes32 internal keysDomain;

    /// Per test, not in `setUp`: the inherited suites keep running against the mock.
    function _realRegistry() internal {
        // Foundry's clock starts at second 1 — the very date a kill names. Start in 2023 instead.
        vm.warp(1_700_000_000);
        v = vm.readFile("../test-vectors/bls-encodings.json");
        address impl = Artifacts.blsKeyRegistry(address(this), "testnet");
        vm.etch(REGISTRY, address(impl).code);
        vm.store(REGISTRY, bytes32(0), bytes32(uint256(uint160(address(this)))));
        registry = IBLSKeyRegistryFull(REGISTRY);
        keysDomain = registry.domainSeparator();
        account = v.readBytes32(".slots.bridgerOnSepolia.account");
        // Two slots, so a kill of one leaves `hasUsableSlot` true: the state the attack needs.
        _registerSlot(0);
        _registerSlot(1);
        _approveMaker();
        vm.prank(admin);
        adManager.setKeyRegistry(IKeyRegistry(REGISTRY));
    }

    /// The vector account signs for the fixture's maker, so it approves that maker (signer consent).
    function _approveMaker() internal onVectorChain {
        IBLSKeyRegistry.OwnerAuth memory auth;
        auth.legs = new IBLSKeyRegistry.KeyLeg[](1);
        auth.legs[0] = IBLSKeyRegistry.KeyLeg(VECTOR_CHAIN_ID, bytes32(uint256(uint160(REGISTRY))), 0);
        uint64 deadline = uint64(block.timestamp + 1 hours);
        bytes32 legs = keccak256(abi.encode(KeyMessages.KEY_LEG_TYPEHASH, VECTOR_CHAIN_ID, auth.legs[0].registry, 0));
        bytes32 structHash = keccak256(
            abi.encode(
                KeyMessages.APPROVE_MAKER_TYPEHASH,
                account,
                _b32(maker),
                true,
                keccak256(abi.encodePacked(legs)),
                deadline
            )
        );
        (uint8 sv, bytes32 r, bytes32 ss) = vm.sign(
            uint256(v.readBytes32(".keys.bridgerWallet.sk")),
            keccak256(abi.encodePacked(hex"1901", keysDomain, structHash))
        );
        auth.sig = abi.encodePacked(r, ss, sv);
        registry.approveMaker(account, _b32(maker), true, auth, 0, deadline);
    }

    /*//////////////////////////// vector helpers ////////////////////////////*/

    /// The vector digests bind the Sepolia chain id; the escrow keeps the runtime one.
    modifier onVectorChain() {
        uint256 cid = block.chainid;
        vm.chainId(VECTOR_CHAIN_ID);
        _;
        vm.chainId(cid);
    }

    /// The vector account is the EVM-home bridger, so each registration is signed here at the current
    /// clock (a RegisterKey expires, review D2); key i and its PoP are the vector's slot i at nonce i.
    function _registerSlot(uint256 i) internal onVectorChain {
        string memory path = string.concat(".slots.bridgerOnSepolia.registrations[", vm.toString(i), "]");
        bytes memory pk = v.readBytes(string.concat(path, ".pkNative"));
        uint64 deadline = uint64(vm.getBlockTimestamp() + 1 hours);
        registry.register(
            account,
            _signedRegister(keccak256(pk), i, deadline),
            pk,
            v.readBytes(string.concat(path, ".pop")),
            i,
            deadline
        );
    }

    function _signedRegister(bytes32 key, uint256 nonce, uint64 deadline)
        internal
        view
        returns (IBLSKeyRegistry.OwnerAuth memory auth)
    {
        auth.legs = new IBLSKeyRegistry.KeyLeg[](1);
        auth.legs[0] = IBLSKeyRegistry.KeyLeg(VECTOR_CHAIN_ID, bytes32(uint256(uint160(REGISTRY))), nonce);
        bytes32 legs =
            keccak256(abi.encode(KeyMessages.KEY_LEG_TYPEHASH, VECTOR_CHAIN_ID, auth.legs[0].registry, nonce));
        bytes32 structHash = keccak256(
            abi.encode(KeyMessages.REGISTER_KEY_TYPEHASH, account, key, keccak256(abi.encodePacked(legs)), deadline)
        );
        (uint8 sv, bytes32 r, bytes32 ss) = vm.sign(
            uint256(v.readBytes32(".keys.bridgerWallet.sk")),
            keccak256(abi.encodePacked(hex"1901", keysDomain, structHash))
        );
        auth.sig = abi.encodePacked(r, ss, sv);
    }

    /// `ownerAuth.bridger.retire` vectors: index = key*2 + (retire ? 0 : 1); a retire names `1`.
    function _setValidUntil(uint32 key, bool retire) internal onVectorChain {
        string memory path =
            string.concat(".ownerAuth.bridger.retire[", vm.toString(uint256(key) * 2 + (retire ? 0 : 1)), "]");
        registry.setValidUntil(
            account, OwnerAuthVectors.auth(v, path), OwnerAuthVectors.key(v, path), retire ? 1 : _graceTs()
        );
    }

    /// Plan 12 C: the account's RepinOrder consent (`fromSlot` → `toSlot`) for `orderHash`, filed on the
    /// real registry at the (account, order) pair's `nonce`.
    function _approveRepin(bytes32 orderHash, uint32 fromSlot, uint32 toSlot, uint64 nonce) internal onVectorChain {
        IBLSKeyRegistry.OwnerAuth memory auth;
        auth.legs = new IBLSKeyRegistry.KeyLeg[](1);
        auth.legs[0] = IBLSKeyRegistry.KeyLeg(VECTOR_CHAIN_ID, bytes32(uint256(uint160(REGISTRY))), nonce);
        bytes32 legs =
            keccak256(abi.encode(KeyMessages.KEY_LEG_TYPEHASH, VECTOR_CHAIN_ID, auth.legs[0].registry, nonce));
        bytes32 structHash = keccak256(
            abi.encode(
                KeyMessages.REPIN_ORDER_TYPEHASH,
                account,
                orderHash,
                fromSlot,
                toSlot,
                keccak256(abi.encodePacked(legs))
            )
        );
        (uint8 sv, bytes32 r, bytes32 ss) = vm.sign(
            uint256(v.readBytes32(".keys.bridgerWallet.sk")),
            keccak256(abi.encodePacked(hex"1901", keysDomain, structHash))
        );
        auth.sig = abi.encodePacked(r, ss, sv);
        registry.approveRepin(account, orderHash, fromSlot, toSlot, auth, nonce);
    }

    function _graceTs() internal view returns (uint64) {
        return uint64(vm.parseUint(v.readString(".slots.graceTs")));
    }

    /// An ad whose settlement signer is the vector account, funded, and one lock on it.
    function _lockAs(uint256 salt) internal returns (IAdManager.OrderParams memory p) {
        return _lockAsUntil(salt, 0);
    }

    /// `_lockAs` with a chosen deadline (`0` keeps the default).
    function _lockAsUntil(uint256 salt, uint256 deadline) internal returns (IAdManager.OrderParams memory p) {
        p = _orderAs(salt, deadline);
        vm.prank(maker);
        adManager.lockForOrder(p, 0);
    }

    /// The ad and the order params of `_lockAsUntil`, without the lock.
    function _orderAs(uint256 salt, uint256 deadline) internal returns (IAdManager.OrderParams memory p) {
        vm.startPrank(admin);
        adManager.setPeerEscrow(orderChainId, _b32(orderPortal));
        adManager.setTokenRoute(address(adToken), orderChainId, _b32(orderToken));
        vm.stopPrank();
        vm.startPrank(maker);
        adToken.approve(address(adManager), initAmt + fundAmt);
        string memory adId =
            adManager.createAd(bytes32(salt), address(adToken), initAmt, orderChainId, _b32(adRecipient), account);
        adManager.fundAd(adId, fundAmt);
        vm.stopPrank();

        p = _defaultParams(adId);
        p.amount = 60 ether;
        p.salt = salt;
        p.adSettlementSigner = account;
        if (deadline != 0) p.deadline = deadline;
    }
}

contract SettlementHaltRealRegistryTest is RealRegistryFixture, AdManagerCancellationTest {
    /// The standard kill after the lock, a second slot still live: the cancel keeps its own clock.
    function test_realRegistry_killAfterTheLock_ordinaryTiming() public {
        _realRegistry();
        IAdManager.OrderParams memory p = _lockAs(1);
        vm.warp(block.timestamp + 10);
        _setValidUntil(0, true);
        assertTrue(registry.hasUsableSlot(account), "the second slot keeps the identity usable");
        _claim(p);
        assertEq(adManager.cancelFinalizesAt(p), p.deadline + 1 hours);
        vm.warp(p.deadline + 1 hours - 1);
        vm.expectRevert(abi.encodeWithSelector(IEscrow.Escrow__TooEarly.selector, p.deadline + 1 hours));
        adManager.finalizeCancel(p);
        vm.warp(p.deadline + 1 hours);
        adManager.finalizeCancel(p);
    }

    /// Plan 12 C: the signer's consent filed on the real registry moves the pin through the escrow,
    /// once; a dead pin moves the same way (kill, then re-pin). Neither moves the cancel's clock.
    function test_realRegistry_approveRepin_movesThePinOnce_aDeadPinMovesToo() public {
        _realRegistry();
        IAdManager.OrderParams memory p = _lockAs(3);
        bytes32 h = adManager.hashOrderPublic(p);
        vm.expectRevert(abi.encodeWithSelector(IAdManager.AdManager__NoRepin.selector, h));
        adManager.repinOrder(p);
        _approveRepin(h, 0, 1, 0);
        adManager.repinOrder(p);
        (,,, uint32 pin) = adManager.orders(h);
        assertEq(pin, 1, "the consent moved the pin");
        // A second consent, back to slot 0, is filed and refused: one re-pin per order.
        _approveRepin(h, 1, 0, 1);
        vm.expectRevert(abi.encodeWithSelector(IAdManager.AdManager__NoRepin.selector, h));
        adManager.repinOrder(p);
        _claim(p);
        assertEq(adManager.cancelFinalizesAt(p), p.deadline + 1 hours);

        // A second order: kill its pin, then the consent moves it to the live slot.
        vm.warp(1_700_000_000);
        IAdManager.OrderParams memory q = _lockAs(4);
        bytes32 hq = adManager.hashOrderPublic(q);
        vm.warp(block.timestamp + 10);
        _setValidUntil(0, true);
        _approveRepin(hq, 0, 1, 0);
        adManager.repinOrder(q);
        (,,, uint32 pinQ) = adManager.orders(hq);
        assertEq(pinQ, 1, "the dead pin moved to the live slot");
        _claim(q);
        vm.warp(q.deadline + 1 hours);
        adManager.finalizeCancel(q);
    }

    /// Plan 12 C: a slot killed before the lock cannot be pinned; the live slot can.
    function test_realRegistry_killBeforeTheLock_cannotBePinned() public {
        _realRegistry();
        vm.warp(block.timestamp + 10);
        _setValidUntil(0, true);
        vm.warp(block.timestamp + 10);
        IAdManager.OrderParams memory p = _orderAs(2, 0);
        vm.prank(maker);
        vm.expectRevert(abi.encodeWithSelector(IAdManager.AdManager__SlotNotUsable.selector, account, uint32(0)));
        adManager.lockForOrder(p, 0);
        vm.prank(maker);
        adManager.lockForOrder(p, 1);
        _claim(p);
        vm.warp(p.deadline + 1 hours);
        adManager.finalizeCancel(p);
    }

    /// D17a: a kill, an at-cap registration and a lock in the same second. The killed slot is dead in
    /// its own second, so the lock cannot pin it, and it is not pruned to make room.
    function test_realRegistry_sameSecondKillPruneAndLock_deadSlotUnpinnable() public {
        _realRegistry();
        for (uint256 i = 2; i < 5; i++) {
            _registerSlot(i);
        }
        address[] memory guards = new address[](1);
        guards[0] = address(adManager);
        registry.setPositionGuards(guards);
        _setValidUntil(0, true);
        vm.expectRevert(IBLSKeyRegistry.RegistryFull.selector);
        _registerSlot(5);
        IAdManager.OrderParams memory p = _orderAs(13, 0);
        vm.prank(maker);
        vm.expectRevert(abi.encodeWithSelector(IAdManager.AdManager__SlotNotUsable.selector, account, uint32(0)));
        adManager.lockForOrder(p, 0);
        vm.prank(maker);
        adManager.lockForOrder(p, 1);
    }

    /// #453 D4: the budget. An order's co-signed payout is accepted until at most
    /// `MAX_ORDER_WINDOW + MAX_BUFFER` after its lock, and the verifier needs the pinned slot's record
    /// for all of it; that has to fall inside the registry's memory of a dead slot.
    function test_453_theOrderSpanFitsTheRegistryMemory() public {
        _realRegistry();
        uint256 span = uint256(RouteTiming.MAX_ORDER_WINDOW) + uint256(RouteTiming.MAX_BUFFER);
        assertLt(span, uint256(registry.GRACE_PERIOD()), "order span must stay under the registry's grace");
    }

    /// #453 D4: at the full span (a 7-day order, a 1-day buffer) a slot killed right after the lock
    /// is still on record one second before the order's cutoff, even when the maker registers at
    /// the cap to force a prune: the kill cannot erase the key the bridger's package names.
    function test_453_realRegistry_aKilledPinOutlivesTheFullOrderSpan() public {
        _realRegistry();
        for (uint256 i = 2; i < 5; i++) {
            _registerSlot(i);
        }
        address[] memory guards = new address[](1);
        guards[0] = address(adManager);
        registry.setPositionGuards(guards);
        uint64 maxBuffer = RouteTiming.MAX_BUFFER;
        _setTiming(RouteTiming.Timing(25 minutes, maxBuffer));

        uint64 lockedAt = uint64(vm.getBlockTimestamp());
        IAdManager.OrderParams memory p = _lockAsUntil(20, lockedAt + RouteTiming.MAX_ORDER_WINDOW);
        bytes32 commitment = registry.commitmentAsOf(account, 0, lockedAt);
        vm.warp(vm.getBlockTimestamp() + 1);
        _setValidUntil(0, true);
        _claim(p);

        vm.warp(p.deadline + maxBuffer - 1);
        vm.expectRevert(IBLSKeyRegistry.RegistryFull.selector);
        _registerSlot(5);
        assertEq(registry.commitmentAsOf(account, 0, lockedAt), commitment, "the pinned key is still on record");
        vm.warp(p.deadline + maxBuffer);
        adManager.finalizeCancel(p);
    }

    /*//////////////////////// #464: one key registry ////////////////////////*/

    /// The order chain's verifier checks co-signatures against `on`.
    function _verifierOn(address on) internal {
        address v = Artifacts.counterpartyVerifier(on);
        vm.prank(admin);
        adManager.setRootVerifier(orderChainId, v, bytes32(0), "");
    }

    /// #464: no new order while the escrow and the order chain's verifier read different registries.
    function test_464_splitRefusesTheLock() public {
        _realRegistry();
        _verifierOn(address(keyRegistry)); // the verifier reads the mock; the escrow reads REGISTRY
        IAdManager.OrderParams memory p = _orderAs(20, 0);
        vm.expectRevert(
            abi.encodeWithSelector(
                IAdManager.AdManager__RegistrySplit.selector, orderChainId, REGISTRY, address(keyRegistry)
            )
        );
        vm.prank(maker);
        adManager.lockForOrder(p, 0);
    }

    /// #465: an escrow-only swap after the lock leaves the order on the registry it locked under: its
    /// re-pin consent is read there, not from the registry wired now.
    function test_465_escrowOnlySwap_theOrderKeepsItsRegistry() public {
        _realRegistry();
        _verifierOn(REGISTRY);
        IAdManager.OrderParams memory p = _lockAs(24);
        bytes32 h = adManager.hashOrderPublic(p);
        vm.prank(admin);
        adManager.setKeyRegistry(IKeyRegistry(address(keyRegistry))); // live: the mock
        keyRegistry.setRepin(account, h, 0, 1); // a consent on the live registry is not the order's
        vm.expectRevert(abi.encodeWithSelector(IAdManager.AdManager__NoRepin.selector, h));
        adManager.repinOrder(p);
        _approveRepin(h, 0, 1, 0);
        adManager.repinOrder(p);
        _claim(p);
        assertEq(adManager.cancelFinalizesAt(p), p.deadline + 1 hours);
        vm.warp(p.deadline + 1 hours);
        adManager.finalizeCancel(p);
    }

    /// #464: after a full migration, a new order locks on the new pair; the order locked before it
    /// keeps its snapshot and its clock.
    function test_464_fullMigration_newOrdersLock_oldOrderKeepsItsClock() public {
        _realRegistry();
        _verifierOn(REGISTRY);
        IAdManager.OrderParams memory p = _lockAs(22);
        uint32 before = adManager.registryEpoch();
        vm.prank(admin);
        adManager.setKeyRegistry(IKeyRegistry(address(keyRegistry)));
        _verifierOn(address(keyRegistry));
        assertEq(adManager.registryEpoch(), before + 1, "the swap opened one epoch");
        assertEq(address(adManager.registryAt(before + 1)), address(keyRegistry), "holding the new registry");
        _claim(p);
        assertEq(adManager.cancelFinalizesAt(p), p.deadline + 1 hours, "the old order keeps its clock");
        // Keys and maker approvals are per registry: the signer files both again on the new one.
        keyRegistry.set(account, true);
        keyRegistry.approve(account, _b32(maker), true);
        IAdManager.OrderParams memory q = _orderAs(23, 0);
        vm.prank(maker);
        adManager.lockForOrder(q, 0); // the new order locks on the new pair
    }
}

/// The dispute door against the real registry: a kill of the pinned key moves nothing.
contract SettlementHaltDisputeRealRegistryTest is RealRegistryFixture, DisputeTest {
    function setUp() public override(AdManagerTest, DisputeTest) {
        DisputeTest.setUp();
    }

    function test_realRegistry_killBeforeTheChallengeDeadline_fallbackKeepsItsClock() public {
        _realRegistry();
        IAdManager.OrderParams memory p = _lockAs(11);
        bytes32 h = adManager.hashOrderPublic(p);
        // Filed at the deadline: the dispute period outruns the request's own wait.
        _file(p, filer);
        uint256 until_ = dm.effectiveChallengeDeadline(h);
        assertGt(until_, p.deadline + 1 hours, "the dispute door outlives the cancel cutoff");
        vm.warp(p.deadline + 45 minutes);
        _setValidUntil(0, true);
        assertEq(adManager.disputeFinalizesAt(p), until_);
        vm.warp(until_ - 1);
        vm.expectRevert(abi.encodeWithSelector(IEscrow.Escrow__DisputeNotResolved.selector, h));
        adManager.finalizeDispute(p);
        vm.warp(until_);
        adManager.finalizeDispute(p);
        assertEq(uint256(statusOf(address(adManager), h)), uint256(IEscrow.Status.Cancelled));
    }
}
