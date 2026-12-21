// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.34;

import {Test} from "forge-std/Test.sol";
import {IBLSKeyRegistry} from "src/interfaces/IBLSKeyRegistry.sol";
import {Pausable} from "@openzeppelin/contracts/utils/Pausable.sol";
import {stdJson} from "forge-std/StdJson.sol";
import {BLSKeyRegistry, IPositionGuard} from "../src/BLSKeyRegistry.sol";
import {KeyMessages} from "../src/libraries/KeyMessages.sol";
import {OwnerAuthVectors} from "./utils/OwnerAuthVectors.sol";

contract MockGuard is IPositionGuard {
    function hasOpenPositions(bytes32) external pure returns (bool) {
        return true;
    }
}

contract ToggleGuard is IPositionGuard {
    bool public busy;

    function setBusy(bool b) external {
        busy = b;
    }

    function hasOpenPositions(bytes32) external view returns (bool) {
        return busy;
    }
}

/// Vector-driven tests; the Soroban registry suite consumes the same JSON.
contract BLSKeyRegistryTest is Test {
    using stdJson for string;

    // The vectors bind the Sepolia registry to this chain id + dummy address.
    uint256 constant CHAIN_ID = 11155111;
    address constant REGISTRY = 0x1111111111111111111111111111111111111111;
    uint64 constant T0 = 1_700_000_000;

    string v;
    BLSKeyRegistry registry;

    function setUp() public {
        v = vm.readFile("../test-vectors/bls-encodings.json");
        vm.chainId(CHAIN_ID);
        vm.warp(T0);

        // Deploy normally (auto-links the SCL libraries), then move the
        // runtime code to the address the vector digests bind.
        BLSKeyRegistry impl = new BLSKeyRegistry(address(this), "testnet");
        vm.etch(REGISTRY, address(impl).code);
        vm.store(REGISTRY, bytes32(0), bytes32(uint256(uint160(address(this))))); // admin
        registry = BLSKeyRegistry(REGISTRY);
    }

    // =========================================================================
    // Vector helpers
    // =========================================================================

    function reg(string memory who, string memory field) internal view returns (bytes memory) {
        return v.readBytes(string.concat(".registration.", who, ".", field));
    }

    function reg32(string memory who, string memory field) internal view returns (bytes32) {
        return v.readBytes32(string.concat(".registration.", who, ".", field));
    }

    /// `ownerAuth.<maker|bridger>.<entry>` (2.6): one signature whose legs name both registries.
    function oa(string memory who, string memory entry) internal view returns (IBLSKeyRegistry.OwnerAuth memory) {
        return OwnerAuthVectors.auth(v, oaPath(who, entry));
    }

    function oaPath(string memory who, string memory entry) internal pure returns (string memory) {
        return string.concat(".ownerAuth.", isMaker(who) ? "maker" : "bridger", ".", entry);
    }

    function idx(string memory name, uint256 i) internal pure returns (string memory) {
        return string.concat(name, "[", vm.toString(i), "]");
    }

    function registerMaker() internal returns (bytes32 account) {
        account = reg32("makerOnSepolia", "account");
        registry.register(
            account,
            oa("makerOnSepolia", "register[0]"),
            reg("makerOnSepolia", "pkNative"),
            reg("makerOnSepolia", "pop"),
            0,
            D()
        );
    }

    function registerBridger() internal returns (bytes32 account) {
        account = reg32("bridgerOnSepolia", "account");
        registry.register(
            account,
            oa("bridgerOnSepolia", "register[0]"),
            reg("bridgerOnSepolia", "pkNative"),
            reg("bridgerOnSepolia", "pop"),
            0,
            D()
        );
    }

    // ---- registry v2 slot vectors: `slots.<who>.registrations[i]` (nonce i, distinct key) ----

    function slotPath(string memory who, uint256 i) internal pure returns (string memory) {
        return string.concat(".slots.", who, ".registrations[", vm.toString(i), "]");
    }

    function slotAuth(string memory who, uint256 i) internal view returns (IBLSKeyRegistry.OwnerAuth memory) {
        return oa(who, idx(fam(), i));
    }

    /// Review D2: register entries are signed for the suite's clock (deadline D); from graceTs on the
    /// suite registers with `registerLate`, signed for that clock.
    function fam() internal view returns (string memory) {
        return block.timestamp >= graceTs() ? "registerLate" : "register";
    }

    /// The deadline every `register[i]` / negative RegisterKey entry carries.
    function D() internal view returns (uint64) {
        return block.timestamp >= graceTs()
            ? uint64(vm.parseUint(v.readString(".ownerAuth._meta.deadline.registerLate")))
            : uint64(vm.parseUint(v.readString(".ownerAuth._meta.deadline.register")));
    }

    function isMaker(string memory who) internal pure returns (bool) {
        return keccak256(bytes(who)) == keccak256("makerOnSepolia");
    }

    /// Registers slot vector i for `who` at nonce i; returns the slot id.
    function registerSlot(string memory who, uint256 i) internal returns (uint32) {
        return registry.register(
            v.readBytes32(string.concat(".slots.", who, ".account")),
            slotAuth(who, i),
            v.readBytes(string.concat(slotPath(who, i), ".pkNative")),
            v.readBytes(string.concat(slotPath(who, i), ".pop")),
            i,
            D()
        );
    }

    function slotCommitment(string memory who, uint256 i) internal view returns (bytes32) {
        return v.readBytes32(string.concat(slotPath(who, i), ".commitment"));
    }

    /// `ownerAuth.<who>.retire[]` is (key, validUntil) x {1, graceTs}, index = key*2 + (validUntil==1 ? 0 : 1).
    function svuAuth(string memory who, uint32 key, bool retire)
        internal
        view
        returns (IBLSKeyRegistry.OwnerAuth memory)
    {
        return oa(who, idx("retire", uint256(key) * 2 + (retire ? 0 : 1)));
    }

    /// The fingerprint key i is named by (on EVM, the stored commitment).
    function fp(string memory who, uint256 i) internal view returns (bytes32) {
        return OwnerAuthVectors.key(v, oaPath(who, idx("register", i)));
    }

    function graceTs() public view returns (uint64) {
        return uint64(vm.parseUint(v.readString(".slots.graceTs")));
    }

    /// Retires key i (whatever slot it occupies) under its pre-signed `RetireKey`.
    function setValidUntil(string memory who, uint32 key, bool retire) internal {
        registry.setValidUntil(
            v.readBytes32(string.concat(".slots.", who, ".account")),
            svuAuth(who, key, retire),
            fp(who, key),
            retire ? 1 : graceTs()
        );
    }

    function busyGuard() internal {
        address[] memory guards = new address[](1);
        guards[0] = address(new MockGuard());
        registry.setPositionGuards(guards);
    }

    // =========================================================================
    // Happy paths
    // =========================================================================

    function test_registerStellarHomeAccountViaSep53() public {
        bytes32 account = registerMaker();
        assertEq(registry.commitmentAt(account, 0), reg32("makerOnSepolia", "commitment"));
        assertEq(registry.nonceOf(account), 1);
        assertEq(registry.nextSlotId(account), 1);
        assertEq(registry.liveSlots(account).length, 1);
    }

    function test_registerEvmHomeAccountViaSecp256k1() public {
        bytes32 account = registerBridger();
        assertEq(registry.commitmentAt(account, 0), reg32("bridgerOnSepolia", "commitment"));
        IBLSKeyRegistry.KeySlot memory slot = registry.lookup(account, 0);
        assertEq(slot.validUntil, 0);
        assertEq(slot.registeredAt, T0);
    }

    function test_revokeStellarHomeThenKeyIsGone() public {
        bytes32 account = registerMaker();
        idleGuard();
        registry.revoke(account, oa("makerOnSepolia", "revoke[1]"), 1);
        vm.expectRevert(IBLSKeyRegistry.NoSuchSlot.selector);
        registry.commitmentAt(account, 0);
        assertEq(registry.nonceOf(account), 2);
        assertEq(registry.liveSlots(account).length, 0);
    }

    function test_revokeEvmHomeWithNonce1Signature() public {
        bytes32 account = registerBridger();
        idleGuard();
        registry.revoke(account, oa("bridgerOnSepolia", "revoke[1]"), 1);
        vm.expectRevert(IBLSKeyRegistry.NoSuchSlot.selector);
        registry.commitmentAt(account, 0);
    }

    // =========================================================================
    // Slots: additive register, monotonic ids, cap + prune, key reuse
    // =========================================================================

    function test_additiveRegisterAssignsMonotonicSlotIds() public {
        bytes32 account = v.readBytes32(".slots.bridgerOnSepolia.account");
        for (uint256 i = 0; i < 3; i++) {
            assertEq(registerSlot("bridgerOnSepolia", i), uint32(i));
            assertEq(registry.commitmentAt(account, uint32(i)), slotCommitment("bridgerOnSepolia", i));
        }
        assertEq(registry.nonceOf(account), 3);
        assertEq(registry.liveSlots(account).length, 3);
        // Earlier slots are untouched by later registrations.
        assertEq(registry.commitmentAt(account, 0), slotCommitment("bridgerOnSepolia", 0));
    }

    function test_sixthSlotRevertsRegistryFull() public {
        for (uint256 i = 0; i < 5; i++) {
            registerSlot("makerOnSepolia", i);
        }
        vm.expectRevert(IBLSKeyRegistry.RegistryFull.selector);
        registerSlot("makerOnSepolia", 5);
    }

    /// A slot past validUntil + GRACE_PERIOD is pruned to make room; its id is never reissued.
    function idleGuard() internal {
        address[] memory guards = new address[](1);
        guards[0] = address(new ToggleGuard());
        registry.setPositionGuards(guards);
    }

    function test_registerAtCapPrunesExpiredSlot() public {
        bytes32 account = v.readBytes32(".slots.makerOnSepolia.account");
        idleGuard();
        for (uint256 i = 0; i < 5; i++) {
            registerSlot("makerOnSepolia", i);
        }
        setValidUntil("makerOnSepolia", 2, true); // validUntil = 1, expired at the kill (D14)
        vm.warp(T0 + 1);
        // D17: the guard is wired and reports no positions, so no order can need the dead slot's
        // history — pruned at once.

        vm.expectEmit(true, true, false, true, REGISTRY);
        emit IBLSKeyRegistry.SlotPruned(account, 2);
        assertEq(registerSlot("makerOnSepolia", 5), 5);

        vm.expectRevert(IBLSKeyRegistry.NoSuchSlot.selector);
        registry.lookup(account, 2);
        assertEq(registry.liveSlots(account).length, 5);
        assertEq(registry.nextSlotId(account), 6);
    }

    /// #422 D17: while a guard reports positions a dead slot keeps its place inside the 30-day grace (an
    /// open order's cancel may still ask about it), and leaves at once when the positions close.
    function test_registerAtCap_deadSlotKeptWhileInFlight_prunedOnceClosed() public {
        bytes32 account = v.readBytes32(".slots.makerOnSepolia.account");
        ToggleGuard guard = new ToggleGuard();
        address[] memory guards = new address[](1);
        guards[0] = address(guard);
        registry.setPositionGuards(guards);
        guard.setBusy(true);
        for (uint256 i = 0; i < 5; i++) {
            registerSlot("makerOnSepolia", i);
        }
        setValidUntil("makerOnSepolia", 2, true);
        vm.warp(T0 + 1);
        vm.expectRevert(IBLSKeyRegistry.RegistryFull.selector);
        registerSlot("makerOnSepolia", 5);
        registry.lookup(account, 2);

        guard.setBusy(false);
        assertEq(registerSlot("makerOnSepolia", 5), 5);
        vm.expectRevert(IBLSKeyRegistry.NoSuchSlot.selector);
        registry.lookup(account, 2);
    }

    /// The 30 days bound the wait whatever the guards say: a dead slot goes past the grace while a
    /// position is still open. Every finalize a kill can still touch happens inside those 30 days, so
    /// keeping the slot longer only fills the cap of an account that always has an order in flight.
    function test_registerAtCap_deadSlotPrunedPastTheGrace_whileStillInFlight() public {
        bytes32 account = v.readBytes32(".slots.makerOnSepolia.account");
        ToggleGuard guard = new ToggleGuard();
        address[] memory guards = new address[](1);
        guards[0] = address(guard);
        registry.setPositionGuards(guards);
        guard.setBusy(true);
        for (uint256 i = 0; i < 5; i++) {
            registerSlot("makerOnSepolia", i);
        }
        setValidUntil("makerOnSepolia", 2, true);
        vm.warp(graceTs()); // well past the grace; register deadlines are signed for this clock (D2)
        assertTrue(guard.hasOpenPositions(account), "still in flight");
        assertEq(registerSlot("makerOnSepolia", 5), 5);
        vm.expectRevert(IBLSKeyRegistry.NoSuchSlot.selector);
        registry.lookup(account, 2);
    }

    /// #422 D17b: with no guard wired there is nobody to ask, so a dead slot keeps its place for the grace.
    function test_registerAtCap_noGuardWired_deadSlotKeptUntilTheGrace() public {
        bytes32 account = v.readBytes32(".slots.makerOnSepolia.account");
        for (uint256 i = 0; i < 5; i++) {
            registerSlot("makerOnSepolia", i);
        }
        setValidUntil("makerOnSepolia", 2, true);
        vm.warp(T0 + 1);
        vm.expectRevert(IBLSKeyRegistry.RegistryFull.selector);
        registerSlot("makerOnSepolia", 5);

        vm.warp(graceTs()); // well past the grace; register deadlines are signed for this clock (D2)
        assertEq(registerSlot("makerOnSepolia", 5), 5);
        vm.expectRevert(IBLSKeyRegistry.NoSuchSlot.selector);
        registry.lookup(account, 2);
    }

    /// The grace boundary second: a dead slot is kept at exactly expiry + GRACE_PERIOD and pruned one
    /// second later. The kill lands at graceTs - 30 d so the boundary falls on graceTs, the clock the
    /// `registerLate` vectors are signed for (D2).
    function test_registerAtCap_graceBoundary_keptAtExpiryPlusGrace_prunedTheSecondAfter() public {
        bytes32 account = v.readBytes32(".slots.makerOnSepolia.account");
        for (uint256 i = 0; i < 5; i++) {
            registerSlot("makerOnSepolia", i);
        }
        uint64 g = graceTs();
        vm.warp(g - registry.GRACE_PERIOD());
        setValidUntil("makerOnSepolia", 2, true); // expiry recorded at the kill: graceTs - 30 d

        vm.warp(g); // expiry + GRACE_PERIOD exactly: still kept
        vm.expectRevert(IBLSKeyRegistry.RegistryFull.selector);
        registerSlot("makerOnSepolia", 5);
        registry.lookup(account, 2);

        vm.warp(g + 1); // one second past the grace: pruned
        assertEq(registerSlot("makerOnSepolia", 5), 5);
        vm.expectRevert(IBLSKeyRegistry.NoSuchSlot.selector);
        registry.lookup(account, 2);
    }

    /// The at-once arm's boundary second: with a guard wired and nothing open, a slot that dies at
    /// `vu` is kept at `vu` itself (D17a: a lock in that second still counts the kill) and pruned one
    /// second later. The slot is shortened to graceTs so the boundary falls on the `registerLate` clock.
    function test_registerAtCap_atOnceBoundary_keptAtExpiry_prunedTheSecondAfter() public {
        bytes32 account = v.readBytes32(".slots.makerOnSepolia.account");
        idleGuard();
        for (uint256 i = 0; i < 5; i++) {
            registerSlot("makerOnSepolia", i);
        }
        setValidUntil("makerOnSepolia", 2, false); // validUntil = graceTs, still ahead at T0
        uint64 g = graceTs();

        vm.warp(g); // the expiry second itself: dead, but still kept
        vm.expectRevert(IBLSKeyRegistry.SlotExpired.selector);
        registry.commitmentAt(account, 2);
        vm.expectRevert(IBLSKeyRegistry.RegistryFull.selector);
        registerSlot("makerOnSepolia", 5);
        registry.lookup(account, 2);

        vm.warp(g + 1); // one second past the expiry, nothing open: pruned at once
        assertEq(registerSlot("makerOnSepolia", 5), 5);
        vm.expectRevert(IBLSKeyRegistry.NoSuchSlot.selector);
        registry.lookup(account, 2);
    }

    /// #422 D14b: a shorten on a slot that already died cannot move its death later — a re-kill
    /// after an order's window must not erase an expiry inside it.
    function test_setValidUntil_recordedExpiryOnlyMovesEarlier() public {
        bytes32 account = v.readBytes32(".slots.makerOnSepolia.account");
        registerSlot("makerOnSepolia", 0);
        setValidUntil("makerOnSepolia", 0, false); // at T0, naming graceTs
        uint64 g = graceTs();
        vm.warp(g + 100);
        setValidUntil("makerOnSepolia", 0, true); // a kill to 1, after the slot died at g
        assertEq(registry.expiredAt(account, 0), g, "still died at g, not at the re-kill");
    }

    /// In-grace slots still count toward the cap and are not pruned.
    function test_inGraceSlotIsNotPruned() public {
        for (uint256 i = 0; i < 5; i++) {
            registerSlot("makerOnSepolia", i);
        }
        setValidUntil("makerOnSepolia", 0, false); // graceTs, in the future
        vm.expectRevert(IBLSKeyRegistry.RegistryFull.selector);
        registerSlot("makerOnSepolia", 5);
    }

    /// The T1 "re-register the same key at nonce 1" vector is now a reuse: rejected.
    function test_reusedKeyRejected() public {
        bytes32 account = registerMaker();
        vm.expectRevert(IBLSKeyRegistry.KeyPreviouslyUsed.selector);
        registry.register(
            account,
            oa("makerOnSepolia", "reuseKey0AtNonce1"),
            reg("makerOnSepolia", "registerAtNonce1.pkNative"),
            reg("makerOnSepolia", "registerAtNonce1.pop"),
            1,
            D()
        );
    }

    /// A retired key stays used: it cannot re-enter a slot.
    function test_reusedKeyRejectedAfterRetirement() public {
        bytes32 account = registerMaker(); // == slots.makerOnSepolia slot 0 key
        setValidUntil("makerOnSepolia", 0, true);
        vm.expectRevert(IBLSKeyRegistry.KeyPreviouslyUsed.selector);
        registry.register(
            account,
            oa("makerOnSepolia", "reuseKey0AtNonce1"),
            reg("makerOnSepolia", "registerAtNonce1.pkNative"),
            reg("makerOnSepolia", "registerAtNonce1.pop"),
            1,
            D()
        );
    }

    /// revoke drops every slot; the next registration continues the id sequence.
    function test_revokeClearsAllSlotsAndNextIdKeepsAdvancing() public {
        bytes32 account = registerMaker(); // nonce 0 -> slot 0
        idleGuard();
        registry.revoke(account, oa("makerOnSepolia", "revoke[1]"), 1);
        assertEq(registry.liveSlots(account).length, 0);

        assertEq(registerSlot("makerOnSepolia", 2), 1); // nonce 2, fresh key -> slot 1
        assertEq(registry.liveSlots(account).length, 1);
        assertEq(registry.nextSlotId(account), 2);
        vm.expectRevert(IBLSKeyRegistry.NoSuchSlot.selector);
        registry.lookup(account, 0);
    }

    // =========================================================================
    // setValidUntil: shorten-only, nonce-free, use-time expiry
    // =========================================================================

    function test_setValidUntilRetiresImmediately() public {
        bytes32 account = v.readBytes32(".slots.bridgerOnSepolia.account");
        registerSlot("bridgerOnSepolia", 0);
        uint256 nonceBefore = registry.nonceOf(account);

        vm.expectEmit(true, true, false, true, REGISTRY);
        emit IBLSKeyRegistry.SlotValidUntilSet(account, 0, 1);
        setValidUntil("bridgerOnSepolia", 0, true);

        vm.expectRevert(IBLSKeyRegistry.SlotExpired.selector);
        registry.commitmentAt(account, 0);
        assertEq(registry.lookup(account, 0).validUntil, 1); // history kept
        assertEq(registry.nonceOf(account), nonceBefore); // nonce-free
    }

    function test_setValidUntilGraceBoundary() public {
        bytes32 account = v.readBytes32(".slots.makerOnSepolia.account");
        registerSlot("makerOnSepolia", 0);
        setValidUntil("makerOnSepolia", 0, false);
        uint64 g = graceTs();

        vm.warp(g - 1);
        assertEq(registry.commitmentAt(account, 0), slotCommitment("makerOnSepolia", 0));
        vm.warp(g);
        vm.expectRevert(IBLSKeyRegistry.SlotExpired.selector);
        registry.commitmentAt(account, 0);
    }

    function test_setValidUntilShortenOnly() public {
        registerSlot("bridgerOnSepolia", 0);
        setValidUntil("bridgerOnSepolia", 0, true); // -> 1
        vm.expectRevert(IBLSKeyRegistry.BadValidUntil.selector);
        setValidUntil("bridgerOnSepolia", 0, false); // graceTs > 1: extend rejected
    }

    function test_setValidUntilZeroRejected() public {
        bytes32 account = v.readBytes32(".slots.bridgerOnSepolia.account");
        registerSlot("bridgerOnSepolia", 0);
        vm.expectRevert(IBLSKeyRegistry.BadValidUntil.selector);
        registry.setValidUntil(account, svuAuth("bridgerOnSepolia", 0, true), fp("bridgerOnSepolia", 0), 0);
    }

    function test_setValidUntilUnknownSlotRejected() public {
        bytes32 account = v.readBytes32(".slots.bridgerOnSepolia.account");
        registerSlot("bridgerOnSepolia", 0);
        vm.expectRevert(IBLSKeyRegistry.NoSuchSlot.selector);
        registry.setValidUntil(account, svuAuth("bridgerOnSepolia", 1, true), fp("bridgerOnSepolia", 1), 1);
    }

    function test_setValidUntilWrongSignerRejected() public {
        bytes32 account = v.readBytes32(".slots.bridgerOnSepolia.account");
        registerSlot("bridgerOnSepolia", 0);
        IBLSKeyRegistry.OwnerAuth memory auth = svuAuth("bridgerOnSepolia", 0, true);
        auth.sig[64] = auth.sig[64] == bytes1(uint8(27)) ? bytes1(uint8(28)) : bytes1(uint8(27));
        vm.expectRevert(IBLSKeyRegistry.OwnerMismatch.selector);
        registry.setValidUntil(account, auth, fp("bridgerOnSepolia", 0), 1);
    }

    function test_setValidUntilSigBoundToKeyAndValue() public {
        bytes32 account = v.readBytes32(".slots.makerOnSepolia.account");
        registerSlot("makerOnSepolia", 0);
        registerSlot("makerOnSepolia", 1);
        // key-0 signature replayed against key 1
        vm.expectRevert(IBLSKeyRegistry.OwnerMismatch.selector);
        registry.setValidUntil(account, svuAuth("makerOnSepolia", 0, true), fp("makerOnSepolia", 1), 1);
        // value-1 signature used for a different value
        vm.expectRevert(IBLSKeyRegistry.OwnerMismatch.selector);
        registry.setValidUntil(account, svuAuth("makerOnSepolia", 0, true), fp("makerOnSepolia", 0), 2);
    }

    /// A retirement signed before later writes still lands (no nonce), and replay is a no-op.
    function test_preSignedRetirementSurvivesLaterWritesAndReplayIsNoop() public {
        bytes32 account = v.readBytes32(".slots.bridgerOnSepolia.account");
        registerSlot("bridgerOnSepolia", 0);
        IBLSKeyRegistry.OwnerAuth memory preSigned = svuAuth("bridgerOnSepolia", 0, true);

        registerSlot("bridgerOnSepolia", 1); // rotation
        setValidUntil("bridgerOnSepolia", 1, false); // another retirement on a different slot
        uint256 nonce = registry.nonceOf(account);

        registry.setValidUntil(account, preSigned, fp("bridgerOnSepolia", 0), 1);
        vm.expectRevert(IBLSKeyRegistry.SlotExpired.selector);
        registry.commitmentAt(account, 0);

        vm.expectRevert(IBLSKeyRegistry.BadValidUntil.selector);
        registry.setValidUntil(account, preSigned, fp("bridgerOnSepolia", 0), 1); // replay
        assertEq(registry.nonceOf(account), nonce);
        assertEq(registry.commitmentAt(account, 1), slotCommitment("bridgerOnSepolia", 1)); // slot 1 untouched
    }

    // =========================================================================
    // T-01 / T-04: guards never gate retirement or additive register; PoP per slot
    // =========================================================================

    /// T-01: with the account in flight, retirement and a new slot both succeed.
    function test_T01_retireAndRegisterWhileInFlight() public {
        bytes32 account = v.readBytes32(".slots.makerOnSepolia.account");
        registerSlot("makerOnSepolia", 0);
        busyGuard();

        setValidUntil("makerOnSepolia", 0, true);
        vm.expectRevert(IBLSKeyRegistry.SlotExpired.selector);
        registry.commitmentAt(account, 0);

        assertEq(registerSlot("makerOnSepolia", 1), 1);
        assertEq(registry.commitmentAt(account, 1), slotCommitment("makerOnSepolia", 1));
    }

    function test_T01_evmHomeRetireAndRegisterWhileInFlight() public {
        registerSlot("bridgerOnSepolia", 0);
        busyGuard();
        setValidUntil("bridgerOnSepolia", 0, true);
        assertEq(registerSlot("bridgerOnSepolia", 1), 1);
    }

    /// T-04: a second slot needs its own PoP; a PoP bound to another nonce/key fails.
    function test_T04_secondSlotNeedsFreshPop() public {
        bytes32 account = v.readBytes32(".slots.bridgerOnSepolia.account");
        registerSlot("bridgerOnSepolia", 0);
        vm.expectRevert(IBLSKeyRegistry.InvalidPop.selector);
        registry.register(
            account,
            slotAuth("bridgerOnSepolia", 1),
            v.readBytes(string.concat(slotPath("bridgerOnSepolia", 1), ".pkNative")),
            v.readBytes(string.concat(slotPath("bridgerOnSepolia", 0), ".pop")), // slot-0 PoP
            1,
            D()
        );
    }

    /// Retirement is the incident lever: it lands while the registry is paused.
    function test_setValidUntilLandsWhilePaused() public {
        bytes32 account = v.readBytes32(".slots.makerOnSepolia.account");
        registerSlot("makerOnSepolia", 0);
        registry.pause();

        vm.expectRevert(Pausable.EnforcedPause.selector);
        registerSlot("makerOnSepolia", 1);

        setValidUntil("makerOnSepolia", 0, true);
        vm.expectRevert(IBLSKeyRegistry.SlotExpired.selector);
        registry.commitmentAt(account, 0);
    }

    function test_hasUsableSlot() public {
        bytes32 account = v.readBytes32(".slots.makerOnSepolia.account");
        assertFalse(registry.hasUsableSlot(account));
        registerSlot("makerOnSepolia", 0);
        assertTrue(registry.hasUsableSlot(account));
        setValidUntil("makerOnSepolia", 0, false); // in grace
        assertTrue(registry.hasUsableSlot(account));
        vm.warp(graceTs());
        assertFalse(registry.hasUsableSlot(account));
        registerSlot("makerOnSepolia", 1);
        assertTrue(registry.hasUsableSlot(account));
    }

    function test_firstRegistrationIgnoresBusyGuards() public {
        busyGuard();
        bytes32 account = registerMaker();
        assertEq(registry.commitmentAt(account, 0), reg32("makerOnSepolia", "commitment"));
    }

    // =========================================================================
    // Negative paths (T1 set, carried forward)
    // =========================================================================

    /// Same nonce -> BadNonce; bumped nonce with the old signature -> LegMismatch. A stale PoP under a
    /// fresh signature is `BLSKeyRegistryOwnerPoint.t.sol`.
    function test_aUsedRegistrationCannotBeReplayed() public {
        bytes32 account = registerMaker();
        IBLSKeyRegistry.OwnerAuth memory auth = oa("makerOnSepolia", "register[0]");
        bytes memory pk = reg("makerOnSepolia", "pkNative");
        bytes memory pop = reg("makerOnSepolia", "pop");

        vm.expectRevert(IBLSKeyRegistry.BadNonce.selector);
        registry.register(account, auth, pk, pop, 0, D());

        vm.expectRevert(IBLSKeyRegistry.LegMismatch.selector);
        registry.register(account, auth, pk, pop, 1, D());
    }

    function test_identityPubkeyRejected() public {
        vm.expectRevert(IBLSKeyRegistry.IdentityKey.selector);
        registry.register(
            reg32("makerOnSepolia", "account"),
            oa("makerOnSepolia", "register[0]"),
            v.readBytes(".negative.identityPubkey.eip2537"),
            reg("makerOnSepolia", "pop"),
            0,
            D()
        );
    }

    function test_popSignedWithWrongDstRejected() public {
        vm.expectRevert(IBLSKeyRegistry.InvalidPop.selector);
        registry.register(
            reg32("makerOnSepolia", "account"),
            oa("makerOnSepolia", "register[0]"),
            reg("makerOnSepolia", "pkNative"),
            v.readBytes(".negative.popWrongDstSepolia.pop"),
            0,
            D()
        );
    }

    function test_secp256k1WrongSignerRejected() public {
        IBLSKeyRegistry.OwnerAuth memory auth = oa("bridgerOnSepolia", "register[0]");
        auth.sig[64] = auth.sig[64] == bytes1(uint8(27)) ? bytes1(uint8(28)) : bytes1(uint8(27));

        vm.expectRevert(IBLSKeyRegistry.OwnerMismatch.selector);
        registry.register(
            reg32("bridgerOnSepolia", "account"),
            auth,
            reg("bridgerOnSepolia", "pkNative"),
            reg("bridgerOnSepolia", "pop"),
            0,
            D()
        );
    }

    function test_sep53TamperedPointRejected() public {
        IBLSKeyRegistry.OwnerAuth memory auth = oa("makerOnSepolia", "register[0]");
        (uint256 r, uint256 s, uint256 edX, uint256 edY) = abi.decode(auth.sig, (uint256, uint256, uint256, uint256));
        auth.sig = abi.encode(r, s, edX + 1, edY);

        vm.expectRevert(IBLSKeyRegistry.OwnerMismatch.selector);
        registry.register(
            reg32("makerOnSepolia", "account"),
            auth,
            reg("makerOnSepolia", "pkNative"),
            reg("makerOnSepolia", "pop"),
            0,
            D()
        );
    }

    /// Review D2: with no slots, revoke still consumes the nonce (killing every outstanding signature
    /// here) and emits; no guard is asked, so a busy account can cancel too.
    function test_revokeWithNoSlotsBumpsTheNonce() public {
        for (uint256 k = 0; k < 2; k++) {
            string memory who = whoAt(k);
            bytes32 account = v.readBytes32(string.concat(".slots.", who, ".account"));
            busyGuard();
            vm.expectEmit(true, false, false, true, REGISTRY);
            emit IBLSKeyRegistry.KeyRevoked(account, 0);
            registry.revoke(account, oa(who, "revoke[0]"), 0);
            assertEq(registry.nonceOf(account), 1);
            // the pending registration signed at nonce 0 is dead here
            vm.expectRevert(IBLSKeyRegistry.BadNonce.selector);
            registerWith(who, slotAuth(who, 0));
        }
    }

    /// A zero-slot revoke still needs its own leg and the owner's signature.
    function test_revokeWithNoSlotsStillChecksTheSignature() public {
        bytes32 account = v.readBytes32(".slots.bridgerOnSepolia.account");
        vm.expectRevert(IBLSKeyRegistry.LegMismatch.selector);
        registry.revoke(account, oa("bridgerOnSepolia", "revoke[1]"), 0);
        IBLSKeyRegistry.OwnerAuth memory auth = oa("bridgerOnSepolia", "revoke[0]");
        auth.sig[64] = auth.sig[64] == bytes1(uint8(27)) ? bytes1(uint8(28)) : bytes1(uint8(27));
        vm.expectRevert(IBLSKeyRegistry.OwnerMismatch.selector);
        registry.revoke(account, auth, 0);
        assertEq(registry.nonceOf(account), 0);
    }

    /// With live slots and no guard wired, revoke cannot rule out an open order: it refuses, and an
    /// empty guard list counts as none. Nothing changes.
    function test_revokeWithLiveSlotsAndNoGuardsIsRefused() public {
        bytes32 account = registerMaker();
        vm.expectRevert(IBLSKeyRegistry.GuardsUnset.selector);
        registry.revoke(account, oa("makerOnSepolia", "revoke[1]"), 1);
        registry.setPositionGuards(new address[](0));
        vm.expectRevert(IBLSKeyRegistry.GuardsUnset.selector);
        registry.revoke(account, oa("makerOnSepolia", "revoke[1]"), 1);
        assertEq(registry.nonceOf(account), 1);
        assertEq(registry.liveSlots(account).length, 1);
        assertEq(registry.commitmentAt(account, 0), slotCommitment("makerOnSepolia", 0));
    }

    /// With no slots there is nothing to guard: revoke still burns the nonce with no guard wired.
    function test_revokeWithNoSlotsAndNoGuardsBumpsTheNonce() public {
        for (uint256 k = 0; k < 2; k++) {
            string memory who = whoAt(k);
            bytes32 account = v.readBytes32(string.concat(".slots.", who, ".account"));
            registry.revoke(account, oa(who, "revoke[0]"), 0);
            assertEq(registry.nonceOf(account), 1);
        }
    }

    function test_revokeBlockedWhileInFlight() public {
        bytes32 account = registerMaker();
        busyGuard();
        vm.expectRevert(IBLSKeyRegistry.AccountInFlight.selector);
        registry.revoke(account, oa("makerOnSepolia", "revoke[1]"), 1);
    }

    // A single open position in EITHER escrow must block the revoke; both clear allows it.
    function test_revokeChecksEveryGuard() public {
        bytes32 account = registerMaker();
        ToggleGuard adSide = new ToggleGuard();
        ToggleGuard orderSide = new ToggleGuard();
        address[] memory guards = new address[](2);
        guards[0] = address(adSide);
        guards[1] = address(orderSide);
        registry.setPositionGuards(guards);

        adSide.setBusy(true);
        vm.expectRevert(IBLSKeyRegistry.AccountInFlight.selector);
        registry.revoke(account, oa("makerOnSepolia", "revoke[1]"), 1);

        adSide.setBusy(false);
        orderSide.setBusy(true);
        vm.expectRevert(IBLSKeyRegistry.AccountInFlight.selector);
        registry.revoke(account, oa("makerOnSepolia", "revoke[1]"), 1);

        orderSide.setBusy(false);
        registry.revoke(account, oa("makerOnSepolia", "revoke[1]"), 1);
        vm.expectRevert(IBLSKeyRegistry.NoSuchSlot.selector);
        registry.commitmentAt(account, 0);
    }

    // =========================================================================
    // 2.6 plan §4: one owner signature, every refusal, both schemes
    // =========================================================================

    function whoAt(uint256 k) internal pure returns (string memory) {
        return k == 0 ? "makerOnSepolia" : "bridgerOnSepolia";
    }

    function registerWith(string memory who, IBLSKeyRegistry.OwnerAuth memory auth) internal returns (uint32) {
        return registry.register(
            v.readBytes32(string.concat(".slots.", who, ".account")),
            auth,
            v.readBytes(string.concat(slotPath(who, 0), ".pkNative")),
            v.readBytes(string.concat(slotPath(who, 0), ".pop")),
            0,
            D()
        );
    }

    /// A single-leg signature naming only this registry is enough here.
    function test_aSignatureNamingOnlyThisRegistryRegisters() public {
        for (uint256 k = 0; k < 2; k++) {
            assertEq(registerWith(whoAt(k), oa(whoAt(k), "onlySepoliaLeg")), 0);
        }
    }

    /// Refusal: a signature over a different leg set (the other registry's nonce moved, or a leg added).
    function test_aSignatureOverADifferentLegSetIsRefused() public {
        for (uint256 k = 0; k < 2; k++) {
            IBLSKeyRegistry.OwnerAuth memory moved = oa(whoAt(k), "register[0]");
            moved.legs[1].nonce += 1;
            vm.expectRevert(IBLSKeyRegistry.OwnerMismatch.selector);
            registerWith(whoAt(k), moved);

            IBLSKeyRegistry.OwnerAuth memory base = oa(whoAt(k), "register[0]");
            IBLSKeyRegistry.OwnerAuth memory added;
            added.scheme = base.scheme;
            added.sig = base.sig;
            added.legs = new IBLSKeyRegistry.KeyLeg[](3);
            added.legs[0] = base.legs[0];
            added.legs[1] = base.legs[1];
            added.legs[2] = IBLSKeyRegistry.KeyLeg(84532, bytes32(uint256(0x33)), 0);
            vm.expectRevert(IBLSKeyRegistry.OwnerMismatch.selector);
            registerWith(whoAt(k), added);
        }
    }

    /// Refusal: `legs` without this registry's own leg (a valid signature naming only the Soroban leg).
    function test_legsWithoutTheOwnLegAreRefused() public {
        for (uint256 k = 0; k < 2; k++) {
            vm.expectRevert(IBLSKeyRegistry.LegMismatch.selector);
            registerWith(whoAt(k), oa(whoAt(k), "onlyStellarLeg"));
        }
    }

    /// Refusal: this registry's own leg twice, under a valid signature over exactly those legs.
    function test_theOwnLegTwiceIsRefused() public {
        for (uint256 k = 0; k < 2; k++) {
            vm.expectRevert(IBLSKeyRegistry.LegMismatch.selector);
            registerWith(whoAt(k), oa(whoAt(k), "duplicateLegs"));
        }
    }

    /// Refusal: a stale nonce. The owner signed a revoke at nonce 0; at nonce 1 its leg is not ours.
    function test_aStaleNonceIsRefused() public {
        idleGuard();
        for (uint256 k = 0; k < 2; k++) {
            string memory who = whoAt(k);
            bytes32 account = v.readBytes32(string.concat(".slots.", who, ".account"));
            registerSlot(who, 0);
            IBLSKeyRegistry.OwnerAuth memory stale = oa(who, "revoke[0]");
            vm.expectRevert(IBLSKeyRegistry.LegMismatch.selector);
            registry.revoke(account, stale, 1);
            vm.expectRevert(IBLSKeyRegistry.BadNonce.selector);
            registry.revoke(account, stale, 0);
            assertEq(registry.liveSlots(account).length, 1);
        }
    }

    /// Refusal: a text with one byte changed. The maker signed a text one byte off the one rebuilt here.
    function test_aTextWithOneByteChangedIsRefused() public {
        IBLSKeyRegistry.OwnerAuth memory auth = oa("makerOnSepolia", "register[0]");
        auth.sig = v.readBytes(".ownerAuth.negative.tamperedText.evmSig");
        assertEq(
            bytes(v.readString(".ownerAuth.negative.tamperedText.signedText")).length,
            bytes(v.readString(string.concat(oaPath("makerOnSepolia", "register[0]"), ".text"))).length
        );
        vm.expectRevert(IBLSKeyRegistry.OwnerMismatch.selector);
        registerWith("makerOnSepolia", auth);
    }

    /// Refusal: a secp256k1 signature on an ed25519 (non-padded) account. The signature is valid and
    /// its signer is the account's low 20 bytes: only the padding rule refuses it.
    function test_aSecp256k1SignatureOnAnEd25519AccountIsRefused() public {
        string memory n = ".ownerAuth.negative.secpOnNonEvmAccount";
        vm.expectRevert(IBLSKeyRegistry.OwnerMismatch.selector);
        registry.register(
            v.readBytes32(string.concat(n, ".account")),
            OwnerAuthVectors.auth(v, n),
            v.readBytes(string.concat(n, ".sepolia.pkNative")),
            v.readBytes(string.concat(n, ".sepolia.pop")),
            0,
            D()
        );
    }

    /// Refusal: an ed25519 signature on an EVM-shaped (padded) account.
    function test_anEd25519SignatureOnAnEvmAccountIsRefused() public {
        string memory n = ".ownerAuth.negative.sep53OnEvmAccount";
        assertEq(v.readBytes32(string.concat(n, ".account")), v.readBytes32(".slots.bridgerOnSepolia.account"));
        vm.expectRevert(IBLSKeyRegistry.OwnerMismatch.selector);
        registerWith("bridgerOnSepolia", OwnerAuthVectors.auth(v, n));
    }

    /// A retirement names no legs: one that carries any is refused, even when the signature is sound.
    function test_aRetirementWithLegsIsRefused() public {
        bytes32 account = v.readBytes32(".slots.bridgerOnSepolia.account");
        registerSlot("bridgerOnSepolia", 0);
        IBLSKeyRegistry.OwnerAuth memory auth = svuAuth("bridgerOnSepolia", 0, true);
        auth.legs = oa("bridgerOnSepolia", "register[0]").legs;
        vm.expectRevert(IBLSKeyRegistry.LegMismatch.selector);
        registry.setValidUntil(account, auth, fp("bridgerOnSepolia", 0), 1);
    }

    /// A signature the test's own wallet key makes over the vector digest lands: the wallet's rule.
    function test_aFreshSecp256k1SignatureOverTheVectorDigestRegisters() public {
        string memory path = oaPath("bridgerOnSepolia", "register[0]");
        (uint8 sv, bytes32 r, bytes32 ss) =
            vm.sign(uint256(v.readBytes32(".keys.bridgerWallet.sk")), v.readBytes32(string.concat(path, ".digest")));
        IBLSKeyRegistry.OwnerAuth memory auth = oa("bridgerOnSepolia", "register[0]");
        auth.sig = abi.encodePacked(r, ss, sv);
        assertEq(registerWith("bridgerOnSepolia", auth), 0);
    }

    /// The fingerprint map: a key maps to its slot, a revoked key to none (and its retirement fails).
    function test_slotOfKeyFollowsRegistrationAndRevoke() public {
        bytes32 account = v.readBytes32(".slots.makerOnSepolia.account");
        vm.expectRevert(IBLSKeyRegistry.NoSuchSlot.selector);
        registry.slotOfKey(account, fp("makerOnSepolia", 0));
        registerSlot("makerOnSepolia", 0);
        assertEq(registry.slotOfKey(account, fp("makerOnSepolia", 0)), 0);
        idleGuard();
        registry.revoke(account, oa("makerOnSepolia", "revoke[1]"), 1);
        vm.expectRevert(IBLSKeyRegistry.NoSuchSlot.selector);
        registry.slotOfKey(account, fp("makerOnSepolia", 0));
        assertEq(registerSlot("makerOnSepolia", 2), 1);
        assertEq(registry.slotOfKey(account, fp("makerOnSepolia", 2)), 1);
        vm.expectRevert(IBLSKeyRegistry.NoSuchSlot.selector);
        setValidUntil("makerOnSepolia", 0, true);
    }

    /// D2: on EVM the fingerprint is the stored commitment.
    function test_theFingerprintIsTheStoredCommitment() public view {
        for (uint256 k = 0; k < 2; k++) {
            for (uint256 i = 0; i < 6; i++) {
                assertEq(fp(whoAt(k), i), slotCommitment(whoAt(k), i));
            }
        }
    }

    /// Gas for `register` under a two-leg RegisterKey, each scheme, and for the pre-signed RetireKey.
    /// Measured 2026-09-30 (review D1–D3): register 420,202 (secp256k1) / 1,012,007 (sep53, the longer
    /// text); setValidUntil 33,785 / 574,255. The BLS PoP pairing dominates register; ceilings sit ~10% above.
    function test_ownerSigGas() public {
        string[2] memory names = ["bridgerOnSepolia", "makerOnSepolia"];
        uint256[2] memory registerCeil = [REGISTER_SECP_GAS, REGISTER_SEP53_GAS];
        for (uint256 k = 0; k < 2; k++) {
            string memory who = names[k];
            IBLSKeyRegistry.OwnerAuth memory auth = oa(who, "register[0]");
            assertEq(auth.legs.length, 2);
            bytes32 account = v.readBytes32(string.concat(".slots.", who, ".account"));
            bytes memory pk = v.readBytes(string.concat(slotPath(who, 0), ".pkNative"));
            bytes memory pop = v.readBytes(string.concat(slotPath(who, 0), ".pop"));
            uint64 deadline = D();
            uint256 g = gasleft();
            registry.register(account, auth, pk, pop, 0, deadline);
            g -= gasleft();
            emit log_named_uint(string.concat("register gas, 2 legs, ", who), g);
            assertLe(g, registerCeil[k]);

            IBLSKeyRegistry.OwnerAuth memory retire = svuAuth(who, 0, true);
            bytes32 key = fp(who, 0);
            g = gasleft();
            registry.setValidUntil(account, retire, key, 1);
            g -= gasleft();
            emit log_named_uint(string.concat("setValidUntil gas, ", who), g);
        }
    }

    uint256 constant REGISTER_SECP_GAS = 462_000;
    uint256 constant REGISTER_SEP53_GAS = 1_100_000;

    function test_domainSeparatorIsTheKeysDomain() public view {
        assertEq(registry.domainSeparator(), v.readBytes32(".ownerAuth._meta.domainSeparator"));
        assertEq(registry.keysEnv(), "testnet");
    }

    // =========================================================================
    // Review D1: one secp256k1 rule — v 0/1/27/28 normalized, high s refused
    // =========================================================================

    function test_secpFormsFollowTheOneRule() public {
        bytes32 account = v.readBytes32(".slots.bridgerOnSepolia.account");
        for (
            uint256 i = 0; vm.keyExistsJson(v, string.concat(".ownerAuth.secpForms.forms[", vm.toString(i), "]")); i++) {
            string memory f = string.concat(".ownerAuth.secpForms.forms[", vm.toString(i), "]");
            IBLSKeyRegistry.OwnerAuth memory auth = oa("bridgerOnSepolia", "register[0]");
            auth.sig = v.readBytes(string.concat(f, ".sig"));
            uint256 snap = vm.snapshotState();
            if (keccak256(bytes(v.readString(string.concat(f, ".expect")))) == keccak256("accept")) {
                assertEq(registerWith("bridgerOnSepolia", auth), 0, v.readString(string.concat(f, ".name")));
                assertEq(registry.nonceOf(account), 1);
            } else {
                vm.expectRevert(IBLSKeyRegistry.OwnerMismatch.selector);
                registerWith("bridgerOnSepolia", auth);
            }
            vm.revertToState(snap);
        }
    }

    // =========================================================================
    // Review D2: the registration deadline
    // =========================================================================

    function test_deadlineBoundaries() public {
        uint64 d = D();
        uint64 cap = registry.MAX_REGISTER_TTL();
        assertEq(cap, uint64(vm.parseUint(v.readString(".ownerAuth._meta.deadline.maxTtl"))));
        for (uint256 k = 0; k < 2; k++) {
            string memory who = whoAt(k);
            uint256 snap = vm.snapshotState();
            vm.warp(d);
            assertEq(registerWith(who, slotAuth(who, 0)), 0, "at the deadline");
            vm.revertToState(snap);
            vm.warp(d - cap);
            assertEq(registerWith(who, slotAuth(who, 0)), 0, "exactly the cap before it");
            vm.revertToState(snap);
            vm.warp(d + 1);
            vm.expectRevert(IBLSKeyRegistry.DeadlineExpired.selector);
            registry.register(
                v.readBytes32(string.concat(".slots.", who, ".account")),
                slotAuth(who, 0),
                v.readBytes(string.concat(slotPath(who, 0), ".pkNative")),
                v.readBytes(string.concat(slotPath(who, 0), ".pop")),
                0,
                d
            );
            vm.warp(d - cap - 1);
            vm.expectRevert(IBLSKeyRegistry.DeadlineTooFar.selector);
            registerWith(who, slotAuth(who, 0));
            vm.revertToState(snap);
        }
    }

    /// The deadline is signed: submitting another one breaks the signature.
    function test_deadlineIsSigned() public {
        for (uint256 k = 0; k < 2; k++) {
            string memory who = whoAt(k);
            vm.expectRevert(IBLSKeyRegistry.OwnerMismatch.selector);
            registry.register(
                v.readBytes32(string.concat(".slots.", who, ".account")),
                slotAuth(who, 0),
                v.readBytes(string.concat(slotPath(who, 0), ".pkNative")),
                v.readBytes(string.concat(slotPath(who, 0), ".pop")),
                0,
                D() - 1
            );
        }
    }

    // =========================================================================
    // Review D3: the environment is in every key message
    // =========================================================================

    function test_aRegistryForAnotherEnvRefusesTheSignature() public {
        BLSKeyRegistry impl = new BLSKeyRegistry(address(this), "local");
        vm.etch(REGISTRY, address(impl).code);
        assertEq(registry.keysEnv(), "local");
        assertEq(registry.domainSeparator(), v.readBytes32(".ownerAuth._meta.envs.local.domainSeparator"));
        for (uint256 k = 0; k < 2; k++) {
            vm.expectRevert(IBLSKeyRegistry.OwnerMismatch.selector);
            registerWith(whoAt(k), slotAuth(whoAt(k), 0));
        }
    }

    function test_aSignatureForAnotherEnvIsRefused() public {
        for (uint256 k = 0; k < 2; k++) {
            assertEq(v.readString(string.concat(oaPath(whoAt(k), "otherEnv"), ".env")), "mainnet");
            vm.expectRevert(IBLSKeyRegistry.OwnerMismatch.selector);
            registerWith(whoAt(k), oa(whoAt(k), "otherEnv"));
        }
    }

    function test_constructorRefusesAnUnknownEnv() public {
        vm.expectRevert(IBLSKeyRegistry.BadEnv.selector);
        new BLSKeyRegistry(address(this), "staging");
        vm.expectRevert(IBLSKeyRegistry.BadEnv.selector);
        new BLSKeyRegistry(address(this), "");
        assertEq(
            new BLSKeyRegistry(address(this), "mainnet").domainSeparator(),
            v.readBytes32(".ownerAuth._meta.envs.mainnet.domainSeparator")
        );
    }

    // =========================================================================
    // ApproveMaker: the signer's consent to be named by a maker
    // =========================================================================

    function makerId(string memory which) internal view returns (bytes32) {
        return v.readBytes32(string.concat(".ownerAuth._meta.makers.", which));
    }

    /// Files `ownerAuth.<who>.<entry>` (an ApproveMaker entry) for the actor's account.
    function fileApproval(string memory who, string memory entry) internal {
        string memory path = oaPath(who, entry);
        registry.approveMaker(
            v.readBytes32(string.concat(path, ".account")),
            v.readBytes32(string.concat(path, ".maker")),
            v.readBool(string.concat(path, ".approved")),
            oa(who, entry),
            OwnerAuthVectors.legs(v, path)[0].nonce,
            OwnerAuthVectors.deadline(v, path)
        );
    }

    function actorAccount(string memory who) internal view returns (bytes32) {
        return v.readBytes32(string.concat(oaPath(who, "approveMaker[0]"), ".account"));
    }

    // ---- plan 12 C: the re-pin consent and the per-slot expiry ----

    /// Files `ownerAuth.<who>.repin[n]` (a RepinOrder entry) for the actor's account.
    function fileRepin(string memory who, uint256 n) internal {
        string memory path = oaPath(who, idx("repin", n));
        registry.approveRepin(
            v.readBytes32(string.concat(path, ".account")),
            v.readBytes32(string.concat(path, ".orderHash")),
            uint32(vm.parseUint(v.readString(string.concat(path, ".fromSlot")))),
            uint32(vm.parseUint(v.readString(string.concat(path, ".toSlot")))),
            oa(who, idx("repin", n)),
            OwnerAuthVectors.legs(v, path)[0].nonce
        );
    }

    /// Both owner schemes consent to 0 -> 1, then 1 -> 2, at the (account, order) pair's own nonce; a
    /// replay of the first is refused.
    function test_approveRepin_bothSchemes_inOrder_noReplay() public {
        bytes32 order = v.readBytes32(".ownerAuth._meta.repinOrder");
        string[2] memory actors = ["makerOnSepolia", "bridgerOnSepolia"];
        for (uint256 i = 0; i < 2; i++) {
            bytes32 account = actorAccount(actors[i]);
            (,, uint64 none) = registry.repinApproval(account, order);
            assertEq(none, 0, "nothing approved yet");
            vm.expectEmit(true, true, false, true, address(registry));
            emit IBLSKeyRegistry.RepinApproved(account, order, 0, 1, 0);
            fileRepin(actors[i], 0);
            (uint32 f, uint32 t, uint64 n) = registry.repinApproval(account, order);
            assertEq(f, 0);
            assertEq(t, 1);
            assertEq(n, 1);
            fileRepin(actors[i], 1);
            (f, t, n) = registry.repinApproval(account, order);
            assertEq(f, 1);
            assertEq(t, 2);
            assertEq(n, 2);
            vm.expectRevert(IBLSKeyRegistry.BadNonce.selector);
            fileRepin(actors[i], 0);
            assertEq(registry.nonceOf(account), 0, "the account nonce is untouched");
        }
    }

    /// One account's signed consent filed for another account is refused.
    function test_approveRepin_wrongOwner_isRefused() public {
        string memory path = oaPath("makerOnSepolia", "repin[0]");
        bytes32 other = actorAccount("bridgerOnSepolia");
        vm.expectRevert();
        registry.approveRepin(
            other, v.readBytes32(string.concat(path, ".orderHash")), 0, 1, oa("makerOnSepolia", "repin[0]"), 0
        );
        (,, uint64 n) = registry.repinApproval(other, v.readBytes32(string.concat(path, ".orderHash")));
        assertEq(n, 0);
    }

    /// `expiredAt` reads the recorded expiry: a kill names `1` but is stamped at the kill.
    function test_expiredAt_isTheKillStamp_notTheNamedDate() public {
        bytes32 account = v.readBytes32(".slots.bridgerOnSepolia.account");
        registerSlot("bridgerOnSepolia", 0);
        registerSlot("bridgerOnSepolia", 1);
        assertEq(registry.expiredAt(account, 0), 0, "unbounded");
        vm.warp(block.timestamp + 100);
        uint256 killedAt = block.timestamp;
        setValidUntil("bridgerOnSepolia", 0, true);
        assertEq(registry.lookup(account, 0).validUntil, 1, "the kill names 1");
        assertEq(registry.expiredAt(account, 0), killedAt, "but expired at the kill");
        assertEq(registry.expiredAt(account, 1), 0, "the other slot is untouched");
    }

    function test_approveMaker_approveWithdrawReapprove_bothSchemes() public {
        string[2] memory actors = ["makerOnSepolia", "bridgerOnSepolia"];
        for (uint256 i = 0; i < 2; i++) {
            bytes32 account = actorAccount(actors[i]);
            bytes32 maker = makerId("approved");
            assertFalse(registry.isApprovedMaker(account, maker));

            vm.expectEmit(true, true, false, true, address(registry));
            emit IBLSKeyRegistry.MakerApprovalSet(account, maker, true, 0);
            fileApproval(actors[i], "approveMaker[0]");
            assertTrue(registry.isApprovedMaker(account, maker), "approved");

            fileApproval(actors[i], "approveMaker[1]");
            assertFalse(registry.isApprovedMaker(account, maker), "withdrawn");

            fileApproval(actors[i], "approveMaker[2]");
            assertTrue(registry.isApprovedMaker(account, maker), "approved again");
            (, uint64 nonce,) = registry.makerApprovals(account, maker);
            assertEq(nonce, 3);
            assertEq(registry.nonceOf(account), 0, "the account nonce is untouched");
        }
    }

    function test_approveMaker_cannotBeReplayed() public {
        fileApproval("makerOnSepolia", "approveMaker[0]");
        fileApproval("makerOnSepolia", "approveMaker[1]");
        vm.expectRevert(IBLSKeyRegistry.BadNonce.selector);
        fileApproval("makerOnSepolia", "approveMaker[0]");
        assertFalse(registry.isApprovedMaker(actorAccount("makerOnSepolia"), makerId("approved")));
    }

    function test_approveMaker_legForAnotherRegistry_isRefused() public {
        string[2] memory actors = ["makerOnSepolia", "bridgerOnSepolia"];
        for (uint256 i = 0; i < 2; i++) {
            vm.expectRevert(IBLSKeyRegistry.LegMismatch.selector);
            fileApproval(actors[i], "approveMakerOnlyStellarLeg");
            // The signature naming this registry alone is good here.
            fileApproval(actors[i], "approveMakerOnlySepoliaLeg");
        }
    }

    function test_approveMaker_isPerMaker() public {
        bytes32 account = actorAccount("bridgerOnSepolia");
        fileApproval("bridgerOnSepolia", "approveOtherMaker");
        assertTrue(registry.isApprovedMaker(account, makerId("other")));
        assertFalse(registry.isApprovedMaker(account, makerId("approved")), "another maker is not approved");
        // Each pair keeps its own nonce: the other maker's approval leaves this pair at nonce 0.
        fileApproval("bridgerOnSepolia", "approveMaker[0]");
        assertTrue(registry.isApprovedMaker(account, makerId("approved")));
    }

    function test_approveMaker_pauseRefusesApproval_notWithdrawal() public {
        registry.pause();
        vm.expectRevert(Pausable.EnforcedPause.selector);
        fileApproval("makerOnSepolia", "approveMaker[0]");
        registry.unpause();
        fileApproval("makerOnSepolia", "approveMaker[0]");

        registry.pause();
        fileApproval("makerOnSepolia", "approveMaker[1]");
        assertFalse(registry.isApprovedMaker(actorAccount("makerOnSepolia"), makerId("approved")), "withdrawn");
        vm.expectRevert(Pausable.EnforcedPause.selector);
        fileApproval("makerOnSepolia", "approveMaker[2]");
    }

    function test_approveMaker_deadline() public {
        uint64 d = OwnerAuthVectors.deadline(v, oaPath("makerOnSepolia", "approveMaker[0]"));
        vm.warp(d + 1);
        vm.expectRevert(IBLSKeyRegistry.DeadlineExpired.selector);
        fileApproval("makerOnSepolia", "approveMaker[0]");
        vm.warp(d - registry.MAX_REGISTER_TTL() - 1);
        vm.expectRevert(IBLSKeyRegistry.DeadlineTooFar.selector);
        fileApproval("makerOnSepolia", "approveMaker[0]");
        vm.warp(d);
        fileApproval("makerOnSepolia", "approveMaker[0]");
    }

    function test_approveMaker_signatureForAnotherAccount_isRefused() public {
        string memory path = oaPath("makerOnSepolia", "approveMaker[0]");
        vm.expectRevert(IBLSKeyRegistry.OwnerMismatch.selector);
        registry.approveMaker(
            actorAccount("bridgerOnSepolia"), makerId("approved"), true, oa("makerOnSepolia", "approveMaker[0]"), 0, D()
        );
        // The same signature read as a withdrawal does not verify either.
        bytes32 account = v.readBytes32(string.concat(path, ".account"));
        vm.expectRevert(IBLSKeyRegistry.OwnerMismatch.selector);
        registry.approveMaker(account, makerId("approved"), false, oa("makerOnSepolia", "approveMaker[0]"), 0, D());
    }

    function test_revoke_dropsEveryApproval() public {
        idleGuard(); // a revoke with live slots asks the guards (14c)
        bytes32 account = registerMaker();
        fileApproval("makerOnSepolia", "approveMaker[0]");
        assertTrue(registry.isApprovedMaker(account, makerId("approved")));

        registry.revoke(account, oa("makerOnSepolia", "revoke[1]"), 1);
        assertEq(registry.approvalGeneration(account), 1);
        assertFalse(registry.isApprovedMaker(account, makerId("approved")), "revoke starts the account over");

        // A fresh approval after the revoke counts again.
        fileApproval("makerOnSepolia", "approveMaker[1]");
        fileApproval("makerOnSepolia", "approveMaker[2]");
        assertTrue(registry.isApprovedMaker(account, makerId("approved")));
    }

    // =========================================================================
    // Review D2 follow-up: cancel moves the nonce and never removes a key
    // =========================================================================

    /// Cancel at a registry holding an older live key: the pending registration dies, the key stays.
    function test_cancelLeavesAnOlderLiveKeyLive() public {
        busyGuard(); // cancel asks no guard
        for (uint256 k = 0; k < 2; k++) {
            string memory who = whoAt(k);
            bytes32 account = v.readBytes32(string.concat(".slots.", who, ".account"));
            registerSlot(who, 0); // the older live key; nonce 0 -> 1
            vm.expectEmit(true, false, false, true, REGISTRY);
            emit IBLSKeyRegistry.RegistrationCancelled(account, 1);
            registry.cancel(account, oa(who, "cancel[1]"), 1);
            assertEq(registry.nonceOf(account), 2);
            assertEq(registry.commitmentAt(account, 0), slotCommitment(who, 0), "the live key stays");
            assertEq(registry.liveSlots(account).length, 1);
            // the pending registration signed at nonce 1 is dead
            vm.expectRevert(IBLSKeyRegistry.BadNonce.selector);
            registerSlot(who, 1);
        }
    }

    function test_cancelChecksNonceLegsAndSignature() public {
        for (uint256 k = 0; k < 2; k++) {
            string memory who = whoAt(k);
            bytes32 account = v.readBytes32(string.concat(".slots.", who, ".account"));
            vm.expectRevert(IBLSKeyRegistry.BadNonce.selector);
            registry.cancel(account, oa(who, "cancel[1]"), 1);
            vm.expectRevert(IBLSKeyRegistry.LegMismatch.selector);
            registry.cancel(account, oa(who, "cancel[1]"), 0);
            vm.expectRevert(IBLSKeyRegistry.LegMismatch.selector);
            registry.cancel(account, oa(who, "cancelSameRegistryTwoNonces"), 0);
            // a RevokeKeys signature over the same legs is not a cancel
            vm.expectRevert(IBLSKeyRegistry.OwnerMismatch.selector);
            registry.cancel(account, oa(who, "revoke[0]"), 0);
            assertEq(registry.nonceOf(account), 0);
        }
        registry.pause();
        vm.expectRevert(Pausable.EnforcedPause.selector);
        registry.cancel(v.readBytes32(".slots.bridgerOnSepolia.account"), oa("bridgerOnSepolia", "cancel[0]"), 0);
    }

    // =========================================================================
    // Review 50-3: a registry named twice is refused whatever the nonces
    // =========================================================================

    function test_aRegistryNamedTwiceAtDifferentNoncesIsRefused() public {
        idleGuard();
        for (uint256 k = 0; k < 2; k++) {
            string memory who = whoAt(k);
            bytes32 account = v.readBytes32(string.concat(".slots.", who, ".account"));
            vm.expectRevert(IBLSKeyRegistry.LegMismatch.selector);
            registerWith(who, oa(who, "sameRegistryTwoNonces"));
            IBLSKeyRegistry.OwnerAuth memory rv = oa(who, "revokeSameRegistryTwoNonces");
            vm.expectRevert(IBLSKeyRegistry.LegMismatch.selector);
            registry.revoke(account, rv, 0);
            registerWith(who, slotAuth(who, 0)); // nonce 0 -> 1
            vm.expectRevert(IBLSKeyRegistry.LegMismatch.selector);
            registry.revoke(account, rv, 1);
        }
    }
}

/// Exposes `KeyMessages` so the builders can be held to the vectors byte for byte.
contract KeyMessagesHarness {
    function structHash(
        KeyMessages.Kind kind,
        bytes32 account,
        bytes32 key,
        IBLSKeyRegistry.KeyLeg[] calldata legs,
        uint64 time,
        bool approved
    ) external pure returns (bytes32) {
        return KeyMessages.structHash(kind, account, key, legs, time, approved);
    }

    function digest(
        string calldata env,
        KeyMessages.Kind kind,
        bytes32 account,
        bytes32 key,
        IBLSKeyRegistry.KeyLeg[] calldata legs,
        uint64 time,
        bool approved
    ) external pure returns (bytes32) {
        return KeyMessages.digest(
            KeyMessages.domainSeparator(KeyMessages.salt(env)), kind, account, key, legs, time, approved
        );
    }

    function text(
        string calldata env,
        KeyMessages.Kind kind,
        bytes32 account,
        bytes32 key,
        IBLSKeyRegistry.KeyLeg[] calldata legs,
        uint64 time,
        bool approved
    ) external pure returns (bytes memory) {
        return KeyMessages.text(bytes(env), kind, account, key, legs, time, approved);
    }

    function utc(uint256 t) external pure returns (string memory) {
        return string(KeyMessages.utc(t));
    }
}

contract KeyMessagesVectorsTest is Test {
    using stdJson for string;

    string v;
    KeyMessagesHarness h;

    function setUp() public {
        v = vm.readFile("../test-vectors/bls-encodings.json");
        h = new KeyMessagesHarness();
    }

    function test_typehashesMatchTheVectors() public view {
        assertEq(KeyMessages.KEY_LEG_TYPEHASH, v.readBytes32(".ownerAuth._meta.typehashes.keyLeg"));
        assertEq(KeyMessages.REGISTER_KEY_TYPEHASH, v.readBytes32(".ownerAuth._meta.typehashes.registerKey"));
        assertEq(KeyMessages.REVOKE_KEYS_TYPEHASH, v.readBytes32(".ownerAuth._meta.typehashes.revokeKeys"));
        assertEq(KeyMessages.CANCEL_PENDING_TYPEHASH, v.readBytes32(".ownerAuth._meta.typehashes.cancelPending"));
        assertEq(KeyMessages.RETIRE_KEY_TYPEHASH, v.readBytes32(".ownerAuth._meta.typehashes.retireKey"));
        assertEq(KeyMessages.APPROVE_MAKER_TYPEHASH, v.readBytes32(".ownerAuth._meta.typehashes.approveMaker"));
        assertEq(KeyMessages.DOMAIN_TYPEHASH, keccak256(bytes(v.readString(".ownerAuth._meta.domainType"))));
        string[3] memory envs = ["local", "testnet", "mainnet"];
        for (uint256 i = 0; i < 3; i++) {
            string memory e = string.concat(".ownerAuth._meta.envs.", envs[i]);
            assertEq(KeyMessages.salt(envs[i]), v.readBytes32(string.concat(e, ".salt")));
            assertEq(
                KeyMessages.domainSeparator(KeyMessages.salt(envs[i])),
                v.readBytes32(string.concat(e, ".domainSeparator"))
            );
        }
    }

    /// Review D2: the UTC line's calendar arithmetic, against the vectors' pinned values.
    function test_utcMatchesTheVectors() public view {
        string[4] memory ts = ["0", "951782400", "1700259200", "4102444799"];
        for (uint256 i = 0; i < 4; i++) {
            assertEq(h.utc(vm.parseUint(ts[i])), v.readString(string.concat(".ownerAuth._meta.deadline.utc.", ts[i])));
        }
    }

    // Each cheatcode read re-encodes the whole 250 KB vector file into memory, so these readers
    // hand the scratch space back after every read; without it the loop below runs out of memory.
    function r32(string memory path) internal view returns (bytes32 out) {
        uint256 fmp;
        assembly {
            fmp := mload(0x40)
        }
        out = v.readBytes32(path);
        assembly {
            mstore(0x40, fmp)
        }
    }

    function rstr(string memory path) internal view returns (string memory out) {
        uint256 fmp;
        assembly {
            fmp := mload(0x40)
        }
        string memory tmp = v.readString(path);
        assembly {
            let words := add(div(add(mload(tmp), 31), 32), 1)
            for { let i := 0 } lt(i, words) { i := add(i, 1) } {
                mstore(add(fmp, mul(i, 32)), mload(add(tmp, mul(i, 32))))
            }
            out := fmp
            mstore(0x40, add(fmp, mul(words, 32)))
        }
    }

    function exists(string memory path) internal view returns (bool out) {
        uint256 fmp;
        assembly {
            fmp := mload(0x40)
        }
        out = vm.keyExistsJson(v, path);
        assembly {
            mstore(0x40, fmp)
        }
    }

    function legsAt(string memory path) internal view returns (IBLSKeyRegistry.KeyLeg[] memory out) {
        uint256 n;
        while (exists(string.concat(path, ".legs[", vm.toString(n), "]"))) n++;
        out = new IBLSKeyRegistry.KeyLeg[](n);
        for (uint256 i = 0; i < n; i++) {
            string memory l = string.concat(path, ".legs[", vm.toString(i), "]");
            out[i] = IBLSKeyRegistry.KeyLeg(
                vm.parseUint(rstr(string.concat(l, ".chainId"))),
                r32(string.concat(l, ".registry")),
                vm.parseUint(rstr(string.concat(l, ".nonce")))
            );
        }
    }

    function check(string memory path) internal view {
        bytes32 kindName = keccak256(bytes(rstr(string.concat(path, ".kind"))));
        KeyMessages.Kind kind = kindName == keccak256("register")
            ? KeyMessages.Kind.Register
            : kindName == keccak256("revoke")
                ? KeyMessages.Kind.Revoke
                : kindName == keccak256("cancel")
                    ? KeyMessages.Kind.Cancel
                    : kindName == keccak256("approveMaker") ? KeyMessages.Kind.ApproveMaker : KeyMessages.Kind.Retire;
        bool keyed = kind == KeyMessages.Kind.Register || kind == KeyMessages.Kind.Retire;
        bool approval = kind == KeyMessages.Kind.ApproveMaker;
        bytes32 key = keyed
            ? r32(string.concat(path, ".keyCommitment"))
            : approval ? r32(string.concat(path, ".maker")) : bytes32(0);
        bool approved = approval && v.readBool(string.concat(path, ".approved"));
        uint64 time = kind == KeyMessages.Kind.Retire
            ? uint64(vm.parseUint(rstr(string.concat(path, ".validUntil"))))
            : kind == KeyMessages.Kind.Register || approval
                ? uint64(vm.parseUint(rstr(string.concat(path, ".deadline"))))
                : 0;
        bytes32 account = r32(string.concat(path, ".account"));
        string memory env = rstr(string.concat(path, ".env"));
        IBLSKeyRegistry.KeyLeg[] memory legs = legsAt(path);
        assertEq(h.structHash(kind, account, key, legs, time, approved), r32(string.concat(path, ".structHash")), path);
        assertEq(h.digest(env, kind, account, key, legs, time, approved), r32(string.concat(path, ".digest")), path);
        assertEq(
            string(h.text(env, kind, account, key, legs, time, approved)), rstr(string.concat(path, ".text")), path
        );
    }

    // One test per family: each cheatcode read re-encodes the vector file, so one loop over all of
    // them runs out of gas.
    function checkFamily(string memory family, uint256 n) internal view {
        string[2] memory actors = ["maker", "bridger"];
        for (uint256 a = 0; a < 2; a++) {
            for (uint256 i = 0; i < n; i++) {
                check(string.concat(".ownerAuth.", actors[a], ".", family, "[", vm.toString(i), "]"));
            }
        }
    }

    function test_everyRegisterEntryRebuildsByteForByte() public view {
        checkFamily("register", 6);
    }

    function test_everyRegisterLateEntryRebuildsByteForByte() public view {
        checkFamily("registerLate", 6);
    }

    function test_everyRevokeEntryRebuildsByteForByte() public view {
        checkFamily("revoke", 7);
    }

    function test_everyCancelEntryRebuildsByteForByte() public view {
        checkFamily("cancel", 7);
    }

    function test_everyRetireEntryRebuildsByteForByte() public view {
        checkFamily("retire", 12);
    }

    function test_everyApproveMakerEntryRebuildsByteForByte() public view {
        checkFamily("approveMaker", 3);
        string[2] memory actors = ["maker", "bridger"];
        string[3] memory named = ["approveOtherMaker", "approveMakerOnlySepoliaLeg", "approveMakerOnlyStellarLeg"];
        for (uint256 a = 0; a < 2; a++) {
            for (uint256 i = 0; i < named.length; i++) {
                check(string.concat(".ownerAuth.", actors[a], ".", named[i]));
            }
        }
    }

    function test_everyNamedEntryRebuildsByteForByte() public view {
        string[2] memory actors = ["maker", "bridger"];
        string[8] memory named = [
            "reuseKey0AtNonce1",
            "onlySepoliaLeg",
            "onlyStellarLeg",
            "duplicateLegs",
            "sameRegistryTwoNonces",
            "revokeSameRegistryTwoNonces",
            "cancelSameRegistryTwoNonces",
            "otherEnv"
        ];
        for (uint256 a = 0; a < 2; a++) {
            for (uint256 i = 0; i < named.length; i++) {
                check(string.concat(".ownerAuth.", actors[a], ".", named[i]));
            }
        }
        check(".ownerAuth.negative.secpOnNonEvmAccount");
        check(".ownerAuth.negative.sep53OnEvmAccount");
    }
}
