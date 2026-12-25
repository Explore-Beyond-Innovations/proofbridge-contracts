// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.34;

import {TestField} from "test/utils/TestField.sol";
import {statusOf} from "test/utils/OrderStatus.sol";
import {IAdManager} from "src/interfaces/IAdManager.sol";
import {IEscrow} from "src/interfaces/IEscrow.sol";
import {RouteTiming} from "src/libraries/RouteTiming.sol";
import {RootVerifierRegistry} from "src/libraries/RootVerifierRegistry.sol";
import {AdManagerTest} from "./Admanager.t.sol";
import {MockKeyRegistry} from "./mocks/MockKeyRegistry.sol";
import {PinRootVerifier} from "./mocks/PinRootVerifier.sol";
import {SlotSetRootVerifier} from "./mocks/SlotSetRootVerifier.sol";
import {Genesis} from "../src/libraries/Genesis.sol";

/// 2.7 plan 12 C on the AdManager: the lock pins the settlement signer's co-signing slot, the unlock
/// vouches for it, and the signer's consent can add one more slot, once, while the order is open.
/// A re-pin never refuses a payout signed under the slot the lock pinned.
contract SlotPinTest is AdManagerTest {
    bytes32 internal signer;

    function setUp() public virtual override {
        super.setUp();
        signer = _b32(maker); // the default ad's settlement signer is the maker itself
    }

    function _order(uint256 salt) internal returns (IAdManager.OrderParams memory p) {
        test_fundAd_makerOnly();
        p = _defaultParams(lastAdId);
        p.amount = 60 ether;
        p.salt = salt;
    }

    function _lockPinned(uint256 salt, uint32 slot) internal returns (IAdManager.OrderParams memory p, bytes32 h) {
        p = _order(salt);
        vm.prank(maker);
        h = adManager.lockForOrder(p, slot);
    }

    function _pin(bytes32 h) internal view returns (uint32 slot, uint32 epoch) {
        (,, epoch, slot) = adManager.orders(h);
    }

    // ---- the lock (D7, D8) ----

    function test_lock_recordsThePinnedSlotAndTheEpoch() public {
        keyRegistry.setSlotExpiry(signer, 2, 0); // slots 0..2 exist, all unbounded
        (, bytes32 h) = _lockPinned(1, 2);
        (uint32 slot, uint32 epoch) = _pin(h);
        assertEq(slot, 2, "the pinned slot");
        assertEq(epoch, adManager.registryEpoch(), "the registry epoch the lock recorded");
    }

    function test_lock_refusesAMissingSlot() public {
        IAdManager.OrderParams memory p = _order(2);
        vm.prank(maker);
        vm.expectRevert(abi.encodeWithSelector(IAdManager.AdManager__SlotNotUsable.selector, signer, uint32(5)));
        adManager.lockForOrder(p, 5);
    }

    function test_lock_refusesADeadSlot() public {
        keyRegistry.setSlotExpiry(signer, 1, uint64(block.timestamp));
        IAdManager.OrderParams memory p = _order(3);
        vm.prank(maker);
        vm.expectRevert(abi.encodeWithSelector(IAdManager.AdManager__SlotNotUsable.selector, signer, uint32(1)));
        adManager.lockForOrder(p, 1);
        vm.prank(maker);
        adManager.lockForOrder(p, 0); // the live one locks
    }

    /// A slot id another account holds is not the signer's: it does not exist for the signer.
    function test_lock_refusesAnotherAccountsSlot() public {
        bytes32 other = keccak256("another account");
        keyRegistry.set(other, true);
        keyRegistry.setSlotExpiry(other, 3, 0);
        IAdManager.OrderParams memory p = _order(4);
        vm.prank(maker);
        vm.expectRevert(abi.encodeWithSelector(IAdManager.AdManager__SlotNotUsable.selector, signer, uint32(3)));
        adManager.lockForOrder(p, 3);
    }

    // ---- the envelope (D11) ----

    function test_unlock_vouchesForThePinnedSlot() public {
        keyRegistry.setSlotExpiry(signer, 1, 0);
        (IAdManager.OrderParams memory p,) = _lockPinned(5, 1);
        address pv0 = address(new PinRootVerifier(0));
        vm.prank(admin);
        adManager.setRootVerifier(orderChainId, pv0, bytes32(0), "");
        vm.expectRevert(
            abi.encodeWithSelector(RootVerifierRegistry.RootNotValid.selector, orderChainId, bytes32(uint256(7)))
        );
        adManager.unlock(p, TestField.fe("P1"), bytes32(uint256(7)), Genesis.ROOT, hex"", hex"");
        address pv1 = address(new PinRootVerifier(1));
        vm.prank(admin);
        adManager.setRootVerifier(orderChainId, pv1, bytes32(0), "");
        adManager.unlock(p, TestField.fe("P1"), bytes32(uint256(7)), Genesis.ROOT, hex"", hex"");
    }

    // ---- the lock facts, read back (#988) ----

    function test_orderLock_noLeg_isAllZero() public view {
        (uint64 lockedAt, uint32 pinned, uint32 prev, bool repinned) = adManager.orderLock(keccak256("none"));
        assertEq(lockedAt, 0);
        assertEq(pinned, 0);
        assertEq(prev, 0);
        assertFalse(repinned);
    }

    function test_orderLock_atTheLock_theTimeAndThePinnedSlot() public {
        keyRegistry.setSlotExpiry(signer, 2, 0);
        skip(123);
        uint256 t0 = vm.getBlockTimestamp(); // not block.timestamp: via_ir re-reads it after the skip
        (, bytes32 h) = _lockPinned(11, 2);
        skip(500); // the read is the lock's time, not now
        (uint64 lockedAt, uint32 pinned, uint32 prev, bool repinned) = adManager.orderLock(h);
        assertEq(lockedAt, t0, "the lock time");
        assertEq(pinned, 2, "the pinned slot");
        assertEq(prev, 0, "no earlier slot");
        assertFalse(repinned, "not re-pinned");
    }

    function test_orderLock_afterARepin_bothSlotsAndTheFlag_theTimeUnmoved() public {
        keyRegistry.setSlotExpiry(signer, 3, 0);
        uint256 t0 = vm.getBlockTimestamp(); // not block.timestamp: via_ir re-reads it after the skip
        (IAdManager.OrderParams memory p, bytes32 h) = _lockPinned(12, 2);
        keyRegistry.setRepin(signer, h, 2, 3);
        skip(60);
        adManager.repinOrder(p);
        (uint64 lockedAt, uint32 pinned, uint32 prev, bool repinned) = adManager.orderLock(h);
        assertEq(lockedAt, t0, "a re-pin does not move the lock time");
        assertEq(pinned, 3, "the slot the re-pin added");
        assertEq(prev, 2, "the slot the lock pinned");
        assertTrue(repinned, "re-pinned");
    }

    // ---- the re-pin (D12, Q2) ----

    function test_repin_movesThePin_andTheUnlockVouchesForTheNewOne() public {
        keyRegistry.setSlotExpiry(signer, 1, 0);
        (IAdManager.OrderParams memory p, bytes32 h) = _lockPinned(6, 0);
        keyRegistry.setRepin(signer, h, 0, 1);
        vm.expectEmit(true, false, false, true, address(adManager));
        emit IAdManager.OrderRepinned(h, 0, 1);
        adManager.repinOrder(p);
        (uint32 slot,) = _pin(h);
        assertEq(slot, 1);
        address pv1 = address(new PinRootVerifier(1));
        vm.prank(admin);
        adManager.setRootVerifier(orderChainId, pv1, bytes32(0), "");
        adManager.unlock(p, TestField.fe("P2"), bytes32(uint256(7)), Genesis.ROOT, hex"", hex"");
    }

    function test_repin_needsTheSignersConsentFromTheCurrentPin() public {
        keyRegistry.setSlotExpiry(signer, 2, 0);
        (IAdManager.OrderParams memory p, bytes32 h) = _lockPinned(7, 0);
        vm.expectRevert(abi.encodeWithSelector(IAdManager.AdManager__NoRepin.selector, h));
        adManager.repinOrder(p);
        keyRegistry.setRepin(signer, h, 1, 2); // consent from a slot the order is not pinned to
        vm.expectRevert(abi.encodeWithSelector(IAdManager.AdManager__NoRepin.selector, h));
        adManager.repinOrder(p);
        (uint32 slot,) = _pin(h);
        assertEq(slot, 0, "unchanged");
    }

    function test_repin_refusesAnUnusableTarget() public {
        keyRegistry.setSlotExpiry(signer, 1, uint64(block.timestamp));
        (IAdManager.OrderParams memory p, bytes32 h) = _lockPinned(8, 0);
        keyRegistry.setRepin(signer, h, 0, 1);
        vm.expectRevert(abi.encodeWithSelector(IAdManager.AdManager__SlotNotUsable.selector, signer, uint32(1)));
        adManager.repinOrder(p);
    }

    function test_repin_onlyWhileOpen() public {
        keyRegistry.setSlotExpiry(signer, 1, 0);
        (IAdManager.OrderParams memory p, bytes32 h) = _lockPinned(9, 0);
        keyRegistry.setRepin(signer, h, 0, 1);
        vm.warp(p.deadline);
        adManager.claimCancel(p);
        vm.expectRevert(abi.encodeWithSelector(IEscrow.Escrow__OrderNotOpen.selector, h));
        adManager.repinOrder(p);
    }

    /// Q2: before the deadline, the one collection limit, whatever stagger the route still carries.
    function test_repin_closesAtTheDeadline_whateverTheStagger() public {
        vm.prank(admin);
        adManager.setRouteTiming(orderChainId, RouteTiming.Timing(1 hours, 1 hours));
        keyRegistry.setSlotExpiry(signer, 1, 0);
        (IAdManager.OrderParams memory p, bytes32 h) = _lockPinned(10, 0);
        keyRegistry.setRepin(signer, h, 0, 1);
        uint256 cutoff = p.deadline;
        vm.warp(cutoff);
        vm.expectRevert(abi.encodeWithSelector(IEscrow.Escrow__OrderExpired.selector, cutoff));
        adManager.repinOrder(p);
        vm.warp(cutoff - 1);
        adManager.repinOrder(p);
        assertEq(uint256(statusOf(address(adManager), h)), uint256(IEscrow.Status.Open));
    }

    // ---- a re-pin adds a slot, once; a dead pin may be moved ----

    function _wire(address v) internal {
        vm.prank(admin);
        adManager.setRootVerifier(orderChainId, v, bytes32(0), "");
    }

    /// Before a re-pin the envelope vouches for the pinned slot only, as pin and as alternate.
    function test_noRepin_onlyThePinnedSlotSettles() public {
        keyRegistry.setSlotExpiry(signer, 2, 0);
        (IAdManager.OrderParams memory p,) = _lockPinned(20, 1);
        bytes32 root = bytes32(uint256(7));
        _wire(address(new SlotSetRootVerifier(0, 0)));
        vm.expectRevert(abi.encodeWithSelector(RootVerifierRegistry.RootNotValid.selector, orderChainId, root));
        adManager.unlock(p, TestField.fe("S0"), root, Genesis.ROOT, hex"", hex"");
        _wire(address(new SlotSetRootVerifier(2, 0)));
        vm.expectRevert(abi.encodeWithSelector(RootVerifierRegistry.RootNotValid.selector, orderChainId, root));
        adManager.unlock(p, TestField.fe("S0"), root, Genesis.ROOT, hex"", hex"");
        _wire(address(new SlotSetRootVerifier(1, 0)));
        adManager.unlock(p, TestField.fe("S0"), root, Genesis.ROOT, hex"", hex"");
    }

    /// After a re-pin 0 -> 1 a co-signature under the OLD slot still settles: the bridger's package,
    /// signed before the re-pin, is not voided by it.
    function test_repin_theOldSlotStillSettles() public {
        keyRegistry.setSlotExpiry(signer, 2, 0);
        (IAdManager.OrderParams memory p, bytes32 h) = _lockPinned(21, 0);
        keyRegistry.setRepin(signer, h, 0, 1);
        adManager.repinOrder(p);
        _wire(address(new SlotSetRootVerifier(0, 0)));
        adManager.unlock(p, TestField.fe("S1"), bytes32(uint256(7)), Genesis.ROOT, hex"", hex"");
        assertEq(uint256(statusOf(address(adManager), h)), uint256(IEscrow.Status.Filled));
    }

    /// ...the new slot settles too, and a third live slot of the same signer does not.
    function test_repin_theNewSlotSettles_aThirdDoesNot() public {
        keyRegistry.setSlotExpiry(signer, 2, 0);
        (IAdManager.OrderParams memory p, bytes32 h) = _lockPinned(22, 0);
        keyRegistry.setRepin(signer, h, 0, 1);
        adManager.repinOrder(p);
        bytes32 root = bytes32(uint256(7));
        _wire(address(new SlotSetRootVerifier(2, 0)));
        vm.expectRevert(abi.encodeWithSelector(RootVerifierRegistry.RootNotValid.selector, orderChainId, root));
        adManager.unlock(p, TestField.fe("S2"), root, Genesis.ROOT, hex"", hex"");
        _wire(address(new SlotSetRootVerifier(1, 0)));
        adManager.unlock(p, TestField.fe("S2"), root, Genesis.ROOT, hex"", hex"");
    }

    /// One re-pin per order: a second consent, from the new pin, is refused, so the set of slots that
    /// settle the order never grows past two and never loses the one the lock pinned.
    function test_repin_aSecondRepinIsRefused() public {
        keyRegistry.setSlotExpiry(signer, 2, 0);
        (IAdManager.OrderParams memory p, bytes32 h) = _lockPinned(23, 0);
        keyRegistry.setRepin(signer, h, 0, 1);
        adManager.repinOrder(p);
        keyRegistry.setRepin(signer, h, 1, 2);
        vm.expectRevert(abi.encodeWithSelector(IAdManager.AdManager__NoRepin.selector, h));
        adManager.repinOrder(p);
        (uint32 slot,) = _pin(h);
        assertEq(slot, 1, "unchanged");
        // The first slot still settles after the refused second re-pin.
        _wire(address(new SlotSetRootVerifier(0, 0)));
        adManager.unlock(p, TestField.fe("S3"), bytes32(uint256(7)), Genesis.ROOT, hex"", hex"");
    }

    /// The envelope carries the lock's own second as the order's open time, whatever the clock reads
    /// at the unlock: the verifier judges key expiry against it.
    function test_unlock_vouchesForTheLocksSecond() public {
        vm.warp(1_700_000_000);
        (IAdManager.OrderParams memory p,) = _lockPinned(24, 0);
        vm.warp(block.timestamp + 3 hours);
        bytes32 root = bytes32(uint256(7));
        _wire(address(new SlotSetRootVerifier(0, uint64(block.timestamp))));
        vm.expectRevert(abi.encodeWithSelector(RootVerifierRegistry.RootNotValid.selector, orderChainId, root));
        adManager.unlock(p, TestField.fe("S4"), root, Genesis.ROOT, hex"", hex"");
        _wire(address(new SlotSetRootVerifier(0, 1_700_000_000)));
        adManager.unlock(p, TestField.fe("S4"), root, Genesis.ROOT, hex"", hex"");
    }

    /// The pin's slot was killed: the consent still moves the pin (the answer to a leaked key is kill,
    /// then re-pin), and the cancel keeps its ordinary clock.
    function test_repin_leavesAnExpiredSlot_ordinaryTiming() public {
        keyRegistry.setSlotExpiry(signer, 1, 0);
        (IAdManager.OrderParams memory p, bytes32 h) = _lockPinned(11, 0);
        keyRegistry.setRepin(signer, h, 0, 1);
        vm.warp(block.timestamp + 10);
        keyRegistry.setSlotExpiry(signer, 0, uint64(block.timestamp)); // the kill
        adManager.repinOrder(p);
        (uint32 slot,) = _pin(h);
        assertEq(slot, 1, "the dead pin moved to the live slot");
        vm.warp(p.deadline);
        adManager.claimCancel(p);
        assertEq(adManager.cancelFinalizesAt(p), p.deadline + 1 hours);
    }

    /// The consent is read from the registry the order was locked under, whatever is wired later.
    function test_repin_readsTheOrdersRegistry_acrossAMigration() public {
        MockKeyRegistry second = new MockKeyRegistry();
        second.set(signer, true);
        second.setSlotExpiry(signer, 1, 0);
        vm.prank(admin);
        adManager.setKeyRegistry(second);
        (IAdManager.OrderParams memory p, bytes32 h) = _lockPinned(15, 0);
        (, uint32 epoch) = _pin(h);
        assertEq(epoch, adManager.registryEpoch(), "locked under the second registry");
        MockKeyRegistry third = new MockKeyRegistry();
        third.set(signer, true);
        vm.prank(admin);
        adManager.setKeyRegistry(third);
        keyRegistry.setRepin(signer, h, 0, 1); // a consent on the first registry
        third.setRepin(signer, h, 0, 1); // and on the live one: neither is the order's
        vm.expectRevert(abi.encodeWithSelector(IAdManager.AdManager__NoRepin.selector, h));
        adManager.repinOrder(p);
        second.setRepin(signer, h, 0, 1);
        adManager.repinOrder(p);
        (uint32 slot,) = _pin(h);
        assertEq(slot, 1);
    }
}
