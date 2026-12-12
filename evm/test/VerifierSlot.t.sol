// SPDX-License-Identifier: MIT
pragma solidity ^0.8.34;

import {AdManagerTest} from "./Admanager.t.sol";
import {OrderPortalTest} from "./OrderPortal.t.sol";
import {MockVerifier} from "test/mocks/MockVerifier.sol";
import {TestField} from "test/utils/TestField.sol";
import {statusOf} from "test/utils/OrderStatus.sol";
import {IEscrow} from "src/interfaces/IEscrow.sol";
import {IAdManager} from "src/interfaces/IAdManager.sol";
import {IOrderPortal} from "src/interfaces/IOrderPortal.sol";
import {IVerifier} from "src/interfaces/IVerifier.sol";
import {IAdminTimelock} from "src/interfaces/IAdminTimelock.sol";
import {TwoStepAdmin} from "src/libraries/TwoStepAdmin.sol";

/// D13: the verifier slot on the ad chain. A leg proves against the version it locked under; a
/// revoke fails closed; only the leg's depositor moves it to a newer version.
contract AdManagerVerifierSlotTest is AdManagerTest {
    function _lock(uint256 salt) internal returns (IAdManager.OrderParams memory p, bytes32 h) {
        (p, h) = _openOrder(lastAdId, address(adToken), 10 ether, salt, bridger, recipient);
    }

    function _queue(bool pass) internal returns (MockVerifier v) {
        v = new MockVerifier(pass);
        vm.prank(admin);
        adManager.setVerifier(IVerifier(address(v)));
    }

    function test_slot_queuedVerifierLeavesALockedOrderAlone() public {
        test_fundAd_makerOnly();
        (IAdManager.OrderParams memory p, bytes32 h) = _lock(1);
        MockVerifier v2 = _queue(false);
        assertEq(adManager.verifierVersion(), 2);
        (uint32 pinned, IVerifier vf) = adManager.orderVerifier(h);
        assertEq(pinned, 1, "the locked leg keeps version 1");
        assertEq(address(vf), address(verifier));

        // A leg locked after the change pins version 2 and its refusing verifier.
        (IAdManager.OrderParams memory q,) = _lock(2);
        vm.prank(bridger);
        vm.expectRevert(IEscrow.Escrow__InvalidProof.selector);
        adManager.unlock(q, TestField.fe("V2"), bytes32(uint256(5)), hex"", hex"");
        assertEq(address(adManager.verifierAt(2)), address(v2));

        vm.prank(bridger);
        adManager.unlock(p, TestField.fe("V1"), bytes32(uint256(5)), hex"", hex"");
        assertEq(uint256(statusOf(address(adManager), h)), uint256(IEscrow.Status.Filled));
    }

    function test_slot_revokedVersionFailsClosed() public {
        test_fundAd_makerOnly();
        (IAdManager.OrderParams memory p, bytes32 h) = _lock(1);
        vm.prank(admin);
        adManager.revokeVerifier(1);

        vm.prank(bridger);
        vm.expectRevert(abi.encodeWithSelector(IEscrow.Escrow__VerifierRevoked.selector, uint32(1)));
        adManager.unlock(p, TestField.fe("R1"), bytes32(uint256(5)), hex"", hex"");

        // No leg is born against a revoked current version.
        IAdManager.OrderParams memory q = _defaultParams(lastAdId);
        q.adChainToken = _b32(address(adToken));
        q.amount = 10 ether;
        q.salt = 2;
        q.bridger = _b32(bridger);
        q.orderRecipient = _b32(recipient);
        vm.prank(maker);
        vm.expectRevert(abi.encodeWithSelector(IEscrow.Escrow__VerifierRevoked.selector, uint32(1)));
        adManager.lockForOrder(q, 0);

        // The way out: a new version, and the depositor re-pins.
        _queue(true);
        vm.prank(maker);
        adManager.repinVerifier(p);
        vm.prank(bridger);
        adManager.unlock(p, TestField.fe("R1"), bytes32(uint256(5)), hex"", hex"");
        assertEq(uint256(statusOf(address(adManager), h)), uint256(IEscrow.Status.Filled));
    }

    function test_slot_onlyTheDepositorRepins() public {
        test_fundAd_makerOnly();
        (IAdManager.OrderParams memory p, bytes32 h) = _lock(1);
        vm.prank(maker);
        vm.expectRevert(abi.encodeWithSelector(IEscrow.Escrow__VerifierPinned.selector, h, uint32(1)));
        adManager.repinVerifier(p);

        _queue(true);
        address[3] memory others = [bridger, nonMaker, admin];
        for (uint256 i = 0; i < others.length; i++) {
            vm.prank(others[i]);
            vm.expectRevert(abi.encodeWithSelector(IEscrow.Escrow__NotDepositor.selector, others[i]));
            adManager.repinVerifier(p);
        }
        vm.expectEmit(true, true, true, true);
        emit IEscrow.VerifierRepinned(h, 1, 2);
        vm.prank(maker);
        adManager.repinVerifier(p);
        (uint32 pinned,) = adManager.orderVerifier(h);
        assertEq(pinned, 2);
    }

    function test_slot_repinRefusesARevokedCurrentVersion() public {
        test_fundAd_makerOnly();
        (IAdManager.OrderParams memory p,) = _lock(1);
        _queue(true);
        vm.prank(admin);
        adManager.revokeVerifier(2);
        vm.prank(maker);
        vm.expectRevert(abi.encodeWithSelector(IEscrow.Escrow__VerifierRevoked.selector, uint32(2)));
        adManager.repinVerifier(p);
    }

    function test_slot_revokeVoidsAQueuedSetVerifier() public {
        MockVerifier v2 = new MockVerifier(true);
        bytes memory call = abi.encodeCall(IEscrow.setVerifier, (IVerifier(address(v2))));
        uint256 t0 = block.timestamp; // absolute warps: the optimizer may cache block.timestamp
        vm.startPrank(admin);
        adManager.activateTimelock();
        adManager.proposeAction(call);
        vm.warp(t0 + 1);
        adManager.revokeVerifier(1);
        vm.stopPrank();

        vm.warp(t0 + 1 + 24 hours);
        vm.expectRevert(abi.encodeWithSelector(IAdminTimelock.Timelock__CancelledByBrake.selector, keccak256(call)));
        adManager.setVerifier(IVerifier(address(v2)));

        // A proposal made after the revoke goes through the delay as usual (the voided one keeps its id).
        MockVerifier v3 = new MockVerifier(true);
        vm.warp(t0 + 2 + 24 hours);
        vm.prank(admin);
        adManager.proposeAction(abi.encodeCall(IEscrow.setVerifier, (IVerifier(address(v3)))));
        vm.warp(t0 + 2 + 48 hours);
        adManager.setVerifier(IVerifier(address(v3)));
        assertEq(adManager.verifierVersion(), 2);
    }

    function test_slot_adminOnlyAndNoZeroVerifier() public {
        vm.prank(nonMaker);
        vm.expectRevert(TwoStepAdmin.NotAdmin.selector);
        adManager.revokeVerifier(1);
        vm.prank(nonMaker);
        vm.expectRevert(TwoStepAdmin.NotAdmin.selector);
        adManager.setVerifier(IVerifier(address(1)));
        vm.prank(admin);
        vm.expectRevert(IEscrow.Escrow__ZeroAddress.selector);
        adManager.setVerifier(IVerifier(address(0)));
        vm.prank(admin);
        vm.expectRevert(abi.encodeWithSelector(IEscrow.Escrow__VerifierRevoked.selector, uint32(9)));
        adManager.revokeVerifier(9);
    }
}

/// D13 on the order chain: the bridger is the depositor.
contract OrderPortalVerifierSlotTest is OrderPortalTest {
    function _queue(bool pass) internal returns (MockVerifier v) {
        v = new MockVerifier(pass);
        vm.prank(admin);
        portal.setVerifier(IVerifier(address(v)));
    }

    function test_slot_queuedVerifierLeavesALockedOrderAlone() public {
        test_setTokenRoute_setsAndEmits_whenSupported();
        (IOrderPortal.OrderParams memory p, bytes32 h) = _openOrder(10 ether, 1);
        _queue(false);
        (uint32 pinned,) = portal.orderVerifier(h);
        assertEq(pinned, 1);

        (IOrderPortal.OrderParams memory q,) = _openOrder(10 ether, 2);
        vm.expectRevert(IEscrow.Escrow__InvalidProof.selector);
        portal.unlock(q, TestField.fe("V2"), bytes32(0), hex"AB", hex"");

        portal.unlock(p, TestField.fe("V1"), bytes32(0), hex"AB", hex"");
        assertEq(uint256(statusOf(address(portal), h)), uint256(IEscrow.Status.Filled));
    }

    function test_slot_revokedVersionFailsClosed() public {
        test_setTokenRoute_setsAndEmits_whenSupported();
        (IOrderPortal.OrderParams memory p, bytes32 h) = _openOrder(10 ether, 1);
        vm.prank(admin);
        portal.revokeVerifier(1);
        vm.expectRevert(abi.encodeWithSelector(IEscrow.Escrow__VerifierRevoked.selector, uint32(1)));
        portal.unlock(p, TestField.fe("R1"), bytes32(0), hex"AB", hex"");

        IOrderPortal.OrderParams memory q = _defaultParams();
        q.amount = 10 ether;
        q.salt = 2;
        vm.startPrank(bridger);
        orderToken.approve(address(portal), q.amount);
        vm.expectRevert(abi.encodeWithSelector(IEscrow.Escrow__VerifierRevoked.selector, uint32(1)));
        portal.createOrder(q);
        vm.stopPrank();

        _queue(true);
        vm.prank(bridger);
        portal.repinVerifier(p);
        portal.unlock(p, TestField.fe("R1"), bytes32(0), hex"AB", hex"");
        assertEq(uint256(statusOf(address(portal), h)), uint256(IEscrow.Status.Filled));
    }

    function test_slot_onlyTheDepositorRepins() public {
        test_setTokenRoute_setsAndEmits_whenSupported();
        (IOrderPortal.OrderParams memory p, bytes32 h) = _openOrder(10 ether, 1);
        _queue(true);
        address[3] memory others = [maker, nonMaker, admin];
        for (uint256 i = 0; i < others.length; i++) {
            vm.prank(others[i]);
            vm.expectRevert(abi.encodeWithSelector(IEscrow.Escrow__NotDepositor.selector, others[i]));
            portal.repinVerifier(p);
        }
        vm.prank(bridger);
        portal.repinVerifier(p);
        (uint32 pinned,) = portal.orderVerifier(h);
        assertEq(pinned, 2);
    }
}
