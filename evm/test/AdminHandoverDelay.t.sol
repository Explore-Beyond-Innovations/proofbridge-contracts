// SPDX-License-Identifier: MIT
pragma solidity ^0.8.34;

import {Test} from "forge-std/Test.sol";
import {Artifacts, IBLSKeyRegistryFull, IMerkleManagerFull} from "test/utils/Artifacts.sol";
import {AdManager} from "src/AdManager.sol";
import {OrderPortal} from "src/OrderPortal.sol";
import {DisputeManager} from "src/DisputeManager.sol";
import {RootAnchor} from "src/RootAnchor.sol";
import {IAdminTimelock} from "src/interfaces/IAdminTimelock.sol";
import {IEscrow} from "src/interfaces/IEscrow.sol";
import {IRootAnchor} from "src/interfaces/IRootAnchor.sol";
import {IVerifier} from "src/interfaces/IVerifier.sol";
import {IMerkleManager} from "src/interfaces/IMerkleManager.sol";
import {IwNativeToken, wNativeToken} from "src/wNativeToken.sol";
import {TwoStepAdmin} from "src/libraries/TwoStepAdmin.sol";

interface IHandover {
    function admin() external view returns (address);
    function pendingAdmin() external view returns (address);
    function transferAdmin(address to) external;
    function acceptAdmin() external;
    function activateTimelock() external;
    function proposeAction(bytes calldata data) external;
    function cancelAction(bytes32 id) external;
    function timelockEta(bytes32 id) external view returns (uint256);
}

/// Admin hardening fix 1: once the timelock is on, a nominee accepts only `TIMELOCK_DELAY` after its
/// nomination; withdrawing stays instant. Run on every contract that carries the two-step admin.
contract AdminHandoverDelayTest is Test {
    uint256 internal constant DELAY = 24 hours;
    uint256 internal constant CHAIN = 1000002;

    address internal admin = makeAddr("admin");
    address internal next = makeAddr("next");
    address internal other = makeAddr("other");

    AdManager internal adManager;
    OrderPortal internal portal;
    IMerkleManagerFull internal mmr;
    DisputeManager internal dm;
    RootAnchor internal anchor;
    IBLSKeyRegistryFull internal reg;
    IHandover[] internal all;

    function setUp() public {
        mmr = Artifacts.merkleManager(admin, Artifacts.poseidon2());
        wNativeToken w = new wNativeToken("Wrapped Native Token", "WNATIVE", 18);
        IVerifier v = IVerifier(makeAddr("verifier"));
        adManager = new AdManager(admin, v, IMerkleManager(address(mmr)), IwNativeToken(address(w)));
        portal = new OrderPortal(admin, v, IMerkleManager(address(mmr)), IwNativeToken(address(w)));
        dm = new DisputeManager(admin, IwNativeToken(address(w)), true);
        address[] memory signers = new address[](1);
        signers[0] = address(this);
        anchor = new RootAnchor(admin, signers, 1);
        reg = IBLSKeyRegistryFull(Artifacts.blsKeyRegistry(admin, "local"));
        all.push(IHandover(address(adManager)));
        all.push(IHandover(address(portal)));
        all.push(IHandover(address(mmr)));
        all.push(IHandover(address(dm)));
        all.push(IHandover(address(anchor)));
        all.push(IHandover(address(reg)));
    }

    function _activateAll() internal {
        for (uint256 i = 0; i < all.length; i++) {
            vm.prank(admin);
            all[i].activateTimelock();
        }
    }

    function _nominate(IHandover c, address to) internal {
        vm.prank(admin);
        c.transferAdmin(to);
    }

    function _expectTooEarly(IHandover c, address by, uint256 eta) internal {
        vm.prank(by);
        vm.expectRevert(abi.encodeWithSelector(IAdminTimelock.Timelock__TooEarly.selector, eta));
        c.acceptAdmin();
    }

    function test_anImmediateAcceptIsRefusedWhileActive() public {
        _activateAll();
        for (uint256 i = 0; i < all.length; i++) {
            _nominate(all[i], next);
            _expectTooEarly(all[i], next, vm.getBlockTimestamp() + DELAY);
            assertEq(all[i].admin(), admin);
            assertEq(all[i].pendingAdmin(), next, "the nomination stands");
        }
    }

    function test_acceptAfterTheDelayWorksAndVoidsOldProposals() public {
        _activateAll();
        bytes memory data = abi.encodeCall(IEscrow.setPeerEscrow, (CHAIN, bytes32(uint256(1))));
        vm.prank(admin);
        adManager.proposeAction(data);
        uint256 t0 = vm.getBlockTimestamp();
        for (uint256 i = 0; i < all.length; i++) {
            _nominate(all[i], next);
        }
        vm.warp(t0 + DELAY - 1);
        for (uint256 i = 0; i < all.length; i++) {
            _expectTooEarly(all[i], next, t0 + DELAY);
        }
        vm.warp(t0 + DELAY);
        for (uint256 i = 0; i < all.length; i++) {
            vm.prank(next);
            all[i].acceptAdmin();
            assertEq(all[i].admin(), next);
            assertEq(all[i].pendingAdmin(), address(0));
        }
        assertEq(adManager.timelockEta(keccak256(data)), 0, "the epoch still moves on accept");
    }

    function test_theAdminWithdrawsAPendingNominationAtOnce() public {
        _activateAll();
        for (uint256 i = 0; i < all.length; i++) {
            _nominate(all[i], next);
            _nominate(all[i], address(0));
            assertEq(all[i].pendingAdmin(), address(0), "withdrawn in the same block");
        }
        vm.warp(vm.getBlockTimestamp() + DELAY);
        for (uint256 i = 0; i < all.length; i++) {
            vm.prank(next);
            vm.expectRevert(TwoStepAdmin.NotPendingAdmin.selector);
            all[i].acceptAdmin();
            assertEq(all[i].admin(), admin);
        }
    }

    function test_aNewNomineeRestartsTheClockAndARepeatDoesNot() public {
        _activateAll();
        uint256 t0 = vm.getBlockTimestamp();
        for (uint256 i = 0; i < all.length; i++) {
            _nominate(all[i], next);
        }
        vm.warp(t0 + DELAY / 2);
        for (uint256 i = 0; i < all.length; i++) {
            _nominate(all[i], other);
            _nominate(all[i], other);
        }
        vm.warp(t0 + DELAY);
        for (uint256 i = 0; i < all.length; i++) {
            _expectTooEarly(all[i], other, t0 + DELAY / 2 + DELAY);
            // A repeat of the pending nominee keeps its clock: the CLI reruns can't push it back.
            _nominate(all[i], other);
        }
        vm.warp(t0 + DELAY / 2 + DELAY);
        for (uint256 i = 0; i < all.length; i++) {
            vm.prank(other);
            all[i].acceptAdmin();
            assertEq(all[i].admin(), other);
        }
    }

    function test_aWithdrawThenTheSameNomineeRestartsTheClock() public {
        _activateAll();
        uint256 t0 = vm.getBlockTimestamp();
        _nominate(all[0], next);
        vm.warp(t0 + DELAY - 10);
        _nominate(all[0], address(0));
        _nominate(all[0], next);
        vm.warp(t0 + DELAY);
        _expectTooEarly(all[0], next, t0 + DELAY - 10 + DELAY);
    }

    function test_theSetupPhaseIsUnchanged() public {
        for (uint256 i = 0; i < all.length; i++) {
            _nominate(all[i], next);
            vm.prank(next);
            all[i].acceptAdmin();
            assertEq(all[i].admin(), next, "accept is instant before activation");
        }
    }

    function test_aSetupNominationWaitsOnceTheTimelockIsOn() public {
        uint256 t0 = vm.getBlockTimestamp();
        _nominate(all[0], next);
        vm.prank(admin);
        all[0].activateTimelock();
        _expectTooEarly(all[0], next, t0 + DELAY);
        vm.warp(t0 + DELAY);
        vm.prank(next);
        all[0].acceptAdmin();
        assertEq(all[0].admin(), next);
    }

    /// While a nomination waits, the sitting admin keeps every brake, instantly.
    function test_theBrakesStayInstantWhileANominationWaits() public {
        address escrowRv = makeAddr("rootVerifier");
        vm.startPrank(admin);
        adManager.setRootVerifier(CHAIN, escrowRv);
        portal.setRootVerifier(CHAIN, escrowRv);
        mmr.setManager(address(adManager), true);
        dm.setEscrow(address(adManager), true);
        vm.stopPrank();
        _activateAll();
        for (uint256 i = 0; i < all.length; i++) {
            _nominate(all[i], next);
        }
        bytes memory data = abi.encodeCall(IEscrow.setPeerEscrow, (CHAIN, bytes32(uint256(1))));

        vm.startPrank(admin);
        adManager.setRootVerifier(CHAIN, address(0));
        portal.setRootVerifier(CHAIN, address(0));
        adManager.pause();
        portal.pause();
        mmr.setManager(address(adManager), false);
        dm.setEscrow(address(adManager), false);
        anchor.resetLatestSeq(CHAIN, 10);
        anchor.pause();
        reg.setProofRegistration(IRootAnchor(address(0)), IVerifier(address(0)), new uint256[](0), false);
        adManager.proposeAction(data);
        adManager.cancelAction(keccak256(data));
        vm.stopPrank();

        assertEq(address(adManager.rootVerifier(CHAIN)), address(0));
        assertEq(address(portal.rootVerifier(CHAIN)), address(0));
        assertTrue(adManager.paused() && portal.paused() && anchor.paused());
        assertEq(anchor.latestSeq(CHAIN), 10);
        assertFalse(mmr.isManager(address(adManager)));
        assertFalse(dm.isEscrow(address(adManager)));
        assertEq(adManager.timelockEta(keccak256(data)), 0);
    }
}
