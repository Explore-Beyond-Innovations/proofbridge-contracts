// SPDX-License-Identifier: MIT
pragma solidity ^0.8.34;

import {Test} from "forge-std/Test.sol";
import {Safe7579Precompiles} from "modulekit/deployment/precompiles/Safe7579Precompiles.sol";
import {ISafeProxyFactory} from "modulekit/accounts/safe/interfaces/ISafeProxyFactory.sol";
import {Artifacts, IBLSKeyRegistryFull, IMerkleManagerFull} from "test/utils/Artifacts.sol";
import {AdManager} from "src/AdManager.sol";
import {OrderPortal} from "src/OrderPortal.sol";
import {DisputeManager} from "src/DisputeManager.sol";
import {RootAnchor} from "src/RootAnchor.sol";
import {IAdminTimelock} from "src/interfaces/IAdminTimelock.sol";
import {IEscrow} from "src/interfaces/IEscrow.sol";
import {IRootAnchor} from "src/interfaces/IRootAnchor.sol";
import {IBLSKeyRegistry} from "src/interfaces/IBLSKeyRegistry.sol";
import {IVerifier} from "src/interfaces/IVerifier.sol";
import {IMerkleManager} from "src/interfaces/IMerkleManager.sol";
import {IwNativeToken, wNativeToken} from "src/wNativeToken.sol";
import {TwoStepAdmin} from "src/libraries/TwoStepAdmin.sol";

/// Safe v1.4.1, the calls a multisig admin makes.
interface ISafe {
    function setup(
        address[] calldata owners,
        uint256 threshold,
        address to,
        bytes calldata data,
        address fallbackHandler,
        address paymentToken,
        uint256 payment,
        address payable paymentReceiver
    ) external;
    function execTransaction(
        address to,
        uint256 value,
        bytes calldata data,
        uint8 operation,
        uint256 safeTxGas,
        uint256 baseGas,
        uint256 gasPrice,
        address gasToken,
        address payable refundReceiver,
        bytes memory signatures
    ) external payable returns (bool);
    function getTransactionHash(
        address to,
        uint256 value,
        bytes calldata data,
        uint8 operation,
        uint256 safeTxGas,
        uint256 baseGas,
        uint256 gasPrice,
        address gasToken,
        address refundReceiver,
        uint256 nonce
    ) external view returns (bytes32);
    function nonce() external view returns (uint256);
}

interface IAdminBearing {
    function admin() external view returns (address);
    function transferAdmin(address to) external;
    function acceptAdmin() external;
    function activateTimelock() external;
    function proposeAction(bytes calldata data) external;
    function cancelAction(bytes32 id) external;
    function timelockEta(bytes32 id) external view returns (uint256);
}

/// Admin hardening fix 3: a real Safe (2 of 3) as the admin of every admin-bearing contract. It
/// accepts the handover after the delay, proposes timelocked setters, and pulls the brakes, each as
/// one Safe transaction; one owner's signature alone moves nothing.
contract MultisigAdminTest is Test, Safe7579Precompiles {
    uint256 internal constant DELAY = 24 hours;
    uint256 internal constant CHAIN = 1000002;

    address internal deployer = makeAddr("deployer");
    uint256[3] internal keys;
    ISafe internal safe;

    AdManager internal adManager;
    OrderPortal internal portal;
    IMerkleManagerFull internal mmr;
    DisputeManager internal dm;
    RootAnchor internal anchor;
    IBLSKeyRegistryFull internal reg;
    IAdminBearing[] internal all;

    function setUp() public {
        address singleton = deploySafeSingleton();
        ISafeProxyFactory factory = deploySafeProxyFactory();
        address[] memory owners = new address[](3);
        for (uint256 i = 0; i < 3; i++) {
            keys[i] = uint256(keccak256(abi.encode("owner", i)));
            owners[i] = vm.addr(keys[i]);
        }
        bytes memory init =
            abi.encodeCall(ISafe.setup, (owners, 2, address(0), "", address(0), address(0), 0, payable(address(0))));
        safe = ISafe(factory.createProxyWithNonce(singleton, init, 0));

        mmr = Artifacts.merkleManager(deployer, Artifacts.poseidon2());
        wNativeToken w = new wNativeToken("Wrapped Native Token", "WNATIVE", 18);
        IVerifier v = IVerifier(makeAddr("verifier"));
        adManager = new AdManager(deployer, v, IMerkleManager(address(mmr)), IwNativeToken(address(w)));
        portal = new OrderPortal(deployer, v, IMerkleManager(address(mmr)), IwNativeToken(address(w)));
        dm = new DisputeManager(deployer, IwNativeToken(address(w)), true);
        address[] memory signers = new address[](1);
        signers[0] = address(this);
        anchor = new RootAnchor(deployer, signers, 1);
        reg = IBLSKeyRegistryFull(Artifacts.blsKeyRegistry(deployer, "local"));
        all.push(IAdminBearing(address(adManager)));
        all.push(IAdminBearing(address(portal)));
        all.push(IAdminBearing(address(mmr)));
        all.push(IAdminBearing(address(dm)));
        all.push(IAdminBearing(address(anchor)));
        all.push(IAdminBearing(address(reg)));
    }

    /// Signs `to.call(data)` with the given owners (sorted by address, as the Safe requires).
    function _sigs(address to, bytes memory data, uint256[] memory signerKeys)
        internal
        view
        returns (bytes memory sigs)
    {
        bytes32 h = safe.getTransactionHash(to, 0, data, 0, 0, 0, 0, address(0), address(0), safe.nonce());
        for (uint256 i = 0; i < signerKeys.length; i++) {
            for (uint256 j = i + 1; j < signerKeys.length; j++) {
                if (vm.addr(signerKeys[j]) < vm.addr(signerKeys[i])) {
                    (signerKeys[i], signerKeys[j]) = (signerKeys[j], signerKeys[i]);
                }
            }
        }
        for (uint256 i = 0; i < signerKeys.length; i++) {
            (uint8 v, bytes32 r, bytes32 s) = vm.sign(signerKeys[i], h);
            sigs = bytes.concat(sigs, abi.encodePacked(r, s, v));
        }
    }

    function _exec(address to, bytes memory data) internal {
        uint256[] memory two = new uint256[](2);
        (two[0], two[1]) = (keys[0], keys[2]);
        bytes memory sigs = _sigs(to, data, two);
        safe.execTransaction(to, 0, data, 0, 0, 0, 0, address(0), payable(address(0)), sigs);
    }

    /// The deploy CLI's flow: the deployer wires and activates, then nominates the Safe, which accepts.
    function _handToSafe() internal {
        vm.startPrank(deployer);
        adManager.setRootVerifier(CHAIN, makeAddr("rootVerifier"));
        mmr.setManager(address(adManager), true);
        dm.setEscrow(address(adManager), true);
        for (uint256 i = 0; i < all.length; i++) {
            all[i].activateTimelock();
            all[i].transferAdmin(address(safe));
        }
        vm.stopPrank();
        vm.warp(vm.getBlockTimestamp() + DELAY);
        for (uint256 i = 0; i < all.length; i++) {
            _exec(address(all[i]), abi.encodeCall(IAdminBearing.acceptAdmin, ()));
            assertEq(all[i].admin(), address(safe));
        }
    }

    function test_aSafeAcceptsTheHandoverOnEveryContract() public {
        _handToSafe();
    }

    function test_oneOwnerAloneMovesNothing() public {
        vm.startPrank(deployer);
        adManager.activateTimelock();
        adManager.transferAdmin(address(safe));
        vm.stopPrank();
        vm.warp(vm.getBlockTimestamp() + DELAY);
        bytes memory data = abi.encodeCall(IAdminBearing.acceptAdmin, ());
        uint256[] memory one = new uint256[](1);
        one[0] = keys[1];
        bytes memory sig = _sigs(address(adManager), data, one);
        vm.expectRevert(bytes("GS020"));
        safe.execTransaction(address(adManager), 0, data, 0, 0, 0, 0, address(0), payable(address(0)), sig);
        assertEq(adManager.admin(), deployer);
    }

    /// The Safe proposes; after the delay anyone (here a stranger, not the Safe) executes.
    function test_aSafeProposesAndAnyoneExecutesAfterTheDelay() public {
        _handToSafe();
        bytes memory data = abi.encodeCall(IEscrow.setPeerEscrow, (CHAIN, bytes32(uint256(7))));
        _exec(address(adManager), abi.encodeCall(IAdminBearing.proposeAction, (data)));
        assertEq(adManager.timelockEta(keccak256(data)), vm.getBlockTimestamp() + DELAY);
        vm.warp(vm.getBlockTimestamp() + DELAY);
        vm.prank(makeAddr("stranger"));
        adManager.setPeerEscrow(CHAIN, bytes32(uint256(7)));
        assertEq(adManager.peerEscrow(CHAIN), bytes32(uint256(7)));
    }

    /// Every brake is one Safe transaction, applied in the same block.
    function test_aSafePullsEveryBrakeInstantly() public {
        _handToSafe();
        bytes memory data = abi.encodeCall(IEscrow.setPeerEscrow, (CHAIN, bytes32(uint256(7))));
        _exec(address(adManager), abi.encodeCall(IAdminBearing.proposeAction, (data)));
        _exec(address(adManager), abi.encodeCall(IAdminBearing.cancelAction, (keccak256(data))));
        _exec(address(adManager), abi.encodeCall(IEscrow.setRootVerifier, (CHAIN, address(0))));
        _exec(address(adManager), abi.encodeWithSignature("pause()"));
        _exec(address(portal), abi.encodeWithSignature("pause()"));
        _exec(address(mmr), abi.encodeCall(IMerkleManagerFull.setManager, (address(adManager), false)));
        _exec(address(dm), abi.encodeCall(DisputeManager.setEscrow, (address(adManager), false)));
        _exec(address(anchor), abi.encodeCall(RootAnchor.resetLatestSeq, (CHAIN, 10)));
        _exec(address(anchor), abi.encodeWithSignature("pause()"));
        _exec(
            address(reg),
            abi.encodeCall(
                IBLSKeyRegistry.setProofRegistration,
                (IRootAnchor(address(0)), IVerifier(address(0)), new uint256[](0), false)
            )
        );
        assertEq(adManager.timelockEta(keccak256(data)), 0);
        assertEq(address(adManager.rootVerifier(CHAIN)), address(0));
        assertTrue(adManager.paused() && portal.paused() && anchor.paused());
        assertFalse(mmr.isManager(address(adManager)));
        assertFalse(dm.isEscrow(address(adManager)));
        assertEq(anchor.latestSeq(CHAIN), 10);
    }

    /// The Safe hands on to a new admin under the same delay, and can withdraw a nomination at once.
    function test_aSafeNominatesAndWithdrawsUnderTheDelay() public {
        _handToSafe();
        address next = makeAddr("next");
        _exec(address(adManager), abi.encodeCall(IAdminBearing.transferAdmin, (next)));
        vm.prank(next);
        vm.expectRevert(
            abi.encodeWithSelector(IAdminTimelock.Timelock__TooEarly.selector, vm.getBlockTimestamp() + DELAY)
        );
        adManager.acceptAdmin();
        _exec(address(adManager), abi.encodeCall(IAdminBearing.transferAdmin, (address(0))));
        vm.warp(vm.getBlockTimestamp() + DELAY);
        vm.prank(next);
        vm.expectRevert(TwoStepAdmin.NotPendingAdmin.selector);
        adManager.acceptAdmin();
        assertEq(adManager.admin(), address(safe));
    }
}
