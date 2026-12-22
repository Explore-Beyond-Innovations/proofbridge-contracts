// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.34;

import {Vm} from "forge-std/Vm.sol";
import {IBLSKeyRegistry} from "src/interfaces/IBLSKeyRegistry.sol";
import {IAdminTimelock} from "src/interfaces/IAdminTimelock.sol";
import {IMerkleManager} from "src/interfaces/IMerkleManager.sol";

/// The escrows build via-IR (foundry.toml). The generated HonkVerifier and the SCL-backed key registry can't, and
/// MerkleManager and the Poseidon2 hasher stay legacy (via-IR makes the hasher, so every MMR append, far dearer).
/// An escrow test deploys those from their artifacts instead of importing them, so it runs the code that ships.
library Artifacts {
    Vm internal constant vm = Vm(address(uint160(uint256(keccak256("hevm cheat code")))));

    function honkVerifier() internal returns (address) {
        return vm.deployCode("Verifier.sol:HonkVerifier");
    }

    /// Our Groth16 BLS12-381 verifier, on the development VK the test prover (`GnarkProver`) proves against.
    function groth16Verifier() internal returns (address) {
        return vm.deployCode("EventsGroth16Verifier.sol:EventsGroth16Verifier");
    }

    function blsKeyRegistry(address admin, string memory network) internal returns (address) {
        return vm.deployCode("BLSKeyRegistry.sol:BLSKeyRegistry", abi.encode(admin, network));
    }

    /// A plain CREATE in the caller's frame, like `new`: a constructor revert bubbles, so `expectRevert` sees it.
    function merkleManager(address admin, address poseidon2Yul) internal returns (IMerkleManagerFull m) {
        bytes memory init = bytes.concat(vm.getCode("MerkleManager.sol:MerkleManager"), abi.encode(admin, poseidon2Yul));
        assembly ("memory-safe") {
            m := create(0, add(init, 32), mload(init))
            if iszero(m) {
                returndatacopy(0, 0, returndatasize())
                revert(0, returndatasize())
            }
        }
    }

    function poseidon2() internal returns (address) {
        return vm.deployCode("Poseidon2YulBls12381.sol:Poseidon2Yul_BLS12_381");
    }

    function counterpartyVerifier(address registry) internal returns (address) {
        return vm.deployCode("CounterpartyVerifier.sol:CounterpartyVerifier", abi.encode(registry));
    }
}

/// `BaseHonkVerifier`'s errors, for `expectRevert` without importing the generated verifier.
interface HonkErrors {
    error ProofLengthWrong();
    error PublicInputsLengthWrong();
    error SumcheckFailed();
    error ShpleminiFailed();
}

/// `BLSKeyRegistry`'s surface the escrow tests call that `IBLSKeyRegistry` leaves out (admin, pause, grace).
interface IBLSKeyRegistryFull is IBLSKeyRegistry, IAdminTimelock {
    function GRACE_PERIOD() external view returns (uint64);
    function hasUsableSlot(bytes32 account) external view returns (bool);
    function paused() external view returns (bool);
    function admin() external view returns (address);
    function pendingAdmin() external view returns (address);
    function transferAdmin(address newAdmin) external;
    function acceptAdmin() external;
}

/// `MerkleManager`'s admin surface beyond `IMerkleManager`.
interface IMerkleManagerFull is IMerkleManager, IAdminTimelock {
    error MerkleManager__ZeroAddress();
    error MerkleManager__NotManager(address caller);
    error MerkleManager__EscrowAppender(address account);
    error MerkleManager__WiredAtDeploy();

    function setManager(address account, bool enabled) external;
    function setEscrowAppender(address escrow, bool enabled) external;
    function isManager(address account) external view returns (bool);
}
