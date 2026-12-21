// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.34;

/// The deposit/event proof verifier seam. Declared here, not re-exported from the bb-generated
/// `Verifier.sol`, so the escrows (built via-IR) never pull the generated verifier into their build.
/// Same selector as the generated `IVerifier`, which `HonkVerifier` implements.
interface IVerifier {
    function verify(bytes calldata _proof, bytes32[] calldata _publicInputs) external view returns (bool);
}
