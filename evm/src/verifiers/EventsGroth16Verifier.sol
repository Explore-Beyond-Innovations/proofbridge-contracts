// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.34;

import {IVerifier} from "../interfaces/IVerifier.sol";
import {EventsGroth16Vk as Vk} from "./EventsGroth16Vk.sol";

/**
 * @title EventsGroth16Verifier — the `events` circuit's Groth16 proof over BLS12-381, on the EIP-2537 precompiles.
 * @dev Proof = A (96) || B (192) || C (96), uncompressed big-endian points, G2 as x.c1 || x.c0 || y.c1 || y.c0:
 *      the bytes gnark writes and Soroban's CAP-59 host functions read, so both chains take one encoding.
 *      Checks e(A, B) · e(α, −β) · e(vk_x, −γ) · e(C, −δ) == 1, the negations baked into the VK. The precompiles
 *      check every point is on the curve and in the subgroup. Any precompile failure reverts, never returns false:
 *      a false return lets `eth_estimateGas` size the pairing call out of gas and still "succeed".
 */
contract EventsGroth16Verifier is IVerifier {
    /// @dev The BLS12-381 scalar field order.
    uint256 internal constant R = 0x73eda753299d7d483339d80809a1d80553bda402fffe5bfeffffffff00000001;
    uint256 internal constant G1MSM = 0x0c;
    uint256 internal constant PAIRING = 0x0f;
    uint256 internal constant PROOF_BYTES = 384;

    error BadProofLength();
    error BadInputCount();
    error NonCanonicalInput();
    error PrecompileFailed();

    /// @inheritdoc IVerifier
    function verify(bytes calldata proof, bytes32[] calldata publicInputs) external view returns (bool) {
        if (proof.length != PROOF_BYTES) revert BadProofLength();
        if (publicInputs.length != Vk.N_PUBLIC) revert BadInputCount();

        // Four pairs of G1 (128) || G2 (256): (A, B), (α, −β), (vk_x, −γ), (C, −δ). Zeroed, so the pads are set.
        bytes memory input = new bytes(1536);
        _g1(input, 0, proof[0:96]);
        _g2(input, 128, proof[96:288]);
        _put(input, 384, Vk.ALPHA);
        _put(input, 512, Vk.NEG_BETA);
        _vkX(input, 768, publicInputs);
        _put(input, 896, Vk.NEG_GAMMA);
        _g1(input, 1152, proof[288:384]);
        _put(input, 1280, Vk.NEG_DELTA);

        bool ok;
        uint256 result;
        assembly ("memory-safe") {
            ok := staticcall(gas(), PAIRING, add(input, 32), 1536, 0x00, 0x20)
            ok := and(ok, eq(returndatasize(), 0x20))
            result := mload(0x00)
        }
        if (!ok) revert PrecompileFailed();
        return result == 1;
    }

    /// @dev Writes vk_x = IC[0] + Σ IC[i+1]·input[i] at `at`: one G1MSM, IC[0] at scalar 1.
    function _vkX(bytes memory dst, uint256 at, bytes32[] calldata inputs) private view {
        bytes memory ic = Vk.IC;
        bytes memory msm = new bytes(160 * (inputs.length + 1));
        for (uint256 i = 0; i <= inputs.length; i++) {
            uint256 s = i == 0 ? 1 : uint256(inputs[i - 1]);
            if (s >= R) revert NonCanonicalInput();
            assembly ("memory-safe") {
                let p := add(add(msm, 32), mul(i, 160))
                mcopy(p, add(add(ic, 32), mul(i, 128)), 128)
                mstore(add(p, 128), s)
            }
        }
        bool ok;
        assembly ("memory-safe") {
            ok := staticcall(gas(), G1MSM, add(msm, 32), mload(msm), add(add(dst, 32), at), 128)
            ok := and(ok, eq(returndatasize(), 128))
        }
        if (!ok) revert PrecompileFailed();
    }

    /// @dev Copies a VK constant (already EIP-2537 encoded) to `at`.
    function _put(bytes memory dst, uint256 at, bytes memory src) private pure {
        assembly ("memory-safe") {
            mcopy(add(add(dst, 32), at), add(src, 32), mload(src))
        }
    }

    /// @dev A raw G1 (x || y, 48 bytes each) to EIP-2537 at `at`: each coordinate behind 16 zero bytes.
    function _g1(bytes memory dst, uint256 at, bytes calldata p) private pure {
        assembly ("memory-safe") {
            let d := add(add(dst, 32), at)
            calldatacopy(add(d, 16), p.offset, 48)
            calldatacopy(add(d, 80), add(p.offset, 48), 48)
        }
    }

    /// @dev A raw G2 (x.c1 || x.c0 || y.c1 || y.c0) to EIP-2537 (x.c0 || x.c1 || y.c0 || y.c1) at `at`.
    function _g2(bytes memory dst, uint256 at, bytes calldata p) private pure {
        assembly ("memory-safe") {
            let d := add(add(dst, 32), at)
            calldatacopy(add(d, 16), add(p.offset, 48), 48)
            calldatacopy(add(d, 80), p.offset, 48)
            calldatacopy(add(d, 144), add(p.offset, 144), 48)
            calldatacopy(add(d, 208), add(p.offset, 96), 48)
        }
    }
}
