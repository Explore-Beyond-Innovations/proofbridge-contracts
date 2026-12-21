// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.34;

/**
 * @title AdId
 * @author Proofbridge
 * @custom:security-contact security@proofbridge.xyz
 * @notice An ad's id, worked out from its maker and a salt, so copying a pending `createAd` yields a
 *         different id. `proofbridge_core::ad_id` is the same function; `test-vectors/ad-ids.json`
 *         holds both to one answer.
 */
library AdId {
    /// @notice The first 16 bytes of `keccak256(maker as bytes32 ‖ salt)` as a version-8 UUID
    ///         (RFC 9562), lowercase.
    function derive(address maker, bytes32 salt) internal pure returns (string memory) {
        uint256 x = uint256(keccak256(abi.encode(maker, salt))) >> 128;
        // Version 8 in byte 6, the RFC variant in byte 8.
        x = (x & ~(uint256(0xf000c0) << 56)) | (uint256(0x800080) << 56);

        // Spread the 32 nibbles one to a byte, then turn every byte into its hex digit at once.
        x = (x | (x << 64)) & 0x0000000000000000ffffffffffffffff0000000000000000ffffffffffffffff;
        x = (x | (x << 32)) & 0x00000000ffffffff00000000ffffffff00000000ffffffff00000000ffffffff;
        x = (x | (x << 16)) & 0x0000ffff0000ffff0000ffff0000ffff0000ffff0000ffff0000ffff0000ffff;
        x = (x | (x << 8)) & 0x00ff00ff00ff00ff00ff00ff00ff00ff00ff00ff00ff00ff00ff00ff00ff00ff;
        x = (x | (x << 4)) & 0x0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f;
        uint256 ones = 0x0101010101010101010101010101010101010101010101010101010101010101;
        uint256 letters = ((x + ones * 6) >> 4) & ones; // 1 in each byte above 9
        bytes32 d = bytes32(x + ones * 0x30 + letters * 0x27);

        return string(
            abi.encodePacked(
                bytes8(d), "-", bytes4(d << 64), "-", bytes4(d << 96), "-", bytes4(d << 128), "-", bytes12(d << 160)
            )
        );
    }
}
