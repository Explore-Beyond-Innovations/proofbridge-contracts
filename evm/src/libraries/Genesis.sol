// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.34;

/**
 * @title Genesis
 * @notice The genesis entry: every chain's tree starts with this one fixed entry, appended by the
 *         MerkleManager when it is created. It gives the first real order an older root to link
 *         to, and makes the first accepted root a constant no admin has to seed. Same values on
 *         Stellar (`proofbridge_core::genesis`).
 */
library Genesis {
    /// @notice `keccak256("ProofBridge.genesis")`: the genesis entry's order hash.
    bytes32 internal constant ORDER_HASH = 0xc0abc698162111eeaf0ade91635cc09fee14c14589a33569f3658bb050823b22;

    /// @notice The genesis entry's side: neither leaf domain an escrow proves (0, 1), so it is never claimable.
    uint256 internal constant SIDE = 255;

    /// @notice The root of the tree holding only the genesis entry. Always in every escrow's book of
    ///         accepted roots.
    bytes32 internal constant ROOT = 0x5fbfdbec8c629594bf300aff643a7692f34e36f10ec807d82dadd3b165e14d9f;
}
