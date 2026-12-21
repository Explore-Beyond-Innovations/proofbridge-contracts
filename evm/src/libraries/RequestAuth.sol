// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.34;

import {MMRPoseidon2} from "@solidity-mmr/MMRPoseidon2.sol";
import {FieldElement} from "./FieldElement.sol";

/**
 * @title RequestAuth
 * @author Proofbridge
 * @custom:security-contact security@proofbridge.xyz
 * @notice Proof plumbing shared by OrderPortal and AdManager: assembles the
 *         public-input vector consumed by the zk verifier. The legacy
 *         pre-authorization helpers (request hashing, signer recovery, expiry
 *         checks) were removed at the 1.5 cutover; the only signature the
 *         contracts verify now is the BLS co-signature over the root-bound
 *         message, enforced via the root-verifier gate.
 */
library RequestAuth {
    /// @notice The envelope's pin on the order leg: no slot is pinned there, the verifier checks the
    ///         maker key the co-signed auth names instead (2.7 plan 12 D11).
    uint32 internal constant UNPINNED = type(uint32).max;

    /**
     * @notice Assemble the 4-element public-input vector for the zk verifier.
     * @dev Pure: the reduction is the MMR library's own, the same one the MerkleManager's
     *      `fieldMod` returns, so there is no call to make.
     * @param nullifierHash One-time proof nullifier.
     * @param targetRoot Source-chain merkle root consumed by the proof.
     * @param orderHash EIP-712 order hash.
     * @param sideFlag Side indicator (1 = AdManager side, 0 = OrderPortal side).
     * @param prevRoot An older root of the same tree the escrow already accepted; the proof shows
     *        `targetRoot` grew out of it and the deposit came after it.
     * @return inputs `[nullifierHash, orderHash % r, targetRoot, sideFlag, prevRoot]`.
     */
    function buildPublicInputs(
        bytes32 nullifierHash,
        bytes32 targetRoot,
        bytes32 orderHash,
        uint256 sideFlag,
        bytes32 prevRoot
    ) internal pure returns (bytes32[] memory inputs) {
        // A malformed nullifier is refused here, by name, before the verifier runs. It is not what
        // keeps a nullifier unique: the root verifier has already required it to equal the value
        // both parties signed for this leg (an alias `n + p` fails that). Both shipped verifiers
        // reject a non-canonical input too; see `FieldElement`. The root is checked against the
        // co-signature before this runs (`_requireRootValid`), the order hash is reduced below, and
        // the side flag is a contract constant.
        FieldElement.requireCanonical(nullifierHash);

        inputs = new bytes32[](5);
        inputs[0] = nullifierHash;
        inputs[1] = MMRPoseidon2._fieldMod(orderHash);
        inputs[2] = targetRoot;
        inputs[3] = bytes32(sideFlag);
        inputs[4] = prevRoot;
    }

    /// @notice The version of the envelope the escrows build (its first word). A root verifier refuses
    ///         one it does not know. Not the version inside `cosigData`, which the caller supplies.
    uint8 internal constant ENVELOPE_VERSION = 1;

    /**
     * @notice The root verifier's envelope:
     *         `(version, settlementSigner, bridger, orderHash, pinnedSlot, altSlot, openedAt, nullifierHash, side,
     *         prevRoot, cosigData)`: what the escrow vouches for. `prevRoot` is the older root the unlock
     *         named and the escrow already accepted; the parties do not sign it, and today's verifier
     *         ignores it (a later module can check the co-signed root against it). Slot 0 is the account whose settlement key the verifier
     *         resolves (`params.adSettlementSigner`, never `adCreator`); `orderHash` is the order the
     *         escrow is unlocking, which the co-signed auth must name (#433); `nullifierHash` is the
     *         nullifier the escrow is about to consume and `side` its leg, which the auth must have
     *         signed for that leg. `pinnedSlot` and `altSlot` are the maker's co-signing slots the
     *         ad-chain order accepts (the same slot twice unless it was re-pinned); the order leg
     *         passes `UNPINNED` for both. `openedAt` is when the leg opened on this chain: a key that
     *         had not expired by then settles this order whatever happens to it later.
     */
    function rootEnvelope(
        bytes32 settlementSigner,
        bytes32 bridger,
        bytes32 orderHash,
        uint32 pinnedSlot,
        uint32 altSlot,
        uint64 openedAt,
        bytes32 nullifierHash,
        uint8 side,
        bytes32 prevRoot,
        bytes memory cosigData
    ) internal pure returns (bytes memory) {
        return abi.encode(
            ENVELOPE_VERSION,
            settlementSigner,
            bridger,
            orderHash,
            pinnedSlot,
            altSlot,
            openedAt,
            nullifierHash,
            side,
            prevRoot,
            cosigData
        );
    }
}
