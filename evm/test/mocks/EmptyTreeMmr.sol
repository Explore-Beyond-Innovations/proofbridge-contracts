// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.34;

import {MMRPoseidon2} from "@solidity-mmr/MMRPoseidon2.sol";

/// A tree with NO genesis entry, for the shared vectors that are built on an empty tree
/// (`appendRoots`, `proofParity` in parity.json). It runs the same library calls and the same leaf
/// encoding as the MerkleManager; `test_theManagerIsThisTreeAfterTheGenesisEntry` ties the two.
contract EmptyTreeMmr {
    using MMRPoseidon2 for MMRPoseidon2.Tree;

    MMRPoseidon2.Tree internal _tree;

    constructor(address poseidon2Yul) {
        _tree.setHasher(poseidon2Yul);
    }

    function appendOrderHash(bytes32 orderHash, uint256 side) external {
        _tree.append(MMRPoseidon2.hash_2(_tree.hasher, uint256(MMRPoseidon2._fieldMod(orderHash)), side));
    }

    function getRoot() external view returns (bytes32) {
        return _tree.getRoot();
    }

    function getWidth() external view returns (uint256) {
        return _tree.getWidth();
    }

    function getMerkleProof(uint256 index)
        external
        view
        returns (bytes32 root_, uint256 width_, bytes32[] memory peakBag, bytes32[] memory siblings)
    {
        return _tree.getMerkleProof(index);
    }

    function verifyInclusionProof(
        bytes32 root_,
        uint256 width_,
        uint256 index,
        bytes32 valueHash,
        bytes32[] calldata peakBag,
        bytes32[] calldata siblings
    ) external view returns (bool) {
        return MMRPoseidon2.verifyInclusion(_tree.hasher, root_, width_, index, valueHash, peakBag, siblings);
    }
}
