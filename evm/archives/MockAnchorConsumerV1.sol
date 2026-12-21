// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.34;
// RETIRED (v1): kept for reference, not built. Each chain ends its own leg on its own clock, so no root is
// vouched from one chain to the other. See internal-docs/t3/research/notary-retirement-plan.md.

import {IRootAnchor} from "src/interfaces/IRootAnchor.sol";

/// @notice Stands in for the escrow's follower refund (2.3e): proceeds only against an anchored root.
contract MockAnchorConsumer {
    IRootAnchor public immutable anchor;

    error NotAnchored(uint256 chainId, bytes32 root);

    constructor(IRootAnchor anchor_) {
        anchor = anchor_;
    }

    function refund(uint256 chainId, bytes32 root) external view returns (bool) {
        if (!anchor.isAnchored(chainId, root)) revert NotAnchored(chainId, root);
        return true;
    }
}
