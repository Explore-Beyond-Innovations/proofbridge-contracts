// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.34;

import {IRootVerifier} from "src/interfaces/IRootVerifier.sol";

/// Stands in for a co-signature made under one slot of the settlement signer: valid iff the escrow's
/// envelope names that slot as the pin or as the slot a re-pin left (the real verifier's slot rule),
/// and, when `openedAt` is set, iff the envelope carries that open time.
contract SlotSetRootVerifier is IRootVerifier {
    uint32 public immutable signerSlot;
    uint64 public immutable openedAt;

    constructor(uint32 signerSlot_, uint64 openedAt_) {
        signerSlot = signerSlot_;
        openedAt = openedAt_;
    }

    function isRootValid(uint256, bytes32, bytes calldata metadata) external view returns (bool) {
        (,,,, uint32 pin, uint32 alt, uint64 at,,,,) = abi.decode(
            metadata, (uint8, bytes32, bytes32, bytes32, uint32, uint32, uint64, bytes32, uint8, bytes32, bytes)
        );
        if (openedAt != 0 && at != openedAt) return false;
        return signerSlot == pin || signerSlot == alt;
    }
}
