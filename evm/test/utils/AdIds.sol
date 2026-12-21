// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.34;

import {AdId} from "src/libraries/AdId.sol";

/// Tests name their ads with a short label: its hash is the salt, and the id follows from the maker.
function adSalt(string memory label) pure returns (bytes32) {
    return keccak256(bytes(label));
}

function adIdOf(address maker, string memory label) pure returns (string memory) {
    return AdId.derive(maker, adSalt(label));
}
