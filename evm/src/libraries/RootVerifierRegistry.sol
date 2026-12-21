// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.34;

import {IRootVerifier} from "../interfaces/IRootVerifier.sol";
import {Genesis} from "./Genesis.sol";

/// @title RootVerifierRegistry — per-source-chain verification-module wiring.
/// @notice Inherited by the unlock contracts; the admin gating of
///         `_setRootVerifier` belongs to the inheritor.
abstract contract RootVerifierRegistry {
    mapping(uint256 => IRootVerifier) public rootVerifier;
    /// @dev #466: every chain a verifier was ever set for, once each, so tools can find hand-wired peers.
    uint256[] private _wiredChains;
    mapping(uint256 => bool) private _chainListed;

    event RootVerifierSet(uint256 indexed chainId, address verifier);

    error NoRootVerifier(uint256 chainId);
    error RootNotValid(uint256 chainId, bytes32 root);

    /// @dev The book of accepted roots, per source chain: a root joins when a trade pays under it and
    ///      is never removed. The genesis root is always in it (`isRootAccepted`).
    mapping(uint256 => mapping(bytes32 => bool)) private _rootAccepted;

    /// @notice A trade paid under `root`: later unlocks may link to it.
    event RootAccepted(uint256 indexed chainId, bytes32 root);

    /// @notice The unlock's older root is neither the genesis root nor one a trade paid under.
    error RootNotAccepted(uint256 chainId, bytes32 root);

    /// @notice Whether an unlock may name `root` as the older root its co-signed root grew out of.
    function isRootAccepted(uint256 chainId, bytes32 root) public view returns (bool) {
        return root == Genesis.ROOT || _rootAccepted[chainId][root];
    }

    function _requireRootAccepted(uint256 chainId, bytes32 root) internal view {
        if (!isRootAccepted(chainId, root)) revert RootNotAccepted(chainId, root);
    }

    function _acceptRoot(uint256 chainId, bytes32 root) internal {
        if (isRootAccepted(chainId, root)) return;
        _rootAccepted[chainId][root] = true;
        emit RootAccepted(chainId, root);
    }

    /// @notice #466: every chain a root verifier was ever set for, in first-wired order.
    function wiredChains() external view returns (uint256[] memory) {
        return _wiredChains;
    }

    function _setRootVerifier(uint256 chainId, address verifier) internal {
        if (!_chainListed[chainId]) {
            _chainListed[chainId] = true;
            _wiredChains.push(chainId);
        }
        rootVerifier[chainId] = IRootVerifier(verifier);
        emit RootVerifierSet(chainId, verifier);
    }

    function _requireRootValid(uint256 chainId, bytes32 root, bytes memory metadata) internal view {
        IRootVerifier v = rootVerifier[chainId];
        if (address(v) == address(0)) revert NoRootVerifier(chainId);
        if (!v.isRootValid(chainId, root, metadata)) revert RootNotValid(chainId, root);
    }
}
