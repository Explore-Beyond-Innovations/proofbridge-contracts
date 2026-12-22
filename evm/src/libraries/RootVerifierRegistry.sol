// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.34;

import {IRootVerifier} from "../interfaces/IRootVerifier.sol";
import {Dispute} from "./Dispute.sol";
import {Genesis} from "./Genesis.sol";

/// @title RootVerifierRegistry — per-source-chain verification-module wiring.
/// @notice Inherited by the unlock contracts; the admin gating of
///         `_setRootVerifier` belongs to the inheritor.
abstract contract RootVerifierRegistry {
    /// @dev One source chain's wiring, in one slot: its verifier, when a verifier last came back after
    ///      the brake removed one, whether it was ever set, and whether any trade has paid under a root.
    struct Route {
        IRootVerifier verifier;
        uint64 backAt;
        bool listed;
        bool paid;
    }

    mapping(uint256 => Route) private _routes;
    /// @dev #466: every chain a verifier was ever set for, once each, so tools can find hand-wired peers.
    uint256[] private _wiredChains;

    event RootVerifierSet(uint256 indexed chainId, address verifier);

    error NoRootVerifier(uint256 chainId);
    error RootNotValid(uint256 chainId, bytes32 root);
    /// @notice The route's verifier was removed and none is back: nothing on it finalizes meanwhile.
    error RoutePaused(uint256 chainId);
    /// @notice The verifier being put in does not accept the past package offered as its sample.
    error SampleRefused(uint256 chainId, bytes32 root);

    /// @notice The verifier wired for a source chain (zero = none).
    function rootVerifier(uint256 chainId) public view returns (IRootVerifier) {
        return _routes[chainId].verifier;
    }

    /// @notice When a verifier last came back onto a route the brake had emptied (0 = never).
    function rootVerifierBackAt(uint256 chainId) public view returns (uint64) {
        return _routes[chainId].backAt;
    }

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
        // Only once a trade has paid is there a past package to show a new verifier.
        if (!_routes[chainId].paid) _routes[chainId].paid = true;
        emit RootAccepted(chainId, root);
    }

    /// @notice #466: every chain a root verifier was ever set for, in first-wired order.
    function wiredChains() external view returns (uint256[] memory) {
        return _wiredChains;
    }

    /// @notice A route whose verifier the brake removed and that has none back yet. A route never
    ///         wired is not paused.
    function routePaused(uint256 chainId) public view returns (bool) {
        Route storage r = _routes[chainId];
        return r.listed && address(r.verifier) == address(0);
    }

    /// @notice Until when nothing on the route finalizes: forever while paused, then for one
    ///         `Dispute.EXTENSION_PERIOD` after a verifier is back. 0 for a route never paused.
    function routeHeldUntil(uint256 chainId) public view returns (uint256) {
        Route storage r = _routes[chainId];
        if (r.listed && address(r.verifier) == address(0)) return type(uint256).max;
        uint256 back = r.backAt;
        return back > 0 ? back + Dispute.EXTENSION_PERIOD : 0;
    }

    /// @dev A verifier being put in must accept one real past package: a root a trade paid under here
    ///      (never the genesis root) and its envelope. Skipped while no trade has paid on the route.
    function _requireSample(uint256 chainId, address verifier, bytes32 root, bytes calldata envelope) internal view {
        if (!_routes[chainId].paid) return;
        if (!_rootAccepted[chainId][root]) revert RootNotAccepted(chainId, root);
        if (!IRootVerifier(verifier).isRootValid(chainId, root, envelope)) revert SampleRefused(chainId, root);
    }

    function _setRootVerifier(uint256 chainId, address verifier) internal {
        // A verifier back on a paused route starts the fresh period in which nothing finalizes.
        Route storage r = _routes[chainId];
        if (verifier != address(0) && routePaused(chainId)) r.backAt = uint64(block.timestamp);
        if (!r.listed) {
            r.listed = true;
            _wiredChains.push(chainId);
        }
        r.verifier = IRootVerifier(verifier);
        emit RootVerifierSet(chainId, verifier);
    }

    function _requireRootValid(uint256 chainId, bytes32 root, bytes memory metadata) internal view {
        IRootVerifier v = _routes[chainId].verifier;
        if (address(v) == address(0)) revert NoRootVerifier(chainId);
        if (!v.isRootValid(chainId, root, metadata)) revert RootNotValid(chainId, root);
    }
}
