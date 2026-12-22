// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.34;

import {IAdManager} from "src/interfaces/IAdManager.sol";
import {ProofBridgeAgentPolicy} from "src/agent/ProofBridgeAgentPolicy.sol";

/// @dev Exposes the module's internals so the pieces that are not reachable through a UserOp — the
///      decimal scaling and the calldata decoder — can be tested directly rather than inferred.
contract PolicyHarness is ProofBridgeAgentPolicy {
    function adAmount(IAdManager.OrderParams memory params) external pure returns (bool, uint256) {
        return _adAmount(params);
    }

    function decodeCalls(bytes calldata callData) external view returns (bool ok, uint256 count) {
        Call[] memory calls;
        (ok, calls) = _decodeCalls(callData, false);
        count = calls.length;
    }

    /// @dev The hook's reading, which also takes the full ABI `executeUserOp`.
    function decodeCallsInHook(bytes calldata callData) external view returns (bool ok, uint256 count) {
        Call[] memory calls;
        (ok, calls) = _decodeCalls(callData, true);
        count = calls.length;
    }

    function orderParamsDecode(bytes calldata data) external view returns (bool) {
        try this.decodeLock(data) returns (IAdManager.OrderParams memory) {
            return true;
        } catch {
            return false;
        }
    }
}
