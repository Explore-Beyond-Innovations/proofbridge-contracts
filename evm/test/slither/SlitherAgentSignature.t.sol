// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.34;

import {UserOpData} from "modulekit/ModuleKit.sol";
import {AgentPolicyBase} from "../agent/AgentPolicyBase.t.sol";

/// Row H9 of test/slither/README.md: `validateUserOp` drops the third value of `ECDSA.tryRecover`.
/// Every signature that is not the agent's own over this very operation must be answered "no", never a revert.
contract SlitherAgentSignatureTest is AgentPolicyBase {
    uint256 internal constant FAILED = 1;
    // secp256k1's group order, for the high-s twin of a signature.
    uint256 internal constant N = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141;

    /// The module's answer to `signature` over `hash`, called the way the account calls it.
    function _validate(UserOpData memory op, bytes32 hash, bytes memory signature) internal returns (uint256) {
        op.userOp.signature = signature;
        vm.prank(instance.account);
        (bool ok, bytes memory ret) =
            address(module).call(abi.encodeWithSelector(module.validateUserOp.selector, op.userOp, hash));
        assertTrue(ok, "validateUserOp reverted on a bad signature");
        return abi.decode(ret, (uint256));
    }

    function test_H9_onlyTheAgentsOwnSignatureOverThisOperationValidates() public {
        UserOpData memory op = _agentOp(lockCall(1));
        bytes32 hash = keccak256("the operation");
        bytes memory good = _sign(hash, agentKey);
        (bytes32 r, bytes32 s, uint8 v) = _split(good);
        uint256 snap = vm.snapshotState();

        // The agent's signature over another operation: replayed here it must fail.
        assertEq(_validate(op, hash, _sign(keccak256("another operation"), agentKey)), FAILED, "another hash");
        // A real signature by a key with no policy on this account.
        (, uint256 strangerKey) = makeAddrAndKey("stranger");
        assertEq(_validate(op, hash, _sign(hash, strangerKey)), FAILED, "a stranger's key");
        // Shapes `tryRecover` reports as errors: each must be a plain "no".
        assertEq(_validate(op, hash, ""), FAILED, "empty");
        assertEq(_validate(op, hash, abi.encodePacked(r, s)), FAILED, "64 bytes");
        assertEq(_validate(op, hash, abi.encodePacked(r, s, v, uint8(0))), FAILED, "66 bytes");
        assertEq(_validate(op, hash, abi.encodePacked(r, s, uint8(0))), FAILED, "v = 0");
        assertEq(_validate(op, hash, abi.encodePacked(r, bytes32(0), v)), FAILED, "s = 0");
        assertEq(_validate(op, hash, abi.encodePacked(bytes32(0), s, v)), FAILED, "r = 0");
        // The high-s twin recovers the same key with plain ecrecover; it must not validate.
        bytes memory twin = abi.encodePacked(r, bytes32(N - uint256(s)), v == 27 ? uint8(28) : uint8(27));
        assertEq(
            ecrecover(_digest(hash), v == 27 ? 28 : 27, r, bytes32(N - uint256(s))), agent, "the twin is the agent's"
        );
        assertEq(_validate(op, hash, twin), FAILED, "the high-s twin");

        // Control, from the same starting state: the agent's own signature validates.
        vm.revertToState(snap);
        assertEq(uint160(_validate(op, hash, good)), 0, "the agent's own signature is accepted");
    }

    /// A refused signature leaves nothing behind: the next good operation is judged as the first.
    function test_H9_aRefusedSignatureLeavesNoState() public {
        UserOpData memory op = _agentOp(lockCall(1));
        bytes32 hash = keccak256("the operation");
        bytes memory good = _sign(hash, agentKey);
        uint256 snap = vm.snapshotState();
        uint256 fresh = _validate(op, hash, good);
        vm.revertToState(snap);

        assertEq(_validate(op, hash, _sign(keccak256("another operation"), agentKey)), FAILED);
        assertEq(_validate(op, hash, ""), FAILED);
        assertEq(_validate(op, hash, good), fresh, "the good operation is judged the same after the refusals");
    }

    function _digest(bytes32 hash) internal pure returns (bytes32) {
        return keccak256(abi.encodePacked("\x19Ethereum Signed Message:\n32", hash));
    }

    function _split(bytes memory sig) internal pure returns (bytes32 r, bytes32 s, uint8 v) {
        assembly ("memory-safe") {
            r := mload(add(sig, 32))
            s := mload(add(sig, 64))
            v := byte(0, mload(add(sig, 96)))
        }
    }
}
