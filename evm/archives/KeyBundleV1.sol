// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.34;
// RETIRED (v1): kept for reference, not built. The setup bundle with an `approvals` list; no flow filled it once
// every maker is a wallet (an allow is its own approveMaker signature), so the live KeyBundle lists registrations and
// stops only. Never deployed. See docs/engineering/t3/sandbox/05-pod-setup-prompts.md D6.

import {Strings} from "@openzeppelin/contracts/utils/Strings.sol";
import {IBLSKeyRegistry} from "../interfaces/IBLSKeyRegistry.sol";
import {KeyMessages} from "./KeyMessages.sol";

/**
 * @title KeyBundle
 * @author Proofbridge
 * @notice One owner signature over a setup bundle (registrations, held stops, approvals),
 *         filed one action at a time. Linked, not inlined, so the registry keeps its EIP-170 room.
 */
library KeyBundle {
    /// `b` = sig(65) | secret(32) | nReg | nStop | nAppr | index-in-list | every item's struct hash, lists in order.
    function digest(bytes32 separator, KeyMessages.Kind kind, bytes32 account, bytes32 own, bytes calldata b)
        external
        pure
        returns (bytes32)
    {
        // widened before the multiply: in uint8, 5 registrations or 8 stops overflow
        uint256 e1 = 101 + 32 * uint256(uint8(b[97])); // end of registers
        uint256 e2 = e1 + 32 * uint256(uint8(b[98])); // end of stops
        uint256 e3 = e2 + 32 * uint256(uint8(b[99])); // end of approvals
        if (e3 > b.length) revert IBLSKeyRegistry.BundleMismatch();
        uint256 at;
        if (kind == KeyMessages.Kind.Register) at = 101;
        else if (kind == KeyMessages.Kind.Retire) at = e1;
        else if (kind == KeyMessages.Kind.ApproveMaker) at = e2;
        else revert IBLSKeyRegistry.BundleMismatch();
        at += 32 * uint256(uint8(b[100]));
        if (at + 32 > (kind == KeyMessages.Kind.Register ? e1 : kind == KeyMessages.Kind.Retire ? e2 : e3)) {
            revert IBLSKeyRegistry.BundleMismatch();
        }
        if (bytes32(b[at:at + 32]) != own) revert IBLSKeyRegistry.BundleMismatch();
        bytes32 h = keccak256(
            abi.encode(
                KeyMessages.KEY_SETUP_TYPEHASH, account, keccak256(b[101:e1]), keccak256(b[e1:e2]), keccak256(b[e2:e3])
            )
        );
        return keccak256(abi.encodePacked(hex"1901", separator, h));
    }

    /// `b` = abi.encode(r, s, edX, edY) | secret(32) | piece index | n | pieces as (uint16 length | bytes). The filed
    /// action's piece must be its own text (plus "Release:" on a stop); the header and numbering are written here.
    function text(bytes memory env, KeyMessages.Kind kind, bytes32 account, bytes memory own, bytes calldata b)
        external
        pure
        returns (bytes memory t)
    {
        // the setup lists only these three, as digest() and Soroban's list_for
        if (
            kind != KeyMessages.Kind.Register && kind != KeyMessages.Kind.Retire
                && kind != KeyMessages.Kind.ApproveMaker
        ) revert IBLSKeyRegistry.BundleMismatch();
        if (kind == KeyMessages.Kind.Retire) {
            own = bytes.concat(own, "\nRelease: ", KeyMessages.hex32(keccak256(b[128:160])));
        }
        uint256 n = uint8(b[161]);
        if (uint8(b[160]) >= n) revert IBLSKeyRegistry.BundleMismatch();
        t = bytes.concat(
            "ProofBridge: set up settlement keys\n\nNetwork: ", env, "\nAccount: ", KeyMessages.hex32(account)
        );
        uint256 off = 162;
        for (uint256 i = 0; i < n; i++) {
            uint256 len = uint16(bytes2(b[off:off + 2]));
            bytes calldata piece = b[off + 2:off + 2 + len];
            if (i == uint8(b[160]) && keccak256(piece) != keccak256(own)) revert IBLSKeyRegistry.BundleMismatch();
            t = bytes.concat(
                t, "\n\nAction ", bytes(Strings.toString(i + 1)), " of ", bytes(Strings.toString(n)), "\n", piece
            );
            off += 2 + len;
        }
    }
}
