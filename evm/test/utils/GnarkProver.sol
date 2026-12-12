// SPDX-License-Identifier: MIT
pragma solidity ^0.8.34;

import {Vm} from "forge-std/Vm.sol";

/// Real Groth16 proofs for the escrow tests: the circuits repo's test prover (`events-groth16/cmd/pbprove`) on its
/// development keys, which `EventsGroth16Vk.sol` was generated from. Needs Go and the monorepo layout (circuits beside
/// contracts), like the Noir scripts it replaces.
library GnarkProver {
    Vm internal constant vm = Vm(address(uint160(uint256(keccak256("hevm cheat code")))));
    string internal constant DIR = "../../proof_circuits/events-groth16";

    function _cmd(uint256 n) private pure returns (string[] memory a) {
        a = new string[](n + 5);
        a[0] = "go";
        a[1] = "run";
        a[2] = "-C";
        a[3] = DIR;
        a[4] = "./cmd/pbprove";
    }

    /// (domain-0 nullifier: the maker's, unlocking on the order chain; domain-1 nullifier: the bridger's, unlocking
    /// on the ad chain; secret) for `orderHash`, from a fresh random secret. The Noir script's order.
    function nullifiers(bytes32 orderHash) internal returns (bytes32 orderSide, bytes32 adSide, bytes32 secret) {
        string[] memory a = _cmd(2);
        a[5] = "nullifiers";
        a[6] = vm.toString(orderHash);
        return abi.decode(vm.ffi(a), (bytes32, bytes32, bytes32));
    }

    /// A deposit proof for `orderHash` in a tree of `leaves` (order hashes, all on the proof's side).
    function deposit(bytes32 nullifier, bytes32 orderHash, bool adSide, bytes32 secret, bytes32[] memory leaves)
        internal
        returns (bytes memory proof, bytes32[] memory pub)
    {
        string[] memory a = _cmd(5 + leaves.length);
        a[5] = "deposit";
        a[6] = vm.toString(nullifier);
        a[7] = vm.toString(orderHash);
        a[8] = vm.toString(adSide);
        a[9] = vm.toString(secret);
        for (uint256 i = 0; i < leaves.length; i++) {
            a[10 + i] = vm.toString(leaves[i]);
        }
        return abi.decode(vm.ffi(a), (bytes, bytes32[]));
    }

    /// A deposit proof for `orderHash` alone in a one-leaf tree; returns the proof and its root.
    function deposit(bytes32 nullifier, bytes32 orderHash, bool adSide, bytes32 secret)
        internal
        returns (bytes memory proof, bytes32 root)
    {
        bytes32[] memory leaves = new bytes32[](1);
        leaves[0] = orderHash;
        bytes32[] memory pub;
        (proof, pub) = deposit(nullifier, orderHash, adSide, secret, leaves);
        root = pub[2];
    }

    /// An event proof (domain >= 2) for `subject`: a tree of its ORDER, AD and `domain` leaves, the last proven.
    function eventClaim(uint256 domain, bytes32 subject) internal returns (bytes memory proof, bytes32[] memory pub) {
        string[] memory a = _cmd(3);
        a[5] = "event";
        a[6] = vm.toString(domain);
        a[7] = vm.toString(subject);
        return abi.decode(vm.ffi(a), (bytes, bytes32[]));
    }
}
