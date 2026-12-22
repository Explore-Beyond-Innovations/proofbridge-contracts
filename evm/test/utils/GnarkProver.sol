// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.34;

import {Vm} from "forge-std/Vm.sol";

/// Real Groth16 proofs for the escrow tests: the circuits repo's test prover (`events-groth16/cmd/pbprove`) on its
/// development keys, which `EventsGroth16Vk.sol` was generated from. Needs Go and the monorepo layout (circuits beside
/// contracts), like the Noir scripts it replaces.
library GnarkProver {
    Vm internal constant vm = Vm(address(uint160(uint256(keccak256("hevm cheat code")))));
    /// The circuits checkout: beside the contracts by default; `CIRCUITS_DIR` names another, as it does
    /// for `scripts/gen-groth16-vk.sh`.
    string internal constant DEFAULT_DIR = "../../proof_circuits";

    function _cmd(uint256 n) private view returns (string[] memory a) {
        a = new string[](n + 5);
        a[0] = "go";
        a[1] = "run";
        a[2] = "-C";
        a[3] = string.concat(vm.envOr("CIRCUITS_DIR", DEFAULT_DIR), "/events-groth16");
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

    /// A deposit proof for `orderHash` in the tree `genesis, leaves...` (order hashes, all on the proof's
    /// side), linked from the root that tree had at `prevWidth` entries (the genesis entry counts, so 1 is
    /// the genesis root); 0 means every entry before the claimed one. `pub` is
    /// `[nullifier, orderHash mod r, targetRoot, leafDomain, prevRoot]`.
    function deposit(
        bytes32 nullifier,
        bytes32 orderHash,
        bool adSide,
        bytes32 secret,
        bytes32[] memory leaves,
        uint256 prevWidth
    ) internal returns (bytes memory proof, bytes32[] memory pub) {
        uint256 o = prevWidth == 0 ? 0 : 2;
        string[] memory a = _cmd(5 + o + leaves.length);
        a[5] = "deposit";
        if (o != 0) {
            a[6] = "--prev";
            a[7] = vm.toString(prevWidth);
        }
        a[6 + o] = vm.toString(nullifier);
        a[7 + o] = vm.toString(orderHash);
        a[8 + o] = vm.toString(adSide);
        a[9 + o] = vm.toString(secret);
        for (uint256 i = 0; i < leaves.length; i++) {
            a[10 + o + i] = vm.toString(leaves[i]);
        }
        return abi.decode(vm.ffi(a), (bytes, bytes32[]));
    }

    function deposit(bytes32 nullifier, bytes32 orderHash, bool adSide, bytes32 secret, bytes32[] memory leaves)
        internal
        returns (bytes memory proof, bytes32[] memory pub)
    {
        return deposit(nullifier, orderHash, adSide, secret, leaves, 0);
    }

    /// A deposit proof for `orderHash` alone after the genesis entry, linked from the genesis root;
    /// returns the proof and its root.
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
}
