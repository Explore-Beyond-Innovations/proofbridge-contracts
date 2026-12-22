// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.34;

import {Test, console} from "forge-std/Test.sol";
import {EventsGroth16Verifier} from "../../src/verifiers/EventsGroth16Verifier.sol";
import {Verifier as GnarkVerifier} from "./GnarkEventsVerifier.sol";
import {Artifacts} from "test/utils/Artifacts.sol";

/// Our EIP-2537 Groth16 verifier against the gnark fixtures, and differentially against gnark's own export.
contract EventsGroth16VerifierTest is Test {
    uint256 internal constant R = 0x73eda753299d7d483339d80809a1d80553bda402fffe5bfeffffffff00000001;
    uint256 internal constant N = 5;

    EventsGroth16Verifier internal ours;
    GnarkVerifier internal gnark;
    string internal json;

    enum Outcome {
        Accept,
        Reject, // ours returned false
        Revert
    }

    function setUp() public {
        ours = new EventsGroth16Verifier();
        gnark = new GnarkVerifier();
        json = vm.readFile(string.concat(vm.projectRoot(), "/../test-vectors/groth16/parity.json"));
    }

    function _case(uint256 i) internal view returns (bytes memory proof, bytes32[] memory pub) {
        string memory k = string.concat(".proofs[", vm.toString(i), "]");
        proof = vm.parseJsonBytes(json, string.concat(k, ".proof"));
        pub = vm.parseJsonBytes32Array(json, string.concat(k, ".public_inputs"));
    }

    function _ours(bytes memory proof, bytes32[] memory pub) internal view returns (Outcome) {
        try ours.verify{gas: 5_000_000}(proof, pub) returns (bool ok) {
            return ok ? Outcome.Accept : Outcome.Reject;
        } catch {
            return Outcome.Revert;
        }
    }

    function _gnarkAccepts(bytes memory proof, bytes32[] memory pub) internal view returns (bool) {
        uint256[5] memory input;
        for (uint256 i = 0; i < 5; i++) {
            input[i] = uint256(pub[i]);
        }
        try gnark.verifyProof{gas: 5_000_000}(proof, input) {
            return true;
        } catch {
            return false;
        }
    }

    function test_verifiesEveryFixtureProof() public {
        for (uint256 i = 0; i < N; i++) {
            (bytes memory proof, bytes32[] memory pub) = _case(i);
            vm.cool(address(ours));
            uint256 g = gasleft();
            bool ok = ours.verify(proof, pub);
            uint256 gOurs = g - gasleft();
            uint256[5] memory input =
                [uint256(pub[0]), uint256(pub[1]), uint256(pub[2]), uint256(pub[3]), uint256(pub[4])];
            vm.cool(address(gnark));
            g = gasleft();
            gnark.verifyProof(proof, input);
            uint256 gGnark = g - gasleft();
            console.log(vm.parseJsonString(json, string.concat(".proofs[", vm.toString(i), "].name")));
            console.log("  verify gas, cold, incl. call: ours", gOurs, "gnark export", gGnark);
            assertTrue(ok);
        }
        console.log("runtime code bytes: ours", address(ours).code.length, "gnark export", address(gnark).code.length);
    }

    /// Every valid and tampered input gets the same verdict from ours and gnark's export.
    function test_differentialWithGnarkExport() public view {
        uint256 checked;
        for (uint256 i = 0; i < N; i++) {
            for (uint256 m = 0; m < 13; m++) {
                (bytes memory proof, bytes32[] memory pub) = _case(i);
                _tamper(i, m, proof, pub);
                Outcome o = _ours(proof, pub);
                bool g = _gnarkAccepts(proof, pub);
                assertEq(
                    o == Outcome.Accept,
                    g,
                    string.concat("verdicts differ: case ", vm.toString(i), " tamper ", vm.toString(m))
                );
                if (m == 0) assertTrue(o == Outcome.Accept, "valid proof refused");
                else assertTrue(o != Outcome.Accept, string.concat("tamper accepted: ", vm.toString(m)));
                checked++;
            }
        }
        assertEq(checked, N * 13);
    }

    function _tamper(uint256 i, uint256 m, bytes memory proof, bytes32[] memory pub) internal view {
        if (m == 1) pub[2] = bytes32(uint256(pub[2]) + 1); // wrong root
        if (m == 2) pub[3] = bytes32(uint256(pub[3]) == 1 ? uint256(0) : uint256(1)); // other leaf domain
        if (m == 3) pub[0] = bytes32(uint256(pub[0]) + 1); // wrong nullifier
        if (m == 4) pub[1] = bytes32(uint256(pub[1]) ^ 1); // wrong order hash
        if (m == 5) pub[1] = bytes32(uint256(pub[1]) + R); // non-canonical order hash, same value mod r
        if (m == 6) proof[50] ^= 0x01; // A off the curve
        if (m == 7) proof[200] ^= 0x01; // B off the curve
        if (m == 8) proof[300] ^= 0x01; // C off the curve
        if (m == 12) pub[4] = bytes32(uint256(pub[4]) + 1); // wrong older root
        if (m == 9 || m == 10 || m == 11) {
            // a valid point from another proof: A, B or C swapped in
            (bytes memory other,) = _case((i + 1) % N);
            (uint256 from, uint256 len) = m == 9 ? (0, 96) : m == 10 ? (96, 192) : (288, 96);
            for (uint256 k = from; k < from + len; k++) {
                proof[k] = other[k];
            }
        }
    }

    /// The prover's own negatives: each valid proof against an older root it was not made for (another
    /// real root of the same tree, and zero) is refused by ours and by gnark's export.
    function test_refusesEveryLinkNegative() public view {
        uint256 n;
        while (vm.keyExistsJson(json, string.concat(".link_negatives[", vm.toString(n), "]"))) {
            string memory k = string.concat(".link_negatives[", vm.toString(n), "]");
            bytes memory proof = vm.parseJsonBytes(json, string.concat(k, ".proof"));
            bytes32[] memory pub = vm.parseJsonBytes32Array(json, string.concat(k, ".public_inputs"));
            assertEq(pub.length, 5);
            assertTrue(_ours(proof, pub) != Outcome.Accept, vm.parseJsonString(json, string.concat(k, ".name")));
            assertFalse(_gnarkAccepts(proof, pub), "gnark export");
            n++;
        }
        assertEq(n, 2 * N, "two negatives per proof");
    }

    /// The fixture's chain: a linked row's older root is the target root of the row it names, and a
    /// row that names none starts from the genesis root.
    function test_fixtureRowsChainFromGenesis() public view {
        bytes32 genesisRoot = bytes32(vm.parseBytes(string.concat("0x", vm.parseJsonString(json, ".genesis_root"))));
        uint256 linked;
        for (uint256 i = 0; i < N; i++) {
            (, bytes32[] memory pub) = _case(i);
            string memory from = vm.parseJsonString(json, string.concat(".proofs[", vm.toString(i), "].links_to"));
            if (bytes(from).length == 0) {
                assertEq(pub[4], genesisRoot, "starts from genesis");
                continue;
            }
            for (uint256 j = 0; j < N; j++) {
                if (
                    keccak256(bytes(vm.parseJsonString(json, string.concat(".proofs[", vm.toString(j), "].name"))))
                        != keccak256(bytes(from))
                ) continue;
                (, bytes32[] memory older) = _case(j);
                assertEq(pub[4], older[2], "the older root is the named row's target root");
                linked++;
            }
        }
        assertEq(linked, 2, "two linked rows");
    }

    function test_rejectsMalformedShapes() public {
        (bytes memory proof, bytes32[] memory pub) = _case(0);
        vm.expectRevert(EventsGroth16Verifier.BadProofLength.selector);
        ours.verify(bytes.concat(proof, hex"00"), pub);
        bytes32[] memory three = new bytes32[](3);
        vm.expectRevert(EventsGroth16Verifier.BadInputCount.selector);
        ours.verify(proof, three);
        pub[0] = bytes32(R);
        vm.expectRevert(EventsGroth16Verifier.NonCanonicalInput.selector);
        ours.verify(proof, pub);
    }

    /// EIP-2537 burns all gas sent to a precompile that fails: a bad point costs the submitter the gas it forwards.
    /// The verifier forwards all it has (no hard-coded precompile prices to break on a repricing).
    /// The flag bits of a compressed or infinity encoding put x above p: the precompile refuses and we revert.
    function test_revertsOnEncodingFlags() public {
        (bytes memory proof, bytes32[] memory pub) = _case(0);
        proof[0] |= 0x80;
        vm.expectRevert(EventsGroth16Verifier.PrecompileFailed.selector);
        ours.verify{gas: 5_000_000}(proof, pub);
    }

    /// Too little gas for the pairing reverts; it never comes back as `false`.
    function test_revertsWhenThePairingRunsOutOfGas() public {
        (bytes memory proof, bytes32[] memory pub) = _case(0);
        vm.expectRevert(EventsGroth16Verifier.PrecompileFailed.selector);
        ours.verify{gas: 150_000}(proof, pub);
    }

    /// The parity file's nullifiers, rebuilt on the deployed Poseidon2 from the secret's halves:
    /// domain 1 = H(secret - lo, oh mod r), domain 0 = H(oh mod r, lo), lo = the low 16 bytes.
    function test_nullifiersMatchTheParityFile() public {
        address hasher = Artifacts.poseidon2();
        uint256 n;
        while (vm.keyExistsJson(json, string.concat(".nullifiers[", vm.toString(n), "]"))) n++;
        assertGt(n, 0, "no nullifier rows");
        for (uint256 i = 0; i < n; i++) {
            string memory k = string.concat(".nullifiers[", vm.toString(i), "]");
            uint256 secret = uint256(vm.parseJsonBytes32(json, string.concat(k, ".secret")));
            uint256 oh = uint256(vm.parseJsonBytes32(json, string.concat(k, ".orderHash"))) % R;
            uint256 lo = secret & type(uint128).max;
            assertEq(_h(hasher, oh, lo), vm.parseJsonBytes32(json, string.concat(k, ".domain0")), "domain 0");
            assertEq(_h(hasher, secret - lo, oh), vm.parseJsonBytes32(json, string.concat(k, ".domain1")), "domain 1");
        }
    }

    function _h(address hasher, uint256 a, uint256 b) internal view returns (bytes32) {
        (bool ok, bytes memory out) = hasher.staticcall(abi.encodeWithSignature("hash_2(uint256,uint256)", a, b));
        assertTrue(ok, "hasher");
        return abi.decode(out, (bytes32));
    }
}
