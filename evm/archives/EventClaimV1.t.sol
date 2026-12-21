// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.34;
// RETIRED (v1): kept for reference, not built. No door settles or refunds on an event leaf any more.
// See internal-docs/t3/research/notary-retirement-plan.md.

import {Test} from "forge-std/Test.sol";
import {EventsGroth16Verifier} from "src/verifiers/EventsGroth16Verifier.sol";
import {GnarkProver} from "test/utils/GnarkProver.sol";
import {MerkleManager, IMerkleManager} from "src/MerkleManager.sol";
import {Poseidon2Yul_BLS12_381 as Poseidon2Yul} from "@solidity-mmr/Poseidon2YulBls12381.sol";
import {RequestAuth} from "src/libraries/RequestAuth.sol";
import {LeafDomain} from "src/libraries/LeafDomain.sol";
import {MMRPoseidon2} from "@solidity-mmr/MMRPoseidon2.sol";

contract InputsHarness {
    IMerkleManager internal immutable mm;

    constructor(IMerkleManager _mm) {
        mm = _mm;
    }

    function deposit(bytes32 nullifier, bytes32 root, bytes32 orderHash, uint256 side)
        external
        view
        returns (bytes32[] memory)
    {
        return RequestAuth.buildPublicInputs(nullifier, root, orderHash, side);
    }

    function eventClaim(bytes32 root, bytes32 subject, uint256 domain) external pure returns (bytes32[] memory) {
        return RequestAuth.buildEventInputs(root, subject, domain);
    }

    /// The local reduction both input builders use, and the manager's, must be the same function.
    function fieldModAgrees(bytes32 x) external view returns (bool) {
        return MMRPoseidon2._fieldMod(x) == mm.fieldMod(x);
    }
}

/// Event claims go through the same circuit and the same verify as deposits; the contract-built
/// public inputs are what keep the two apart.
contract EventClaimTest is Test {
    EventsGroth16Verifier internal verifier;
    InputsHarness internal inputs;
    bytes32 internal subject = bytes32(uint256(keccak256("proofbridge.event.claim")) % MMRPoseidon2.PRIME);

    function setUp() public {
        verifier = new EventsGroth16Verifier();
        inputs = new InputsHarness(new MerkleManager(address(this), address(new Poseidon2Yul())));
    }

    function _eventClaim(uint256 domain) internal returns (bytes memory proof, bytes32 root) {
        bytes32[] memory pub;
        (proof, pub) = GnarkProver.eventClaim(domain, subject);
        root = pub[2];
    }

    // bridger-side deposit (domain AD) for `subject`
    function _deposit() internal returns (bytes memory proof, bytes32[] memory pub) {
        (, bytes32 nullifier, bytes32 secret) = GnarkProver.nullifiers(subject);
        bytes32[] memory leaves = new bytes32[](1);
        leaves[0] = subject;
        (proof, pub) = GnarkProver.deposit(nullifier, subject, true, secret, leaves);
    }

    /// The deposit inputs now reduce locally; this is what keeps that equal to the manager's `fieldMod`.
    function test_fieldModMatchesTheMerkleManager() public view {
        assertTrue(inputs.fieldModAgrees(bytes32(uint256(1))));
        assertTrue(inputs.fieldModAgrees(keccak256("order")));
        assertTrue(inputs.fieldModAgrees(bytes32(type(uint256).max)));
    }

    function test_eventClaim_verifiesForEveryEventDomain() public {
        uint256[3] memory domains = [LeafDomain.CANCEL, LeafDomain.SETTLED, LeafDomain.REGISTERED];
        for (uint256 i; i < 3; i++) {
            (bytes memory proof, bytes32 root) = _eventClaim(domains[i]);
            bytes32[] memory pub = inputs.eventClaim(root, subject, domains[i]);
            assertEq(pub[0], bytes32(0));
            assertEq(uint256(pub[3]), domains[i]);
            assertTrue(verifier.verify(proof, pub));
        }
    }

    function test_eventClaim_failsUnderAnotherDomain() public {
        (bytes memory proof, bytes32 root) = _eventClaim(LeafDomain.CANCEL);
        bytes32[] memory pub = inputs.eventClaim(root, subject, LeafDomain.SETTLED);
        assertFalse(verifier.verify(proof, pub));
    }

    function test_eventClaim_failsForAnotherSubject() public {
        (bytes memory proof, bytes32 root) = _eventClaim(LeafDomain.CANCEL);
        bytes32[] memory pub = inputs.eventClaim(root, bytes32(uint256(subject) ^ 1), LeafDomain.CANCEL);
        assertFalse(verifier.verify(proof, pub));
    }

    function test_eventClaim_failsWithANullifier() public {
        (bytes memory proof, bytes32 root) = _eventClaim(LeafDomain.CANCEL);
        bytes32[] memory pub = inputs.eventClaim(root, subject, LeafDomain.CANCEL);
        pub[0] = bytes32(uint256(1));
        assertFalse(verifier.verify(proof, pub));
    }

    function test_eventClaim_cannotUnlockAsADeposit() public {
        (bytes memory proof, bytes32 root) = _eventClaim(LeafDomain.CANCEL);
        bytes32[] memory asDeposit = inputs.deposit(bytes32(0), root, subject, LeafDomain.AD);
        assertFalse(verifier.verify(proof, asDeposit));
    }

    function test_depositProof_verifiesAndCannotPassAsAnEvent() public {
        (bytes memory proof, bytes32[] memory pub) = _deposit();
        assertTrue(verifier.verify(proof, inputs.deposit(pub[0], pub[2], subject, LeafDomain.AD)));
        bytes32[] memory asEvent = inputs.eventClaim(pub[2], subject, LeafDomain.CANCEL);
        assertFalse(verifier.verify(proof, asEvent));
    }
}
