// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.34;

import {Test, console2, Vm} from "forge-std/Test.sol";
import {MerkleManager} from "src/MerkleManager.sol";
import {TwoStepAdmin} from "src/libraries/TwoStepAdmin.sol";
import {Poseidon2Yul_BLS12_381 as Poseidon2Yul} from "@solidity-mmr/Poseidon2YulBls12381.sol";
import {MMRPoseidon2} from "@solidity-mmr/MMRPoseidon2.sol";
import {Genesis} from "src/libraries/Genesis.sol";
import {EmptyTreeMmr} from "./mocks/EmptyTreeMmr.sol";

/// A hasher that tries to write storage. Reached only through `staticcall`, so the write fails.
contract WritingHasher {
    uint256 public calls;

    fallback(bytes calldata data) external returns (bytes memory) {
        if (keccak256(data) == keccak256(abi.encodeWithSignature("hash_2(uint256,uint256)", 1, 2))) {
            return abi.encode(MMRPoseidon2.HASHER_CHECK);
        }
        calls++;
        return abi.encode(bytes32(uint256(1)));
    }
}

/// The real hasher until armed, then one that also writes: the append after the genesis entry.
contract LateWritingHasher {
    address internal immutable real;
    bool public armed;
    uint256 public calls;

    constructor(address real_) {
        real = real_;
    }

    function arm() external {
        armed = true;
    }

    fallback(bytes calldata data) external returns (bytes memory out) {
        if (armed) calls++;
        bool ok;
        (ok, out) = real.staticcall(data);
        require(ok);
    }
}

/// The manager list (one admin system), the append's staticcall assumption, and the kept debugging
/// helpers pinned to the gnark native MMR through `test-vectors/groth16/parity.json` `proofParity`.
contract MerkleManagerTest is Test {
    MerkleManager internal mm;
    address internal admin = address(0xA11CE);
    address internal next = address(0xB0B);
    address internal escrow = address(0xE5C0);

    event ManagerSet(address indexed account, bool enabled);

    /// The shared empty-tree vectors run on this (no genesis entry); see `EmptyTreeMmr`.
    EmptyTreeMmr internal empty;

    event DepositHashAppended(uint256 indexed index, bytes32 indexed orderHash, uint256 side, bytes32 newRoot);

    function setUp() public {
        address hasher = address(new Poseidon2Yul());
        mm = new MerkleManager(admin, hasher);
        empty = new EmptyTreeMmr(hasher);
    }

    // ---------- the genesis entry ----------

    /// A new tree already holds the genesis entry, and its root is the constant every escrow accepts:
    /// the contract's, the Solidity constant and the prover's (`parity.json`) agree.
    function test_genesis_aNewTreeHoldsTheGenesisEntryAndItsRootIsTheConstant() public view {
        assertEq(mm.getWidth(), 1, "one entry");
        assertEq(mm.getRoot(), Genesis.ROOT, "the root is the constant");
        assertEq(mm.getRootAtIndex(1), Genesis.ROOT, "and it is in the history");
        assertEq(Genesis.ORDER_HASH, keccak256("ProofBridge.genesis"));
        string memory v = vm.readFile("../test-vectors/groth16/parity.json");
        assertEq(_hex32(v, ".genesis_root"), Genesis.ROOT, "the prover's genesis root");
        assertEq(_hex32(v, ".genesis_order_hash"), Genesis.ORDER_HASH, "the prover's genesis order hash");
        assertEq(vm.parseJsonUint(v, ".genesis_side"), Genesis.SIDE, "the prover's genesis side");
    }

    /// The genesis entry goes through the normal append: the event fires, so a replay sees it.
    function test_genesis_isAppendedThroughTheNormalPath_theEventFires() public {
        address hasher = address(new Poseidon2Yul());
        vm.recordLogs();
        MerkleManager fresh = new MerkleManager(admin, hasher);
        Vm.Log[] memory logs = vm.getRecordedLogs();
        uint256 seen;
        for (uint256 i = 0; i < logs.length; i++) {
            if (logs[i].topics[0] != DepositHashAppended.selector) continue;
            assertEq(logs[i].emitter, address(fresh));
            assertEq(uint256(logs[i].topics[1]), 1, "the first node");
            assertEq(logs[i].topics[2], Genesis.ORDER_HASH);
            (uint256 side, bytes32 root) = abi.decode(logs[i].data, (uint256, bytes32));
            assertEq(side, Genesis.SIDE);
            assertEq(root, Genesis.ROOT);
            seen++;
        }
        assertEq(seen, 1, "one append event at construction");
    }

    /// The manager is the vector-pinned tree with the genesis entry in front: same roots at every width.
    function test_theManagerIsThisTreeAfterTheGenesisEntry() public {
        json = vm.readFile("../test-vectors/groth16/parity.json");
        vm.prank(admin);
        mm.setManager(address(this), true);
        empty.appendOrderHash(Genesis.ORDER_HASH, Genesis.SIDE);
        assertEq(empty.getRoot(), mm.getRoot(), "after genesis");
        for (uint256 i = 0; i < 16; i++) {
            string memory k = string.concat(".appendRoots[", vm.toString(i), "]");
            bytes32 orderHash = vm.parseJsonBytes32(json, string.concat(k, ".orderHash"));
            uint256 side = vm.parseJsonUint(json, string.concat(k, ".side"));
            mm.appendOrderHash(orderHash, side);
            empty.appendOrderHash(orderHash, side);
            assertEq(mm.getRoot(), empty.getRoot(), "root");
            assertEq(mm.getWidth(), empty.getWidth(), "width");
            assertEq(mm.getRootAtIndex(i + 2), empty.getRoot(), "history");
        }
    }

    function _hex32(string memory v, string memory key) internal pure returns (bytes32) {
        return bytes32(vm.parseBytes(string.concat("0x", vm.parseJsonString(v, key))));
    }

    // ---------- the manager list ----------

    function test_onlyAManagerAppends() public {
        vm.prank(escrow);
        vm.expectRevert(abi.encodeWithSelector(MerkleManager.MerkleManager__NotManager.selector, escrow));
        mm.appendOrderHash(keccak256("o"), 0);

        vm.prank(admin);
        mm.setManager(escrow, true);
        assertTrue(mm.isManager(escrow));
        vm.prank(escrow);
        mm.appendOrderHash(keccak256("o"), 0);
        assertEq(mm.getWidth(), 2);
    }

    function test_setManagerIsAdminOnlyAndEmits() public {
        vm.prank(escrow);
        vm.expectRevert(TwoStepAdmin.NotAdmin.selector);
        mm.setManager(escrow, true);

        vm.expectEmit(true, false, false, true, address(mm));
        emit ManagerSet(escrow, true);
        vm.prank(admin);
        mm.setManager(escrow, true);
    }

    function test_disablingAManagerStopsItsAppends() public {
        vm.startPrank(admin);
        mm.setManager(escrow, true);
        mm.setManager(escrow, false);
        vm.stopPrank();
        assertFalse(mm.isManager(escrow));
        vm.prank(escrow);
        vm.expectRevert(abi.encodeWithSelector(MerkleManager.MerkleManager__NotManager.selector, escrow));
        mm.appendOrderHash(keccak256("o"), 0);
    }

    function test_setManagerRefusesTheZeroAddress() public {
        vm.prank(admin);
        vm.expectRevert(MerkleManager.MerkleManager__ZeroAddress.selector);
        mm.setManager(address(0), true);
    }

    /// The admin path is the two-step handover alone: after it, only the new admin edits the list.
    function test_afterAHandoverOnlyTheNewAdminSetsManagers() public {
        vm.prank(admin);
        mm.transferAdmin(next);
        vm.prank(next);
        mm.acceptAdmin();

        vm.prank(admin);
        vm.expectRevert(TwoStepAdmin.NotAdmin.selector);
        mm.setManager(escrow, true);

        vm.prank(next);
        mm.setManager(escrow, true);
        assertTrue(mm.isManager(escrow));
    }

    // ---------- the append makes no call that can write state ----------

    /// Why `appendOrderHash` carries no reentrancy guard: the hasher is reached by `staticcall`, so
    /// a hasher that writes (or re-enters to write) reverts the append instead.
    function test_aHasherThatWritesStateRevertsTheAppend() public {
        LateWritingHasher h = new LateWritingHasher(address(new Poseidon2Yul()));
        MerkleManager bad = new MerkleManager(admin, address(h));
        vm.prank(admin);
        bad.setManager(escrow, true);
        vm.prank(escrow);
        bad.appendOrderHash(keccak256("o"), 0);
        h.arm();
        vm.prank(escrow);
        vm.expectRevert(bytes("MMR:HashFail"));
        bad.appendOrderHash(keccak256("p"), 0);
    }

    /// The genesis entry is the constructor's append, through the same staticcall: a tree cannot be
    /// deployed on a hasher that writes.
    function test_aHasherThatWritesStateCannotDeployATree() public {
        WritingHasher h = new WritingHasher();
        vm.expectRevert(bytes("MMR:HashFail"));
        new MerkleManager(admin, address(h));
    }

    // ---------- the debugging helpers, pinned to proofbridge-mmr: the shared EMPTY-TREE vectors ----------

    string internal json;

    function _appendParityLeaves() internal returns (uint256 n) {
        json = vm.readFile("../test-vectors/groth16/parity.json");
        n = abi.decode(vm.parseJson(json, ".proofParity.width"), (uint256));
        for (uint256 i = 0; i < n; i++) {
            string memory k = string.concat(".proofParity.leaves[", vm.toString(i), "]");
            bytes32 orderHash = vm.parseJsonBytes32(json, string.concat(k, ".orderHash"));
            uint256 side = vm.parseJsonUint(json, string.concat(k, ".side"));
            empty.appendOrderHash(orderHash, side);
        }
    }

    function _proof(uint256 j)
        internal
        view
        returns (uint256 index, bytes32 leaf, bytes32[] memory peaks, bytes32[] memory siblings)
    {
        string memory k = string.concat(".proofParity.proofs[", vm.toString(j), "]");
        index = vm.parseJsonUint(json, string.concat(k, ".elementIndex"));
        leaf = vm.parseJsonBytes32(json, string.concat(k, ".leaf"));
        peaks = vm.parseJsonBytes32Array(json, string.concat(k, ".peaks"));
        siblings = abi.decode(vm.parseJson(json, string.concat(k, ".siblings")), (bytes32[]));
    }

    /// For every leaf, `getMerkleProof` returns exactly `proofbridge-mmr`'s proof, and
    /// `verifyInclusionProof` accepts it.
    function test_proofViewEqualsProofbridgeMmrAndVerifies() public {
        uint256 n = _appendParityLeaves();
        bytes32 root = vm.parseJsonBytes32(json, ".proofParity.root");
        assertEq(empty.getRoot(), root, "root");
        assertEq(empty.getWidth(), n, "width");
        for (uint256 j = 0; j < n; j++) {
            (uint256 index, bytes32 leaf, bytes32[] memory peaks, bytes32[] memory siblings) = _proof(j);
            (bytes32 r, uint256 w, bytes32[] memory pb, bytes32[] memory sib) = empty.getMerkleProof(index);
            assertEq(r, root, "proof root");
            assertEq(w, n, "proof width");
            assertEq(pb, peaks, "peaks");
            assertEq(sib, siblings, "siblings");
            assertTrue(empty.verifyInclusionProof(r, w, index, leaf, pb, sib), "verifies");
        }
    }

    /// Roots after N appends equal the gnark native MMR's (the events circuit's): `appendRoots`, 64 appends
    /// of `(keccak256("order-k"), k % 6)`. Logs the append gas at a few widths.
    function test_appendRootsMatchGnarkMmr() public {
        json = vm.readFile("../test-vectors/groth16/parity.json");
        for (uint256 i = 0; i < 64; i++) {
            string memory k = string.concat(".appendRoots[", vm.toString(i), "]");
            bytes32 orderHash = vm.parseJsonBytes32(json, string.concat(k, ".orderHash"));
            uint256 side = vm.parseJsonUint(json, string.concat(k, ".side"));
            uint256 g = gasleft();
            empty.appendOrderHash(orderHash, side);
            g -= gasleft();
            if (i == 0 || i == 1 || i == 6 || i == 7 || i == 31 || i == 63) {
                console2.log("append gas, width", i + 1, g);
            }
            assertEq(empty.getRoot(), vm.parseJsonBytes32(json, string.concat(k, ".root")), "root");
        }
    }

    function test_verifyInclusionProofRejectsAWrongValueIndexOrSibling() public {
        _appendParityLeaves();
        (uint256 index, bytes32 leaf, bytes32[] memory peaks, bytes32[] memory siblings) = _proof(0);
        (bytes32 root, uint256 width,,) = empty.getMerkleProof(index);
        assertTrue(empty.verifyInclusionProof(root, width, index, leaf, peaks, siblings));

        (uint256 otherIndex, bytes32 otherLeaf,,) = _proof(1);

        vm.expectRevert(bytes("MMR:BadPeakHash"));
        empty.verifyInclusionProof(root, width, index, otherLeaf, peaks, siblings);

        vm.expectRevert(bytes("MMR:BadPeakHash"));
        empty.verifyInclusionProof(root, width, otherIndex, leaf, peaks, siblings);

        siblings[0] = bytes32(uint256(siblings[0]) ^ 1);
        vm.expectRevert(bytes("MMR:BadPeakHash"));
        empty.verifyInclusionProof(root, width, index, leaf, peaks, siblings);
    }
}
