// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.34;

import {ProofBridgeBase} from "./ProofBridge.t.sol";
import {GnarkProver} from "test/utils/GnarkProver.sol";
import {IAdManager} from "src/interfaces/IAdManager.sol";
import {IOrderPortal} from "src/interfaces/IOrderPortal.sol";
import {IEscrow} from "src/interfaces/IEscrow.sol";
import {Genesis} from "src/libraries/Genesis.sol";
import {RootVerifierRegistry} from "src/libraries/RootVerifierRegistry.sol";

/// The linked root, on both escrows with real Groth16 proofs (the root verifier is the mock: the
/// co-signature is `CounterpartyVerifier.t.sol`'s and `BearerPackage.t.sol`'s). An unlock names an older
/// root the escrow already accepted; the proof shows the co-signed root grew out of it and the deposit came
/// after it; a root joins the book when a trade pays under it. Mirrors the Soroban `test_link_*` cases.
contract LinkedRootTest is ProofBridgeBase {
    event RootAccepted(uint256 indexed chainId, bytes32 root);

    /// One trade: its params on each chain, its order hash and the secret its nullifiers come from.
    struct Trade {
        IOrderPortal.OrderParams o;
        IAdManager.OrderParams a;
        bytes32 h;
        bytes32 makerNullifier;
        bytes32 bridgerNullifier;
        bytes32 secret;
    }

    uint256 internal neutral;
    /// The order hashes appended so far, in order: the same list on both trees (the order chain's holds
    /// the deposits, the ad chain's the locks), after each tree's genesis entry.
    bytes32[] internal entries;

    /// Deposit on the order chain, lock on the ad chain.
    function _open(uint256 salt) internal returns (Trade memory t) {
        neutral = block.chainid;
        t.o = _defaultOrderChainParams(_adId(), address(adToken), orderAmt, salt);
        t.a = _defaultAdChainParams(_adId(), address(adToken), orderAmt, salt);
        vm.chainId(orderChainId);
        vm.startPrank(bridger);
        orderToken.approve(address(orderPortal), orderAmt);
        t.h = orderPortal.createOrder(t.o);
        vm.stopPrank();
        vm.chainId(adChainId);
        vm.prank(maker);
        adManager.lockForOrder(t.a, 0);
        vm.chainId(neutral);
        entries.push(t.h);
        (t.makerNullifier, t.bridgerNullifier, t.secret) = GnarkProver.nullifiers(t.h);
    }

    /// The bridger's proof (ad leg) for trade `t` in the tree as it stood at `width` entries, linked from
    /// the root at `prevWidth` entries. Widths count the genesis entry.
    function _proof(Trade memory t, bool adSide, uint256 width, uint256 prevWidth)
        internal
        returns (bytes memory proof, bytes32 root, bytes32 prevRoot)
    {
        bytes32[] memory leaves = new bytes32[](width - 1);
        for (uint256 i = 0; i < leaves.length; i++) {
            leaves[i] = entries[i];
        }
        bytes32[] memory pub;
        (proof, pub) = GnarkProver.deposit(
            adSide ? t.bridgerNullifier : t.makerNullifier, t.h, adSide, t.secret, leaves, prevWidth
        );
        (root, prevRoot) = (pub[2], pub[4]);
    }

    function _unlockAd(Trade memory t, bytes32 root, bytes32 prevRoot, bytes memory proof) internal {
        vm.chainId(adChainId);
        adManager.unlock(t.a, t.bridgerNullifier, root, prevRoot, proof, hex"");
        vm.chainId(neutral);
    }

    function _unlockOrder(Trade memory t, bytes32 root, bytes32 prevRoot, bytes memory proof) internal {
        vm.chainId(orderChainId);
        orderPortal.unlock(t.o, t.makerNullifier, root, prevRoot, proof, hex"");
        vm.chainId(neutral);
    }

    /// The contract's genesis constant is the prover's genesis root and both trees' first root.
    function test_link_theGenesisRootIsTheProversAndBothTrees() public {
        assertEq(orderChainMerkleManager.getRootAtIndex(1), Genesis.ROOT);
        assertEq(adChainMerkleManager.getRootAtIndex(1), Genesis.ROOT);
        Trade memory t = _open(1);
        (, bytes32 root, bytes32 prevRoot) = _proof(t, true, 2, 1);
        assertEq(prevRoot, Genesis.ROOT, "the prover's root at one entry");
        assertEq(root, orderChainMerkleManager.getRoot(), "and its root at two is the chain's");
    }

    /// The first trade links to genesis; its root joins the book, per chain and per escrow, with the event.
    function test_link_theFirstTradeLinksToGenesis_itsRootJoinsTheBook() public {
        Trade memory t = _open(1);
        (bytes memory proof, bytes32 root, bytes32 prevRoot) = _proof(t, true, 2, 1);
        assertEq(prevRoot, Genesis.ROOT);
        assertTrue(adManager.isRootAccepted(orderChainId, Genesis.ROOT), "genesis is always in the book");
        assertTrue(adManager.isRootAccepted(adChainId, Genesis.ROOT), "for every chain");
        assertFalse(adManager.isRootAccepted(orderChainId, root), "not before the trade pays");

        vm.expectEmit(true, true, true, true, address(adManager));
        emit RootAccepted(orderChainId, root);
        _unlockAd(t, root, Genesis.ROOT, proof);

        assertTrue(adManager.isRootAccepted(orderChainId, root), "joined");
        assertFalse(adManager.isRootAccepted(adChainId, root), "for the source chain only");
        assertFalse(orderPortal.isRootAccepted(orderChainId, root), "each escrow keeps its own book");

        // The order leg: the maker's proof against the ad chain's tree.
        (bytes memory mProof, bytes32 adRoot,) = _proof(t, false, 2, 1);
        assertEq(adRoot, adChainMerkleManager.getRoot());
        vm.expectEmit(true, true, true, true, address(orderPortal));
        emit RootAccepted(adChainId, adRoot);
        _unlockOrder(t, adRoot, Genesis.ROOT, mProof);
        assertTrue(orderPortal.isRootAccepted(adChainId, adRoot));
        assertFalse(orderPortal.isRootAccepted(orderChainId, adRoot));
    }

    /// An older root nobody paid under is refused; once the first trade pays, the second links to its root.
    function test_link_anUnknownOlderRootIsRefused_thenTheSecondTradeLinksToTheFirsts() public {
        Trade memory t1 = _open(1);
        Trade memory t2 = _open(2);
        (bytes memory p1, bytes32 root1,) = _proof(t1, true, 2, 1);
        // Trade 2 in the three-entry tree, linked from the two-entry root: trade 1's root.
        (bytes memory p2, bytes32 root2, bytes32 prev2) = _proof(t2, true, 3, 2);
        assertEq(prev2, root1);
        (bytes memory m2, bytes32 adRoot2, bytes32 adPrev2) = _proof(t2, false, 3, 2);

        vm.chainId(adChainId);
        vm.expectRevert(abi.encodeWithSelector(RootVerifierRegistry.RootNotAccepted.selector, orderChainId, root1));
        adManager.unlock(t2.a, t2.bridgerNullifier, root2, root1, p2, hex"");
        vm.chainId(orderChainId);
        vm.expectRevert(abi.encodeWithSelector(RootVerifierRegistry.RootNotAccepted.selector, adChainId, adPrev2));
        orderPortal.unlock(t2.o, t2.makerNullifier, adRoot2, adPrev2, m2, hex"");
        vm.chainId(neutral);

        _unlockAd(t1, root1, Genesis.ROOT, p1);
        _unlockAd(t2, root2, root1, p2);
        assertTrue(adManager.isRootAccepted(orderChainId, root2));

        (bytes memory m1, bytes32 adRoot1,) = _proof(t1, false, 2, 1);
        assertEq(adRoot1, adPrev2);
        _unlockOrder(t1, adRoot1, Genesis.ROOT, m1);
        _unlockOrder(t2, adRoot2, adPrev2, m2);
        assertTrue(orderPortal.isRootAccepted(adChainId, adRoot2));
    }

    /// The zero root is in no book.
    function test_link_theZeroRootIsRefused() public {
        Trade memory t = _open(1);
        (bytes memory proof, bytes32 root,) = _proof(t, true, 2, 1);
        (bytes memory mProof, bytes32 adRoot,) = _proof(t, false, 2, 1);
        assertFalse(adManager.isRootAccepted(orderChainId, bytes32(0)));
        vm.chainId(adChainId);
        vm.expectRevert(abi.encodeWithSelector(RootVerifierRegistry.RootNotAccepted.selector, orderChainId, bytes32(0)));
        adManager.unlock(t.a, t.bridgerNullifier, root, bytes32(0), proof, hex"");
        vm.chainId(orderChainId);
        vm.expectRevert(abi.encodeWithSelector(RootVerifierRegistry.RootNotAccepted.selector, adChainId, bytes32(0)));
        orderPortal.unlock(t.o, t.makerNullifier, adRoot, bytes32(0), mProof, hex"");
    }

    /// The proof binds its older root: an accepted root it was not made for is refused, and a refused
    /// unlock adds nothing to the book.
    function test_link_theProofBindsItsOlderRoot_aRefusedUnlockAddsNothing() public {
        Trade memory t1 = _open(1);
        Trade memory t2 = _open(2);
        (bytes memory p1, bytes32 root1,) = _proof(t1, true, 2, 1);
        (bytes memory p2, bytes32 root2,) = _proof(t2, true, 3, 2); // made for trade 1's root
        _unlockAd(t1, root1, Genesis.ROOT, p1);

        // Genesis is accepted, but this proof was made for trade 1's root.
        vm.chainId(adChainId);
        vm.expectRevert(IEscrow.Escrow__InvalidProof.selector);
        adManager.unlock(t2.a, t2.bridgerNullifier, root2, Genesis.ROOT, p2, hex"");
        vm.chainId(neutral);
        assertFalse(adManager.isRootAccepted(orderChainId, root2), "a refused unlock adds nothing");

        (bytes memory m1, bytes32 adRoot1,) = _proof(t1, false, 2, 1);
        (bytes memory m2, bytes32 adRoot2,) = _proof(t2, false, 3, 2);
        _unlockOrder(t1, adRoot1, Genesis.ROOT, m1);
        vm.chainId(orderChainId);
        vm.expectRevert(IEscrow.Escrow__InvalidProof.selector);
        orderPortal.unlock(t2.o, t2.makerNullifier, adRoot2, Genesis.ROOT, m2, hex"");
        vm.chainId(neutral);
        assertFalse(orderPortal.isRootAccepted(adChainId, adRoot2));

        _unlockAd(t2, root2, root1, p2);
        _unlockOrder(t2, adRoot2, adRoot1, m2);
    }

    /// Trades finish out of order: the second pays first, linked from genesis; the first then pays under
    /// its own older root, also from genesis.
    function test_link_tradesFinishOutOfOrder() public {
        Trade memory t1 = _open(1);
        Trade memory t2 = _open(2);
        (bytes memory p2, bytes32 root2, bytes32 prev2) = _proof(t2, true, 3, 1);
        assertEq(prev2, Genesis.ROOT);
        _unlockAd(t2, root2, Genesis.ROOT, p2);
        (bytes memory p1, bytes32 root1,) = _proof(t1, true, 2, 1);
        _unlockAd(t1, root1, Genesis.ROOT, p1);
        assertTrue(adManager.isRootAccepted(orderChainId, root1));
        assertTrue(adManager.isRootAccepted(orderChainId, root2));

        (bytes memory m2, bytes32 adRoot2,) = _proof(t2, false, 3, 1);
        _unlockOrder(t2, adRoot2, Genesis.ROOT, m2);
        (bytes memory m1, bytes32 adRoot1,) = _proof(t1, false, 2, 1);
        _unlockOrder(t1, adRoot1, Genesis.ROOT, m1);
    }
}
