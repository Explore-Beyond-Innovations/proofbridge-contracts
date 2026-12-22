// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.34;

import {Artifacts} from "test/utils/Artifacts.sol";
import {GnarkProver} from "test/utils/GnarkProver.sol";
import {MMRPoseidon2} from "@solidity-mmr/MMRPoseidon2.sol";
import {TestField} from "test/utils/TestField.sol";

import {OrderPortalGateTest, AdManagerGateTest} from "./UnlockGates.t.sol";
import {MockRootVerifier} from "./mocks/MockRootVerifier.sol";
import {console2} from "forge-std/console2.sol";
import {Vm} from "forge-std/Vm.sol";
import {stdJson} from "forge-std/StdJson.sol";
import {IAdManager} from "src/interfaces/IAdManager.sol";
import {CoSign} from "test/utils/CoSign.sol";
import {Genesis} from "../src/libraries/Genesis.sol";

// 1.6c cost-measurement gate: gas for a single unlock external call, asserted
// against an in-source ceiling so a regression fails the build. Ceilings are the
// measured baseline plus ~10% headroom; keep headroom generous across toolchain bumps.
//
// Scope caveat: `g0 - gasleft()` meters EXECUTION gas only. It excludes the 21k
// intrinsic cost and per-byte calldata gas of a real transaction, so these numbers
// are regression tripwires, NOT transaction-cost estimates — do not size a fee or
// gas-limit budget from them (add intrinsic + calldata for a submit estimate).
//
// An unlock appends no leaf, so its cost does not grow with the MMR.

/// C-7 (#358): what a real unlock carries — a real Groth16 deposit proof over a root, and both
/// parties' BLS co-signature over that same root. Shared by the two escrows' gas tests below.
library RealUnlock {
    Vm internal constant vm = Vm(address(uint160(uint256(keccak256("hevm cheat code")))));

    /// (order-leg nullifier, ad-leg nullifier, secret) for `orderHash`, from the gnark test prover.
    function nullifiers(bytes32 orderHash) internal returns (bytes32, bytes32, bytes32) {
        return GnarkProver.nullifiers(orderHash);
    }

    /// A deposit proof for `orderHash` in a one-leaf tree; `adSide` picks the circuit's side flag.
    function depositProof(bytes32 orderHash, bytes32 nullifier, bytes32 secret, bool adSide)
        internal
        returns (bytes memory proof, bytes32 root)
    {
        return GnarkProver.deposit(nullifier, orderHash, adSide, secret);
    }

    /// Module data v4: the vector parties co-sign `orderHash` with `root` on both legs and the two
    /// leg nullifiers.
    function cosigOverRoot(string memory vjson, bytes32 orderHash, bytes32 root, bytes32 adLeg, bytes32 orderLeg)
        internal
        view
        returns (bytes memory)
    {
        CoSign.SettlementAuth memory auth = CoSign.authFor(vjson, orderHash, adLeg, orderLeg);
        auth.orderChainRoot = root;
        auth.adChainRoot = root;
        return CoSign.moduleData(vjson, auth);
    }

    /// Calldata gas of a byte string at EIP-2028 prices, for the table's context column.
    function calldataGas(bytes memory data) internal pure returns (uint256 gas) {
        for (uint256 i = 0; i < data.length; i++) {
            gas += data[i] == 0 ? 4 : 16;
        }
    }
}

contract OrderPortalUnlockGas is OrderPortalGateTest {
    // Linked root: the book read, the stored root and its event (294,796 measured).
    uint256 constant ORDER_PORTAL_UNLOCK_GAS_CEILING = 325_000;

    // Full unlock through the real CounterpartyVerifier: includes the ~185k BLS
    // aggregate-verify (EIP-2537, two pairs) that dominates the cosig path. This is the
    // canonical baseline for the shared verify cost on both escrows.
    function test_orderPortalUnlockGas() public {
        _prepareUnlock(address(cVerifier), vAdRoot);
        bytes memory cosig = _cosigFor(gp, TestField.fe("NG"));

        uint256 g0 = gasleft();
        portal.unlock(gp, TestField.fe("NG"), vAdRoot, Genesis.ROOT, hex"", cosig);
        uint256 used = g0 - gasleft();

        console2.log("OrderPortal.unlock gas (full, real BLS verify):", used);
        assertLe(used, ORDER_PORTAL_UNLOCK_GAS_CEILING);
    }

    /// C-7 (#358): the unlock a maker actually sends — real BLS co-signature and a real Groth16
    /// deposit proof over the root it signs. Cold storage, execution gas only.
    ///
    /// | measured (forge 1.7.1)                      |       gas |
    /// | ------------------------------------------- | --------- |
    /// | Groth16 verify alone (five public inputs)   |   229,339 |
    /// | OrderPortal.unlock (BLS + Groth16)          |   535,850 |
    /// | proof + cosig calldata (EIP-2028, not in it)|    17,436 |
    /// | ceiling (+10%)                              |   590,000 |
    /// (Four inputs, no root book: verify 220,668, unlock 502,727.)
    /// (UltraHonk / BN254: verify 1,832,656, unlock 2,218,754, calldata 155,792.)
    uint256 constant ORDER_PORTAL_UNLOCK_REAL_PROOF_GAS_CEILING = 590_000;

    function test_orderPortalUnlockGas_realProof() public {
        _prepareUnlock(address(cVerifier), bytes32(0));
        bytes32 orderHash = portal.hashOrderPublic(gp);
        (bytes32 nullifier, bytes32 adLeg, bytes32 secret) = RealUnlock.nullifiers(orderHash);
        (bytes memory proof, bytes32 root) = RealUnlock.depositProof(orderHash, nullifier, secret, false);
        bytes memory cosig = RealUnlock.cosigOverRoot(vjson, orderHash, root, adLeg, nullifier);
        vm.etch(address(verifier), Artifacts.groth16Verifier().code);

        // The verify alone, for the table.
        bytes32[] memory pub = new bytes32[](5);
        pub[0] = nullifier;
        pub[1] = bytes32(uint256(orderHash) % MMRPoseidon2.PRIME);
        pub[2] = root;
        pub[3] = bytes32(0);
        pub[4] = Genesis.ROOT;
        vm.cool(address(verifier));
        uint256 v0 = gasleft();
        assertTrue(verifier.verify(proof, pub));
        console2.log("Groth16 verify alone:", v0 - gasleft());

        address[6] memory cold = [
            address(portal),
            address(verifier),
            address(cVerifier),
            REGISTRY,
            address(orderToken),
            address(merkleManager)
        ];
        for (uint256 i = 0; i < cold.length; i++) {
            vm.cool(cold[i]);
        }
        uint256 g0 = gasleft();
        portal.unlock(gp, nullifier, root, Genesis.ROOT, proof, cosig);
        uint256 used = g0 - gasleft();

        console2.log("OrderPortal.unlock gas (real BLS + real Groth16):", used);
        console2.log("  proof + cosig calldata gas (EIP-2028):", RealUnlock.calldataGas(bytes.concat(proof, cosig)));
        assertLe(used, ORDER_PORTAL_UNLOCK_REAL_PROOF_GAS_CEILING);
    }
}

contract AdManagerUnlockGas is AdManagerGateTest {
    // Re-baselined for #422: the maker's halt flag is one cold SLOAD on this path (80,649 → 83,442
    // measured), and the previous ceiling had only ~1.7% left over the drifted baseline. Two clocks:
    // the unlock no longer reads the halt flag or the denial grace (82,813 measured). Linked root:
    // the book is read once and the new root stored with its event (107,084 measured).
    uint256 constant AD_MANAGER_UNLOCK_ESCROW_GAS_CEILING = 118_000;

    // Escrow-settlement path ONLY: metered through MockRootVerifier(true) with an
    // empty cosig, so it excludes the BLS aggregate-verify. A real AdManager unlock
    // adds the same ~185k verify cost already baselined by OrderPortal above
    // (identical CounterpartyVerifier module) — union coverage, not double-counted.
    // This number is the escrow/settlement overhead in isolation, NOT the full
    // AdManager.unlock cost.
    function test_adManagerUnlockEscrowGas() public {
        _prepareUnlock(address(new MockRootVerifier(true)), bytes32(uint256(5)));

        uint256 g0 = gasleft();
        adManager.unlock(gp, TestField.fe("NG"), bytes32(uint256(5)), Genesis.ROOT, hex"", hex"");
        uint256 used = g0 - gasleft();

        console2.log("AdManager.unlock gas (escrow-only, mock verifier, excl. BLS verify):", used);
        assertLe(used, AD_MANAGER_UNLOCK_ESCROW_GAS_CEILING);
    }

    /// C-7 (#358): the bridger's unlock with a real Groth16 proof and the real BLS co-signature,
    /// on an order whose parties are the vector's registered signers. Cold, execution gas only.
    ///
    /// | measured (forge 1.7.1)                      |       gas |
    /// | ------------------------------------------- | --------- |
    /// | AdManager.unlock (BLS + Groth16)            |   557,415 |
    /// | ceiling (+10%)                              |   613,000 |
    /// (Four inputs, no root book: 524,560.)
    /// (UltraHonk / BN254: 2,237,725.)
    uint256 constant AD_MANAGER_UNLOCK_REAL_PROOF_GAS_CEILING = 613_000;

    function test_adManagerUnlockGas_realProof() public {
        bytes32 makerAcct = stdJson.readBytes32(vjson, ".registration.makerOnSepolia.account");
        bytes32 bridgerAcct = stdJson.readBytes32(vjson, ".registration.bridgerOnSepolia.account");
        test_createAd_succeedsWhenRouteExists_emitsAndStores();
        keyRegistry.set(makerAcct, true);
        keyRegistry.approve(makerAcct, _b32(maker), true);
        vm.prank(maker);
        adManager.setSettlementSigner(lastAdId, makerAcct);

        IAdManager.OrderParams memory p = _defaultParams(lastAdId);
        p.amount = 60 ether;
        p.salt = 4243;
        p.bridger = bridgerAcct;
        p.adSettlementSigner = makerAcct;
        vm.prank(maker);
        bytes32 orderHash = adManager.lockForOrder(p, 0);
        // Wired after the lock, as `_prepareUnlock` does: the real module reads REGISTRY (#464).
        vm.prank(admin);
        adManager.setRootVerifier(orderChainId, address(cVerifier), bytes32(0), "");

        (bytes32 orderLeg, bytes32 nullifier, bytes32 secret) = RealUnlock.nullifiers(orderHash);
        (bytes memory proof, bytes32 root) = RealUnlock.depositProof(orderHash, nullifier, secret, true);
        bytes memory cosig = RealUnlock.cosigOverRoot(vjson, orderHash, root, nullifier, orderLeg);
        vm.etch(address(verifier), Artifacts.groth16Verifier().code);

        address[7] memory cold = [
            address(adManager),
            address(verifier),
            address(cVerifier),
            REGISTRY,
            address(adToken),
            address(merkleManager),
            address(keyRegistry)
        ];
        for (uint256 i = 0; i < cold.length; i++) {
            vm.cool(cold[i]);
        }
        uint256 g0 = gasleft();
        adManager.unlock(p, nullifier, root, Genesis.ROOT, proof, cosig);
        uint256 used = g0 - gasleft();

        console2.log("AdManager.unlock gas (real BLS + real Groth16):", used);
        console2.log("  proof + cosig calldata gas (EIP-2028):", RealUnlock.calldataGas(bytes.concat(proof, cosig)));
        assertEq(adToken.balanceOf(recipient), 60 ether, "the recipient was paid");
        assertLe(used, AD_MANAGER_UNLOCK_REAL_PROOF_GAS_CEILING);
    }
}
