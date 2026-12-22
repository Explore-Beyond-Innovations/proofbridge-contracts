// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.34;

import {RequestAuth} from "src/libraries/RequestAuth.sol";
import {Test} from "forge-std/Test.sol";
import {IBLSKeyRegistry} from "src/interfaces/IBLSKeyRegistry.sol";
import {stdJson} from "forge-std/StdJson.sol";
import {BLSKeyRegistry} from "../src/BLSKeyRegistry.sol";
import {CounterpartyVerifier} from "../src/CounterpartyVerifier.sol";
import {CoSign} from "test/utils/CoSign.sol";
import {BLS} from "src/libraries/BLS.sol";
import {OwnerAuthVectors} from "test/utils/OwnerAuthVectors.sol";
import {IdleGuard} from "test/utils/IdleGuard.sol";

/// Vector-driven tests; the Soroban verifier suite consumes the same JSON.
contract CounterpartyVerifierTest is Test {
    using stdJson for string;

    uint256 constant CHAIN_ID = 11155111;
    address constant REGISTRY = 0x1111111111111111111111111111111111111111;
    uint64 constant T0 = 1_700_000_000;

    string v;
    BLSKeyRegistry registry;
    CounterpartyVerifier verifier;

    uint256 orderChainId;
    uint256 adChainId;
    bytes32 orderChainRoot;
    bytes32 adChainRoot;
    bytes32 maker;
    bytes32 bridger;

    function setUp() public {
        v = vm.readFile("../test-vectors/bls-encodings.json");
        vm.chainId(CHAIN_ID);
        vm.warp(T0);

        BLSKeyRegistry impl = new BLSKeyRegistry(address(this), "testnet");
        vm.etch(REGISTRY, address(impl).code);
        registry = BLSKeyRegistry(REGISTRY);
        verifier = new CounterpartyVerifier(REGISTRY);

        orderChainId = vm.parseUint(v.readString(".settlement.auth.orderChainId"));
        adChainId = vm.parseUint(v.readString(".settlement.auth.adChainId"));
        orderChainRoot = v.readBytes32(".settlement.auth.orderChainRoot");
        adChainRoot = v.readBytes32(".settlement.auth.adChainRoot");
        maker = v.readBytes32(".registration.makerOnSepolia.account");
        bridger = v.readBytes32(".registration.bridgerOnSepolia.account");

        registerBoth();
    }

    function registerBoth() internal {
        registry.register(
            maker,
            OwnerAuthVectors.auth(v, ".ownerAuth.maker.register[0]"),
            v.readBytes(".registration.makerOnSepolia.pkNative"),
            v.readBytes(".registration.makerOnSepolia.pop"),
            0,
            OwnerAuthVectors.deadline(v, ".ownerAuth.maker.register[0]")
        );
        registry.register(
            bridger,
            OwnerAuthVectors.auth(v, ".ownerAuth.bridger.register[0]"),
            v.readBytes(".registration.bridgerOnSepolia.pkNative"),
            v.readBytes(".registration.bridgerOnSepolia.pop"),
            0,
            OwnerAuthVectors.deadline(v, ".ownerAuth.bridger.register[0]")
        );
    }

    /// The order the vector auth was signed over; the envelope carries it as the escrow would (#433).
    function signedOrderHash() internal view returns (bytes32) {
        return v.readBytes32(".settlement.auth.orderHash");
    }

    uint8 constant SIDE_ORDER = 0;
    uint8 constant SIDE_AD = 1;

    /// The ad leg's unlock (side AD, its nullifier, checked against the order chain's root).
    function metadata() internal view returns (bytes memory) {
        return metadataWith(v.readBytes(".keys.makerBls.pk.eip2537"), v.readBytes(".settlement.aggSig.eip2537"));
    }

    function metadataWith(bytes memory pkMaker, bytes memory aggSig) internal view returns (bytes memory) {
        return metadataSlots(0, 0, pkMaker, aggSig);
    }

    /// Both parties' settlement keys sit in slot 0; the slot hints are calldata, not hash-bound.
    function metadataSlots(uint32 makerSlot, uint32 bridgerSlot, bytes memory pkMaker, bytes memory aggSig)
        internal
        view
        returns (bytes memory)
    {
        return envelope(SIDE_AD, adLeg(), moduleDataOf(CoSign.vectorAuth(v), makerSlot, bridgerSlot, pkMaker, aggSig));
    }

    function moduleDataOf(
        CoSign.SettlementAuth memory auth,
        uint32 makerSlot,
        uint32 bridgerSlot,
        bytes memory pkMaker,
        bytes memory aggSig
    ) internal view returns (bytes memory) {
        return abi.encode(
            uint8(4), auth, makerSlot, bridgerSlot, pkMaker, v.readBytes(".keys.bridgerBls.pk.eip2537"), aggSig
        );
    }

    /// The escrow's envelope for one leg: the vector's order, pinned to slot 0 with no re-pin, opened
    /// now, the nullifier it consumes.
    function envelope(uint8 side, bytes32 nullifier, bytes memory moduleData) internal view returns (bytes memory) {
        return envelopeFull(signedOrderHash(), 0, 0, uint64(block.timestamp), side, nullifier, moduleData);
    }

    /// Every field the escrow vouches for, in the order `RequestAuth.rootEnvelope` encodes them.
    function envelopeFull(
        bytes32 orderHash,
        uint32 pin,
        uint32 alt,
        uint64 openedAt,
        uint8 side,
        bytes32 nullifier,
        bytes memory moduleData
    ) internal view returns (bytes memory) {
        return envelopeRaw(1, orderHash, pin, alt, openedAt, side, nullifier, PREV_ROOT, moduleData);
    }

    bytes32 internal constant PREV_ROOT = bytes32(uint256(0x9e7));

    /// The same, with the envelope's version and the handed-over older root chosen by the test.
    function envelopeRaw(
        uint8 version,
        bytes32 orderHash,
        uint32 pin,
        uint32 alt,
        uint64 openedAt,
        uint8 side,
        bytes32 nullifier,
        bytes32 prevRoot,
        bytes memory moduleData
    ) internal view returns (bytes memory) {
        return abi.encode(version, maker, bridger, orderHash, pin, alt, openedAt, nullifier, side, prevRoot, moduleData);
    }

    /// The vector auth's module data with the vector aggregate, keys in slot 0.
    function vectorModuleData() internal view returns (bytes memory) {
        return moduleDataOf(
            CoSign.vectorAuth(v),
            0,
            0,
            v.readBytes(".keys.makerBls.pk.eip2537"),
            v.readBytes(".settlement.aggSig.eip2537")
        );
    }

    function adLeg() internal view returns (bytes32) {
        return v.readBytes32(".settlement.auth.adLegNullifier");
    }

    function orderLeg() internal view returns (bytes32) {
        return v.readBytes32(".settlement.auth.orderLegNullifier");
    }

    // ---- maker slot helpers (slots.makerOnSepolia: sep53 owner, registrations[i] at nonce i) ----

    function makerSlotPath(uint256 i) internal pure returns (string memory) {
        return string.concat(".slots.makerOnSepolia.registrations[", vm.toString(i), "]");
    }

    function registerMakerSlot(uint256 i) internal returns (uint32) {
        string memory path = OwnerAuthVectors.registerPath(v, "maker", i);
        return registry.register(
            maker,
            OwnerAuthVectors.auth(v, path),
            v.readBytes(string.concat(makerSlotPath(i), ".pkNative")),
            v.readBytes(string.concat(makerSlotPath(i), ".pop")),
            i,
            OwnerAuthVectors.deadline(v, path)
        );
    }

    /// ownerAuth.maker.retire[key*2 + (retire ? 0 : 1)] -> value 1 or graceTs, naming key i.
    function setMakerValidUntil(uint32 key, bool retire) internal {
        string memory path =
            string.concat(".ownerAuth.maker.retire[", vm.toString(uint256(key) * 2 + (retire ? 0 : 1)), "]");
        registry.setValidUntil(
            maker, OwnerAuthVectors.auth(v, path), OwnerAuthVectors.key(v, path), retire ? 1 : graceTs()
        );
    }

    function graceTs() internal view returns (uint64) {
        return uint64(vm.parseUint(v.readString(".slots.graceTs")));
    }

    // =========================================================================

    function test_orderChainRootIsValid() public view {
        assertTrue(verifier.isRootValid(orderChainId, orderChainRoot, metadata()));
    }

    /// The order leg's unlock (side ORDER, its nullifier) is checked against the ad chain's root.
    function test_adChainRootIsValid() public view {
        assertTrue(verifier.isRootValid(adChainId, adChainRoot, envelope(SIDE_ORDER, orderLeg(), vectorModuleData())));
    }

    function test_rootNotMatchingAuthFails() public view {
        assertFalse(verifier.isRootValid(orderChainId, adChainRoot, metadata()));
    }

    function test_unknownSourceChainFails() public view {
        assertFalse(verifier.isRootValid(424242, orderChainRoot, metadata()));
    }

    function test_wrongVersionFails() public view {
        bytes memory moduleData = abi.encode(
            uint8(1),
            CoSign.vectorAuth(v),
            uint32(0),
            uint32(0),
            v.readBytes(".keys.makerBls.pk.eip2537"),
            v.readBytes(".keys.bridgerBls.pk.eip2537"),
            v.readBytes(".settlement.aggSig.eip2537")
        );
        assertFalse(verifier.isRootValid(orderChainId, orderChainRoot, envelope(SIDE_AD, adLeg(), moduleData)));
    }

    /*//////////////////////////// step 6a: the escrow-built envelope ////////////////////////////*/

    function _env(uint8 version, bytes32 prevRoot) internal view returns (bytes memory) {
        return envelopeRaw(
            version, signedOrderHash(), 0, 0, uint64(block.timestamp), SIDE_AD, adLeg(), prevRoot, vectorModuleData()
        );
    }

    /// The older root is handed over, not co-signed: one package verifies whatever older root rides with it.
    function test_envelope_prevRootIsNotCoSigned_anyValueVerifies() public view {
        assertTrue(verifier.isRootValid(orderChainId, orderChainRoot, _env(1, bytes32(0))));
        assertTrue(verifier.isRootValid(orderChainId, orderChainRoot, _env(1, bytes32(uint256(1)))));
        assertTrue(verifier.isRootValid(orderChainId, orderChainRoot, _env(1, orderChainRoot)));
        assertTrue(verifier.isRootValid(orderChainId, orderChainRoot, _env(1, bytes32(type(uint256).max))));
    }

    /// The envelope's version is its first word, and it is the escrows' number, not the module data's.
    function test_envelope_unknownOrEmptyVersionIsRefused() public view {
        assertEq(verifier.ENVELOPE_VERSION(), RequestAuth.ENVELOPE_VERSION, "one number on both sides");
        assertEq(verifier.ENVELOPE_VERSION(), 1);
        assertEq(verifier.METADATA_VERSION(), 4, "the caller's blob keeps its own version");
        assertTrue(verifier.isRootValid(orderChainId, orderChainRoot, _env(1, PREV_ROOT)));
        assertFalse(verifier.isRootValid(orderChainId, orderChainRoot, _env(0, PREV_ROOT)), "version 0");
        assertFalse(verifier.isRootValid(orderChainId, orderChainRoot, _env(2, PREV_ROOT)), "a later version");
        assertFalse(verifier.isRootValid(orderChainId, orderChainRoot, _env(4, PREV_ROOT)), "the blob's number");
        assertFalse(verifier.isRootValid(orderChainId, orderChainRoot, hex""), "empty");
        assertFalse(
            verifier.isRootValid(orderChainId, orderChainRoot, abi.encode(uint8(1))), "a version and nothing else"
        );
        // The old nine-field envelope: its first word is the maker's account, not a version.
        bytes memory old = abi.encode(
            maker,
            bridger,
            signedOrderHash(),
            uint32(0),
            uint32(0),
            uint64(block.timestamp),
            adLeg(),
            SIDE_AD,
            vectorModuleData()
        );
        assertFalse(verifier.isRootValid(orderChainId, orderChainRoot, old), "the previous layout");
    }

    /// What the escrows build is exactly what this verifier reads: same fields, same order.
    function test_envelope_isTheEscrowsOwnEncoding() public view {
        bytes memory built = RequestAuth.rootEnvelope(
            maker,
            bridger,
            signedOrderHash(),
            0,
            0,
            uint64(block.timestamp),
            adLeg(),
            SIDE_AD,
            PREV_ROOT,
            vectorModuleData()
        );
        assertEq(built, _env(1, PREV_ROOT));
        assertTrue(verifier.isRootValid(orderChainId, orderChainRoot, built));
    }

    /// A v1-layout blob (no slot ids) must return false, not revert with empty data.
    function test_v1LayoutBlobFails() public view {
        bytes memory v1 = abi.encode(
            uint8(1),
            CoSign.vectorAuth(v),
            v.readBytes(".keys.makerBls.pk.eip2537"),
            v.readBytes(".keys.bridgerBls.pk.eip2537"),
            v.readBytes(".settlement.aggSig.eip2537")
        );
        assertFalse(verifier.isRootValid(orderChainId, orderChainRoot, envelope(SIDE_AD, adLeg(), v1)));
        assertFalse(verifier.isRootValid(orderChainId, orderChainRoot, envelope(SIDE_AD, adLeg(), hex"")));
    }

    // =========================================================================
    // T-02: slot hints + use-time validity
    // =========================================================================

    /// Rotation: the old slot keeps verifying through its grace window, then stops.
    function test_T02_oldSlotInGraceSettlesThenExpires() public {
        registerMakerSlot(1); // new key in slot 1
        setMakerValidUntil(0, false); // old slot valid until graceTs

        assertTrue(verifier.isRootValid(orderChainId, orderChainRoot, metadata()));
        vm.warp(graceTs() - 1);
        assertTrue(verifier.isRootValid(orderChainId, orderChainRoot, metadata()));
        // An order opened in the slot's last second is still judged by it; one second later it is not.
        vm.warp(graceTs());
        assertTrue(verifier.isRootValid(orderChainId, orderChainRoot, metadata()));
        vm.warp(graceTs() + 1);
        assertFalse(verifier.isRootValid(orderChainId, orderChainRoot, metadata()));
    }

    /// Citing the wrong slot for a key fails on commitment mismatch.
    function test_T02_wrongSlotHintFails() public {
        registerMakerSlot(1);
        bytes memory pkMaker = v.readBytes(".keys.makerBls.pk.eip2537");
        bytes memory aggSig = v.readBytes(".settlement.aggSig.eip2537");
        assertFalse(verifier.isRootValid(orderChainId, orderChainRoot, metadataSlots(1, 0, pkMaker, aggSig)));
        assertFalse(verifier.isRootValid(orderChainId, orderChainRoot, metadataSlots(0, 1, pkMaker, aggSig)));
        assertFalse(verifier.isRootValid(orderChainId, orderChainRoot, metadataSlots(9, 0, pkMaker, aggSig)));
    }

    /// A retired slot fails for anything opened after the kill's second; a pruned slot fails as
    /// missing, with no state change.
    function test_T02_retiredThenPrunedSlotFails() public {
        setMakerValidUntil(0, true);
        assertTrue(verifier.isRootValid(orderChainId, orderChainRoot, metadata()), "opened in the kill's second");
        vm.warp(block.timestamp + 1);
        assertFalse(verifier.isRootValid(orderChainId, orderChainRoot, metadata()));

        for (uint256 i = 1; i < 5; i++) {
            registerMakerSlot(i);
        }
        // #422 D14: the kill expired the slot at the kill, not in 1970; it is prunable 30 days later.
        vm.warp(graceTs()); // well past the grace; the late register entries are signed for it (D2)
        registerMakerSlot(5); // at cap: prunes slot 0
        vm.expectRevert(IBLSKeyRegistry.NoSuchSlot.selector);
        registry.lookup(maker, 0);
        assertFalse(verifier.isRootValid(orderChainId, orderChainRoot, metadata()));
        assertEq(registry.liveSlots(maker).length, 5);
    }

    function test_pkNotMatchingCommitmentFails() public view {
        bytes memory pk = v.readBytes(".keys.bridgerBls.pk.eip2537"); // bridger's key as maker's
        assertFalse(
            verifier.isRootValid(
                orderChainId, orderChainRoot, metadataWith(pk, v.readBytes(".settlement.aggSig.eip2537"))
            )
        );
    }

    function test_unregisteredAccountFails() public {
        vm.store(REGISTRY, bytes32(0), bytes32(uint256(uint160(address(this))))); // admin
        address[] memory guards = new address[](1);
        guards[0] = address(new IdleGuard());
        registry.setPositionGuards(guards);
        registry.revoke(maker, OwnerAuthVectors.auth(v, ".ownerAuth.maker.revoke[1]"), 1);
        assertFalse(verifier.isRootValid(orderChainId, orderChainRoot, metadata()));
    }

    function test_singleSignatureIsNotTheAggregate() public view {
        assertFalse(
            verifier.isRootValid(
                orderChainId,
                orderChainRoot,
                metadataWith(v.readBytes(".keys.makerBls.pk.eip2537"), v.readBytes(".settlement.sigMaker.eip2537"))
            )
        );
    }

    function test_tamperedRootInAuthFails() public view {
        // aggSig was made over the real roots; a substituted root must fail the
        // pairing even though root == auth root.
        CoSign.SettlementAuth memory auth = CoSign.vectorAuth(v);
        auth.orderChainRoot = bytes32(uint256(orderChainRoot) ^ 1);
        bytes memory moduleData = moduleDataOf(
            auth, 0, 0, v.readBytes(".keys.makerBls.pk.eip2537"), v.readBytes(".settlement.aggSig.eip2537")
        );
        assertFalse(
            verifier.isRootValid(
                orderChainId, bytes32(uint256(orderChainRoot) ^ 1), envelope(SIDE_AD, adLeg(), moduleData)
            )
        );
    }

    // ---- #469: the co-signed message names the maker's key ----

    /// A v2-layout blob (no makerKeyCommitment in the auth) must return false by its version.
    function test_v2LayoutBlobFails() public view {
        // The five-word auth of v2 abi-encodes as five inline words; version 2 in front.
        bytes memory v2 = abi.encode(
            uint8(2),
            orderChainId,
            adChainId,
            signedOrderHash(),
            orderChainRoot,
            adChainRoot,
            uint32(0),
            uint32(0),
            v.readBytes(".keys.makerBls.pk.eip2537"),
            v.readBytes(".keys.bridgerBls.pk.eip2537"),
            v.readBytes(".settlement.aggSig.eip2537")
        );
        assertFalse(verifier.isRootValid(orderChainId, orderChainRoot, envelope(SIDE_AD, adLeg(), v2)));
    }

    /// The bridger's half aggregated with another live maker key: the pairing holds, the slot is
    /// live and its commitment matches the key used, the roots and order are right — and it must
    /// still fail, because the signed auth names a different maker key. The control shows the
    /// golden pair keeps verifying in the same registry state.
    function test_rePairedUnderAnotherMakerKeyFails() public {
        uint32 altSlot = registerMakerSlot(1);
        bytes memory rePaired = metadataSlots(
            altSlot,
            0,
            v.readBytes(".settlement.rePaired.pkAlt.eip2537"),
            v.readBytes(".settlement.rePaired.aggSig.eip2537")
        );
        assertFalse(verifier.isRootValid(orderChainId, orderChainRoot, rePaired));
        assertTrue(verifier.isRootValid(orderChainId, orderChainRoot, metadata()));
    }

    // ---- #433: the co-signature binds the order ----

    /// The helper the unlock fixtures use must be the real signing, not a lookalike: signed over the
    /// vector's own auth it reproduces the vector's aggregate byte for byte.
    function test_coSignHelperReproducesTheVectorAggregate() public view {
        bytes memory agg = CoSign.aggregate(v, CoSign.vectorAuth(v));
        assertEq(agg, v.readBytes(".settlement.aggSig.eip2537"));
    }

    /// A valid co-signature over one order is not consent to another: the envelope names the order
    /// the escrow is unlocking, and the auth must name the same one.
    function test_envelopeOrderHashDiffersFromTheAuth_fails() public view {
        bytes memory moduleData = vectorModuleData();
        bytes32 other = keccak256("another order");
        assertTrue(verifier.isRootValid(orderChainId, orderChainRoot, envelope(SIDE_AD, adLeg(), moduleData)));
        assertFalse(
            verifier.isRootValid(
                orderChainId,
                orderChainRoot,
                envelopeFull(other, 0, 0, uint64(block.timestamp), SIDE_AD, adLeg(), moduleData)
            )
        );
    }

    // ---- v4: the co-signed auth names each leg's nullifier ----

    /// An unlock consuming any nullifier but the one co-signed for its leg is refused, even with a
    /// valid proof for it: the parties chose this leg's nullifier, so only the real half settles it.
    function test_otherNullifierFails() public view {
        bytes memory moduleData = vectorModuleData();
        assertTrue(verifier.isRootValid(orderChainId, orderChainRoot, envelope(SIDE_AD, adLeg(), moduleData)));
        assertFalse(
            verifier.isRootValid(orderChainId, orderChainRoot, envelope(SIDE_AD, keccak256("invented"), moduleData))
        );
        assertFalse(
            verifier.isRootValid(adChainId, adChainRoot, envelope(SIDE_ORDER, keccak256("invented"), moduleData))
        );
    }

    /// Each leg's nullifier settles only its own leg: the ad leg's on the order leg fails, and back.
    function test_otherLegsNullifierFails() public view {
        bytes memory moduleData = vectorModuleData();
        assertFalse(verifier.isRootValid(orderChainId, orderChainRoot, envelope(SIDE_AD, orderLeg(), moduleData)));
        assertFalse(verifier.isRootValid(adChainId, adChainRoot, envelope(SIDE_ORDER, adLeg(), moduleData)));
    }

    /// The side must agree with the root it names: the ad leg (side AD) is checked against the order
    /// chain's root, so side AD against the ad chain's root fails even with the ad leg's nullifier;
    /// side ORDER against the order chain's root fails the same way.
    function test_sideDisagreesWithTheRootFails() public view {
        bytes memory moduleData = vectorModuleData();
        assertFalse(verifier.isRootValid(adChainId, adChainRoot, envelope(SIDE_AD, adLeg(), moduleData)));
        assertFalse(verifier.isRootValid(orderChainId, orderChainRoot, envelope(SIDE_ORDER, orderLeg(), moduleData)));
    }

    function test_unknownSideFails() public view {
        bytes memory moduleData = vectorModuleData();
        assertFalse(verifier.isRootValid(orderChainId, orderChainRoot, envelope(2, adLeg(), moduleData)));
        assertFalse(verifier.isRootValid(adChainId, adChainRoot, envelope(2, orderLeg(), moduleData)));
    }

    /// A genuine version-3 co-signature (six-field auth, 224-byte preimage, no nullifiers) is refused
    /// by its version byte, under the v4 envelope an escrow now sends.
    function test_v3AuthFails() public view {
        bytes memory preimageV3 = bytes.concat(
            CoSign.SETTLE_TAG,
            bytes32(orderChainId),
            bytes32(adChainId),
            signedOrderHash(),
            orderChainRoot,
            adChainRoot,
            v.readBytes32(".settlement.auth.makerKeyCommitment")
        );
        bytes memory h = BLS.hashToG2(preimageV3, bytes(CoSign.DST_SIG));
        bytes memory aggV3 = CoSign.add(
            CoSign.sign(h, uint256(v.readBytes32(".keys.makerBls.sk"))),
            CoSign.sign(h, uint256(v.readBytes32(".keys.bridgerBls.sk")))
        );
        // The six-field auth abi-encodes as six inline words; version 3 in front.
        bytes memory v3 = abi.encode(
            uint8(3),
            orderChainId,
            adChainId,
            signedOrderHash(),
            orderChainRoot,
            adChainRoot,
            v.readBytes32(".settlement.auth.makerKeyCommitment"),
            uint32(0),
            uint32(0),
            v.readBytes(".keys.makerBls.pk.eip2537"),
            v.readBytes(".keys.bridgerBls.pk.eip2537"),
            aggV3
        );
        assertFalse(verifier.isRootValid(orderChainId, orderChainRoot, envelope(SIDE_AD, adLeg(), v3)));
        // Control: the same parties' v4 co-signature over this order verifies.
        assertTrue(verifier.isRootValid(orderChainId, orderChainRoot, metadata()));
    }

    // ---- plan 12 C: the ad leg accepts only the pinned slot ----

    function envelopePinned(uint8 side, bytes32 nullifier, uint32 pin, bytes memory moduleData)
        internal
        view
        returns (bytes memory)
    {
        return envelopeFull(signedOrderHash(), pin, pin, uint64(block.timestamp), side, nullifier, moduleData);
    }

    /// The co-signature names the maker key in slot 0. Pinned to 0 it settles; pinned to another live
    /// slot of the same signer it does not, though every other check holds; the unpinned sentinel
    /// leaves the named key as the only bind.
    function test_adLeg_onlyThePinnedSlotSettles() public {
        uint32 other = registerMakerSlot(1);
        bytes memory moduleData = vectorModuleData(); // maker slot hint 0
        assertTrue(verifier.isRootValid(orderChainId, orderChainRoot, envelopePinned(SIDE_AD, adLeg(), 0, moduleData)));
        assertFalse(
            verifier.isRootValid(orderChainId, orderChainRoot, envelopePinned(SIDE_AD, adLeg(), other, moduleData))
        );
        assertTrue(
            verifier.isRootValid(
                orderChainId, orderChainRoot, envelopePinned(SIDE_AD, adLeg(), type(uint32).max, moduleData)
            )
        );
    }

    /// The order leg sends the sentinel and settles under the key the auth names.
    function test_orderLeg_unpinnedSentinelSettles() public view {
        assertTrue(
            verifier.isRootValid(
                adChainId, adChainRoot, envelopePinned(SIDE_ORDER, orderLeg(), type(uint32).max, vectorModuleData())
            )
        );
    }

    // ---- two clocks: a key is judged at the order's open time, and a re-pin adds a slot ----

    function setBridgerValidUntil(uint32 key, bool retire) internal {
        string memory path =
            string.concat(".ownerAuth.bridger.retire[", vm.toString(uint256(key) * 2 + (retire ? 0 : 1)), "]");
        registry.setValidUntil(
            bridger, OwnerAuthVectors.auth(v, path), OwnerAuthVectors.key(v, path), retire ? 1 : graceTs()
        );
    }

    function adLegOpenedAt(uint64 openedAt) internal view returns (bool) {
        return verifier.isRootValid(
            orderChainId,
            orderChainRoot,
            envelopeFull(signedOrderHash(), 0, 0, openedAt, SIDE_AD, adLeg(), vectorModuleData())
        );
    }

    function orderLegOpenedAt(uint64 openedAt) internal view returns (bool) {
        return verifier.isRootValid(
            adChainId,
            adChainRoot,
            envelopeFull(
                signedOrderHash(),
                type(uint32).max,
                type(uint32).max,
                openedAt,
                SIDE_ORDER,
                orderLeg(),
                vectorModuleData()
            )
        );
    }

    /// The maker kills its key after the order opened: the bridger's package still verifies, however
    /// long after, although the key is no longer usable. A key dead before the open does not.
    function test_makerKeyKilledAfterTheOpen_stillSettles_boundary() public {
        vm.warp(T0 + 100);
        setMakerValidUntil(0, true); // the kill: the slot expired at T0 + 100
        assertEq(registry.expiredAt(maker, 0), T0 + 100);
        vm.expectRevert(IBLSKeyRegistry.SlotExpired.selector);
        registry.commitmentAt(maker, 0); // not usable now

        vm.warp(T0 + 30 days - 1);
        assertTrue(adLegOpenedAt(T0), "opened long before the kill");
        assertTrue(adLegOpenedAt(T0 + 99), "opened one second before the kill");
        assertTrue(adLegOpenedAt(T0 + 100), "opened in the kill's own second: the lock may have come first");
        assertFalse(adLegOpenedAt(T0 + 101), "opened after the kill");
    }

    /// A shorten naming a date inside the order's life is the same lever: the order opened before
    /// that date settles after it, the date's own second included; one opened later does not.
    function test_makerKeyShortenedAfterTheOpen_stillSettles_boundary() public {
        setMakerValidUntil(0, false); // valid until graceTs
        vm.warp(uint256(graceTs()) + 1 days);
        assertTrue(adLegOpenedAt(graceTs() - 1));
        assertTrue(adLegOpenedAt(graceTs()));
        assertFalse(adLegOpenedAt(graceTs() + 1));
    }

    /// The order leg: the bridger kills its key after `createOrder`; the maker's package still
    /// verifies there. The bridger's key is judged at the same open time as the maker's.
    function test_bridgerKeyKilledAfterTheOpen_orderLegStillSettles() public {
        vm.warp(T0 + 100);
        setBridgerValidUntil(0, true);
        vm.warp(T0 + 5 days);
        assertTrue(orderLegOpenedAt(T0 + 100));
        assertFalse(orderLegOpenedAt(T0 + 101));
        // The ad leg judges the bridger's key at its own open time, the same way.
        assertTrue(adLegOpenedAt(T0 + 100));
        assertFalse(adLegOpenedAt(T0 + 101));
    }

    /// A key registered after the order opened is accepted: the rule refuses dead keys, not new ones.
    function test_keyRegisteredAfterTheOpen_isAccepted() public view {
        assertTrue(adLegOpenedAt(T0 - 1 days), "both keys were registered at T0");
        assertTrue(orderLegOpenedAt(T0 - 1 days));
    }

    /// A re-pin adds a slot: the co-signature under slot 0 settles when the envelope names slot 0 as
    /// the pin or as the slot the re-pin left, and not when it names neither.
    function test_adLeg_thePinOrTheRepinnedFromSlotSettles_aThirdDoesNot() public {
        registerMakerSlot(1);
        registerMakerSlot(2);
        bytes memory moduleData = vectorModuleData(); // maker slot hint 0
        uint64 at = uint64(block.timestamp);
        assertTrue(
            verifier.isRootValid(
                orderChainId, orderChainRoot, envelopeFull(signedOrderHash(), 1, 0, at, SIDE_AD, adLeg(), moduleData)
            ),
            "re-pinned 0 -> 1: the old slot still settles"
        );
        assertTrue(
            verifier.isRootValid(
                orderChainId, orderChainRoot, envelopeFull(signedOrderHash(), 0, 0, at, SIDE_AD, adLeg(), moduleData)
            ),
            "never re-pinned"
        );
        assertFalse(
            verifier.isRootValid(
                orderChainId, orderChainRoot, envelopeFull(signedOrderHash(), 1, 2, at, SIDE_AD, adLeg(), moduleData)
            ),
            "neither the pin nor the slot it left"
        );
        assertFalse(
            verifier.isRootValid(
                orderChainId, orderChainRoot, envelopeFull(signedOrderHash(), 1, 1, at, SIDE_AD, adLeg(), moduleData)
            ),
            "pinned elsewhere, no re-pin"
        );
    }
}
