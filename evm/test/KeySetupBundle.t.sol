// SPDX-License-Identifier: MIT
pragma solidity ^0.8.34;

import {Test} from "forge-std/Test.sol";
import {stdJson} from "forge-std/StdJson.sol";
import {IBLSKeyRegistry} from "src/interfaces/IBLSKeyRegistry.sol";
import {BLSKeyRegistry} from "src/BLSKeyRegistry.sol";
import {OwnerAuthVectors} from "./utils/OwnerAuthVectors.sol";
import {KeyBundle} from "src/libraries/KeyBundle.sol";
import {KeyMessages} from "src/libraries/KeyMessages.sol";

/// One KeySetup signature registers a key and files both held stops; key-setup-bundle.json.
contract KeySetupBundleTest is Test {
    using stdJson for string;

    uint256 constant CHAIN_ID = 11155111;
    address constant REGISTRY = 0x1111111111111111111111111111111111111111;
    uint64 constant T0 = 1_700_000_000;

    string v; // bls-encodings.json
    string kb; // key-setup-bundle.json
    BLSKeyRegistry registry;

    function setUp() public {
        v = vm.readFile("../test-vectors/bls-encodings.json");
        kb = vm.readFile("../test-vectors/key-setup-bundle.json");
        vm.chainId(CHAIN_ID);
        vm.warp(T0);
        BLSKeyRegistry impl = new BLSKeyRegistry(address(this), "testnet");
        vm.etch(REGISTRY, address(impl).code);
        vm.store(REGISTRY, bytes32(0), bytes32(uint256(uint160(address(this)))));
        registry = BLSKeyRegistry(REGISTRY);
    }

    function scheme(string memory who) internal view returns (IBLSKeyRegistry.Scheme) {
        return keccak256(bytes(kb.readString(string.concat(".", who, ".scheme")))) == keccak256("sep53")
            ? IBLSKeyRegistry.Scheme.Sep53Bundle
            : IBLSKeyRegistry.Scheme.Secp256k1Bundle;
    }

    function account(string memory who) internal view returns (bytes32) {
        return kb.readBytes32(string.concat(".", who, ".account"));
    }

    function slot(string memory who, uint256 i, string memory field) internal view returns (bytes memory) {
        return v.readBytes(string.concat(".slots.", who, "OnSepolia.registrations[", vm.toString(i), "].", field));
    }

    function bundleAuth(string memory who, string memory entry, bool withLegs)
        internal
        view
        returns (IBLSKeyRegistry.OwnerAuth memory a)
    {
        string memory p = string.concat(".", who, ".", entry);
        if (withLegs) a.legs = OwnerAuthVectors.legs(kb, p);
        a.scheme = scheme(who);
        a.sig = kb.readBytes(string.concat(p, ".evmSig"));
    }

    function registerByBundle(string memory who) internal returns (uint32) {
        return registry.register(
            account(who),
            bundleAuth(who, "register", true),
            slot(who, 0, "pkNative"),
            slot(who, 0, "pop"),
            0,
            uint64(vm.parseUint(kb.readString(string.concat(".", who, ".register.deadline"))))
        );
    }

    /// Slot 1 under its own plain RegisterKey (nonce 1), so the bundle's second stop has a key to end.
    function registerSlot1(string memory who) internal {
        registry.register(
            account(who),
            OwnerAuthVectors.auth(v, string.concat(".ownerAuth.", who, ".register[1]")),
            slot(who, 1, "pkNative"),
            slot(who, 1, "pop"),
            1,
            uint64(vm.parseUint(v.readString(".ownerAuth._meta.deadline.register")))
        );
    }

    function fileStop(string memory who, string memory entry) internal {
        registry.setValidUntil(
            account(who),
            bundleAuth(who, entry, false),
            kb.readBytes32(string.concat(".", who, ".", entry, ".keyCommitment")),
            1
        );
    }

    function _oneSignatureForAll(string memory who) internal {
        uint32 s0 = registerByBundle(who);
        registerSlot1(who);
        fileStop(who, "stops[1]");
        fileStop(who, "stops[0]");
        assertEq(registry.lookup(account(who), s0).validUntil, 1, "slot 0 ended by its bundle stop");
        assertEq(registry.lookup(account(who), s0 + 1).validUntil, 1, "slot 1 ended by its bundle stop");
    }

    function test_secp_oneSignatureRegistersAndFilesBothStops() public {
        _oneSignatureForAll("bridger");
    }

    function test_sep53_oneSignatureRegistersAndFilesBothStops() public {
        _oneSignatureForAll("maker");
    }

    /// The release hash is why a public bundle can't be turned into a kill switch.
    function _stopNeedsItsSecret(string memory who) internal {
        registerByBundle(who);
        registerSlot1(who);
        IBLSKeyRegistry.OwnerAuth memory a = bundleAuth(who, "stopWrongSecret", false);
        bytes32 key = kb.readBytes32(string.concat(".", who, ".stopWrongSecret.keyCommitment"));
        vm.expectRevert(IBLSKeyRegistry.BundleMismatch.selector);
        registry.setValidUntil(account(who), a, key, 1);
    }

    function test_secp_stopWithoutItsSecretRefused() public {
        _stopNeedsItsSecret("bridger");
    }

    function test_sep53_stopWithoutItsSecretRefused() public {
        _stopNeedsItsSecret("maker");
    }

    /// A stop's bundle data names stop 1; filed for key 0 it is another action than the one signed there.
    function _stopForOtherKeyRefused(string memory who) internal {
        registerByBundle(who);
        IBLSKeyRegistry.OwnerAuth memory a = bundleAuth(who, "stops[1]", false);
        vm.expectRevert(IBLSKeyRegistry.BundleMismatch.selector);
        registry.setValidUntil(account(who), a, kb.readBytes32(string.concat(".", who, ".stops[0].keyCommitment")), 1);
    }

    function test_secp_stopFiledForAnotherKeyRefused() public {
        _stopForOtherKeyRefused("bridger");
    }

    function test_sep53_stopFiledForAnotherKeyRefused() public {
        _stopForOtherKeyRefused("maker");
    }

    /// The other items are opaque hashes, but the owner signed them: changing one breaks the signature.
    function test_secp_tamperedListRefused() public {
        IBLSKeyRegistry.OwnerAuth memory a = bundleAuth("bridger", "register", true);
        a.sig[a.sig.length - 1] ^= 0x01; // the last stop's hash
        vm.expectRevert(IBLSKeyRegistry.OwnerMismatch.selector);
        registry.register(
            account("bridger"),
            a,
            slot("bridger", 0, "pkNative"),
            slot("bridger", 0, "pop"),
            0,
            uint64(vm.parseUint(kb.readString(".bridger.register.deadline")))
        );
    }

    function test_sep53_tamperedPieceRefused() public {
        IBLSKeyRegistry.OwnerAuth memory a = bundleAuth("maker", "register", true);
        a.sig[a.sig.length - 1] ^= 0x01; // the last piece's last character
        vm.expectRevert(IBLSKeyRegistry.OwnerMismatch.selector);
        registry.register(
            account("maker"),
            a,
            slot("maker", 0, "pkNative"),
            slot("maker", 0, "pop"),
            0,
            uint64(vm.parseUint(kb.readString(".maker.register.deadline")))
        );
    }

    /// The registration item still consumes the nonce: the same bundle can't register twice.
    function test_secp_bundleRegistrationReplayRefused() public {
        registerByBundle("bridger");
        vm.expectRevert(IBLSKeyRegistry.BadNonce.selector);
        registerByBundle("bridger");
    }

    /// A setup holds registrations, stops and approvals only: a text bundle can't carry a revoke, cancel or repin.
    function test_sep53_bundleRefusesOtherKinds() public {
        bytes memory own = "the action";
        bytes memory b = bytes.concat(new bytes(160), bytes1(0), bytes1(uint8(1)), bytes2(uint16(own.length)), own);
        KeyBundle.text("testnet", KeyMessages.Kind.Register, bytes32(0), own, b); // listed: builds
        KeyMessages.Kind[3] memory other = [KeyMessages.Kind.Revoke, KeyMessages.Kind.Cancel, KeyMessages.Kind.Repin];
        for (uint256 i = 0; i < 3; i++) {
            vm.expectRevert(IBLSKeyRegistry.BundleMismatch.selector);
            this.textOf(other[i], own, b);
        }
    }

    /// Review: a piece index past the list compares nothing, so it must be refused, not pass every action.
    function test_sep53_bundleRefusesAnIndexPastItsPieces() public {
        bytes memory own = "the action";
        bytes memory b =
            bytes.concat(new bytes(160), bytes1(uint8(1)), bytes1(uint8(1)), bytes2(uint16(own.length)), own);
        vm.expectRevert(IBLSKeyRegistry.BundleMismatch.selector);
        this.textOf(KeyMessages.Kind.Register, own, b);
    }

    function textOf(KeyMessages.Kind kind, bytes memory own, bytes calldata b) external pure returns (bytes memory) {
        return KeyBundle.text("testnet", kind, bytes32(0), own, b);
    }
}
