// SPDX-License-Identifier: Apache-2.0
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

    /// D6: a setup holds registrations and stops only: a text bundle can't carry a revoke, cancel, repin or approval.
    function test_sep53_bundleRefusesOtherKinds() public {
        bytes memory own = "the action";
        bytes memory b = bytes.concat(new bytes(160), bytes1(0), bytes1(uint8(1)), bytes2(uint16(own.length)), own);
        KeyBundle.text("testnet", KeyMessages.Kind.Register, bytes32(0), own, b); // listed: builds
        KeyMessages.Kind[4] memory other =
            [KeyMessages.Kind.Revoke, KeyMessages.Kind.Cancel, KeyMessages.Kind.Repin, KeyMessages.Kind.ApproveMaker];
        for (uint256 i = 0; i < 4; i++) {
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

    /// Review F1: offsets are widened, so 5 registrations and 9 stops file like 1 and 2 (in uint8 they panicked).
    function test_secp_bundleTakesFiveRegistrationsAndNineStops() public view {
        bytes32[] memory regs = hashes(5, 0x10);
        bytes32[] memory stops = hashes(9, 0x20);
        bytes memory b = blob(regs, stops, 8);
        bytes32 h = keccak256(
            abi.encode(
                KeyMessages.KEY_SETUP_TYPEHASH,
                bytes32(uint256(1)),
                keccak256(abi.encodePacked(regs)),
                keccak256(abi.encodePacked(stops))
            )
        );
        bytes32 want = keccak256(abi.encodePacked(hex"1901", bytes32(uint256(2)), h));
        assertEq(this.digestOf(KeyMessages.Kind.Retire, stops[8], b), want);
    }

    /// Review F1: a blob shorter than the lists it declares is refused as a mismatch, not a bare panic.
    function test_secp_bundleShorterThanItsListsRefused() public {
        bytes32[] memory stops = hashes(2, 0x20);
        bytes memory b = blob(hashes(1, 0x10), stops, 1);
        b[98] = bytes1(uint8(3));
        vm.expectRevert(IBLSKeyRegistry.BundleMismatch.selector);
        this.digestOf(KeyMessages.Kind.Retire, stops[1], b);
    }

    /// Review F3 / D6: a secp bundle, like a text one, can't carry a revoke, cancel, repin or approval.
    function test_secp_bundleRefusesOtherKinds() public {
        bytes32[] memory regs = hashes(1, 0x10);
        bytes memory b = blob(regs, hashes(1, 0x20), 0);
        this.digestOf(KeyMessages.Kind.Register, regs[0], b); // listed: builds
        KeyMessages.Kind[4] memory other =
            [KeyMessages.Kind.Revoke, KeyMessages.Kind.Cancel, KeyMessages.Kind.Repin, KeyMessages.Kind.ApproveMaker];
        // C94-P2-1: index 2 with the item at bytes 64..96, so only the kind check stands between it and a digest
        bytes memory lure = blob(regs, hashes(1, 0x20), 2);
        for (uint256 j = 0; j < 32; j++) {
            lure[64 + j] = regs[0][j];
        }
        for (uint256 i = 0; i < 4; i++) {
            vm.expectRevert(IBLSKeyRegistry.BundleMismatch.selector);
            this.digestOf(other[i], regs[0], lure);
        }
    }

    /// Review F3: an index one past its list reaches the next list's first item; it must not file as this kind.
    function test_secp_bundleIndexPastItsListRefused() public {
        bytes32[] memory stops = hashes(1, 0x20);
        bytes memory b = blob(hashes(1, 0x10), stops, 1);
        vm.expectRevert(IBLSKeyRegistry.BundleMismatch.selector);
        this.digestOf(KeyMessages.Kind.Register, stops[0], b);
    }

    function digestOf(KeyMessages.Kind kind, bytes32 own, bytes calldata b) external pure returns (bytes32) {
        return KeyBundle.digest(bytes32(uint256(2)), kind, bytes32(uint256(1)), own, b);
    }

    function hashes(uint256 n, uint8 tag) internal pure returns (bytes32[] memory out) {
        out = new bytes32[](n);
        for (uint256 i = 0; i < n; i++) {
            out[i] = keccak256(abi.encode(tag, i));
        }
    }

    /// sig(65) | secret(32) | nReg | nStop | index | the lists
    function blob(bytes32[] memory regs, bytes32[] memory stops, uint8 index) internal pure returns (bytes memory) {
        return bytes.concat(
            new bytes(97),
            bytes1(uint8(regs.length)),
            bytes1(uint8(stops.length)),
            bytes1(index),
            abi.encodePacked(regs),
            abi.encodePacked(stops)
        );
    }

    function textOf(KeyMessages.Kind kind, bytes memory own, bytes calldata b) external pure returns (bytes memory) {
        return KeyBundle.text("testnet", kind, bytes32(0), own, b);
    }
}
