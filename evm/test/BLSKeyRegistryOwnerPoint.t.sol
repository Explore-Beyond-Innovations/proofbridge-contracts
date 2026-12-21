// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.34;

import {Test} from "forge-std/Test.sol";
import {stdJson} from "forge-std/StdJson.sol";
import {SCL_EIP6565} from "@scl/lib/libSCL_EIP6565.sol";
import {SCL_sha512} from "@scl/hash/SCL_sha512.sol";
import {n as ED_N, p as ED_P} from "@scl/fields/SCL_wei25519.sol";
import {BLSKeyRegistry} from "src/BLSKeyRegistry.sol";
import {IBLSKeyRegistry} from "src/interfaces/IBLSKeyRegistry.sol";
import {BLS} from "src/libraries/BLS.sol";
import {KeyMessages} from "src/libraries/KeyMessages.sol";
import {CoSign} from "test/utils/CoSign.sol";

/// The Stellar-wallet owner check takes the wallet's decompressed point from the caller. Adding the
/// field size to x keeps the point but packs it into the mirror account, so a wallet could sign for
/// an account that isn't the one it shows.
contract BLSKeyRegistryOwnerPointTest is Test {
    using stdJson for string;

    uint64 constant T0 = 1_700_000_000;
    uint256 constant SECRET = 0x1234567;

    string v;
    BLSKeyRegistry registry;
    bytes pk;

    function setUp() public {
        v = vm.readFile("../test-vectors/bls-encodings.json");
        vm.warp(T0);
        registry = new BLSKeyRegistry(address(this), "testnet");
        pk = v.readBytes(".keys.makerBls.pk.eip2537");
    }

    function test_theWalletsOwnAccountRegisters() public {
        (uint256 x, uint256 y) = SCL_EIP6565.BasePointMultiply_Edwards(SECRET);
        _register(SECRET, x, y, false);
    }

    function test_anXCoordinateAboveTheFieldIsRefused() public {
        (uint256 x, uint256 y) = SCL_EIP6565.BasePointMultiply_Edwards(SECRET);
        _register(SECRET, x + ED_P, y, true);
    }

    /// The account this packs into belongs to another point entirely, 19 below this wallet's y.
    function test_aYCoordinateAboveTheFieldIsRefused() public {
        uint256 secret = SECRET;
        (uint256 x, uint256 y) = SCL_EIP6565.BasePointMultiply_Edwards(secret);
        while (x & 1 == 1) (x, y) = SCL_EIP6565.BasePointMultiply_Edwards(++secret);
        _register(secret, x, y + ED_P, true);
    }

    /// The owner check is far cheaper than the key's pairing, so it answers first.
    function test_aWrongOwnerIsRefusedBeforeTheKeyCheck() public {
        (uint256 x, uint256 y) = SCL_EIP6565.BasePointMultiply_Edwards(SECRET);
        bytes32 account = bytes32(SCL_sha512.Swap256(SCL_EIP6565.edCompress([x, y])));
        IBLSKeyRegistry.OwnerAuth memory owner = _owner(SECRET + 1, account, x, y, 0);
        vm.expectRevert(IBLSKeyRegistry.OwnerMismatch.selector);
        registry.register(account, owner, pk, new bytes(256), 0, T0 + 1 hours);
    }

    /// Each registration needs a fresh proof that the key's owner holds it: one made for nonce 0 is
    /// refused at nonce 1, whatever the owner signs.
    function test_aStaleKeyProofIsRefused() public {
        (uint256 x, uint256 y) = SCL_EIP6565.BasePointMultiply_Edwards(SECRET);
        _register(SECRET, x, y, false);
        bytes32 account = bytes32(SCL_sha512.Swap256(SCL_EIP6565.edCompress([x, y])));
        pk = v.readBytes(".keys.bridgerBls.pk.eip2537");
        IBLSKeyRegistry.OwnerAuth memory owner = _owner(SECRET, account, x, y, 1);
        bytes memory stale = _pop(account, 0, ".keys.bridgerBls.sk");
        bytes memory fresh = _pop(account, 1, ".keys.bridgerBls.sk");
        vm.expectRevert(IBLSKeyRegistry.InvalidPop.selector);
        registry.register(account, owner, pk, stale, 1, T0 + 1 hours);
        registry.register(account, owner, pk, fresh, 1, T0 + 1 hours);
    }

    function _register(uint256 secret, uint256 x, uint256 y, bool refused) private {
        bytes32 account = bytes32(SCL_sha512.Swap256(SCL_EIP6565.edCompress([x, y])));
        IBLSKeyRegistry.OwnerAuth memory owner = _owner(secret, account, x, y, 0);
        bytes memory pop = _pop(account, 0, ".keys.makerBls.sk");
        if (refused) vm.expectRevert(IBLSKeyRegistry.OwnerMismatch.selector);
        registry.register(account, owner, pk, pop, 0, T0 + 1 hours);
        if (!refused) assertEq(registry.commitmentAt(account, 0), keccak256(pk));
    }

    /// An ed25519 signature by `secret` over the RegisterKey text for `account`.
    function _owner(uint256 secret, bytes32 account, uint256 x, uint256 y, uint256 nonce)
        private
        view
        returns (IBLSKeyRegistry.OwnerAuth memory owner)
    {
        owner.scheme = IBLSKeyRegistry.Scheme.Sep53;
        owner.legs = new IBLSKeyRegistry.KeyLeg[](1);
        owner.legs[0] = IBLSKeyRegistry.KeyLeg(block.chainid, bytes32(uint256(uint160(address(registry)))), nonce);
        bytes memory text = this.registerText(account, owner.legs);
        string memory m = string(bytes.concat(sha256(bytes.concat("Stellar Signed Message:\n", text))));

        uint256 k0 = 0xabcdef;
        (uint256 rx, uint256 ry) = SCL_EIP6565.BasePointMultiply_Edwards(k0);
        uint256 r = SCL_sha512.Swap256(SCL_EIP6565.edCompress([rx, ry]));
        uint256 k = SCL_EIP6565.HashInternal(r, uint256(account), m);
        uint256 s = addmod(k0, mulmod(k, secret, ED_N), ED_N);
        owner.sig = abi.encode(r, SCL_sha512.Swap256(s), x, y);
    }

    function registerText(bytes32 account, IBLSKeyRegistry.KeyLeg[] calldata legs)
        external
        view
        returns (bytes memory)
    {
        return KeyMessages.text("testnet", KeyMessages.Kind.Register, account, keccak256(pk), legs, T0 + 1 hours, false);
    }

    function _pop(bytes32 account, uint256 nonce, string memory sk) private view returns (bytes memory) {
        bytes memory preimage = bytes.concat(
            keccak256("ProofBridge.BLSKeyRegistry.PoP.v1"),
            bytes32(block.chainid),
            bytes32(uint256(uint160(address(registry)))),
            account,
            pk,
            bytes32(nonce)
        );
        return CoSign.sign(BLS.hashToG2(preimage, bytes(registry.DST_POP())), uint256(v.readBytes32(sk)));
    }
}
