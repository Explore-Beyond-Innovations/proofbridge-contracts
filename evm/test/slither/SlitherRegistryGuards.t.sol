// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.34;

import {Test} from "forge-std/Test.sol";
import {stdJson} from "forge-std/StdJson.sol";
import {IBLSKeyRegistry} from "src/interfaces/IBLSKeyRegistry.sol";
import {BLSKeyRegistry, IPositionGuard} from "src/BLSKeyRegistry.sol";
import {OwnerAuthVectors} from "../utils/OwnerAuthVectors.sol";
import {ToggleGuard} from "../BLSKeyRegistry.t.sol";

/// A position guard that cannot be asked.
contract BrokenGuard is IPositionGuard {
    function hasOpenPositions(bytes32) external pure returns (bool) {
        revert("guard is down");
    }
}

/// A contract that answers the guard question with a full word that is not a bool.
contract NumberGuard {
    uint256 internal immutable ANSWER;

    constructor(uint256 answer) {
        ANSWER = answer;
    }

    function hasOpenPositions(bytes32) external view returns (uint256) {
        return ANSWER;
    }
}

/// Row L5 of test/slither/README.md: `BLSKeyRegistry._hasOpenPositions` calls each guard in a loop.
/// What one guard that reverts blocks, for whom, and what it leaves working. Same vectors as `BLSKeyRegistryTest`.
contract SlitherRegistryGuardsTest is Test {
    using stdJson for string;

    uint256 internal constant CHAIN_ID = 11155111;
    address internal constant REGISTRY = 0x1111111111111111111111111111111111111111;
    uint64 internal constant T0 = 1_700_000_000;

    string internal v;
    BLSKeyRegistry internal registry;

    function setUp() public {
        v = vm.readFile("../test-vectors/bls-encodings.json");
        vm.chainId(CHAIN_ID);
        vm.warp(T0);
        BLSKeyRegistry impl = new BLSKeyRegistry(address(this), "testnet");
        vm.etch(REGISTRY, address(impl).code);
        vm.store(REGISTRY, bytes32(0), bytes32(uint256(uint160(address(this))))); // admin
        registry = BLSKeyRegistry(REGISTRY);
    }

    function _register(string memory who, string memory side) internal returns (bytes32 account) {
        account = v.readBytes32(string.concat(".registration.", who, ".account"));
        registry.register(
            account,
            OwnerAuthVectors.auth(v, string.concat(".ownerAuth.", side, ".register[0]")),
            v.readBytes(string.concat(".registration.", who, ".pkNative")),
            v.readBytes(string.concat(".registration.", who, ".pop")),
            0,
            uint64(vm.parseUint(v.readString(".ownerAuth._meta.deadline.register")))
        );
    }

    function _guards(address a, address b) internal {
        address[] memory guards = new address[](2);
        guards[0] = a;
        guards[1] = b;
        registry.setPositionGuards(guards);
    }

    /// L5: a list with an entry that cannot answer the guard question with a bool is refused whole. The list
    ///     in place stays and both accounts still leave. Answers of 0 and 1 as a plain word are bools and pass.
    function test_L5_aGuardThatCannotAnswerIsRefused_andRevokeStillWorks() public {
        bytes32 maker = _register("makerOnSepolia", "maker");
        bytes32 bridger = _register("bridgerOnSepolia", "bridger");
        ToggleGuard good = new ToggleGuard();
        _guards(address(good), address(good));

        address[7] memory bad = [
            address(new BrokenGuard()),
            makeAddr("no code"),
            address(registry),
            address(new NumberGuard(2)),
            address(new NumberGuard(type(uint256).max)),
            address(2), // the sha256 precompile answers 32 bytes to anything
            address(3) // so does ripemd160
        ];
        for (uint256 i = 0; i < bad.length; ++i) {
            address[] memory guards = new address[](2);
            guards[0] = address(good);
            guards[1] = bad[i];
            vm.expectRevert(IBLSKeyRegistry.BadGuards.selector);
            registry.setPositionGuards(guards);
            assertEq(_guardCount(), 2, "the list in place stayed");
            assertEq(address(registry.positionGuards(1)), address(good));
        }

        // A word of 0 or 1 is what a bool is on the wire, so these are guards as far as a caller can tell.
        _guards(address(new NumberGuard(0)), address(new NumberGuard(0)));

        registry.revoke(maker, OwnerAuthVectors.auth(v, ".ownerAuth.maker.revoke[1]"), 1);
        registry.revoke(bridger, OwnerAuthVectors.auth(v, ".ownerAuth.bridger.revoke[1]"), 1);
        assertFalse(registry.hasUsableSlot(maker));
        assertFalse(registry.hasUsableSlot(bridger));
    }

    /// L5: the list is capped. The cap is accepted, one more is refused, and an empty list still unwires the guards.
    function test_L5_theGuardListIsCapped() public {
        ToggleGuard good = new ToggleGuard();
        uint256 cap = registry.MAX_POSITION_GUARDS();
        address[] memory guards = new address[](cap);
        for (uint256 i = 0; i < cap; ++i) {
            guards[i] = address(good);
        }
        registry.setPositionGuards(guards);
        assertEq(_guardCount(), cap);

        address[] memory over = new address[](cap + 1);
        for (uint256 i = 0; i <= cap; ++i) {
            over[i] = address(good);
        }
        vm.expectRevert(IBLSKeyRegistry.BadGuards.selector);
        registry.setPositionGuards(over);
        assertEq(_guardCount(), cap);

        registry.setPositionGuards(new address[](0));
        assertEq(_guardCount(), 0);
    }

    /// L5: a guard that reports an open position blocks only the revoke it is asked about, with the registry's own error.
    function test_L5_aBusyGuardRefusesWithTheRegistrysError() public {
        bytes32 maker = _register("makerOnSepolia", "maker");
        ToggleGuard idle = new ToggleGuard();
        ToggleGuard busy = new ToggleGuard();
        busy.setBusy(true);
        _guards(address(idle), address(busy));
        vm.expectRevert(IBLSKeyRegistry.AccountInFlight.selector);
        registry.revoke(maker, OwnerAuthVectors.auth(v, ".ownerAuth.maker.revoke[1]"), 1);
        busy.setBusy(false);
        registry.revoke(maker, OwnerAuthVectors.auth(v, ".ownerAuth.maker.revoke[1]"), 1);
    }

    /// L5: only the admin names the guards, and a stranger is refused even with a working one.
    function test_L5_onlyTheAdminNamesTheGuards() public {
        address[] memory guards = new address[](1);
        guards[0] = address(new ToggleGuard());
        vm.prank(makeAddr("stranger"));
        vm.expectRevert();
        registry.setPositionGuards(guards);
        assertEq(_guardCount(), 0, "no guard was added");
    }

    function _guardCount() internal view returns (uint256 n) {
        while (true) {
            try registry.positionGuards(n) returns (IPositionGuard) {
                ++n;
            } catch {
                return n;
            }
        }
    }
}
