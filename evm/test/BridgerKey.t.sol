// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.34;

import {Test} from "forge-std/Test.sol";
import {stdJson} from "forge-std/StdJson.sol";
import {ERC20Mock} from "@openzeppelin/contracts/mocks/token/ERC20Mock.sol";
import {Artifacts, IBLSKeyRegistryFull, IMerkleManagerFull} from "test/utils/Artifacts.sol";
import {OwnerAuthVectors} from "test/utils/OwnerAuthVectors.sol";
import {MockVerifier} from "test/mocks/MockVerifier.sol";
import {MockRootVerifier} from "test/mocks/MockRootVerifier.sol";
import {OrderPortal} from "src/OrderPortal.sol";
import {IOrderPortal} from "src/interfaces/IOrderPortal.sol";
import {IVerifier} from "src/interfaces/IVerifier.sol";
import {IMerkleManager} from "src/interfaces/IMerkleManager.sol";
import {RouteTiming} from "src/libraries/RouteTiming.sol";
import {IwNativeToken, wNativeToken} from "src/wNativeToken.sol";

/// `createOrder` refuses a bridger who can never co-sign, read off the real registry and verifier.
contract BridgerKeyTest is Test {
    using stdJson for string;

    address constant REGISTRY = 0x1111111111111111111111111111111111111111;
    uint256 constant AD_CHAIN = 1000002;

    string v;
    IBLSKeyRegistryFull registry;
    OrderPortal portal;
    ERC20Mock token;
    bytes32 account;
    address bridger;

    function setUp() public {
        // The vectors are signed for this chain, registry address and clock.
        v = vm.readFile("../test-vectors/bls-encodings.json");
        vm.chainId(11155111);
        OwnerAuthVectors.enterRegisterClock(v);
        vm.etch(REGISTRY, Artifacts.blsKeyRegistry(address(this), "testnet").code);
        vm.store(REGISTRY, bytes32(0), bytes32(uint256(uint160(address(this)))));
        registry = IBLSKeyRegistryFull(REGISTRY);
        account = v.readBytes32(".registration.bridgerOnSepolia.account");
        bridger = address(uint160(uint256(account)));

        IMerkleManagerFull merkle = Artifacts.merkleManager(address(this), Artifacts.poseidon2());
        portal = new OrderPortal(
            address(this),
            IVerifier(address(new MockVerifier(true))),
            IMerkleManager(address(merkle)),
            IwNativeToken(address(new wNativeToken("Wrapped Native Token", "WNT", 18)))
        );
        merkle.setManager(address(portal), true);
        address[] memory guards = new address[](1);
        guards[0] = address(portal);
        registry.setPositionGuards(guards);
        token = new ERC20Mock();
        token.mint(bridger, 100 ether);
        vm.prank(bridger);
        token.approve(address(portal), type(uint256).max);

        portal.setRootVerifier(AD_CHAIN, Artifacts.counterpartyVerifier(REGISTRY), bytes32(0), "");
        portal.setRouteTiming(AD_CHAIN, RouteTiming.Timing(25 minutes, 1 hours));
        portal.setPeerEscrow(AD_CHAIN, bytes32("adManager"));
        portal.setTokenRoute(address(token), AD_CHAIN, bytes32("adToken"));
    }

    function _create(uint256 salt, bool accepted) internal {
        IOrderPortal.OrderParams memory p;
        p.orderChainToken = bytes32(uint256(uint160(address(token))));
        p.adChainToken = bytes32("adToken");
        p.amount = 1 ether;
        p.bridger = account;
        p.orderRecipient = bytes32("recipient");
        p.adChainId = AD_CHAIN;
        p.adManager = bytes32("adManager");
        p.adId = "1";
        p.adCreator = bytes32(uint256(0xACAC));
        p.adRecipient = bytes32(uint256(0xBEEF));
        p.salt = salt;
        p.orderDecimals = 18;
        p.adDecimals = 18;
        p.deadline = vm.getBlockTimestamp() + 1 days;
        p.adSettlementSigner = p.adCreator;

        uint256 held = token.balanceOf(address(portal));
        if (!accepted) {
            vm.expectRevert(abi.encodeWithSelector(IOrderPortal.OrderPortal__BridgerNotRegistered.selector, account));
        }
        vm.prank(bridger);
        portal.createOrder(p);
        assertEq(token.balanceOf(address(portal)) - held, accepted ? 1 ether : 0, "only an accepted order takes funds");
    }

    function _register() internal {
        string memory path = ".ownerAuth.bridger.register[0]";
        registry.register(
            account,
            OwnerAuthVectors.auth(v, path),
            v.readBytes(".registration.bridgerOnSepolia.pkNative"),
            v.readBytes(".registration.bridgerOnSepolia.pop"),
            0,
            OwnerAuthVectors.deadline(v, path)
        );
    }

    function test_bridgerKey_neededToDeposit() public {
        _create(1, false);
        _register();
        _create(1, true);
    }

    function test_bridgerKey_expiredIsRefused() public {
        _register();
        string memory path = ".ownerAuth.bridger.retire[1]";
        uint64 until = uint64(vm.parseUint(v.readString(string.concat(path, ".validUntil"))));
        registry.setValidUntil(account, OwnerAuthVectors.auth(v, path), OwnerAuthVectors.key(v, path), until);
        vm.warp(until - 1);
        _create(1, true);
        vm.warp(until);
        _create(2, false);
    }

    function test_bridgerKey_revokedIsRefused() public {
        _register();
        registry.revoke(account, OwnerAuthVectors.auth(v, ".ownerAuth.bridger.revoke[1]"), 1);
        _create(1, false);
    }

    /// A verifier that names no registry judges no key, so there is nothing to ask.
    function test_bridgerKey_notAskedOfAVerifierWithNoRegistry() public {
        portal.setRootVerifier(AD_CHAIN, address(new MockRootVerifier(true)), bytes32(0), "");
        _create(1, true);
    }
}
