// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.34;

import {adIdOf, adSalt} from "./utils/AdIds.sol";
import {Artifacts, IMerkleManagerFull} from "test/utils/Artifacts.sol";
import {TestField} from "test/utils/TestField.sol";

import {Test} from "forge-std/Test.sol";
import {IEscrow} from "src/interfaces/IEscrow.sol";
import {IAdManager} from "src/interfaces/IAdManager.sol";
import {AdManager} from "src/AdManager.sol";
import {MockVerifier} from "test/mocks/MockVerifier.sol";
import {IVerifier} from "src/interfaces/IVerifier.sol";
import {IMerkleManager} from "src/interfaces/IMerkleManager.sol";
import {ERC20Mock} from "@openzeppelin/contracts/mocks/token/ERC20Mock.sol";
import {MockRootVerifier} from "./mocks/MockRootVerifier.sol";
import {RouteTiming} from "src/libraries/RouteTiming.sol";
import {MockKeyRegistry} from "./mocks/MockKeyRegistry.sol";
import {IwNativeToken, wNativeToken} from "src/wNativeToken.sol";
import {AddressCast} from "src/libraries/AddressCast.sol";
import {statusOf} from "test/utils/OrderStatus.sol";
import {Genesis} from "../src/libraries/Genesis.sol";

contract MockAdManager is AdManager {
    constructor(address admin, IVerifier v, IMerkleManager m, IwNativeToken t) AdManager(admin, v, m, t) {}

    function hashOrderPublic(OrderParams calldata p) external view returns (bytes32) {
        return _hashOrder(p, block.chainid, address(this));
    }
}

contract AdManagerTest is Test {
    MockAdManager internal adManager;
    MockVerifier internal verifier;
    IMerkleManagerFull internal merkleManager;
    ERC20Mock internal adToken;
    wNativeToken internal _wNativeToken;
    MockKeyRegistry internal keyRegistry;
    uint256 constant W_DECIMALS = 18;

    address admin;
    uint256 adminPk;

    address nonAdmin = makeAddr("nonAdmin");
    address maker = makeAddr("maker");
    address nonMaker = makeAddr("nonMaker");
    address bridger = makeAddr("bridger");
    address orderRecipient = makeAddr("orderRecipient");
    address adRecipient = makeAddr("adRecipient");
    address recipient = makeAddr("recipient");
    address other = makeAddr("other");

    address internal constant NATIVE_TOKEN_ADDRESS = address(0xEeeeeEeeeEeEeeEeEeEeeEEEeeeeEeeeeeeeEEeE);

    // Common addresses
    address internal orderPortal = makeAddr("orderPortal");
    address internal orderToken = makeAddr("orderToken");

    function _b32(address a) internal pure returns (bytes32) {
        return bytes32(uint256(uint160(a)));
    }

    uint256 internal orderChainId = 111_55111; // e.g., Sepolia
    uint256 internal adChainId; // block.chainid at runtime
    uint256 internal unsupportedChainId = 25_000_001;

    uint256 internal minted = 1_000 ether;
    uint256 internal fundAmt = 300 ether;
    uint256 internal initAmt = 100 ether;

    string internal lastAdId;

    function setUp() public virtual {
        (admin, adminPk) = makeAddrAndKey("admin");
        verifier = new MockVerifier(true);
        merkleManager = Artifacts.merkleManager(admin, Artifacts.poseidon2());
        _wNativeToken = new wNativeToken("Wrapped Native Token", "WNATIVE", W_DECIMALS);
        // 2.3c: the maker is the default settlement signer and must hold a usable key.
        keyRegistry = new MockKeyRegistry();
        keyRegistry.set(_b32(maker), true);

        adManager = new MockAdManager(
            admin,
            IVerifier(address(verifier)),
            IMerkleManager(address(merkleManager)),
            IwNativeToken(address(_wNativeToken))
        );

        vm.startPrank(admin);
        merkleManager.setManager(address(adManager), true);
        adManager.setRootVerifier(orderChainId, address(new MockRootVerifier(true)), bytes32(0), "");
        // 2.3e: timing is fail-closed; the suite's clocks (buffer 30 min, no window bound, no stagger).
        adManager.setRouteTiming(orderChainId, RouteTiming.Timing(25 minutes, 1 hours));
        adManager.setKeyRegistry(keyRegistry);
        vm.stopPrank();

        adChainId = block.chainid;
        adToken = new ERC20Mock();
        adToken.mint(maker, minted);
    }

    /*//////////////////////////////////////////////////////////////
           HELPER
    //////////////////////////////////////////////////////////////*/

    function _defaultParams(string memory adId) internal view returns (IAdManager.OrderParams memory p) {
        p.orderChainToken = _b32(orderToken);
        p.adChainToken = _b32(address(adToken));
        p.amount = 100 ether;
        p.bridger = _b32(bridger);
        p.orderChainId = orderChainId;
        p.srcOrderPortal = _b32(orderPortal);
        p.orderRecipient = _b32(recipient);
        p.adId = adId;
        p.adCreator = _b32(maker);
        p.adRecipient = _b32(adRecipient);
        p.salt = 123;
        p.orderDecimals = 18;
        p.adDecimals = 18;
        p.deadline = block.timestamp + 1 days;
        p.adSettlementSigner = p.adCreator;
    }

    /*//////////////////////////////////////////////////////////////
             ACCESS CONTROL: ROLES
    //////////////////////////////////////////////////////////////*/

    // Test that only the admin can call functions restricted by the admin role
    function test_AdminRoleAssignedOnDeploy() public {
        // nonAdmin should revert when calling onlyRole function
        vm.prank(nonAdmin);
        vm.expectRevert();
        adManager.setPeerEscrow(orderChainId, _b32(orderPortal));

        // admin should succeed
        vm.prank(admin);
        adManager.setPeerEscrow(orderChainId, _b32(orderPortal)); // should succeed
    }

    /*//////////////////////////////////////////////////////////////
               setChain / removeChain
    //////////////////////////////////////////////////////////////*/

    // Test that only admin can call setChain
    function test_setChain_onlyAdmin() public {
        vm.prank(nonAdmin);
        vm.expectRevert();
        adManager.setPeerEscrow(orderChainId, _b32(orderPortal));
    }

    // Test that setChain updates state and emits the correct event
    function test_setChain_updatesStateAndEmits() public {
        vm.prank(admin);
        vm.expectEmit(true, true, true, true);
        emit IEscrow.PeerEscrowSet(orderChainId, _b32(orderPortal));
        adManager.setPeerEscrow(orderChainId, _b32(orderPortal));

        assertEq(adManager.peerEscrow(orderChainId), _b32(orderPortal), "portal mismatch");
    }

    // Test that only admin can call removeChain
    function test_removeChain_onlyAdmin() public {
        vm.startPrank(admin);
        adManager.setPeerEscrow(orderChainId, _b32(orderPortal));
        vm.stopPrank();

        vm.prank(nonAdmin);
        vm.expectRevert();
        adManager.setPeerEscrow(orderChainId, bytes32(0));
    }

    // Test that removeChain clears state and emits the correct event
    function test_removeChain_clearsStateAndEmits() public {
        vm.startPrank(admin);
        adManager.setPeerEscrow(orderChainId, _b32(orderPortal));

        vm.expectEmit(true, true, true, true);
        emit IEscrow.PeerEscrowSet(orderChainId, bytes32(0));
        adManager.setPeerEscrow(orderChainId, bytes32(0));
        vm.stopPrank();

        assertEq(adManager.peerEscrow(orderChainId), bytes32(0), "portal not cleared");
    }

    /*//////////////////////////////////////////////////////////////
             setTokenRoute / removeTokenRoute
    //////////////////////////////////////////////////////////////*/

    // Test that only admin can call setTokenRoute
    function test_setTokenRoute_onlyAdmin() public {
        vm.prank(nonAdmin);
        vm.expectRevert();
        adManager.setTokenRoute(address(adToken), orderChainId, _b32(orderToken));
    }

    // Test that setTokenRoute rejects zero addresses
    function test_setTokenRoute_rejectsZeroAddresses() public {
        vm.prank(admin);
        vm.expectRevert(IEscrow.Escrow__RouteZeroAddress.selector);
        adManager.setTokenRoute(address(0), orderChainId, _b32(orderToken));

        vm.prank(admin);
        vm.expectRevert(IEscrow.Escrow__RouteZeroAddress.selector);
        adManager.setTokenRoute(address(adToken), orderChainId, bytes32(0));
    }

    // Test that setTokenRoute rejects unsupported chain
    function test_setTokenRoute_rejectsUnsupportedChain() public {
        vm.prank(admin);
        vm.expectRevert(abi.encodeWithSelector(IEscrow.Escrow__ChainNotSupported.selector, orderChainId));
        adManager.setTokenRoute(address(adToken), orderChainId, _b32(orderToken));
    }

    // Test that setTokenRoute sets the route and emits the correct event
    function test_setTokenRoute_setsAndEmits() public {
        vm.startPrank(admin);
        adManager.setPeerEscrow(orderChainId, _b32(orderPortal));

        vm.expectEmit(true, true, true, true);
        emit IEscrow.TokenRouteSet(address(adToken), orderChainId, _b32(orderToken));
        adManager.setTokenRoute(address(adToken), orderChainId, _b32(orderToken));
        vm.stopPrank();

        bytes32 routed = adManager.tokenRoute(address(adToken), orderChainId);
        assertEq(routed, _b32(orderToken), "route not set");
    }

    // Test that only admin can call removeTokenRoute
    function test_removeTokenRoute_onlyAdmin() public {
        vm.startPrank(admin);
        adManager.setPeerEscrow(orderChainId, _b32(orderPortal));
        adManager.setTokenRoute(address(adToken), orderChainId, _b32(orderToken));
        vm.stopPrank();

        vm.prank(nonAdmin);
        vm.expectRevert();
        adManager.removeTokenRoute(address(adToken), orderChainId);
    }

    // Test that removeTokenRoute clears the route and emits the correct event
    function test_removeTokenRoute_clearsAndEmits() public {
        vm.startPrank(admin);
        adManager.setPeerEscrow(orderChainId, _b32(orderPortal));
        adManager.setTokenRoute(address(adToken), orderChainId, _b32(orderToken));

        vm.expectEmit(true, true, true, true);
        emit IEscrow.TokenRouteRemoved(address(adToken), orderChainId);
        adManager.removeTokenRoute(address(adToken), orderChainId);
        vm.stopPrank();

        bytes32 routed = adManager.tokenRoute(address(adToken), orderChainId);
        assertEq(routed, bytes32(0), "route not removed");
    }

    /*//////////////////////////////////////////////////////////////
                createAd setup
    //////////////////////////////////////////////////////////////*/

    // Test that createAd rejects zero adToken address
    function test_createAd_rejectsZeroAdToken() public {
        string memory adId = adIdOf(maker, "1");

        vm.prank(maker);
        adToken.approve(address(adManager), initAmt);

        vm.prank(maker);
        vm.expectRevert(IAdManager.AdManager__TokenZeroAddress.selector);
        adManager.createAd(adSalt("1"), address(0), initAmt, orderChainId, _b32(address(0xDEAD)), _b32(maker));
    }

    // Test that createAd rejects when no route exists for the chain
    function test_createAd_rejectsWhenNoRoute() public {
        string memory adId = adIdOf(maker, "1");

        vm.prank(maker);
        adToken.approve(address(adManager), initAmt);

        vm.prank(maker);
        vm.expectRevert(abi.encodeWithSelector(IEscrow.Escrow__ChainNotSupported.selector, orderChainId));
        adManager.createAd(adSalt("1"), address(adToken), initAmt, orderChainId, _b32(address(0xDEAD)), _b32(maker));
    }

    // Test that createAd succeeds when route exists, emits event, and stores ad data
    function test_createAd_succeedsWhenRouteExists_emitsAndStores() public {
        string memory adId = adIdOf(maker, "1");

        vm.startPrank(admin);
        adManager.setPeerEscrow(orderChainId, _b32(orderPortal));
        adManager.setTokenRoute(address(adToken), orderChainId, _b32(orderToken));
        vm.stopPrank();

        vm.prank(maker);
        adToken.approve(address(adManager), initAmt);

        vm.prank(maker);
        vm.expectEmit(true, true, true, true);
        emit IAdManager.AdCreated(adId, maker, address(adToken), initAmt, orderChainId, _b32(maker), adId);
        adManager.createAd(adSalt("1"), address(adToken), initAmt, orderChainId, _b32(adRecipient), _b32(maker));

        (
            address owner,
            bool open,
            address token,
            uint256 linkedOrderChainId,
            bytes32 _adRecipient,,
            bytes32 settlementSigner,
            uint256 balance,
            uint256 locked,
        ) = adManager.ads(adId);

        lastAdId = adId;

        assertEq(linkedOrderChainId, orderChainId);
        assertEq(_adRecipient, _b32(adRecipient));
        assertEq(owner, maker);
        assertEq(token, address(adToken));
        assertEq(balance, initAmt);
        assertEq(locked, 0);
        assertTrue(open);
        assertEq(settlementSigner, _b32(maker));
    }

    function test_createAd_with_native_token_success() public {
        string memory adId = adIdOf(maker, "nativeAd");

        vm.startPrank(admin);
        adManager.setPeerEscrow(orderChainId, _b32(orderPortal));
        adManager.setTokenRoute(NATIVE_TOKEN_ADDRESS, orderChainId, _b32(orderToken));
        vm.stopPrank();

        vm.deal(maker, initAmt);

        vm.prank(maker);
        vm.expectEmit(true, true, true, true);
        emit IAdManager.AdCreated(adId, maker, NATIVE_TOKEN_ADDRESS, initAmt, orderChainId, _b32(maker), adId);
        adManager.createAd{value: initAmt}(
            adSalt("nativeAd"), NATIVE_TOKEN_ADDRESS, initAmt, orderChainId, _b32(adRecipient), _b32(maker)
        );

        (
            address owner,
            bool open,
            address token,
            uint256 linkedOrderChainId,
            bytes32 _adRecipient,,
            bytes32 settlementSigner,
            uint256 balance,
            uint256 locked,
        ) = adManager.ads(adId);

        assertEq(linkedOrderChainId, orderChainId);
        assertEq(_adRecipient, _b32(adRecipient));
        assertEq(owner, maker);
        assertEq(token, NATIVE_TOKEN_ADDRESS);
        assertEq(balance, initAmt);
        assertEq(locked, 0);
        assertTrue(open);
        assertEq(settlementSigner, _b32(maker));

        uint256 wNativeBalance = _wNativeToken.balanceOf(address(adManager));
        assertEq(wNativeBalance, initAmt);
    }

    function test_createAd_with_native_token_fails_if_no_token_is_supplied() public {
        string memory adId = adIdOf(maker, "nativeAdFail");

        vm.startPrank(admin);
        adManager.setPeerEscrow(orderChainId, _b32(orderPortal));
        adManager.setTokenRoute(NATIVE_TOKEN_ADDRESS, orderChainId, _b32(orderToken));
        vm.stopPrank();

        vm.deal(maker, initAmt);

        vm.prank(maker);
        vm.expectRevert(abi.encodeWithSelector(IEscrow.Escrow__NativeAmountMismatch.selector, 0, initAmt));
        adManager.createAd(
            adSalt("nativeAdFail"), NATIVE_TOKEN_ADDRESS, initAmt, orderChainId, _b32(adRecipient), _b32(maker)
        );
    }

    /*//////////////////////////////////////////////////////////////
                        fundAd: maker only
    ////////////////////////////////////////////////////////////////*/
    function test_fundAd_makerOnly() public {
        test_createAd_succeedsWhenRouteExists_emitsAndStores();
        string memory adId = lastAdId;

        vm.prank(nonMaker);
        vm.expectRevert(IAdManager.AdManager__NotMaker.selector);
        adManager.fundAd(adId, fundAmt);

        vm.prank(maker);
        adToken.approve(address(adManager), fundAmt);

        vm.prank(maker);
        adManager.fundAd(adId, fundAmt);

        (,,,,,,, uint256 balance,,) = adManager.ads(adId);
        assertEq(balance, initAmt + fundAmt);
    }

    /*//////////////////////////////////////////////////////////////
                   fundAd: rejects when ad closed
    ////////////////////////////////////////////////////////////////*/
    function test_fundAd_rejects_whenAdClosed() public {
        test_createAd_succeedsWhenRouteExists_emitsAndStores();
        string memory adId = lastAdId;

        // Close first (no locked funds, balance 0)
        vm.prank(maker);
        adManager.closeAd(adId, maker);

        uint256 amount = 1 ether;

        vm.prank(maker);
        vm.expectRevert(IAdManager.AdManager__AdClosed.selector);
        adManager.fundAd(adId, amount);
    }

    /*//////////////////////////////////////////////////////////////
                       fundAd: rejects zero amount
    ////////////////////////////////////////////////////////////////*/
    function test_fundAd_rejects_zeroAmount() public {
        test_createAd_succeedsWhenRouteExists_emitsAndStores();

        string memory adId = lastAdId;

        vm.prank(maker);
        vm.expectRevert(IEscrow.Escrow__ZeroAmount.selector);
        adManager.fundAd(adId, 0);
    }

    /*//////////////////////////////////////////////////////////////
                       fundAd: with native token
    ////////////////////////////////////////////////////////////////*/
    function test_fundAd_withNativeToken() public {
        test_createAd_with_native_token_success();
        string memory adId = adIdOf(maker, "nativeAd");
        vm.deal(maker, fundAmt);
        vm.prank(maker);
        adManager.fundAd{value: fundAmt}(adId, fundAmt);
        (,,,,,,, uint256 balance,,) = adManager.ads(adId);

        assertEq(balance, initAmt + fundAmt);
    }

    // ─────────────────────────────────────────────────────────────
    // lockForOrder: rejects when order chain not supported
    // ─────────────────────────────────────────────────────────────
    function test_lock_rejects_orderChainNotSupported() public {
        test_fundAd_makerOnly();
        string memory adId = lastAdId;
        IAdManager.OrderParams memory p = _defaultParams(adId);
        p.orderChainId = unsupportedChainId;

        bytes32 orderHash = adManager.hashOrderPublic(p);

        vm.prank(maker);
        vm.expectRevert(abi.encodeWithSelector(IEscrow.Escrow__ChainNotSupported.selector, p.orderChainId));
        adManager.lockForOrder(p, 0);
    }

    // ─────────────────────────────────────────────────────────────
    // lockForOrder: rejects when param chain mismatch
    // ─────────────────────────────────────────────────────────────
    function test_lock_rejects_orderChainMismatch() public {
        uint256 anotherSupportedChainId = 5;
        address anotherOrderPortal = makeAddr("anotherOrderPortal");
        vm.startPrank(admin);
        adManager.setPeerEscrow(anotherSupportedChainId, _b32(anotherOrderPortal));
        adManager.setTokenRoute(makeAddr("randomAdToken"), anotherSupportedChainId, _b32(makeAddr("randomOrderToken")));
        vm.stopPrank();

        test_fundAd_makerOnly();
        string memory adId = lastAdId;
        IAdManager.OrderParams memory p = _defaultParams(adId);
        p.orderChainId = anotherSupportedChainId;
        p.srcOrderPortal = _b32(anotherOrderPortal);

        bytes32 orderHash = adManager.hashOrderPublic(p);

        vm.prank(maker);
        vm.expectRevert(
            abi.encodeWithSelector(IAdManager.AdManager__OrderChainMismatch.selector, orderChainId, p.orderChainId)
        );
        adManager.lockForOrder(p, 0);
    }

    // ─────────────────────────────────────────────────────────────
    // lockForOrder: rejects when srcOrderPortal mismatch
    // ─────────────────────────────────────────────────────────────
    function test_lock_rejects_srcOrderPortalMismatch() public {
        test_fundAd_makerOnly();
        string memory adId = lastAdId;
        IAdManager.OrderParams memory p = _defaultParams(adId);
        p.srcOrderPortal = _b32(address(0xBEEF));

        bytes32 orderHash = adManager.hashOrderPublic(p);

        vm.prank(maker);
        vm.expectRevert(
            abi.encodeWithSelector(
                IAdManager.AdManager__OrderPortalMismatch.selector, _b32(orderPortal), p.srcOrderPortal
            )
        );
        adManager.lockForOrder(p, 0);
    }

    // ─────────────────────────────────────────────────────────────
    // lockForOrder: rejects when missing token route
    // ─────────────────────────────────────────────────────────────
    function test_lock_rejects_missingTokenRoute() public {
        test_fundAd_makerOnly();

        vm.prank(admin);
        adManager.removeTokenRoute(address(adToken), orderChainId);

        string memory adId = lastAdId;
        IAdManager.OrderParams memory p = _defaultParams(adId);

        bytes32 orderHash = adManager.hashOrderPublic(p);

        vm.prank(maker);
        vm.expectRevert(
            abi.encodeWithSelector(IEscrow.Escrow__MissingRoute.selector, p.orderChainToken, p.orderChainId)
        );
        adManager.lockForOrder(p, 0);
    }

    // ─────────────────────────────────────────────────────────────
    // lockForOrder: rejects when route token != orderChainToken
    // ─────────────────────────────────────────────────────────────
    function test_lock_rejects_routeTokenMismatch() public {
        test_fundAd_makerOnly();
        string memory adId = lastAdId;
        IAdManager.OrderParams memory p = _defaultParams(adId);

        address otherOrderToken = other;
        vm.prank(admin);
        adManager.setTokenRoute(address(adToken), orderChainId, _b32(otherOrderToken));

        bytes32 orderHash = adManager.hashOrderPublic(p);

        vm.prank(maker);
        vm.expectRevert(
            abi.encodeWithSelector(
                IEscrow.Escrow__PeerTokenMismatch.selector,
                _b32(otherOrderToken), // expected routed token
                p.orderChainToken // provided in params
            )
        );
        adManager.lockForOrder(p, 0);
    }

    // ─────────────────────────────────────────────────────────────
    // lockForOrder: rejects when params.adCreator != ad.maker
    // ─────────────────────────────────────────────────────────────
    function test_lock_rejects_wrongAdCreator() public {
        test_fundAd_makerOnly();
        string memory adId = lastAdId;
        IAdManager.OrderParams memory p = _defaultParams(adId);
        p.adCreator = _b32(other);

        bytes32 orderHash = adManager.hashOrderPublic(p);

        vm.prank(maker);
        vm.expectRevert(IAdManager.AdManager__NotMaker.selector);
        adManager.lockForOrder(p, 0);
    }

    // ─────────────────────────────────────────────────────────────
    // lockForOrder: rejects when adChainToken != ad.token
    // ─────────────────────────────────────────────────────────────
    function test_lock_rejects_adTokenMismatch() public {
        test_fundAd_makerOnly();
        string memory adId = lastAdId;
        IAdManager.OrderParams memory p = _defaultParams(adId);

        // Create another ad-chain token and route so route check passes first
        ERC20Mock otherAdToken = new ERC20Mock();
        vm.prank(admin);
        adManager.setTokenRoute(address(otherAdToken), orderChainId, _b32(orderToken));

        p.adChainToken = _b32(address(otherAdToken));

        bytes32 orderHash = adManager.hashOrderPublic(p);

        vm.prank(maker);
        vm.expectRevert(
            abi.encodeWithSelector(
                IAdManager.AdManager__AdTokenMismatch.selector, _b32(address(adToken)), _b32(address(otherAdToken))
            )
        );
        adManager.lockForOrder(p, 0);
    }

    // ─────────────────────────────────────────────────────────────
    // lockForOrder: rejects when adRecipient != ad.adRecipient
    // ─────────────────────────────────────────────────────────────
    function test_lock_rejects_adRecipientMismatch() public {
        test_fundAd_makerOnly();
        string memory adId = lastAdId;
        IAdManager.OrderParams memory p = _defaultParams(adId);

        p.adRecipient = _b32(recipient);

        (,,,, bytes32 expected,,,,,) = adManager.ads(p.adId);

        bytes32 orderHash = adManager.hashOrderPublic(p);

        vm.prank(maker);
        vm.expectRevert(
            abi.encodeWithSelector(IAdManager.AdManager__AdRecipientMismatch.selector, expected, p.adRecipient)
        );
        adManager.lockForOrder(p, 0);
    }

    // ─────────────────────────────────────────────────────────────
    // lockForOrder: rejects zero bridger
    // ─────────────────────────────────────────────────────────────
    function test_lock_rejects_zeroBridger() public {
        test_fundAd_makerOnly();
        string memory adId = lastAdId;
        IAdManager.OrderParams memory p = _defaultParams(adId);
        p.bridger = bytes32(0);

        bytes32 orderHash = adManager.hashOrderPublic(p);

        vm.prank(maker);
        vm.expectRevert(IAdManager.AdManager__BridgerZero.selector);
        adManager.lockForOrder(p, 0);
    }

    // ─────────────────────────────────────────────────────────────
    // lockForOrder: rejects zero orderRecipient
    // ─────────────────────────────────────────────────────────────
    function test_lock_rejects_zeroOrderRecipient() public {
        test_fundAd_makerOnly();
        string memory adId = lastAdId;
        IAdManager.OrderParams memory p = _defaultParams(adId);
        p.orderRecipient = bytes32(0);

        bytes32 orderHash = adManager.hashOrderPublic(p);

        vm.prank(maker);
        vm.expectRevert(IAdManager.AdManager__RecipientZero.selector);
        adManager.lockForOrder(p, 0);
    }

    // 643-b1: an order paying the maker (or its settlement signer) is refused at lock too
    function test_643b1_lock_rejects_recipientIsTheMakerOrItsSigner() public {
        test_fundAd_makerOnly();
        IAdManager.OrderParams memory p = _defaultParams(lastAdId);
        // 83-1: a signer distinct from the creator, so only the creator half can refuse this one
        p.adSettlementSigner = bytes32(uint256(uint160(address(0x5157))));
        p.orderRecipient = p.adCreator;
        vm.prank(maker);
        vm.expectRevert(IAdManager.AdManager__RecipientIsMaker.selector);
        adManager.lockForOrder(p, 0);
        // a signer distinct from the creator; the recipient check runs before the signer-match check
        p.adSettlementSigner = bytes32(uint256(uint160(address(0x5157))));
        p.orderRecipient = p.adSettlementSigner;
        vm.prank(maker);
        vm.expectRevert(IAdManager.AdManager__RecipientIsMaker.selector);
        adManager.lockForOrder(p, 0);
    }

    // ─────────────────────────────────────────────────────────────
    // lockForOrder: rejects orderRecipient with dirty upper 12 bytes
    // ─────────────────────────────────────────────────────────────
    function test_lock_rejects_orderRecipient_dirtyUpperBytes() public {
        test_fundAd_makerOnly();
        string memory adId = lastAdId;
        IAdManager.OrderParams memory p = _defaultParams(adId);

        // Keep the low-20 the same as a valid recipient but set a non-zero
        // byte above the EVM-address range. validateOrder must reject via
        // assertEvmAddress so the bad bytes32 never sits in a signed order.
        bytes32 dirty = _b32(recipient);
        dirty |= bytes32(uint256(1) << 160);
        p.orderRecipient = dirty;

        bytes32 orderHash = adManager.hashOrderPublic(p);

        vm.prank(maker);
        vm.expectRevert(abi.encodeWithSelector(AddressCast.AddressCast__NotEvmAddress.selector, dirty));
        adManager.lockForOrder(p, 0);
    }

    // ─────────────────────────────────────────────────────────────
    // lockForOrder: rejects zero amount
    // ─────────────────────────────────────────────────────────────
    function test_lock_rejects_zeroAmount() public {
        test_fundAd_makerOnly();
        string memory adId = lastAdId;
        IAdManager.OrderParams memory p = _defaultParams(adId);
        p.amount = 0;

        bytes32 orderHash = adManager.hashOrderPublic(p);

        vm.prank(maker);
        vm.expectRevert(IEscrow.Escrow__ZeroAmount.selector);
        adManager.lockForOrder(p, 0);
    }

    // ─────────────────────────────────────────────────────────────
    // lockForOrder: rejects when amount > available
    // ─────────────────────────────────────────────────────────────
    function test_lock_rejects_amountExceedsAvailable() public {
        test_fundAd_makerOnly();
        string memory adId = lastAdId;
        IAdManager.OrderParams memory p = _defaultParams(adId);
        p.amount = initAmt + fundAmt + 1;

        bytes32 orderHash = adManager.hashOrderPublic(p);

        vm.prank(maker);
        vm.expectRevert(IEscrow.Escrow__InsufficientLiquidity.selector);
        adManager.lockForOrder(p, 0);
    }

    // ─────────────────────────────────────────────────────────────
    // lockForOrder: opens order, locks balance, emits OrderLocked
    // ─────────────────────────────────────────────────────────────
    function test_lock_opensOrder_updatesLocked_emitsEvent() public {
        test_fundAd_makerOnly();
        string memory adId = lastAdId;
        IAdManager.OrderParams memory p = _defaultParams(adId);

        (address adMaker, bool open, address token,,,,,, uint256 lockedBefore,) = adManager.ads(adId);
        assertTrue(open);
        assertEq(lockedBefore, 0);

        bytes32 expectedHash = adManager.hashOrderPublic(p);

        vm.expectEmit(true, true, true, true);
        emit IAdManager.OrderLocked(adId, expectedHash, adMaker, token, p.amount, p.bridger, p.orderRecipient, adId);

        vm.prank(maker);
        bytes32 orderHash = adManager.lockForOrder(p, 0);
        assertEq(orderHash, expectedHash, "order hash mismatch");

        (,,,,,,,, uint256 lockedAfter,) = adManager.ads(adId);
        assertEq(lockedAfter, lockedBefore + p.amount, "locked not incremented");

        (IEscrow.Status status) = statusOf(address(adManager), orderHash);
        assertEq(uint256(status), uint256(IEscrow.Status.Open), "order not open");
    }

    // ─────────────────────────────────────────────────────────────
    // lockForOrder: idempotency—same params (same salt) -> OrderExists
    // ─────────────────────────────────────────────────────────────
    function test_lock_idempotency_sameParamsSameSalt_revertsOrderExists() public {
        test_fundAd_makerOnly();
        string memory adId = lastAdId;

        IAdManager.OrderParams memory p = _defaultParams(adId);

        bytes32 orderHash = adManager.hashOrderPublic(p);

        vm.prank(maker);
        bytes32 h1 = adManager.lockForOrder(p, 0);

        vm.prank(maker);
        vm.expectRevert(abi.encodeWithSelector(IEscrow.Escrow__OrderExists.selector, h1));
        adManager.lockForOrder(p, 0);
    }

    /*//////////////////////////////////////////////////////////////
                       withdrawFromAd: maker only
    ////////////////////////////////////////////////////////////////*/
    function test_withdrawAd_makerOnly() public {
        test_fundAd_makerOnly();
        string memory adId = lastAdId;

        uint256 amount = 3 ether;

        vm.prank(nonMaker);
        vm.expectRevert(IAdManager.AdManager__NotMaker.selector);
        adManager.withdrawFromAd(adId, amount, recipient);

        vm.prank(maker);
        adManager.withdrawFromAd(adId, amount, recipient);
    }

    /*//////////////////////////////////////////////////////////////
                     withdrawFromAd: rejects zero amount
    ////////////////////////////////////////////////////////////////*/
    function test_withdrawAd_rejects_zeroAmount() public {
        test_fundAd_makerOnly();

        string memory adId = lastAdId;

        vm.startPrank(maker);
        vm.expectRevert(IEscrow.Escrow__ZeroAmount.selector);
        adManager.withdrawFromAd(adId, 0, recipient);
        vm.stopPrank();
    }

    /*//////////////////////////////////////////////////////////////
                    withdrawFromAd: rejects > available
    ////////////////////////////////////////////////////////////////*/
    function test_withdrawAd_rejects_gtAvailable() public {
        test_fundAd_makerOnly();

        string memory adId = lastAdId;
        uint256 available = initAmt + fundAmt;

        vm.startPrank(maker);
        // available = fundAmt, ask for fundAmt + 1
        vm.expectRevert(IEscrow.Escrow__InsufficientLiquidity.selector);
        adManager.withdrawFromAd(adId, available + 1, recipient);
        vm.stopPrank();
    }

    /*//////////////////////////////////////////////////////////////
                    withdrawFromAd: with native token
    ////////////////////////////////////////////////////////////////*/
    function test_withdrawAd_withNativeToken() public {
        test_fundAd_withNativeToken();
        string memory adId = adIdOf(maker, "nativeAd");
        uint256 amount = 5 ether;
        uint256 balBefore = recipient.balance;

        vm.prank(maker);
        adManager.withdrawFromAd(adId, amount, recipient);

        uint256 balAfter = recipient.balance;
        assertEq(balAfter - balBefore, amount);
    }

    /*//////////////////////////////////////////////////////////////
                    withdrawFromAd: with native token fails when > available
    ////////////////////////////////////////////////////////////////*/
    function test_withdrawAd_native_fails_when_gtAvailable() public {
        test_fundAd_withNativeToken();
        string memory adId = adIdOf(maker, "nativeAd");
        uint256 available = initAmt + fundAmt;

        vm.prank(maker);
        vm.expectRevert(IEscrow.Escrow__InsufficientLiquidity.selector);
        adManager.withdrawFromAd(adId, available + 1, recipient);
    }

    /*//////////////////////////////////////////////////////////////
                          closeAd: maker only
    ////////////////////////////////////////////////////////////////*/
    function test_closeAd_makerOnly() public {
        test_createAd_succeedsWhenRouteExists_emitsAndStores();

        string memory adId = lastAdId;

        vm.prank(nonMaker);
        vm.expectRevert(IAdManager.AdManager__NotMaker.selector);
        adManager.closeAd(adId, recipient);
    }

    /*//////////////////////////////////////////////////////////////
                 closeAd: rejects when locked > 0
    ////////////////////////////////////////////////////////////////*/
    function test_closeAd_rejects_whenLocked_gt0() public {
        test_fundAd_makerOnly();

        string memory adId = lastAdId;

        // Prepare a minimal valid lock to set locked > 0
        IAdManager.OrderParams memory p = _defaultParams(adId);
        bytes32 orderHash = adManager.hashOrderPublic(p);

        vm.startPrank(maker);

        // Lock succeeds -> increases ad.locked
        adManager.lockForOrder(p, 0);

        vm.expectRevert(IAdManager.AdManager__ActiveLocks.selector);
        adManager.closeAd(adId, recipient);
        vm.stopPrank();
    }

    /*//////////////////////////////////////////////////////////////
           closeAd: transfers remaining and marks closed
    ////////////////////////////////////////////////////////////////*/
    function test_closeAd_transfersRemaining_andMarksClosed() public {
        test_fundAd_makerOnly();

        string memory adId = lastAdId;

        uint256 balBefore = adToken.balanceOf(recipient);

        // Close (no locks)
        vm.prank(maker);
        adManager.closeAd(adId, recipient);

        // Remaining transferred to recipient
        uint256 balAfter = adToken.balanceOf(recipient);
        assertEq(balAfter - balBefore, fundAmt + initAmt, "remaining not transferred");

        // Ad is closed, balance set to 0
        (, bool open,,,,,, uint256 balance, uint256 locked,) = adManager.ads(adId);
        assertEq(balance, 0, "balance not zeroed");
        assertEq(locked, 0, "locked should be zero (no open locks)");
        assertFalse(open, "ad not closed");
    }

    /*//////////////////////////////////////////////////////////////
           closeAd: with native token transfers remaining and marks closed
    ////////////////////////////////////////////////////////////////*/
    function test_closeAd_withNativeToken_transfersRemaining_andMarksClosed() public {
        test_createAd_with_native_token_success();

        string memory adId = adIdOf(maker, "nativeAd");
        uint256 balBefore = recipient.balance;

        vm.prank(maker);
        adManager.closeAd(adId, recipient);

        uint256 balAfter = recipient.balance;
        assertEq(balAfter - balBefore, initAmt, "remaining not transferred");

        (, bool open,,,,,, uint256 balance, uint256 locked,) = adManager.ads(adId);

        assertEq(balance, 0, "balance not zeroed");
        assertEq(locked, 0, "locked should be zero (no open locks)");
        assertFalse(open, "ad not closed");
    }

    /*//////////////////////////////////////////////////////////////
     * unlock: rejects when order not open
     //////////////////////////////////////////////////////////////*/
    function test_unlock_rejects_orderNotOpen() public {
        test_fundAd_makerOnly();

        string memory adId = lastAdId;

        IAdManager.OrderParams memory p = _defaultParams(adId);
        bytes32 expected = adManager.hashOrderPublic(p);

        vm.prank(bridger);
        vm.expectRevert(abi.encodeWithSelector(IEscrow.Escrow__OrderNotOpen.selector, expected));
        adManager.unlock(p, bytes32(uint256(1)), bytes32(0), Genesis.ROOT, hex"", hex"");
    }

    function _openOrder(
        string memory adId,
        address _adToken,
        uint256 amount,
        uint256 salt,
        address _bridger,
        address _recipient
    ) internal returns (IAdManager.OrderParams memory p, bytes32 orderHash) {
        p = _defaultParams(adId);
        p.adChainToken = _b32(_adToken);
        p.amount = amount;
        p.salt = salt;
        p.bridger = _b32(_bridger);
        p.orderRecipient = _b32(_recipient);

        bytes32 orderHashExpected = adManager.hashOrderPublic(p);

        vm.prank(maker);
        orderHash = adManager.lockForOrder(p, 0);
    }

    /*//////////////////////////////////////////////////////////////
     * unlock: rejects when nullifier already used
     *  - Unlock order A with N
     *  - Try to unlock distinct order B (still Open) with same N -> NullifierUsed
     //////////////////////////////////////////////////////////////*/
    function test_unlock_rejects_nullifierAlreadyUsed_onDifferentOpenOrder() public {
        test_fundAd_makerOnly();
        string memory adId = lastAdId;

        // Open two orders with different salts
        (IAdManager.OrderParams memory p1, bytes32 oh1) =
            _openOrder(adId, address(adToken), 80 ether, 777, bridger, recipient);
        (IAdManager.OrderParams memory p2, bytes32 oh2) =
            _openOrder(adId, address(adToken), 90 ether, 778, other, recipient);

        bytes32 nullifier = TestField.fe("N");

        bytes32 t_root = bytes32(uint256(0));

        // First unlock succeeds
        vm.prank(bridger);
        adManager.unlock(p1, nullifier, t_root, Genesis.ROOT, hex"", hex"");

        // Second unlock with the same nullifier on a different (still open) order
        vm.prank(bridger);
        vm.expectRevert(abi.encodeWithSelector(IEscrow.Escrow__NullifierUsed.selector, nullifier));
        adManager.unlock(p2, nullifier, t_root, Genesis.ROOT, hex"", hex"");
    }

    /*//////////////////////////////////////////////////////////////
     * unlock: verifier false -> InvalidProof (state unchanged)
     //////////////////////////////////////////////////////////////*/
    function test_unlock_verifierFalse_revertsInvalidProof_andNoStateChange() public {
        test_fundAd_makerOnly();
        string memory adId = lastAdId;

        (IAdManager.OrderParams memory p, bytes32 orderHash) =
            _openOrder(adId, address(adToken), 70 ether, 999, bridger, recipient);

        // Snapshot state
        (,,,,,,,, uint256 lockedBefore,) = adManager.ads(p.adId);
        (IEscrow.Status statusBefore) = statusOf(address(adManager), orderHash);
        assertEq(uint256(statusBefore), uint256(IEscrow.Status.Open));

        // Flip verifier to fail
        verifier.setResult(false);

        bytes32 t_root = bytes32(uint256(0));

        vm.prank(bridger);
        vm.expectRevert(IEscrow.Escrow__InvalidProof.selector);
        adManager.unlock(p, TestField.fe("X"), t_root, Genesis.ROOT, hex"", hex"");

        // State unchanged
        (IEscrow.Status statusAfter) = statusOf(address(adManager), orderHash);
        assertEq(uint256(statusAfter), uint256(IEscrow.Status.Open), "status changed");
        (,,,,,,,, uint256 lockedAfter,) = adManager.ads(p.adId);
        assertEq(lockedAfter, lockedBefore, "locked changed");
    }

    /*//////////////////////////////////////////////////////////////
     * unlock: verifier true -> status Filled, reduces locked
     * unlock: transfers ad.token to orderRecipient
     * unlock: emits OrderUnlocked
     * unlock: cannot unlock twice with same nullifier (same order -> OrderNotOpen on 2nd call)
     //////////////////////////////////////////////////////////////*/
    function test_unlock_success_flow_updatesState_transfers_emits_andPreventsRepeat() public {
        test_fundAd_makerOnly();
        string memory adId = lastAdId;
        (IAdManager.OrderParams memory p, bytes32 orderHash) =
            _openOrder(adId, address(adToken), 60 ether, 111, bridger, recipient);

        // Balances and locked snapshot
        uint256 balBefore = adToken.balanceOf(address(uint160(uint256(p.orderRecipient))));
        (,,,,,,,, uint256 lockedBefore,) = adManager.ads(p.adId);

        // Expect event
        vm.expectEmit(true, true, true, true);
        emit IEscrow.OrderUnlocked(orderHash, p.orderRecipient, TestField.fe("N1"));

        bytes32 targetRoot = bytes32(uint256(5));

        // Verify success
        vm.prank(bridger);
        adManager.unlock(p, TestField.fe("N1"), targetRoot, Genesis.ROOT, hex"", hex"");

        // Status -> Filled
        (IEscrow.Status status) = statusOf(address(adManager), orderHash);
        assertEq(uint256(status), uint256(IEscrow.Status.Filled), "status not filled");

        // Locked reduced
        (,,,,,,,, uint256 lockedAfter,) = adManager.ads(p.adId);
        assertEq(lockedAfter, lockedBefore - p.amount, "locked not reduced");

        // Tokens transferred to orderRecipient
        uint256 balAfter = adToken.balanceOf(address(uint160(uint256(p.orderRecipient))));
        assertEq(balAfter - balBefore, p.amount, "recipient not paid");

        // Second call (same order) should fail (order not open anymore)

        vm.prank(bridger);
        // A replayed unlock is refused on its spent nullifier first (the cheaper read), then on status.
        vm.expectRevert(abi.encodeWithSelector(IEscrow.Escrow__NullifierUsed.selector, TestField.fe("N1")));
        adManager.unlock(p, TestField.fe("N1"), targetRoot, Genesis.ROOT, hex"", hex"");
    }

    /*//////////////////////////////////////////////////////////////
     * unlock: with native token transfers ad.token to orderRecipient
     //////////////////////////////////////////////////////////////*/
    function test_unlock_withNativeToken_transfersToOrderRecipient() public {
        test_createAd_with_native_token_success();
        string memory adId = adIdOf(maker, "nativeAd");
        (IAdManager.OrderParams memory p, bytes32 orderHash) =
            _openOrder(adId, NATIVE_TOKEN_ADDRESS, 50 ether, 222, bridger, recipient);

        uint256 balBefore = recipient.balance;
        (,,,,,,,, uint256 lockedBefore,) = adManager.ads(p.adId);

        bytes32 targetRoot = bytes32(uint256(10));

        // get contract wrapped token balance before
        uint256 contractBalBefore = _wNativeToken.balanceOf(address(adManager));

        // Verify success
        vm.prank(bridger);
        adManager.unlock(p, TestField.fe("N2"), targetRoot, Genesis.ROOT, hex"", hex"");

        // status
        (IEscrow.Status status) = statusOf(address(adManager), orderHash);
        assertEq(uint256(status), uint256(IEscrow.Status.Filled), "status not filled");

        // locked reduced
        (,,,,,,,, uint256 lockedAfter,) = adManager.ads(p.adId);
        assertEq(lockedAfter, lockedBefore - p.amount, "locked not reduced");

        uint256 balAfter = recipient.balance;
        assertEq(balAfter - balBefore, p.amount, "recipient not paid");

        uint256 contractBalAfter = _wNativeToken.balanceOf(address(adManager));
        assertEq(contractBalBefore - contractBalAfter, p.amount, "contract balance not reduced");
    }

    /*//////////////////////////////////////////////////////////////
     * unlock: must decrement ad.balance alongside ad.locked.
     *
     * Regression for the pool accounting bug where `unlock` only
     * decremented `ad.locked` — ad.balance stayed at the pre-payout
     * figure, so `availableLiquidity = balance - locked` over-reported
     * by the paid-out amount and the ad creator could withdraw/close
     * against funds that had already left the contract.
     //////////////////////////////////////////////////////////////*/
    function test_unlock_decrementsBalance_keepsPoolInvariant() public {
        test_fundAd_makerOnly();
        string memory adId = lastAdId;

        uint256 lockAmt = 60 ether;
        (IAdManager.OrderParams memory p, bytes32 orderHash) =
            _openOrder(adId, address(adToken), lockAmt, 111, bridger, recipient);

        (,,,,,,, uint256 balanceBefore, uint256 lockedBefore,) = adManager.ads(p.adId);
        uint256 contractBalBefore = adToken.balanceOf(address(adManager));

        bytes32 targetRoot = bytes32(uint256(5));

        vm.prank(bridger);
        adManager.unlock(p, TestField.fe("NBAL"), targetRoot, Genesis.ROOT, hex"", hex"");

        (,,,,,,, uint256 balanceAfter, uint256 lockedAfter,) = adManager.ads(p.adId);
        uint256 contractBalAfter = adToken.balanceOf(address(adManager));

        assertEq(lockedAfter, lockedBefore - lockAmt, "locked not reduced");
        assertEq(balanceAfter, balanceBefore - lockAmt, "balance not reduced on unlock");
        assertEq(contractBalBefore - contractBalAfter, lockAmt, "contract ERC20 not reduced by payout");
        // Pool invariant: ad.balance == contract's escrowed balance for this token
        // (assuming a single ad holding this token — which is the setup here).
        assertEq(balanceAfter, contractBalAfter, "ad.balance diverged from escrow");
        assertEq(adManager.availableLiquidity(adId), balanceAfter, "available out of sync");
    }

    /*//////////////////////////////////////////////////////////////
     * unlock: prevents drain via withdraw against already-paid funds.
     *
     * With the pre-fix accounting, `ad.balance` did not drop on unlock,
     * so the maker could still `withdrawFromAd` the full deposited
     * amount — draining funds that had already been paid to the
     * bridger's recipient. This test pins that exact exploit path shut.
     //////////////////////////////////////////////////////////////*/
    function test_unlock_blocksDrainViaWithdraw() public {
        test_fundAd_makerOnly();
        string memory adId = lastAdId;

        uint256 totalDeposited = initAmt + fundAmt;
        uint256 lockAmt = 60 ether;

        (IAdManager.OrderParams memory p, bytes32 orderHash) =
            _openOrder(adId, address(adToken), lockAmt, 222, bridger, recipient);

        bytes32 targetRoot = bytes32(uint256(7));

        vm.prank(bridger);
        adManager.unlock(p, TestField.fe("NDRN"), targetRoot, Genesis.ROOT, hex"", hex"");

        uint256 remaining = totalDeposited - lockAmt;

        // One wei more than what is left in escrow must revert.
        vm.prank(maker);
        vm.expectRevert(IEscrow.Escrow__InsufficientLiquidity.selector);
        adManager.withdrawFromAd(adId, remaining + 1, recipient);

        // The exact remaining must succeed and zero out the pool.
        vm.prank(maker);
        adManager.withdrawFromAd(adId, remaining, recipient);

        (,,,,,,, uint256 balanceFinal,,) = adManager.ads(adId);
        assertEq(balanceFinal, 0, "ad.balance should be zero after full withdraw");
        assertEq(adToken.balanceOf(address(adManager)), 0, "escrow should be zero");
    }

    /*//////////////////////////////////////////////////////////////
     * unlock: closeAd-after-unlock respects paid-out amount.
     *
     * Companion to the withdraw drain test: closeAd sweeps ad.balance
     * to `to`. Pre-fix it would sweep the full deposit even though the
     * unlocked portion was already paid, letting the maker double-spend.
     //////////////////////////////////////////////////////////////*/
    function test_unlock_closeAd_sweepsOnlyRemaining() public {
        test_fundAd_makerOnly();
        string memory adId = lastAdId;

        uint256 totalDeposited = initAmt + fundAmt;
        uint256 lockAmt = 60 ether;

        (IAdManager.OrderParams memory p, bytes32 orderHash) =
            _openOrder(adId, address(adToken), lockAmt, 333, bridger, recipient);

        bytes32 targetRoot = bytes32(uint256(9));

        vm.prank(bridger);
        adManager.unlock(p, TestField.fe("NCLS"), targetRoot, Genesis.ROOT, hex"", hex"");

        uint256 closeRecipientBalBefore = adToken.balanceOf(other);

        vm.prank(maker);
        adManager.closeAd(adId, other);

        uint256 sweptAmount = adToken.balanceOf(other) - closeRecipientBalBefore;
        assertEq(sweptAmount, totalDeposited - lockAmt, "closeAd swept more than what remained in escrow");
        assertEq(adToken.balanceOf(address(adManager)), 0, "escrow leaked");
    }

    /// #466: the escrow lists every chain it ever wired a root verifier for, once each, in order.
    function test_466_wiredChains_listsEachChainOnce() public {
        uint256[] memory w = adManager.wiredChains();
        assertEq(w.length, 1, "setUp wires the order chain");
        assertEq(w[0], orderChainId);

        vm.startPrank(admin);
        adManager.setRootVerifier(777, address(new MockRootVerifier(true)), bytes32(0), "");
        adManager.setRootVerifier(orderChainId, address(new MockRootVerifier(true)), bytes32(0), "");
        adManager.setRootVerifier(777, address(0), bytes32(0), "");
        vm.stopPrank();

        w = adManager.wiredChains();
        assertEq(w.length, 2, "re-wiring a chain, even to zero, does not list it again");
        assertEq(w[0], orderChainId);
        assertEq(w[1], 777);
    }

    /// D15: the verifier is fixed at construction; no admin entry point changes it.
    function test_D15_theVerifierIsFixedAtConstruction() public {
        assertEq(address(adManager.i_verifier()), address(verifier));
        bytes[4] memory calls = [
            abi.encodeWithSignature("setVerifier(address)", address(1)),
            abi.encodeWithSignature("revokeVerifier(uint32)", uint32(1)),
            abi.encodeWithSignature("repinVerifier((bytes32))", bytes32(0)),
            abi.encodeWithSignature("verifierAt(uint32)", uint32(1))
        ];
        vm.startPrank(admin);
        for (uint256 i; i < calls.length; ++i) {
            (bool ok,) = address(adManager).call(calls[i]);
            assertFalse(ok);
        }
        vm.stopPrank();
        assertEq(address(adManager.i_verifier()), address(verifier));
    }

    function test_D15_aZeroVerifierIsRefusedAtConstruction() public {
        vm.expectRevert(IEscrow.Escrow__ZeroAddress.selector);
        new MockAdManager(
            admin, IVerifier(address(0)), IMerkleManager(address(merkleManager)), IwNativeToken(address(_wNativeToken))
        );
    }
}
