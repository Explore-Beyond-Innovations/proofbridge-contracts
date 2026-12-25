// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.34;

import {Artifacts, IMerkleManagerFull} from "test/utils/Artifacts.sol";
import {TestField} from "test/utils/TestField.sol";

import {Test, console} from "forge-std/Test.sol";
import {IEscrow} from "src/interfaces/IEscrow.sol";
import {IOrderPortal} from "src/interfaces/IOrderPortal.sol";
import {OrderPortal} from "src/OrderPortal.sol";
import {MockVerifier} from "test/mocks/MockVerifier.sol";
import {IVerifier} from "src/interfaces/IVerifier.sol";
import {IMerkleManager} from "src/interfaces/IMerkleManager.sol";
import {ERC20Mock} from "@openzeppelin/contracts/mocks/token/ERC20Mock.sol";
import {MockRootVerifier} from "./mocks/MockRootVerifier.sol";
import {PinRootVerifier} from "./mocks/PinRootVerifier.sol";
import {RootVerifierRegistry} from "src/libraries/RootVerifierRegistry.sol";
import {RouteTiming} from "src/libraries/RouteTiming.sol";
import {IwNativeToken, wNativeToken} from "src/wNativeToken.sol";
import {AddressCast} from "src/libraries/AddressCast.sol";
import {DecimalScaling} from "src/libraries/DecimalScaling.sol";
import {OrderHash} from "src/libraries/OrderHash.sol";
import {statusOf} from "test/utils/OrderStatus.sol";
import {Genesis} from "../src/libraries/Genesis.sol";

// Expose internal hash for assertions
contract MockOrderPortal is OrderPortal {
    constructor(address admin, IVerifier v, IMerkleManager m, IwNativeToken t) OrderPortal(admin, v, m, t) {}

    function hashOrderPublic(OrderParams calldata p) external view returns (bytes32) {
        return _hashOrder(p, block.chainid, address(this));
    }
}

contract OrderPortalTest is Test {
    MockOrderPortal internal portal;
    MockVerifier internal verifier;
    IMerkleManagerFull internal merkleManager;
    ERC20Mock internal orderToken;
    wNativeToken internal _wNativeToken;
    uint256 constant W_DECIMALS = 18;

    address internal constant NATIVE_TOKEN_ADDRESS = address(0xEeeeeEeeeEeEeeEeEeEeeEEEeeeeEeeeeeeeEEeE);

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

    // Common addresses
    address internal adManager = makeAddr("adManager");
    bytes32 internal adToken = bytes32(uint256(uint160(makeAddr("adToken"))));

    function _b32(address a) internal pure returns (bytes32) {
        return bytes32(uint256(uint160(a)));
    }

    uint256 internal adChainId = 111_55111; // e.g., Sepolia-style id
    uint256 internal orderChainId; // block.chainid at runtime
    uint256 internal unsupportedChainId = 25_000_000;

    uint256 internal minted = 1_000 ether;
    uint256 internal fundAmt = 300 ether;

    function setUp() public virtual {
        (admin, adminPk) = makeAddrAndKey("admin");
        verifier = new MockVerifier(true);
        merkleManager = Artifacts.merkleManager(admin, Artifacts.poseidon2());
        _wNativeToken = new wNativeToken("Wrapped Native Token", "WNT", W_DECIMALS);
        portal = new MockOrderPortal(
            admin,
            IVerifier(address(verifier)),
            IMerkleManager(address(merkleManager)),
            IwNativeToken(address(_wNativeToken))
        );

        vm.startPrank(admin);
        merkleManager.setManager(address(portal), true);
        portal.setRootVerifier(adChainId, address(new MockRootVerifier(true)), bytes32(0), "");
        // 2.3e: timing is fail-closed; the suite's clocks (buffer 30 min, no window bound, no stagger).
        portal.setRouteTiming(adChainId, RouteTiming.Timing(25 minutes, 1 hours));
        vm.stopPrank();

        orderToken = new ERC20Mock();
        orderToken.mint(bridger, minted);
    }

    /*//////////////////////////////////////////////////////////////
           HELPER
    //////////////////////////////////////////////////////////////*/
    function _defaultParams() internal view returns (IOrderPortal.OrderParams memory p) {
        p.orderChainToken = _b32(address(orderToken));
        p.adChainToken = adToken;
        p.amount = 100 ether;
        p.bridger = _b32(bridger);
        p.orderRecipient = _b32(orderRecipient);
        p.adChainId = adChainId;
        p.adManager = _b32(adManager);
        p.adId = "777";
        p.adCreator = _b32(address(0xACAC));
        p.adRecipient = _b32(adRecipient);
        p.salt = 12345;
        p.orderDecimals = 18;
        p.adDecimals = 18;
        p.deadline = block.timestamp + 1 days;
        p.adSettlementSigner = p.adCreator;
    }

    /*//////////////////////////////////////////////////////////////
                        setChain: only admin can set
    //////////////////////////////////////////////////////////////*/
    function test_setChain_onlyAdmin() public {
        vm.prank(nonAdmin);
        vm.expectRevert();
        portal.setPeerEscrow(adChainId, _b32(adManager));
    }

    function test_setChain_setsAndEmits() public {
        vm.prank(admin);
        vm.expectEmit(true, true, true, true);
        emit IEscrow.PeerEscrowSet(adChainId, _b32(adManager));
        portal.setPeerEscrow(adChainId, _b32(adManager));

        assertEq(portal.peerEscrow(adChainId), _b32(adManager), "adManager mismatch");
    }

    /*//////////////////////////////////////////////////////////////
                       removeChain: only admin can remove
    //////////////////////////////////////////////////////////////*/
    function test_removeChain_onlyAdmin() public {
        vm.startPrank(admin);
        portal.setPeerEscrow(adChainId, _b32(adManager));
        vm.stopPrank();

        vm.prank(nonAdmin);
        vm.expectRevert();
        portal.setPeerEscrow(adChainId, bytes32(0));
    }

    function test_removeChain_clearsAndEmits() public {
        vm.startPrank(admin);
        portal.setPeerEscrow(adChainId, _b32(adManager));
        vm.expectEmit(true, true, true, true);
        // Removal emits PeerEscrowSet(chainId, bytes32(0))
        emit IEscrow.PeerEscrowSet(adChainId, bytes32(0));
        portal.setPeerEscrow(adChainId, bytes32(0));
        vm.stopPrank();

        assertEq(portal.peerEscrow(adChainId), bytes32(0), "adManager not cleared");
    }

    /*//////////////////////////////////////////////////////////////
          setTokenRoute: only admin; rejects zero addresses
    //////////////////////////////////////////////////////////////*/
    function test_setTokenRoute_onlyAdmin() public {
        vm.prank(nonAdmin);
        vm.expectRevert();
        portal.setTokenRoute(address(orderToken), adChainId, adToken);
    }

    function test_setTokenRoute_rejectsZeroAddresses() public {
        vm.prank(admin);
        vm.expectRevert(abi.encodeWithSelector(IEscrow.Escrow__RouteZeroAddress.selector, address(0), adToken));
        portal.setTokenRoute(address(0), adChainId, adToken);

        vm.prank(admin);
        vm.expectRevert(
            abi.encodeWithSelector(IEscrow.Escrow__RouteZeroAddress.selector, address(orderToken), bytes32(0))
        );
        portal.setTokenRoute(address(orderToken), adChainId, bytes32(0));
    }

    /*//////////////////////////////////////////////////////////////
           setTokenRoute: rejects unsupported dstChainId
    //////////////////////////////////////////////////////////////*/
    function test_setTokenRoute_rejectsUnsupportedDstChainId() public {
        // dstChainId not set via setChain => unsupported
        vm.prank(admin);
        vm.expectRevert(abi.encodeWithSelector(IEscrow.Escrow__ChainNotSupported.selector, adChainId));
        portal.setTokenRoute(address(orderToken), adChainId, adToken);
    }

    /*//////////////////////////////////////////////////////////////
           setTokenRoute: orderToken path
    ///////////////////////////////////////////////////////////////*/

    function test_setTokenRoute_setsAndEmits_whenSupported() public {
        vm.startPrank(admin);
        portal.setPeerEscrow(adChainId, _b32(adManager));

        vm.expectEmit(true, true, true, true);
        emit IEscrow.TokenRouteSet(address(orderToken), adChainId, adToken);
        portal.setTokenRoute(address(orderToken), adChainId, adToken);
        vm.stopPrank();

        bytes32 routed = portal.tokenRoute(address(orderToken), adChainId);
        assertEq(routed, adToken, "route not set");
    }

    /*//////////////////////////////////////////////////////////////
           setTokenRoute: wNativeToken path
    //////////////////////////////////////////////////////////////*/

    function test_setNativeTokenRoute_setsAndEmits_whenSupported() public {
        vm.startPrank(admin);
        portal.setPeerEscrow(adChainId, _b32(adManager));

        vm.expectEmit(true, true, true, true);
        emit IEscrow.TokenRouteSet(NATIVE_TOKEN_ADDRESS, adChainId, adToken);
        portal.setTokenRoute(NATIVE_TOKEN_ADDRESS, adChainId, adToken);
        vm.stopPrank();

        bytes32 routed = portal.tokenRoute(NATIVE_TOKEN_ADDRESS, adChainId);
        assertEq(routed, adToken, "route not set");
    }

    /*//////////////////////////////////////////////////////////////
                    removeTokenRoute: only admin
    //////////////////////////////////////////////////////////////*/
    function test_removeTokenRoute_onlyAdmin() public {
        vm.startPrank(admin);
        portal.setPeerEscrow(adChainId, _b32(adManager));
        portal.setTokenRoute(address(orderToken), adChainId, adToken);
        vm.stopPrank();

        vm.prank(nonAdmin);
        vm.expectRevert();
        portal.removeTokenRoute(address(orderToken), adChainId);
    }

    function test_removeTokenRoute_clearsAndEmits() public {
        vm.startPrank(admin);
        portal.setPeerEscrow(adChainId, _b32(adManager));
        portal.setTokenRoute(address(orderToken), adChainId, adToken);

        vm.expectEmit(true, true, true, true);
        emit IEscrow.TokenRouteRemoved(address(orderToken), adChainId);
        portal.removeTokenRoute(address(orderToken), adChainId);
        vm.stopPrank();

        bytes32 routed = portal.tokenRoute(address(orderToken), adChainId);
        assertEq(routed, bytes32(0), "route not removed");
    }

    /*//////////////////////////////////////////////////////////////
                      createOrder: rejects zero amount
    //////////////////////////////////////////////////////////////*/
    function test_createOrder_rejects_zeroAmount() public {
        test_setTokenRoute_setsAndEmits_whenSupported();
        IOrderPortal.OrderParams memory p = _defaultParams();
        p.amount = 0;

        bytes32 orderHash = portal.hashOrderPublic(p);

        vm.prank(bridger);
        vm.expectRevert(IEscrow.Escrow__ZeroAmount.selector);
        portal.createOrder(p);
    }

    /*//////////////// a deposit the ad chain could never lock ////////////////*/

    uint256 internal constant MAX_MOVABLE = uint128(type(int128).max);

    /// Create `amount` of the 18-decimal order token for an ad token of `adDecimals`.
    function _createScaled(uint256 amount, uint8 adDecimals, bytes memory refusal) internal {
        IOrderPortal.OrderParams memory p = _defaultParams();
        p.amount = amount;
        p.adDecimals = adDecimals;
        p.salt = uint256(keccak256(abi.encode(amount, adDecimals)));
        orderToken.mint(bridger, amount);
        uint256 held = orderToken.balanceOf(address(portal));
        vm.startPrank(bridger);
        orderToken.approve(address(portal), amount);
        if (refusal.length != 0) vm.expectRevert(refusal);
        portal.createOrder(p);
        vm.stopPrank();
        uint256 taken = refusal.length == 0 ? amount : 0;
        assertEq(orderToken.balanceOf(address(portal)) - held, taken, "the portal holds what it accepted");
        orderToken.burn(bridger, orderToken.balanceOf(bridger));
    }

    function _inexact(uint256 amount, uint8 adDecimals) internal pure returns (bytes memory) {
        return abi.encodeWithSelector(DecimalScaling.DecimalScaling__NonExactDownscale.selector, amount, 18, adDecimals);
    }

    function test_createOrder_amountMustConvertExactly() public {
        test_setTokenRoute_setsAndEmits_whenSupported();
        _createScaled(1.0000001 ether, 7, "");
        _createScaled(1.00000001 ether, 7, _inexact(1.00000001 ether, 7));
        _createScaled(1, 7, _inexact(1, 7));
        _createScaled(1 ether + 1, 18, "");
        _createScaled(1 ether + 1, 20, "");
    }

    function test_createOrder_amountMustFitAStellarToken() public {
        test_setTokenRoute_setsAndEmits_whenSupported();
        bytes memory tooWide = abi.encodeWithSelector(OrderHash.OrderHash__AmountTooWide.selector);
        _createScaled(MAX_MOVABLE, 18, "");
        _createScaled(MAX_MOVABLE + 1, 18, tooWide);
        _createScaled(MAX_MOVABLE / 10, 19, "");
        _createScaled(MAX_MOVABLE / 10 + 1, 19, tooWide);
        _createScaled(type(uint128).max, 30, tooWide);
    }

    // 643-b1: the order's recipient is checked at the source, before the bridger's deposit lands
    function test_643b1_createOrder_rejects_zeroOrderRecipient() public {
        test_setTokenRoute_setsAndEmits_whenSupported();
        IOrderPortal.OrderParams memory p = _defaultParams();
        p.orderRecipient = bytes32(0);
        vm.prank(bridger);
        vm.expectRevert(IOrderPortal.OrderPortal__RecipientZero.selector);
        portal.createOrder(p);
    }

    function test_643b1_createOrder_rejects_recipientIsTheMakerOrItsSigner() public {
        test_setTokenRoute_setsAndEmits_whenSupported();
        IOrderPortal.OrderParams memory p = _defaultParams();
        // 83-1: a signer distinct from the creator, so only the creator half can refuse this one
        p.adSettlementSigner = _b32(address(0x5157));
        p.orderRecipient = p.adCreator;
        vm.prank(bridger);
        vm.expectRevert(IOrderPortal.OrderPortal__RecipientIsMaker.selector);
        portal.createOrder(p);

        p = _defaultParams();
        p.adSettlementSigner = _b32(address(0x5157));
        p.orderRecipient = p.adSettlementSigner;
        vm.prank(bridger);
        vm.expectRevert(IOrderPortal.OrderPortal__RecipientIsMaker.selector);
        portal.createOrder(p);
    }

    /*//////////////////////////////////////////////////////////////
                 createOrder: rejects when dstChain unsupported
    //////////////////////////////////////////////////////////////*/
    function test_createOrder_rejects_dstChainUnsupported() public {
        test_setTokenRoute_setsAndEmits_whenSupported();
        IOrderPortal.OrderParams memory p = _defaultParams();
        p.adChainId = 9_999_999; // not configured

        bytes32 orderHash = portal.hashOrderPublic(p);

        vm.prank(bridger);
        vm.expectRevert(abi.encodeWithSelector(IEscrow.Escrow__ChainNotSupported.selector, p.adChainId));
        portal.createOrder(p);
    }

    /*//////////////////////////////////////////////////////////////
              createOrder: rejects when dstAdManager mismatch
    //////////////////////////////////////////////////////////////*/
    function test_createOrder_rejects_adManagerMismatch() public {
        test_setTokenRoute_setsAndEmits_whenSupported();
        IOrderPortal.OrderParams memory p = _defaultParams();
        address otherAdMgr = makeAddr("otherAdMgr");
        p.adManager = _b32(otherAdMgr); // differs from configured dstAdMgr

        bytes32 orderHash = portal.hashOrderPublic(p);

        vm.prank(bridger);
        vm.expectRevert(abi.encodeWithSelector(IOrderPortal.OrderPortal__AdManagerMismatch.selector, adManager));
        portal.createOrder(p);
    }

    /*//////////////////////////////////////////////////////////////
      createOrder: rejects when no token route for (token1, dstChainId)
    //////////////////////////////////////////////////////////////*/
    function test_createOrder_rejects_missingTokenRoute() public {
        test_setTokenRoute_setsAndEmits_whenSupported();
        // No tokenRoute set yet
        IOrderPortal.OrderParams memory p = _defaultParams();
        p.orderChainToken = _b32(other);

        bytes32 orderHash = portal.hashOrderPublic(p);

        vm.prank(bridger);
        vm.expectPartialRevert(IEscrow.Escrow__MissingRoute.selector);
        portal.createOrder(p);
    }

    /*//////////////////////////////////////////////////////////////
        createOrder: rejects when token2 != routed dst token
    //////////////////////////////////////////////////////////////*/
    function test_createOrder_rejects_dstTokenMismatch() public {
        test_setTokenRoute_setsAndEmits_whenSupported();
        // Route points to token2Other, but params.token2 is token2
        vm.prank(admin);
        portal.setTokenRoute(address(orderToken), adChainId, _b32(other));

        IOrderPortal.OrderParams memory p = _defaultParams();

        bytes32 orderHash = portal.hashOrderPublic(p);

        vm.prank(bridger);
        vm.expectPartialRevert(IEscrow.Escrow__PeerTokenMismatch.selector);
        portal.createOrder(p);
    }

    /*//////////////////////////////////////////////////////////////
      createOrder: rejects adRecipient with dirty upper 12 bytes
    //////////////////////////////////////////////////////////////*/
    function test_createOrder_rejects_adRecipient_dirtyUpperBytes() public {
        test_setTokenRoute_setsAndEmits_whenSupported();
        IOrderPortal.OrderParams memory p = _defaultParams();

        // Keep the low-20 the same as a valid recipient but set a non-zero
        // byte above the EVM-address range. validateOrder must reject via
        // assertEvmAddress so a bad bytes32 never sits in a signed order.
        bytes32 dirty = _b32(adRecipient);
        dirty |= bytes32(uint256(1) << 160);
        p.adRecipient = dirty;

        bytes32 orderHash = portal.hashOrderPublic(p);

        vm.prank(bridger);
        vm.expectRevert(abi.encodeWithSelector(AddressCast.AddressCast__NotEvmAddress.selector, dirty));
        portal.createOrder(p);
    }

    /*//////////////////////////////////////////////////////////////
    createOrder: computes orderHash; stores Status.Open; pulls token1; emits
    //////////////////////////////////////////////////////////////*/
    function test_createOrder_success_storesOpen_pullsFunds_emitsEvent() public {
        test_setTokenRoute_setsAndEmits_whenSupported();

        IOrderPortal.OrderParams memory p = _defaultParams();

        // Approvals & balances
        vm.startPrank(bridger);
        orderToken.approve(address(portal), p.amount);
        uint256 balSenderBefore = orderToken.balanceOf(bridger);
        uint256 balPortalBefore = orderToken.balanceOf(address(portal));

        // Expected hash (uses struct, chainid, and address(this))
        bytes32 expectedHash = portal.hashOrderPublic(p);

        vm.expectEmit(true, true, true, true);
        emit IOrderPortal.OrderCreated(
            expectedHash,
            _b32(bridger),
            _b32(address(orderToken)),
            p.amount,
            p.adChainId,
            p.adChainToken,
            p.adManager,
            p.adId,
            p.adCreator,
            p.adRecipient
        );

        bytes32 orderHash = portal.createOrder(p);
        vm.stopPrank();

        // Hash returned matches expected
        assertEq(orderHash, expectedHash, "orderHash mismatch");

        // Status is Open
        (IEscrow.Status status) = statusOf(address(portal), orderHash);
        assertEq(uint256(status), uint256(IEscrow.Status.Open), "status not Open");

        // Funds moved
        uint256 balSenderAfter = orderToken.balanceOf(bridger);
        uint256 balPortalAfter = orderToken.balanceOf(address(portal));
        assertEq(balSenderBefore - balSenderAfter, p.amount, "sender not debited");
        assertEq(balPortalAfter - balPortalBefore, p.amount, "portal not credited");
    }

    /*//////////////////////////////////////////////////////////////
            createOrder: computes orderHash; stores Status.Open; pulls wNativeToken; emits
    //////////////////////////////////////////////////////////////*/
    // The lock facts, read back (#988): the deposit's time; no slot is ever pinned on this leg.
    function test_orderLock_noLeg_isAllZero() public view {
        (uint64 lockedAt, uint32 pinned, uint32 prev, bool repinned) = portal.orderLock(keccak256("none"));
        assertEq(lockedAt, 0);
        assertEq(pinned, 0);
        assertEq(prev, 0);
        assertFalse(repinned);
    }

    function test_orderLock_atTheDeposit_theTime_noSlots() public {
        test_setTokenRoute_setsAndEmits_whenSupported();
        IOrderPortal.OrderParams memory p = _defaultParams();
        bytes32 h = portal.hashOrderPublic(p);
        skip(456);
        uint256 t0 = vm.getBlockTimestamp(); // not block.timestamp: via_ir re-reads it after the skip
        vm.startPrank(bridger);
        orderToken.approve(address(portal), p.amount);
        portal.createOrder(p);
        vm.stopPrank();
        skip(500); // the read is the deposit's time, not now
        (uint64 lockedAt, uint32 pinned, uint32 prev, bool repinned) = portal.orderLock(h);
        assertEq(lockedAt, t0, "the deposit time");
        assertEq(pinned, 0);
        assertEq(prev, 0);
        assertFalse(repinned);
    }

    function test_createOrder_with_NativeToken_success_storesOpen_pullsFunds_emitsEvent() public {
        test_setNativeTokenRoute_setsAndEmits_whenSupported();

        IOrderPortal.OrderParams memory p = _defaultParams();
        p.orderChainToken = _b32(NATIVE_TOKEN_ADDRESS);

        vm.deal(bridger, p.amount);

        // Balances
        vm.startPrank(bridger);
        uint256 balSenderBefore = bridger.balance;
        uint256 balPortalBefore = _wNativeToken.balanceOf(address(portal));

        // Expected hash (uses struct, chainid, and address(this))
        bytes32 expectedHash = portal.hashOrderPublic(p);

        vm.expectEmit(true, true, true, true);
        emit IOrderPortal.OrderCreated(
            expectedHash,
            _b32(bridger),
            _b32(NATIVE_TOKEN_ADDRESS),
            p.amount,
            p.adChainId,
            p.adChainToken,
            p.adManager,
            p.adId,
            p.adCreator,
            p.adRecipient
        );

        bytes32 orderHash = portal.createOrder{value: p.amount}(p);
        vm.stopPrank();

        // Hash returned matches expected
        assertEq(orderHash, expectedHash, "orderHash mismatch");

        // Status is Open
        (IEscrow.Status status) = statusOf(address(portal), orderHash);
        assertEq(uint256(status), uint256(IEscrow.Status.Open), "status not Open");

        // Funds moved
        uint256 balSenderAfter = bridger.balance;
        uint256 balPortalAfter = _wNativeToken.balanceOf(address(portal));
        assertEq(balSenderBefore - balSenderAfter, p.amount, "sender not debited");
        assertEq(balPortalAfter - balPortalBefore, p.amount, "portal not credited");
    }

    /// C-17: the bridger's native deposit must equal the amount; a surplus is refused, not stranded.
    function test_c17_createOrder_nativeAmountMustBeExact() public {
        test_setNativeTokenRoute_setsAndEmits_whenSupported();
        IOrderPortal.OrderParams memory p = _defaultParams();
        p.orderChainToken = _b32(NATIVE_TOKEN_ADDRESS);
        vm.deal(bridger, p.amount * 2);

        vm.prank(bridger);
        vm.expectRevert(abi.encodeWithSelector(IEscrow.Escrow__NativeAmountMismatch.selector, p.amount + 1, p.amount));
        portal.createOrder{value: p.amount + 1}(p);

        vm.prank(bridger);
        vm.expectRevert(abi.encodeWithSelector(IEscrow.Escrow__NativeAmountMismatch.selector, p.amount - 1, p.amount));
        portal.createOrder{value: p.amount - 1}(p);

        vm.prank(bridger);
        portal.createOrder{value: p.amount}(p);
        assertEq(_wNativeToken.balanceOf(address(portal)), p.amount, "exactly the deposit is held");
    }

    /// C-17: a plain native send to the portal is refused.
    function test_c17_portalRefusesStrayNative() public {
        vm.deal(bridger, 1 ether);
        vm.prank(bridger);
        vm.expectRevert(abi.encodeWithSelector(IEscrow.Escrow__NativeNotAccepted.selector, bridger));
        (bool ok,) = address(portal).call{value: 1 ether}("");
        assertTrue(ok, "expectRevert consumed the revert");
    }

    /*//////////////////////////////////////////////////////////////
             createOrder: duplicate (same params) -> OrderExists
    //////////////////////////////////////////////////////////////*/
    function test_createOrder_duplicate_sameParams_revertsOrderExists() public {
        test_setTokenRoute_setsAndEmits_whenSupported();

        IOrderPortal.OrderParams memory p = _defaultParams();

        vm.startPrank(bridger);
        orderToken.approve(address(portal), p.amount * 2);

        bytes32 orderHash = portal.hashOrderPublic(p);

        bytes32 h1 = portal.createOrder(p);

        vm.expectRevert(abi.encodeWithSelector(IEscrow.Escrow__OrderExists.selector, h1));
        portal.createOrder(p);
        vm.stopPrank();
    }

    // Create an order from `bridger` and return its hash + params used
    function _openOrder(uint256 _amount, uint256 _salt)
        internal
        returns (IOrderPortal.OrderParams memory p, bytes32 orderHash)
    {
        p = _defaultParams();
        p.amount = _amount;
        p.salt = _salt;

        bytes32 exHash = portal.hashOrderPublic(p);

        vm.startPrank(bridger);
        orderToken.approve(address(portal), _amount);
        orderHash = portal.createOrder(p);
        vm.stopPrank();
    }

    // createOrder with Native token
    function _openOrderWithNativeToken(uint256 _amount, uint256 _salt)
        internal
        returns (IOrderPortal.OrderParams memory p, bytes32 orderHash)
    {
        p = _defaultParams();
        p.amount = _amount;
        p.salt = _salt;
        p.orderChainToken = _b32(NATIVE_TOKEN_ADDRESS);
        vm.deal(bridger, _amount);

        bytes32 exHash = portal.hashOrderPublic(p);

        vm.startPrank(bridger);
        orderHash = portal.createOrder{value: _amount}(p);
        vm.stopPrank();
    }

    /*//////////////////////////////////////////////////////////////
     * unlock: rejects when order not open
     //////////////////////////////////////////////////////////////*/
    function test_unlock_rejects_whenOrderNotOpen() public {
        IOrderPortal.OrderParams memory p = _defaultParams();
        bytes32 orderHash = portal.hashOrderPublic(p); // no order created

        bytes32 t_root = bytes32(uint256(0));

        vm.expectRevert(abi.encodeWithSelector(IEscrow.Escrow__OrderNotOpen.selector, orderHash));
        portal.unlock(p, TestField.fe("N"), t_root, Genesis.ROOT, hex"", hex"");
    }

    /*//////////////////////////////////////////////////////////////
     * unlock: rejects when nullifier used
     //////////////////////////////////////////////////////////////*/
    function test_unlock_rejects_whenNullifierAlreadyUsed() public {
        test_setTokenRoute_setsAndEmits_whenSupported();

        (IOrderPortal.OrderParams memory p,) = _openOrder(80 ether, 777);
        bytes32 orderHash = portal.hashOrderPublic(p);

        bytes32 t_root = bytes32(uint256(0));

        // First unlock OK
        vm.expectEmit(true, true, true, true);
        emit IEscrow.OrderUnlocked(
            portal.hashOrderPublic(p),
            p.adRecipient, // NOTE: contract emits dstRecipient in 2nd arg
            TestField.fe("N")
        );
        portal.unlock(p, TestField.fe("N"), t_root, Genesis.ROOT, hex"AA", hex"");

        // Second unlock with same nullifier reverts
        vm.expectRevert(abi.encodeWithSelector(IEscrow.Escrow__NullifierUsed.selector, TestField.fe("N")));
        portal.unlock(p, TestField.fe("N"), t_root, Genesis.ROOT, hex"BB", hex"");
    }

    /*//////////////////////////////////////////////////////////////
     * unlock: verifier false -> InvalidProof (state unchanged)
     //////////////////////////////////////////////////////////////*/
    function test_unlock_verifierFalse_revertsInvalidProof_andNoStateChange() public {
        test_setTokenRoute_setsAndEmits_whenSupported();
        (IOrderPortal.OrderParams memory p, bytes32 orderHash) = _openOrder(70 ether, 999);

        // Balances before
        uint256 balPortalBefore = orderToken.balanceOf(address(portal));
        uint256 balRecipientBefore = orderToken.balanceOf(address(uint160(uint256(p.adRecipient))));

        // Fail regardless of inputs
        verifier.setResult(false); // not strict, return false

        bytes32 t_root = bytes32(uint256(0));

        vm.expectRevert(IEscrow.Escrow__InvalidProof.selector);
        portal.unlock(p, TestField.fe("X"), t_root, Genesis.ROOT, hex"", hex"");

        // Status & balances unchanged
        (IEscrow.Status status) = statusOf(address(portal), orderHash);
        assertEq(uint256(status), uint256(IEscrow.Status.Open), "status changed unexpectedly");

        assertEq(orderToken.balanceOf(address(portal)), balPortalBefore, "portal balance changed");
        assertEq(
            orderToken.balanceOf(address(uint160(uint256(p.adRecipient)))),
            balRecipientBefore,
            "recipient balance changed"
        );
    }

    /*//////////////////////////////////////////////////////////////
     * unlock: verifier true -> status Filled; transfers token1 to adRecipient
     * unlock: emits OrderUnlocked
     //////////////////////////////////////////////////////////////*/
    function test_unlock_success_setsFilled_transfers_emits() public {
        test_setTokenRoute_setsAndEmits_whenSupported();
        (IOrderPortal.OrderParams memory p, bytes32 orderHash) = _openOrder(65 ether, 123);

        uint256 balPortalBefore = orderToken.balanceOf(address(portal));
        uint256 balRecipientBefore = orderToken.balanceOf(address(uint160(uint256(p.adRecipient))));

        bytes memory proof = hex"ABCD";
        bytes32 nullifier = TestField.fe("NOK");

        bytes32 t_root = bytes32(uint256(0));

        vm.expectEmit(true, true, true, true);
        emit IEscrow.OrderUnlocked(orderHash, p.adRecipient, nullifier);

        portal.unlock(p, nullifier, t_root, Genesis.ROOT, proof, hex"");

        // Status moved to Filled
        (IEscrow.Status status) = statusOf(address(portal), orderHash);
        assertEq(uint256(status), uint256(IEscrow.Status.Filled), "status not Filled");

        // Funds transferred from portal to dstRecipient
        assertEq(orderToken.balanceOf(address(portal)), balPortalBefore - p.amount, "portal not debited");
        assertEq(
            orderToken.balanceOf(address(uint160(uint256(p.adRecipient)))),
            balRecipientBefore + p.amount,
            "recipient not credited"
        );
    }

    /// Plan 12 C: the order leg pins no slot and sends the unpinned sentinel in the envelope — a
    /// verifier expecting slot 0 refuses the root, one expecting the sentinel accepts it.
    function test_unlock_sendsTheUnpinnedSentinel_notSlotZero() public {
        test_setTokenRoute_setsAndEmits_whenSupported();
        (IOrderPortal.OrderParams memory p,) = _openOrder(65 ether, 124);
        address slotZero = address(new PinRootVerifier(0));
        address unpinned = address(new PinRootVerifier(type(uint32).max));
        vm.prank(admin);
        portal.setRootVerifier(adChainId, slotZero, bytes32(0), "");
        vm.expectRevert(abi.encodeWithSelector(RootVerifierRegistry.RootNotValid.selector, adChainId, bytes32(0)));
        portal.unlock(p, TestField.fe("U"), bytes32(0), Genesis.ROOT, hex"", hex"");
        vm.prank(admin);
        portal.setRootVerifier(adChainId, unpinned, bytes32(0), "");
        portal.unlock(p, TestField.fe("U"), bytes32(0), Genesis.ROOT, hex"", hex"");
        assertEq(uint256(statusOf(address(portal), portal.hashOrderPublic(p))), uint256(IEscrow.Status.Filled));
    }

    /*//////////////////////////////////////////////////////////////
     * unlock: emits OrderUnlocked (covered above) + cannot unlock again
     //////////////////////////////////////////////////////////////*/
    function test_unlock_cannotUnlockTwice_sameOrder() public {
        test_setTokenRoute_setsAndEmits_whenSupported();
        (IOrderPortal.OrderParams memory p, bytes32 orderHash) = _openOrder(40 ether, 321);
        bytes32 t_root = bytes32(uint256(0));

        portal.unlock(p, TestField.fe("one"), t_root, Genesis.ROOT, hex"", hex"");

        vm.expectRevert(abi.encodeWithSelector(IEscrow.Escrow__OrderNotOpen.selector, orderHash));
        portal.unlock(p, TestField.fe("two"), t_root, Genesis.ROOT, hex"", hex"");
    }

    /*//////////////////////////////////////////////////////////////
     * unlock: verifier true -> status Filled; transfers native token to adRecipient
     * unlock: emits OrderUnlocked
     //////////////////////////////////////////////////////////////*/
    function test_unlock_with_NativeToken_success_setsFilled_transfers_emits() public {
        test_setNativeTokenRoute_setsAndEmits_whenSupported();
        (IOrderPortal.OrderParams memory p, bytes32 orderHash) = _openOrderWithNativeToken(55 ether, 456);

        uint256 balPortalBefore = _wNativeToken.balanceOf(address(portal));
        uint256 balRecipientBefore = address(uint160(uint256(p.adRecipient))).balance;

        bytes memory proof = hex"ABCD";
        bytes32 nullifier = TestField.fe("NATIVE");

        bytes32 t_root = bytes32(uint256(0));

        vm.expectEmit(true, true, true, true);
        emit IEscrow.OrderUnlocked(orderHash, p.adRecipient, nullifier);

        portal.unlock(p, nullifier, t_root, Genesis.ROOT, proof, hex"");

        // Status moved to Filled
        (IEscrow.Status status) = statusOf(address(portal), orderHash);
        assertEq(uint256(status), uint256(IEscrow.Status.Filled), "status not Filled");

        // Funds transferred from portal to dstRecipient
        assertEq(_wNativeToken.balanceOf(address(portal)), balPortalBefore - p.amount, "portal not debited");
        assertEq(
            address(uint160(uint256(p.adRecipient))).balance, balRecipientBefore + p.amount, "recipient not credited"
        );
    }

    /// #466: the order chain's escrow keeps the same list.
    function test_466_wiredChains_listsEachChainOnce() public {
        vm.startPrank(admin);
        portal.setRootVerifier(888, address(new MockRootVerifier(true)), bytes32(0), "");
        portal.setRootVerifier(adChainId, address(new MockRootVerifier(true)), bytes32(0), "");
        vm.stopPrank();
        uint256[] memory w = portal.wiredChains();
        assertEq(w.length, 2);
        assertEq(w[0], adChainId);
        assertEq(w[1], 888);
    }

    /// D15: the verifier is fixed at construction; no admin entry point changes it.
    function test_D15_theVerifierIsFixedAtConstruction() public {
        assertEq(address(portal.i_verifier()), address(verifier));
        bytes[4] memory calls = [
            abi.encodeWithSignature("setVerifier(address)", address(1)),
            abi.encodeWithSignature("revokeVerifier(uint32)", uint32(1)),
            abi.encodeWithSignature("repinVerifier((bytes32))", bytes32(0)),
            abi.encodeWithSignature("verifierAt(uint32)", uint32(1))
        ];
        vm.startPrank(admin);
        for (uint256 i; i < calls.length; ++i) {
            (bool ok,) = address(portal).call(calls[i]);
            assertFalse(ok);
        }
        vm.stopPrank();
        assertEq(address(portal.i_verifier()), address(verifier));
    }

    function test_D15_aZeroVerifierIsRefusedAtConstruction() public {
        vm.expectRevert(IEscrow.Escrow__ZeroAddress.selector);
        new MockOrderPortal(
            admin, IVerifier(address(0)), IMerkleManager(address(merkleManager)), IwNativeToken(address(_wNativeToken))
        );
    }
}
