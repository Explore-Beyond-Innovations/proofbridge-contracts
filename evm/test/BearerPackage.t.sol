// SPDX-License-Identifier: MIT
pragma solidity ^0.8.34;

import {Test} from "forge-std/Test.sol";
import {Artifacts, IBLSKeyRegistryFull, IMerkleManagerFull} from "test/utils/Artifacts.sol";
import {CoSign} from "test/utils/CoSign.sol";
import {TestField} from "test/utils/TestField.sol";
import {statusOf} from "test/utils/OrderStatus.sol";

import {IEscrow} from "src/interfaces/IEscrow.sol";
import {IAdManager} from "src/interfaces/IAdManager.sol";
import {IOrderPortal} from "src/interfaces/IOrderPortal.sol";
import {IVerifier} from "src/interfaces/IVerifier.sol";
import {IMerkleManager} from "src/interfaces/IMerkleManager.sol";
import {IKeyRegistry} from "src/interfaces/IKeyRegistry.sol";
import {IBLSKeyRegistry} from "src/interfaces/IBLSKeyRegistry.sol";
import {IDisputeManager} from "src/interfaces/IDisputeManager.sol";
import {IwNativeToken, wNativeToken} from "src/wNativeToken.sol";
import {DisputeManager} from "src/DisputeManager.sol";
import {BLS} from "src/libraries/BLS.sol";
import {Dispute} from "src/libraries/Dispute.sol";
import {KeyMessages} from "src/libraries/KeyMessages.sol";
import {RouteTiming} from "src/libraries/RouteTiming.sol";
import {RootVerifierRegistry} from "src/libraries/RootVerifierRegistry.sol";
import {ERC20Mock} from "@openzeppelin/contracts/mocks/token/ERC20Mock.sol";

import {MockAdManager} from "./Admanager.t.sol";
import {MockOrderPortal} from "./OrderPortal.t.sol";
import {MockVerifier} from "./mocks/MockVerifier.sol";
import {Genesis} from "../src/libraries/Genesis.sol";

/*//////////////////////////////////////////////////////////////
   Two clocks: the co-signed package is a bearer instrument
//////////////////////////////////////////////////////////////*/

/// Once an order is open on a chain, nothing the other party does on that chain voids the co-signed
/// package before that leg's cutoff. Both escrows, the real `CounterpartyVerifier` and the real
/// `BLSKeyRegistry`; both parties' BLS keys and wallet signatures are made here, so every lever (a
/// halt, a kill, a shorten, a re-pin) is the transaction the protocol actually accepts. The ZK
/// verifier is the permissive mock: the deposit proof is `ProofBridge.t.sol`'s subject, not this one's.
///
/// One EVM holds both legs, so both chain ids are `block.chainid`; the envelope's side still picks
/// the leg, and each leg is co-signed over its own (different) root.
contract BearerPackageTest is Test {
    uint64 internal constant T0 = 1_700_000_000;
    uint64 internal constant BUFFER = 1 hours;
    uint64 internal constant MARGIN = 25 minutes;
    uint64 internal constant STAGGER = 30 minutes;
    uint256 internal constant AMOUNT = 60 ether;
    uint64 internal constant CHALLENGE = 2 hours;
    uint128 internal constant BOND = 1 ether;

    /// BLS12-381's scalar field order: `sk * G1` is computed as `(R - sk) * (-G1)`.
    uint256 internal constant R = 0x73eda753299d7d483339d80809a1d80553bda402fffe5bfeffffffff00000001;
    bytes32 internal constant POP_TAG = keccak256("ProofBridge.BLSKeyRegistry.PoP.v1");
    string internal constant DST_POP = "BLS_POP_BLS12381G2_XMD:SHA-256_SSWU_RO_POP_";

    // The maker's three settlement keys (slots 0, 1, 2 as they are registered) and the bridger's one.
    uint256 internal constant SK_M0 = 0x1111;
    uint256 internal constant SK_M1 = 0x2222;
    uint256 internal constant SK_M2 = 0x3333;
    uint256 internal constant SK_B0 = 0x4444;

    address internal admin = makeAddr("admin");
    address internal relayer = makeAddr("anyone"); // a bearer package: whoever holds it submits it
    address internal recipient = makeAddr("recipient"); // the bridger's payout on the ad chain
    address internal adRecipient = makeAddr("adRecipient"); // the maker's payout on the order chain
    address internal arbiter = makeAddr("arbiter");
    address internal feePool = makeAddr("feePool");
    uint256 internal makerKey;
    uint256 internal bridgerKey;
    address internal maker;
    address internal bridger;

    MockAdManager internal adManager;
    MockOrderPortal internal portal;
    IMerkleManagerFull internal mmA;
    IMerkleManagerFull internal mmO;
    IBLSKeyRegistryFull internal registry;
    address internal cVerifier;
    DisputeManager internal dm;
    ERC20Mock internal adToken;
    ERC20Mock internal orderToken;
    string internal adId;

    mapping(bytes32 account => uint256) internal keyNonce;
    mapping(bytes32 account => mapping(bytes32 orderHash => uint256)) internal repinNonce;

    struct Trade {
        IAdManager.OrderParams a;
        IOrderPortal.OrderParams o;
        bytes32 h;
        bytes32 adNf;
        bytes32 orderNf;
        bytes32 orderRoot; // the order chain's root both parties co-sign; the ad leg's unlock presents it
        bytes32 adRoot; // the ad chain's root; the order leg's unlock presents it
        uint64 lockedAt;
        uint64 createdAt;
    }

    function setUp() public {
        vm.warp(T0);
        (maker, makerKey) = makeAddrAndKey("maker");
        (bridger, bridgerKey) = makeAddrAndKey("bridger");

        address hasher = Artifacts.poseidon2();
        mmA = Artifacts.merkleManager(admin, hasher);
        mmO = Artifacts.merkleManager(admin, hasher);
        wNativeToken wNative = new wNativeToken("Wrapped Native Token", "WNATIVE", 18);
        IVerifier zk = IVerifier(address(new MockVerifier(true)));
        adManager = new MockAdManager(admin, zk, IMerkleManager(address(mmA)), IwNativeToken(address(wNative)));
        portal = new MockOrderPortal(admin, zk, IMerkleManager(address(mmO)), IwNativeToken(address(wNative)));
        registry = IBLSKeyRegistryFull(Artifacts.blsKeyRegistry(admin, "local"));
        cVerifier = Artifacts.counterpartyVerifier(address(registry));
        dm = new DisputeManager(admin, IwNativeToken(address(wNative)), true);
        adToken = new ERC20Mock();
        orderToken = new ERC20Mock();

        RouteTiming.Timing memory timing = RouteTiming.Timing(1 hours, BUFFER, MARGIN, STAGGER);
        vm.startPrank(admin);
        mmA.setManager(address(adManager), true);
        mmO.setManager(address(portal), true);
        adManager.setKeyRegistry(IKeyRegistry(address(registry)));
        adManager.setRootVerifier(block.chainid, cVerifier);
        adManager.setRouteTiming(block.chainid, timing);
        adManager.setPeerEscrow(block.chainid, _b32(address(portal)));
        adManager.setTokenRoute(address(adToken), block.chainid, _b32(address(orderToken)));
        adManager.setDisputeManager(IDisputeManager(address(dm)));
        dm.setEscrow(address(adManager), true);
        dm.setArbiter(arbiter);
        dm.setProtocolFeePool(feePool);
        dm.setDisputeParams(block.chainid, Dispute.Params(CHALLENGE, BOND));
        portal.setRootVerifier(block.chainid, cVerifier);
        portal.setRouteTiming(block.chainid, timing);
        portal.setPeerEscrow(block.chainid, _b32(address(adManager)));
        portal.setTokenRoute(address(orderToken), block.chainid, _b32(address(adToken)));
        vm.stopPrank();

        assertEq(_register(makerKey, SK_M0), 0, "the maker's first key is slot 0");
        assertEq(_register(bridgerKey, SK_B0), 0, "the bridger's key is slot 0");

        adToken.mint(maker, 10_000 ether);
        orderToken.mint(bridger, 10_000 ether);
        vm.startPrank(maker);
        adToken.approve(address(adManager), type(uint256).max);
        adId = adManager.createAd(
            bytes32("bearer-ad"), address(adToken), 5_000 ether, block.chainid, _b32(adRecipient), _b32(maker)
        );
        vm.stopPrank();
        vm.prank(bridger);
        orderToken.approve(address(portal), type(uint256).max);
    }

    /*//////////////////////////////////////////////////////////////
                         KEYS AND WALLET AUTH
    //////////////////////////////////////////////////////////////*/

    function _b32(address a) internal pure returns (bytes32) {
        return bytes32(uint256(uint160(a)));
    }

    /// `sk * G1`, EIP-2537 encoding, through the G1 MSM precompile.
    function _pk(uint256 sk) internal view returns (bytes memory pk) {
        (bool ok, bytes memory out) = address(0x0c).staticcall(bytes.concat(BLS.NEG_G1, bytes32(R - sk)));
        require(ok && out.length == 128, "G1 MSM");
        return out;
    }

    function _commitment(uint256 sk) internal view returns (bytes32) {
        return keccak256(_pk(sk));
    }

    function _legs(uint256 nonce) internal view returns (IBLSKeyRegistry.KeyLeg[] memory legs) {
        legs = new IBLSKeyRegistry.KeyLeg[](1);
        legs[0] = IBLSKeyRegistry.KeyLeg(block.chainid, _b32(address(registry)), nonce);
    }

    function _legsHash(uint256 nonce) internal view returns (bytes32) {
        bytes32 leg = keccak256(abi.encode(KeyMessages.KEY_LEG_TYPEHASH, block.chainid, _b32(address(registry)), nonce));
        return keccak256(abi.encodePacked(leg));
    }

    /// The wallet's EIP-712 signature over one key message.
    function _auth(uint256 walletKey, bytes32 structHash, IBLSKeyRegistry.KeyLeg[] memory legs)
        internal
        view
        returns (IBLSKeyRegistry.OwnerAuth memory auth)
    {
        (uint8 v, bytes32 r, bytes32 s) =
            vm.sign(walletKey, keccak256(abi.encodePacked(hex"1901", registry.domainSeparator(), structHash)));
        auth.legs = legs;
        auth.sig = abi.encodePacked(r, s, v);
    }

    /// Register `sk`'s key for the wallet's account: the owner's RegisterKey and the key's own PoP.
    function _register(uint256 walletKey, uint256 sk) internal returns (uint32 slot) {
        bytes32 account = _b32(vm.addr(walletKey));
        uint256 nonce = keyNonce[account]++;
        bytes memory pk = _pk(sk);
        uint64 deadline = uint64(block.timestamp + 1 hours);
        bytes32 structHash = keccak256(
            abi.encode(KeyMessages.REGISTER_KEY_TYPEHASH, account, keccak256(pk), _legsHash(nonce), deadline)
        );
        bytes memory popMsg =
            bytes.concat(POP_TAG, bytes32(block.chainid), _b32(address(registry)), account, pk, bytes32(nonce));
        bytes memory pop = CoSign.sign(BLS.hashToG2(popMsg, bytes(DST_POP)), sk);
        return registry.register(account, _auth(walletKey, structHash, _legs(nonce)), pk, pop, nonce, deadline);
    }

    /// The retirement lever: `validUntil = 1` is the kill; a later date is a shorten.
    function _setValidUntil(uint256 walletKey, uint256 sk, uint64 validUntil) internal {
        bytes32 account = _b32(vm.addr(walletKey));
        bytes32 structHash =
            keccak256(abi.encode(KeyMessages.RETIRE_KEY_TYPEHASH, account, _commitment(sk), validUntil));
        registry.setValidUntil(
            account, _auth(walletKey, structHash, new IBLSKeyRegistry.KeyLeg[](0)), _commitment(sk), validUntil
        );
    }

    function _kill(uint256 walletKey, uint256 sk) internal {
        _setValidUntil(walletKey, sk, 1);
    }

    /// The maker's RepinOrder consent, filed on the registry; `repinOrder` then applies it.
    function _approveRepin(bytes32 orderHash, uint32 from, uint32 to) internal {
        bytes32 account = _b32(maker);
        uint256 nonce = repinNonce[account][orderHash]++;
        bytes32 structHash =
            keccak256(abi.encode(KeyMessages.REPIN_ORDER_TYPEHASH, account, orderHash, from, to, _legsHash(nonce)));
        registry.approveRepin(account, orderHash, from, to, _auth(makerKey, structHash, _legs(nonce)), nonce);
    }

    /*//////////////////////////////////////////////////////////////
                          TRADES AND PACKAGES
    //////////////////////////////////////////////////////////////*/

    function _params(uint256 salt) internal view returns (Trade memory t) {
        uint256 deadline = block.timestamp + 1 days;

        t.a.orderChainToken = _b32(address(orderToken));
        t.a.adChainToken = _b32(address(adToken));
        t.a.amount = AMOUNT;
        t.a.bridger = _b32(bridger);
        t.a.orderChainId = block.chainid;
        t.a.srcOrderPortal = _b32(address(portal));
        t.a.orderRecipient = _b32(recipient);
        t.a.adId = adId;
        t.a.adCreator = _b32(maker);
        t.a.adRecipient = _b32(adRecipient);
        t.a.salt = salt;
        t.a.orderDecimals = 18;
        t.a.adDecimals = 18;
        t.a.deadline = deadline;
        t.a.adSettlementSigner = _b32(maker);

        t.o.orderChainToken = _b32(address(orderToken));
        t.o.adChainToken = _b32(address(adToken));
        t.o.amount = AMOUNT;
        t.o.bridger = _b32(bridger);
        t.o.orderRecipient = _b32(recipient);
        t.o.adChainId = block.chainid;
        t.o.adManager = _b32(address(adManager));
        t.o.adId = adId;
        t.o.adCreator = _b32(maker);
        t.o.adRecipient = _b32(adRecipient);
        t.o.salt = salt;
        t.o.orderDecimals = 18;
        t.o.adDecimals = 18;
        t.o.deadline = deadline;
        t.o.adSettlementSigner = _b32(maker);

        t.h = portal.hashOrderPublic(t.o);
        t.adNf = TestField.fe(string.concat("ad-leg-", vm.toString(salt)));
        t.orderNf = TestField.fe(string.concat("order-leg-", vm.toString(salt)));
    }

    /// The bridger deposits, the maker locks (pinning `slot`), and both legs' roots are read as the
    /// parties would read them to co-sign.
    function _open(uint256 salt, uint32 slot) internal returns (Trade memory t) {
        t = _params(salt);
        assertEq(adManager.hashOrderPublic(t.a), t.h, "one order hash across both legs");
        vm.prank(bridger);
        portal.createOrder(t.o);
        t.createdAt = uint64(block.timestamp);
        vm.prank(maker);
        adManager.lockForOrder(t.a, slot);
        t.lockedAt = uint64(block.timestamp);
        t.orderRoot = mmO.getRoot();
        t.adRoot = mmA.getRoot();
        assertTrue(t.orderRoot != t.adRoot, "each leg has its own root");
    }

    /// The co-signed package: the joint BLS signature of the maker's key `skMaker` (held in
    /// `makerSlot`) and the bridger's, over the order, both roots and both leg nullifiers.
    function _package(Trade memory t, uint256 skMaker, uint32 makerSlot) internal view returns (bytes memory) {
        bytes memory pkMaker = _pk(skMaker);
        CoSign.SettlementAuth memory auth = CoSign.SettlementAuth({
            orderChainId: block.chainid,
            adChainId: block.chainid,
            orderHash: t.h,
            orderChainRoot: t.orderRoot,
            adChainRoot: t.adRoot,
            makerKeyCommitment: keccak256(pkMaker),
            adLegNullifier: t.adNf,
            orderLegNullifier: t.orderNf
        });
        bytes memory m = CoSign.messagePoint(auth);
        bytes memory agg = CoSign.add(CoSign.sign(m, skMaker), CoSign.sign(m, SK_B0));
        return abi.encode(uint8(4), auth, makerSlot, uint32(0), pkMaker, _pk(SK_B0), agg);
    }

    /// The bridger's half: paid on the ad chain. Sent by a third party, since the package is bearer.
    function _unlockAd(Trade memory t, bytes memory package) internal {
        vm.prank(relayer);
        adManager.unlock(t.a, t.adNf, t.orderRoot, Genesis.ROOT, hex"", package);
    }

    /// The maker's half: paid on the order chain.
    function _unlockOrder(Trade memory t, bytes memory package) internal {
        vm.prank(relayer);
        portal.unlock(t.o, t.orderNf, t.adRoot, Genesis.ROOT, hex"", package);
    }

    function _expectRootRefused(bytes32 root) internal {
        vm.expectRevert(abi.encodeWithSelector(RootVerifierRegistry.RootNotValid.selector, block.chainid, root));
    }

    function _adStatus(Trade memory t) internal view returns (IEscrow.Status) {
        return statusOf(address(adManager), t.h);
    }

    function _orderStatus(Trade memory t) internal view returns (IEscrow.Status) {
        return statusOf(address(portal), t.h);
    }

    function _assertBridgerPaid(Trade memory t, uint256 before) internal view {
        assertEq(uint256(_adStatus(t)), uint256(IEscrow.Status.Filled), "the ad leg settled");
        assertEq(adToken.balanceOf(recipient) - before, AMOUNT, "the bridger's recipient was paid");
    }

    /// The ad leg's last accepted second for the co-signed unlock.
    function _adCutoff(Trade memory t) internal pure returns (uint256) {
        return t.a.deadline + BUFFER - MARGIN;
    }

    /*//////////////////////////////////////////////////////////////
                              THE FIXTURE
    //////////////////////////////////////////////////////////////*/

    /// The real stack settles both legs, and it is the co-signature that gates them: a package over
    /// another order pays nobody.
    function test_package_paysBothLegs_andNothingElseDoes() public {
        Trade memory t = _open(1, 0);
        bytes memory package = _package(t, SK_M0, 0);

        // A package co-signed over another order between the same two parties, same roots.
        Trade memory other = _params(2);
        other.orderRoot = t.orderRoot;
        other.adRoot = t.adRoot;
        bytes memory forOther = _package(other, SK_M0, 0);
        _expectRootRefused(t.orderRoot);
        _unlockAd(t, forOther);

        uint256 before = adToken.balanceOf(recipient);
        _unlockOrder(t, package);
        assertEq(uint256(_orderStatus(t)), uint256(IEscrow.Status.Filled));
        assertEq(orderToken.balanceOf(adRecipient), AMOUNT, "the maker's recipient was paid");
        _unlockAd(t, package);
        _assertBridgerPaid(t, before);
    }

    /*//////////////////////////////////////////////////////////////
                               THE HALT
    //////////////////////////////////////////////////////////////*/

    /// A halted maker's already-locked order still pays its bridger.
    function test_halt_aLockedOrderStillUnlocks() public {
        Trade memory t = _open(10, 0);
        bytes memory package = _package(t, SK_M0, 0);
        vm.prank(maker);
        adManager.haltSettlement();
        uint256 before = adToken.balanceOf(recipient);
        _unlockAd(t, package);
        _assertBridgerPaid(t, before);
    }

    /// The halt stops new locks, the maker's own and its ad operator's, and a resume admits them.
    function test_halt_refusesNewLocks_byTheMakerAndTheOperator_untilResumed() public {
        address operator = makeAddr("operator");
        vm.prank(maker);
        adManager.setAdOperator(adId, operator);
        Trade memory byMaker = _params(11);
        Trade memory byOperator = _params(12);

        vm.prank(maker);
        adManager.haltSettlement();
        vm.prank(maker);
        vm.expectRevert(abi.encodeWithSelector(IAdManager.AdManager__Halted.selector, maker));
        adManager.lockForOrder(byMaker.a, 0);
        vm.prank(operator);
        vm.expectRevert(abi.encodeWithSelector(IAdManager.AdManager__Halted.selector, maker));
        adManager.lockForOrder(byOperator.a, 0);
        assertEq(uint256(_adStatus(byMaker)), uint256(IEscrow.Status.None));
        assertEq(uint256(_adStatus(byOperator)), uint256(IEscrow.Status.None));

        vm.prank(maker);
        adManager.resumeSettlement();
        vm.prank(maker);
        adManager.lockForOrder(byMaker.a, 0);
        vm.prank(operator);
        adManager.lockForOrder(byOperator.a, 0);
        assertEq(uint256(_adStatus(byMaker)), uint256(IEscrow.Status.Open));
        assertEq(uint256(_adStatus(byOperator)), uint256(IEscrow.Status.Open));
    }

    /*//////////////////////////////////////////////////////////////
                    KEY EXPIRY: JUDGED AT THE OPEN
    //////////////////////////////////////////////////////////////*/

    /// The maker kills the pinned key after the lock: the ad unlock still pays, to the last second.
    function test_keyExpiry_makerKillsThePinnedKeyAfterTheLock_adUnlockStillPays() public {
        Trade memory t = _open(20, 0);
        bytes memory package = _package(t, SK_M0, 0);
        vm.warp(t.lockedAt + 1 hours);
        _kill(makerKey, SK_M0);
        assertEq(registry.expiredAt(_b32(maker), 0), t.lockedAt + 1 hours, "dead from the kill's second");
        vm.expectRevert(IBLSKeyRegistry.SlotExpired.selector);
        registry.commitmentAt(_b32(maker), 0);

        vm.warp(_adCutoff(t) - 1);
        uint256 before = adToken.balanceOf(recipient);
        _unlockAd(t, package);
        _assertBridgerPaid(t, before);
    }

    /// A shorten naming a date inside the order's window is the same lever with a delay: still paid
    /// after that date.
    function test_keyExpiry_makerShortensThePinnedKeyAfterTheLock_adUnlockStillPays() public {
        Trade memory t = _open(21, 0);
        bytes memory package = _package(t, SK_M0, 0);
        vm.warp(t.lockedAt + 10);
        _setValidUntil(makerKey, SK_M0, uint64(t.a.deadline - 1 hours));
        vm.warp(t.a.deadline);
        vm.expectRevert(IBLSKeyRegistry.SlotExpired.selector);
        registry.commitmentAt(_b32(maker), 0);
        uint256 before = adToken.balanceOf(recipient);
        _unlockAd(t, package);
        _assertBridgerPaid(t, before);
    }

    /// The boundary. A key that expired in the lock's own second was dead when the order opened, and
    /// its package is refused; one second later it was alive at the open, and its package pays.
    function test_keyExpiry_boundary_expiredAtTheLockRefused_oneSecondLaterAccepted() public {
        Trade memory t = _open(22, 0);
        bytes memory package = _package(t, SK_M0, 0);
        uint256 snap = vm.snapshotState();

        // expiredAt == lockedAt
        _kill(makerKey, SK_M0);
        assertEq(registry.expiredAt(_b32(maker), 0), t.lockedAt);
        _expectRootRefused(t.orderRoot);
        _unlockAd(t, package);
        vm.warp(t.lockedAt + 1 hours);
        _expectRootRefused(t.orderRoot);
        _unlockAd(t, package);

        // expiredAt == lockedAt + 1
        vm.revertToState(snap);
        vm.warp(t.lockedAt + 1);
        _kill(makerKey, SK_M0);
        assertEq(registry.expiredAt(_b32(maker), 0), t.lockedAt + 1);
        uint256 before = adToken.balanceOf(recipient);
        _unlockAd(t, package);
        _assertBridgerPaid(t, before);
    }

    /// A key already dead cannot be pinned at all, so no package can ever be made for it.
    function test_keyExpiry_aKeyDeadBeforeTheLockCannotBePinned() public {
        _register(makerKey, SK_M1);
        _kill(makerKey, SK_M0);
        vm.warp(block.timestamp + 1);
        Trade memory t = _params(23);
        vm.prank(maker);
        vm.expectRevert(abi.encodeWithSelector(IAdManager.AdManager__SlotNotUsable.selector, _b32(maker), uint32(0)));
        adManager.lockForOrder(t.a, 0);
        vm.prank(maker);
        adManager.lockForOrder(t.a, 1);
    }

    /// The order leg, the mirror: the bridger kills its key after `createOrder`, and the maker's
    /// package still pays there.
    function test_keyExpiry_bridgerKillsItsKeyAfterCreateOrder_orderUnlockStillPays() public {
        Trade memory t = _open(24, 0);
        bytes memory package = _package(t, SK_M0, 0);
        vm.warp(t.createdAt + 1 hours);
        _kill(bridgerKey, SK_B0);
        assertFalse(registry.hasUsableSlot(_b32(bridger)), "the bridger has no usable key left");

        vm.warp(t.o.deadline - STAGGER);
        _unlockOrder(t, package);
        assertEq(uint256(_orderStatus(t)), uint256(IEscrow.Status.Filled));
        assertEq(orderToken.balanceOf(adRecipient), AMOUNT, "the maker's recipient was paid");
    }

    /// The order leg's boundary: the bridger's key dead in the deposit's own second is refused.
    function test_keyExpiry_bridgerKeyDeadAtCreateOrder_orderUnlockRefused() public {
        Trade memory t = _open(25, 0);
        bytes memory package = _package(t, SK_M0, 0);
        _kill(bridgerKey, SK_B0); // the deposit's own second
        _expectRootRefused(t.adRoot);
        _unlockOrder(t, package);
    }

    /// A maker key registered after the order opened settles the order leg, which pins no slot: the
    /// rule refuses keys that were dead at the open, not keys that are new. The ad leg, pinned to
    /// slot 0 at the lock, refuses that same package.
    function test_keyExpiry_aKeyRegisteredAfterTheOpen_settlesTheOrderLeg() public {
        Trade memory t = _open(26, 0);
        vm.warp(t.createdAt + 1 hours);
        uint32 slot = _register(makerKey, SK_M1);
        assertEq(slot, 1);
        bytes memory package = _package(t, SK_M1, slot);

        _expectRootRefused(t.orderRoot);
        _unlockAd(t, package);
        _unlockOrder(t, package);
        assertEq(uint256(_orderStatus(t)), uint256(IEscrow.Status.Filled));
    }

    /*//////////////////////////////////////////////////////////////
                    THE RE-PIN ADDS A SLOT, ONCE
    //////////////////////////////////////////////////////////////*/

    /// After a re-pin 0 -> 1 the package signed under the old slot and one signed under the new slot
    /// both pay; a package under a third live slot does not; and a second re-pin is refused.
    function test_repin_bothSlotsSettle_aThirdDoesNot_aSecondRepinIsRefused() public {
        _register(makerKey, SK_M1);
        _register(makerKey, SK_M2);
        Trade memory t = _open(30, 0);
        bytes memory underOld = _package(t, SK_M0, 0);
        bytes memory underNew = _package(t, SK_M1, 1);
        bytes memory underThird = _package(t, SK_M2, 2);

        // Before the re-pin only the pinned slot settles.
        _expectRootRefused(t.orderRoot);
        _unlockAd(t, underNew);

        _approveRepin(t.h, 0, 1);
        adManager.repinOrder(t.a);
        (,,, uint32 pin) = adManager.orders(t.h);
        assertEq(pin, 1);

        _expectRootRefused(t.orderRoot);
        _unlockAd(t, underThird);

        // A second consent, from the new pin to the third slot, is filed and refused.
        _approveRepin(t.h, 1, 2);
        vm.expectRevert(abi.encodeWithSelector(IAdManager.AdManager__NoRepin.selector, t.h));
        adManager.repinOrder(t.a);
        _expectRootRefused(t.orderRoot);
        _unlockAd(t, underThird);

        uint256 snap = vm.snapshotState();
        uint256 before = adToken.balanceOf(recipient);
        _unlockAd(t, underOld);
        _assertBridgerPaid(t, before);

        vm.revertToState(snap);
        _unlockAd(t, underNew);
        _assertBridgerPaid(t, before);
    }

    /// The slot a re-pin leaves is recorded, not assumed: an order pinned to slot 1 and re-pinned to
    /// slot 2 still settles under slot 1, and slot 0 (the default of an unwritten field) does not.
    function test_repin_fromANonZeroSlot_theSlotItLeftStillSettles() public {
        _register(makerKey, SK_M1);
        _register(makerKey, SK_M2);
        Trade memory t = _open(32, 1);
        bytes memory underZero = _package(t, SK_M0, 0);
        bytes memory underOld = _package(t, SK_M1, 1);
        bytes memory underNew = _package(t, SK_M2, 2);
        _approveRepin(t.h, 1, 2);
        adManager.repinOrder(t.a);

        _expectRootRefused(t.orderRoot);
        _unlockAd(t, underZero);

        uint256 snap = vm.snapshotState();
        uint256 before = adToken.balanceOf(recipient);
        _unlockAd(t, underOld);
        _assertBridgerPaid(t, before);
        vm.revertToState(snap);
        _unlockAd(t, underNew);
        _assertBridgerPaid(t, before);
    }

    /// The answer to a leaked key (kill, then re-pin) keeps the bridger's package good too: the old
    /// slot was alive at the lock.
    function test_repin_afterAKill_theOldPackageStillPays() public {
        _register(makerKey, SK_M1);
        Trade memory t = _open(31, 0);
        bytes memory package = _package(t, SK_M0, 0);
        vm.warp(t.lockedAt + 10);
        _kill(makerKey, SK_M0);
        _approveRepin(t.h, 0, 1);
        adManager.repinOrder(t.a);
        uint256 before = adToken.balanceOf(recipient);
        _unlockAd(t, package);
        _assertBridgerPaid(t, before);
    }

    /*//////////////////////////////////////////////////////////////
          N-1: PAID ON ONE CHAIN, THEN EVERY LEVER ON THE OTHER
    //////////////////////////////////////////////////////////////*/

    /// The at-will theft the old design answered with an evidence door, and this one must close by
    /// construction. The maker takes its payout on the order chain, then pulls every lever it holds
    /// on the ad chain: the halt, a kill of the pinned key, a re-pin to a fresh key. The bridger's
    /// package still pays on the ad chain, up to the last second of its window, and the maker's
    /// cancel cannot finalize inside that window.
    function test_n1_makerPaidThenPullsEveryLever_theBridgerIsStillPaid() public {
        _register(makerKey, SK_M1);
        Trade memory t = _open(40, 0);
        bytes memory package = _package(t, SK_M0, 0);

        _unlockOrder(t, package);
        assertEq(orderToken.balanceOf(adRecipient), AMOUNT, "the maker took its half");

        vm.warp(t.lockedAt + 1 hours);
        vm.prank(maker);
        adManager.haltSettlement();
        _kill(makerKey, SK_M0);
        _approveRepin(t.h, 0, 1);
        adManager.repinOrder(t.a);

        // The maker races the cancel: claimable at the deadline, final only at deadline + buffer.
        vm.warp(t.a.deadline);
        vm.prank(maker);
        adManager.claimCancel(t.a);
        assertEq(adManager.cancelFinalizesAt(t.a), t.a.deadline + BUFFER, "no lever shortened the window");
        vm.warp(_adCutoff(t) - 1);
        vm.prank(maker);
        vm.expectRevert(abi.encodeWithSelector(IEscrow.Escrow__TooEarly.selector, t.a.deadline + BUFFER));
        adManager.finalizeCancel(t.a);

        uint256 before = adToken.balanceOf(recipient);
        _unlockAd(t, package);
        _assertBridgerPaid(t, before);

        // Nothing is left to cancel.
        vm.warp(t.a.deadline + BUFFER);
        vm.prank(maker);
        vm.expectRevert(abi.encodeWithSelector(IEscrow.Escrow__NotClaimed.selector, t.h));
        adManager.finalizeCancel(t.a);
    }

    /// Each lever alone, from the same starting point: none of them voids the package.
    function test_n1_eachLeverAlone_theBridgerIsStillPaid() public {
        _register(makerKey, SK_M1);
        Trade memory t = _open(41, 0);
        bytes memory package = _package(t, SK_M0, 0);
        _unlockOrder(t, package);
        vm.warp(t.lockedAt + 1 hours);
        uint256 before = adToken.balanceOf(recipient);
        uint256 snap = vm.snapshotState();

        vm.prank(maker);
        adManager.haltSettlement();
        _unlockAd(t, package);
        _assertBridgerPaid(t, before);

        vm.revertToState(snap);
        _kill(makerKey, SK_M0);
        _unlockAd(t, package);
        _assertBridgerPaid(t, before);

        vm.revertToState(snap);
        _approveRepin(t.h, 0, 1);
        adManager.repinOrder(t.a);
        _unlockAd(t, package);
        _assertBridgerPaid(t, before);

        // Leaving the protocol's keys behind entirely: every maker key killed.
        vm.revertToState(snap);
        _kill(makerKey, SK_M0);
        _kill(makerKey, SK_M1);
        assertFalse(registry.hasUsableSlot(_b32(maker)));
        _unlockAd(t, package);
        _assertBridgerPaid(t, before);
    }

    /// The mirror: the bridger is paid on the ad chain, then kills its key on the order chain. The
    /// maker's package still pays there until `deadline - claimStagger`, and the bridger's refund
    /// cannot open before `deadline + buffer`.
    function test_n1_bridgerPaidThenKillsItsKey_theMakerIsStillPaid() public {
        Trade memory t = _open(42, 0);
        bytes memory package = _package(t, SK_M0, 0);
        _unlockAd(t, package);
        vm.warp(t.createdAt + 1 hours);
        _kill(bridgerKey, SK_B0);

        vm.warp(t.o.deadline - STAGGER);
        vm.prank(bridger);
        vm.expectRevert(abi.encodeWithSelector(IEscrow.Escrow__TooEarly.selector, t.o.deadline + BUFFER));
        portal.refund(t.o);
        assertEq(portal.refundOpensAt(t.o), t.o.deadline + BUFFER);
        _unlockOrder(t, package);
        assertEq(orderToken.balanceOf(adRecipient), AMOUNT, "the maker's recipient was paid");

        vm.warp(t.o.deadline + BUFFER);
        vm.prank(bridger);
        vm.expectRevert(abi.encodeWithSelector(IEscrow.Escrow__NotClaimable.selector, t.h, IEscrow.Status.Filled));
        portal.refund(t.o);
    }

    /*//////////////////////////////////////////////////////////////
                     THE CLOCKS, TO THE SECOND
    //////////////////////////////////////////////////////////////*/

    /// The cancel finalizes exactly at its claim's end, with no grace, and the view says so; the
    /// co-signed unlock stops `margin` before it.
    function test_clocks_cancelFinalizesExactlyAtTheClaimsEnd() public {
        Trade memory t = _open(50, 0);
        bytes memory package = _package(t, SK_M0, 0);
        uint256 end = t.a.deadline + BUFFER;
        assertEq(adManager.cancelFinalizesAt(t.a), 0, "no claim yet");
        vm.warp(t.a.deadline);
        adManager.claimCancel(t.a);
        (, uint64 finalizeAt) = adManager.claims(t.h);
        assertEq(finalizeAt, end);
        assertEq(adManager.cancelFinalizesAt(t.a), end, "the view is the door's clock");

        vm.warp(_adCutoff(t));
        vm.expectRevert(abi.encodeWithSelector(IEscrow.Escrow__OrderExpired.selector, _adCutoff(t)));
        _unlockAd(t, package);
        vm.warp(end - 1);
        vm.expectRevert(abi.encodeWithSelector(IEscrow.Escrow__TooEarly.selector, end));
        adManager.finalizeCancel(t.a);
        vm.warp(end);
        adManager.finalizeCancel(t.a);
        assertEq(uint256(_adStatus(t)), uint256(IEscrow.Status.Cancelled));
        assertEq(adManager.cancelFinalizesAt(t.a), 0, "terminal");
    }

    /// The dispute finalizes exactly at the module's effective challenge deadline, and the view agrees.
    function test_clocks_disputeFinalizesExactlyAtTheModulesDeadline() public {
        Trade memory t = _open(51, 0);
        assertEq(adManager.disputeFinalizesAt(t.a), 0, "not disputed");
        vm.deal(recipient, BOND);
        vm.prank(recipient);
        adManager.dispute{value: BOND}(t.a, bytes32("evidence"));
        uint256 until_ = dm.effectiveChallengeDeadline(t.h);
        assertEq(until_, t.a.deadline + BUFFER, "the order's own window floors the challenge period");
        assertEq(adManager.disputeFinalizesAt(t.a), until_, "the view is the module's clock");
        // Levers move nothing here either.
        vm.prank(maker);
        adManager.haltSettlement();
        _kill(makerKey, SK_M0);
        assertEq(adManager.disputeFinalizesAt(t.a), until_);

        vm.warp(until_ - 1);
        vm.expectRevert(abi.encodeWithSelector(IEscrow.Escrow__DisputeNotResolved.selector, t.h));
        adManager.finalizeDispute(t.a);
        vm.warp(until_);
        adManager.finalizeDispute(t.a);
        assertEq(uint256(_adStatus(t)), uint256(IEscrow.Status.Resolved));
        assertEq(adManager.disputeFinalizesAt(t.a), 0, "terminal");
    }

    /*//////////////////////////////////////////////////////////////
              ONLY THE OPENING DOORS APPEND A LEAF
    //////////////////////////////////////////////////////////////*/

    /// `createOrder` and `lockForOrder` append one leaf each. No unlock, cancel, refund, dispute or
    /// re-pin appends anything: neither MMR's width or root moves after the openings.
    function test_leaves_onlyCreateOrderAndLockForOrderAppend() public {
        uint256 wA = mmA.getWidth();
        uint256 wO = mmO.getWidth();
        Trade memory paid = _open(60, 0);
        Trade memory cancelled = _open(61, 0);
        Trade memory disputed = _open(62, 0);
        assertEq(mmA.getWidth(), wA + 3, "one leaf per lock");
        assertEq(mmO.getWidth(), wO + 3, "one leaf per deposit");
        bytes32 rootA = mmA.getRoot();
        bytes32 rootO = mmO.getRoot();
        // `_open` read each trade's roots when it opened: co-sign `paid` over the roots as they stand.
        paid.orderRoot = rootO;
        paid.adRoot = rootA;

        bytes memory package = _package(paid, SK_M0, 0);
        _unlockOrder(paid, package);
        _unlockAd(paid, package);

        vm.deal(maker, BOND);
        vm.prank(maker);
        adManager.dispute{value: BOND}(disputed.a, bytes32("evidence"));
        vm.prank(arbiter);
        dm.resolveDispute(disputed.h, Dispute.Outcome.BridgerForfeit);

        vm.warp(cancelled.a.deadline);
        adManager.claimCancel(cancelled.a);
        vm.warp(dm.effectiveChallengeDeadline(disputed.h));
        adManager.finalizeCancel(cancelled.a);
        adManager.finalizeDispute(disputed.a);
        portal.refund(cancelled.o);
        portal.refund(disputed.o);

        assertEq(uint256(_adStatus(paid)), uint256(IEscrow.Status.Filled));
        assertEq(uint256(_adStatus(cancelled)), uint256(IEscrow.Status.Cancelled));
        assertEq(uint256(_adStatus(disputed)), uint256(IEscrow.Status.Resolved));
        assertEq(uint256(_orderStatus(cancelled)), uint256(IEscrow.Status.Cancelled));
        assertEq(uint256(_orderStatus(disputed)), uint256(IEscrow.Status.Cancelled));
        assertEq(mmA.getWidth(), wA + 3, "the ad chain's MMR grew after the locks");
        assertEq(mmO.getWidth(), wO + 3, "the order chain's MMR grew after the deposits");
        assertEq(mmA.getRoot(), rootA);
        assertEq(mmO.getRoot(), rootO);
    }

    /*//////////////////////////////////////////////////////////////
                    THE CO-SIGNED ROOT IS A PIN
    //////////////////////////////////////////////////////////////*/

    /// The package names one root per leg, read when the parties signed. However many orders open
    /// afterwards, moving both chains' roots, that same root keeps settling each leg until the
    /// leg's own cutoff, and no other root does.
    function test_pin_theCoSignedRootSettlesUntilTheCutoff_whateverIsAppendedLater() public {
        Trade memory t = _open(70, 0);
        bytes memory package = _package(t, SK_M0, 0);

        for (uint256 i = 0; i < 6; i++) {
            vm.warp(block.timestamp + 1 hours);
            _open(71 + i, 0);
        }
        bytes32 laterOrderRoot = mmO.getRoot();
        bytes32 laterAdRoot = mmA.getRoot();
        assertTrue(laterOrderRoot != t.orderRoot && laterAdRoot != t.adRoot, "both chains moved on");
        assertEq(mmO.getWidth(), 8, "the genesis entry and seven deposits");

        // The newest root is not the one the parties signed.
        vm.prank(relayer);
        _expectRootRefused(laterOrderRoot);
        adManager.unlock(t.a, t.adNf, laterOrderRoot, Genesis.ROOT, hex"", package);
        vm.prank(relayer);
        _expectRootRefused(laterAdRoot);
        portal.unlock(t.o, t.orderNf, laterAdRoot, Genesis.ROOT, hex"", package);

        // The order leg: accepted through `deadline - claimStagger`, refused the second after.
        uint256 snap = vm.snapshotState();
        vm.warp(t.o.deadline - STAGGER + 1);
        vm.expectRevert(abi.encodeWithSelector(IEscrow.Escrow__OrderExpired.selector, t.o.deadline - STAGGER));
        _unlockOrder(t, package);
        vm.warp(t.o.deadline - STAGGER);
        _unlockOrder(t, package);
        assertEq(uint256(_orderStatus(t)), uint256(IEscrow.Status.Filled));

        // The ad leg: accepted up to the second before `deadline + buffer - margin`, refused at it.
        vm.revertToState(snap);
        vm.warp(_adCutoff(t));
        vm.expectRevert(abi.encodeWithSelector(IEscrow.Escrow__OrderExpired.selector, _adCutoff(t)));
        _unlockAd(t, package);
        vm.warp(_adCutoff(t) - 1);
        uint256 before = adToken.balanceOf(recipient);
        _unlockAd(t, package);
        _assertBridgerPaid(t, before);
    }
}
