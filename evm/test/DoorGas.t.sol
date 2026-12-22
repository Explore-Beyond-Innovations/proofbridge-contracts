// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.34;

import {adSalt} from "./utils/AdIds.sol";
import {Artifacts, IMerkleManagerFull} from "test/utils/Artifacts.sol";
import {Test, console2} from "forge-std/Test.sol";
import {IAdManager} from "src/interfaces/IAdManager.sol";
import {IOrderPortal} from "src/interfaces/IOrderPortal.sol";
import {IDisputeManager} from "src/interfaces/IDisputeManager.sol";
import {IVerifier} from "src/interfaces/IVerifier.sol";
import {IMerkleManager} from "src/interfaces/IMerkleManager.sol";
import {IwNativeToken, wNativeToken} from "src/wNativeToken.sol";
import {AdManager} from "src/AdManager.sol";
import {OrderPortal} from "src/OrderPortal.sol";
import {DisputeManager} from "src/DisputeManager.sol";
import {Dispute} from "src/libraries/Dispute.sol";
import {LeafDomain} from "src/libraries/LeafDomain.sol";
import {OrderHash} from "src/libraries/OrderHash.sol";
import {RouteTiming} from "src/libraries/RouteTiming.sol";
import {MockKeyRegistry} from "./mocks/MockKeyRegistry.sol";
import {MockRootVerifier} from "./mocks/MockRootVerifier.sol";
import {ERC20Mock} from "@openzeppelin/contracts/mocks/token/ERC20Mock.sol";

/*//////////////////////////////////////////////////////////////
   C-7 (#358) — every escrow door, real proofs, a realistic MMR
//////////////////////////////////////////////////////////////*/

/// Gas ceilings for each door #358 names, so a regression fails the build. The co-signed unlocks
/// (real BLS + real Groth16) live in `UnlockGas.t.sol` beside the 1.6c baselines.
///
/// How each number is taken:
/// - The chain's MMR is seeded to 2^16 − 1 leaves first, so a door that appends pays the worst
///   append at that width (16 merges + the peak bag). A fresh tree would understate it.
/// - Every contract is cooled before the call, so storage reads are cold as in a fresh transaction.
/// - Execution gas only (`gasleft` delta around the call): no 21k intrinsic, no calldata.
/// - Measured on forge 1.7.1 (the CI pin), 2026-12-22. A ceiling is the first measure + ~10%, rounded
///   up; it is not lowered when a door gets cheaper.
///
/// | door (at MMR width 2^16 - 1, cold)        |  measured |   ceiling |
/// | ----------------------------------------- | --------- | --------- |
/// | AdManager.lockForOrder                    | 1,489,851 | 1,639,000 |
/// | OrderPortal.createOrder                   | 1,475,269 | 1,623,000 |
/// | AdManager.finalizeCancel                  |    36,956 |    39,000 |
/// | AdManager.dispute                         |   221,119 |   251,000 |
/// | AdManager.dispute (opens the request)     |   246,128 |   251,000 |
/// | AdManager.finalizeDispute (ruled no)      |   124,724 |   181,000 |
/// | AdManager.finalizeDispute (lapsed yes)    |   122,700 |   181,000 |
/// | OrderPortal.dispute (opens the request)   |   237,232 |   267,000 |
/// | OrderPortal.finalizeDispute (no ruling)   |    85,595 |   181,000 |
/// | OrderPortal.claimRefund                   |    39,460 |    45,000 |
/// | OrderPortal.finalizeRefund                |    31,598 |    45,000 |
/// | MerkleManager.appendOrderHash             | 1,353,454 | 1,489,000 |
///
/// Reading it: the worst-case append is ~1.35M of the two doors that open a leg (lock, create),
/// the only ones that append. Every door that ends a leg on its own clock (finalizeCancel,
/// finalizeDispute, refund) appends nothing and proves nothing, so it costs a transfer and a few
/// storage writes: finalizeCancel was 1,407,131 and finalizeDispute 1,518,266 when each appended
/// its leaf, and the order chain's refund was a 272,406 proof door (refundByCancel).
contract EscrowDoorGas is Test {
    AdManager internal adManager;
    OrderPortal internal portal;
    DisputeManager internal dm;
    IMerkleManagerFull internal adMmr;
    IMerkleManagerFull internal orderMmr;
    IVerifier internal groth16;
    MockKeyRegistry internal keyRegistry;
    ERC20Mock internal adToken;
    ERC20Mock internal orderToken;
    wNativeToken internal wNative;
    address internal hasher;

    address internal admin = makeAddr("admin");
    address internal maker = makeAddr("maker");
    address internal bridger = makeAddr("bridger");
    address internal recipient = makeAddr("recipient");
    address internal adRecipient = makeAddr("adRecipient");
    address internal arbiter = makeAddr("arbiter");
    address internal feePool = makeAddr("feePool");

    // The two legs share one EVM here; the peer chain ids only have to differ.
    uint256 internal constant ORDER_CHAIN = 111;
    uint256 internal constant AD_CHAIN = 222;
    string internal AD_ID;
    uint256 internal constant AMOUNT = 60 ether;
    uint64 internal constant CHALLENGE = 2 hours;

    /// The worst width to append at below 2^16: all 16 peaks merge on the next leaf.
    uint256 internal constant SEED_WIDTH = (1 << 16) - 1;

    // Ceilings, measured + ~10%. See the table above.
    uint256 internal constant LOCK_FOR_ORDER_CEILING = 1_639_000;
    uint256 internal constant CREATE_ORDER_CEILING = 1_623_000;
    uint256 internal constant FINALIZE_CANCEL_CEILING = 39_000;
    uint256 internal constant DISPUTE_CEILING = 251_000;
    uint256 internal constant FINALIZE_DISPUTE_CEILING = 181_000;
    uint256 internal constant ORDER_DISPUTE_CEILING = 267_000;
    uint256 internal constant REFUND_CEILING = 45_000;
    uint256 internal constant MMR_APPEND_CEILING = 1_489_000;

    function setUp() public {
        hasher = Artifacts.poseidon2();
        adMmr = Artifacts.merkleManager(admin, hasher);
        orderMmr = Artifacts.merkleManager(admin, hasher);
        groth16 = IVerifier(Artifacts.groth16Verifier());
        wNative = new wNativeToken("Wrapped Native Token", "WNATIVE", 18);
        keyRegistry = new MockKeyRegistry();
        keyRegistry.set(_b32(maker), true);
        adToken = new ERC20Mock();
        orderToken = new ERC20Mock();

        adManager = new AdManager(
            admin, IVerifier(address(groth16)), IMerkleManager(address(adMmr)), IwNativeToken(address(wNative))
        );
        portal = new OrderPortal(
            admin, IVerifier(address(groth16)), IMerkleManager(address(orderMmr)), IwNativeToken(address(wNative))
        );
        dm = new DisputeManager(admin, IwNativeToken(address(wNative)));

        vm.startPrank(admin);
        adMmr.setManager(address(adManager), true);
        adMmr.setManager(admin, true);
        orderMmr.setManager(address(portal), true);

        adManager.setKeyRegistry(keyRegistry);
        adManager.setPeerEscrow(ORDER_CHAIN, _b32(address(portal)));
        adManager.setTokenRoute(address(adToken), ORDER_CHAIN, _b32(address(orderToken)));
        adManager.setRootVerifier(ORDER_CHAIN, address(new MockRootVerifier(true)), bytes32(0), "");
        adManager.setRouteTiming(ORDER_CHAIN, RouteTiming.Timing(25 minutes, 1 hours));
        adManager.setDisputeManager(IDisputeManager(address(dm)));
        dm.setEscrow(address(adManager), true);
        dm.setArbiter(arbiter);
        dm.setDisputeParams(ORDER_CHAIN, Dispute.Params(CHALLENGE, 1 ether));

        portal.setPeerEscrow(AD_CHAIN, _b32(address(adManager)));
        portal.setTokenRoute(address(orderToken), AD_CHAIN, _b32(address(adToken)));
        portal.setRootVerifier(AD_CHAIN, address(new MockRootVerifier(true)), bytes32(0), "");
        portal.setRouteTiming(AD_CHAIN, RouteTiming.Timing(25 minutes, 1 hours));
        vm.stopPrank();

        adToken.mint(maker, 1_000 ether);
        vm.startPrank(maker);
        adToken.approve(address(adManager), type(uint256).max);
        AD_ID = adManager.createAd(
            adSalt("gas-ad"), address(adToken), 1_000 ether, ORDER_CHAIN, _b32(adRecipient), _b32(maker)
        );
        vm.stopPrank();

        orderToken.mint(bridger, 1_000 ether);
        vm.prank(bridger);
        orderToken.approve(address(portal), type(uint256).max);
    }

    /*//////////////////////////////////////////////////////////////
                            THE AD CHAIN
    //////////////////////////////////////////////////////////////*/

    function test_gas_lockForOrder() public {
        IAdManager.OrderParams memory p = _adParams(1);
        _prepare(adMmr);
        vm.prank(maker);
        uint256 g0 = gasleft();
        adManager.lockForOrder(p, 0);
        _check("AdManager.lockForOrder", g0 - gasleft(), LOCK_FOR_ORDER_CEILING);
    }

    function test_gas_finalizeCancel() public {
        IAdManager.OrderParams memory p = _lock(2);
        vm.warp(p.deadline);
        adManager.claimCancel(p);
        vm.warp(p.deadline + 1 hours);
        _prepare(adMmr);
        uint256 g0 = gasleft();
        adManager.finalizeCancel(p);
        _check("AdManager.finalizeCancel", g0 - gasleft(), FINALIZE_CANCEL_CEILING);
    }

    function test_gas_dispute() public {
        IAdManager.OrderParams memory p = _lock(3);
        uint256 bond = 1 ether;
        vm.deal(recipient, bond);
        vm.warp(p.deadline);
        adManager.claimCancel(p);
        _prepare(adMmr);
        vm.prank(recipient);
        uint256 g0 = gasleft();
        adManager.dispute{value: bond}(p, bytes32("evidence"));
        _check("AdManager.dispute", g0 - gasleft(), DISPUTE_CEILING);
    }

    /// The same door on an order nobody has requested a cancel for: the filing opens the request too.
    function test_gas_disputeOneCall() public {
        IAdManager.OrderParams memory p = _lock(5);
        uint256 bond = 1 ether;
        vm.deal(recipient, bond);
        vm.warp(p.deadline);
        _prepare(adMmr);
        vm.prank(recipient);
        uint256 g0 = gasleft();
        adManager.dispute{value: bond}(p, bytes32("evidence"));
        _check("AdManager.dispute (opens the request)", g0 - gasleft(), DISPUTE_CEILING);
    }

    /// The extension path's finalize: ruled "the trade proceeds", never collected.
    function test_gas_finalizeDisputeAfterALapsedExtension() public {
        IAdManager.OrderParams memory p = _lock(6);
        bytes32 h = _adHash(p);
        _fileAs(p, recipient);
        vm.prank(arbiter);
        dm.resolveDispute(h, Dispute.Outcome.TradeProceeds);
        vm.warp(adManager.disputeFinalizesAt(p));
        _prepare(adMmr);
        uint256 g0 = gasleft();
        adManager.finalizeDispute(p);
        _check("AdManager.finalizeDispute (lapsed extension)", g0 - gasleft(), FINALIZE_DISPUTE_CEILING);
    }

    /// The order chain's new doors: the maker's objection (opening the request) and its finalize.
    function test_gas_orderLegDisputeAndFinalize() public {
        DisputeManager dmO = new DisputeManager(admin, IwNativeToken(address(wNative)));
        vm.startPrank(admin);
        dmO.setEscrow(address(portal), true);
        dmO.setArbiter(arbiter);
        dmO.setDisputeParams(AD_CHAIN, Dispute.Params(CHALLENGE, 1 ether));
        portal.setDisputeManager(IDisputeManager(address(dmO)));
        vm.stopPrank();
        IOrderPortal.OrderParams memory p = _create(13);
        vm.warp(p.deadline);
        vm.deal(adRecipient, 1 ether);
        _prepare(orderMmr);
        vm.prank(adRecipient);
        uint256 g0 = gasleft();
        portal.dispute{value: 1 ether}(p, bytes32("evidence"));
        _check("OrderPortal.dispute (opens the request)", g0 - gasleft(), ORDER_DISPUTE_CEILING);
        vm.warp(portal.refundOpensAt(p));
        g0 = gasleft();
        portal.finalizeDispute(p);
        _check("OrderPortal.finalizeDispute (no ruling)", g0 - gasleft(), FINALIZE_DISPUTE_CEILING);
    }

    /// Ruled "no": the lock goes back to the ad and the bond pays the maker.
    function test_gas_finalizeDispute() public {
        IAdManager.OrderParams memory p = _lock(4);
        bytes32 h = _adHash(p);
        _fileAs(p, recipient);
        vm.prank(arbiter);
        dm.resolveDispute(h, Dispute.Outcome.MutualRefund);
        vm.warp(adManager.disputeFinalizesAt(p));
        _prepare(adMmr);
        uint256 g0 = gasleft();
        adManager.finalizeDispute(p);
        _check("AdManager.finalizeDispute (ruled no)", g0 - gasleft(), FINALIZE_DISPUTE_CEILING);
    }

    /// One append straight into the MerkleManager at 2^16 − 1 → 2^16, the worst case below 2^17.
    function test_gas_mmrAppendAtWidth2e16() public {
        _prepare(adMmr);
        vm.prank(admin);
        uint256 g0 = gasleft();
        adMmr.appendOrderHash(keccak256("leaf"), LeafDomain.ORDER);
        _check("MerkleManager.appendOrderHash (2^16 - 1 -> 2^16)", g0 - gasleft(), MMR_APPEND_CEILING);
        assertEq(adMmr.getWidth(), 1 << 16);
    }

    /*//////////////////////////////////////////////////////////////
                           THE ORDER CHAIN
    //////////////////////////////////////////////////////////////*/

    function test_gas_createOrder() public {
        IOrderPortal.OrderParams memory p = _orderParams(11);
        _prepare(orderMmr);
        vm.prank(bridger);
        uint256 g0 = gasleft();
        portal.createOrder(p);
        _check("OrderPortal.createOrder", g0 - gasleft(), CREATE_ORDER_CEILING);
    }

    /// The bridger's clock refund: no proof, no append.
    function test_gas_refund() public {
        IOrderPortal.OrderParams memory p = _create(12);
        vm.warp(p.deadline + 1 hours);
        _prepare(orderMmr);
        uint256 g0 = gasleft();
        portal.claimRefund(p);
        _check("OrderPortal.claimRefund", g0 - gasleft(), REFUND_CEILING);
        vm.warp(portal.refundOpensAt(p));
        g0 = gasleft();
        portal.finalizeRefund(p);
        _check("OrderPortal.finalizeRefund", g0 - gasleft(), REFUND_CEILING);
    }

    /*//////////////////////////////////////////////////////////////
                  THE SEEDING, AND PROOF THAT IT HOLDS
    //////////////////////////////////////////////////////////////*/

    /// The seeding writes a tree's state directly, so it must be a tree the library would have built:
    /// a real 7-leaf tree and a seeded copy of it take the same next leaf to the same root.
    function test_seedingMatchesARealTree() public {
        IMerkleManagerFull real = Artifacts.merkleManager(address(this), hasher);
        IMerkleManagerFull seeded = Artifacts.merkleManager(address(this), hasher);
        real.setManager(address(this), true);
        seeded.setManager(address(this), true);
        // Six appends after the genesis entry: seven entries, three peaks.
        for (uint256 i = 0; i < 6; i++) {
            real.appendOrderHash(keccak256(abi.encode(i)), i % 2);
        }
        assertEq(real.getWidth(), 7);
        uint256[] memory peaks = _peakIndexes(7);
        bytes32[] memory values = new bytes32[](peaks.length);
        for (uint256 i = 0; i < peaks.length; i++) {
            values[i] = real.getNode(peaks[i]);
        }
        _seed(seeded, 7, peaks, values, real.getRoot());
        assertEq(seeded.getSize(), real.getSize(), "size");
        assertEq(seeded.getRoot(), real.getRoot(), "root");

        real.appendOrderHash(keccak256("next"), 1);
        seeded.appendOrderHash(keccak256("next"), 1);
        assertEq(seeded.getRoot(), real.getRoot(), "a seeded tree appends exactly as a real one");
    }

    /*//////////////////////////////////////////////////////////////
                               HELPERS
    //////////////////////////////////////////////////////////////*/

    /// Seed `mmr` to `SEED_WIDTH` leaves and cool every contract a door touches.
    function _prepare(IMerkleManagerFull mmr) internal {
        uint256[] memory peaks = _peakIndexes(SEED_WIDTH);
        bytes32[] memory values = new bytes32[](peaks.length);
        for (uint256 i = 0; i < peaks.length; i++) {
            // Any field element: Poseidon2 costs the same whatever it hashes.
            values[i] = bytes32(uint256(keccak256(abi.encode("peak", i))) >> 4);
        }
        _seed(mmr, SEED_WIDTH, peaks, values, bytes32(uint256(1)));

        address[12] memory touched = [
            address(adManager),
            address(portal),
            address(dm),
            address(adMmr),
            address(orderMmr),
            address(groth16),
            address(keyRegistry),
            address(adToken),
            address(orderToken),
            address(wNative),
            hasher,
            address(adManager.rootVerifier(ORDER_CHAIN))
        ];
        for (uint256 i = 0; i < touched.length; i++) {
            vm.cool(touched[i]);
        }
    }

    // MerkleManager storage: `_tree` at slot 5 (after `admin`, `pendingAdmin`, the three-slot `_timelock`) = {root, size, width, hasher, hashes}.
    uint256 internal constant TREE_SLOT = 5;

    function _seed(IMerkleManagerFull mmr, uint256 width, uint256[] memory peaks, bytes32[] memory values, bytes32 root)
        internal
    {
        vm.store(address(mmr), bytes32(TREE_SLOT), root);
        vm.store(address(mmr), bytes32(TREE_SLOT + 1), bytes32((width << 1) - peaks.length));
        vm.store(address(mmr), bytes32(TREE_SLOT + 2), bytes32(width));
        for (uint256 i = 0; i < peaks.length; i++) {
            vm.store(address(mmr), keccak256(abi.encode(peaks[i], TREE_SLOT + 4)), values[i]);
        }
    }

    /// The library's own peak walk (`MMRPoseidon2._getPeakIndexes`), 1-based node indexes.
    function _peakIndexes(uint256 width) internal pure returns (uint256[] memory out) {
        uint256 n;
        for (uint256 b = width; b > 0; b &= b - 1) {
            n++;
        }
        out = new uint256[](n);
        uint8 maxHeight = 1;
        while ((1 << maxHeight) <= width) maxHeight++;
        uint256 count;
        uint256 running;
        for (uint256 i = maxHeight; i > 0; i--) {
            if (width & (1 << (i - 1)) != 0) {
                running += (1 << i) - 1;
                out[count++] = running;
            }
        }
    }

    function _check(string memory door, uint256 used, uint256 ceiling) internal pure {
        console2.log(door, used);
        assertLe(used, ceiling, door);
    }

    function _adParams(uint256 salt) internal view returns (IAdManager.OrderParams memory p) {
        p.orderChainToken = _b32(address(orderToken));
        p.adChainToken = _b32(address(adToken));
        p.amount = AMOUNT;
        p.bridger = _b32(bridger);
        p.orderChainId = ORDER_CHAIN;
        p.srcOrderPortal = _b32(address(portal));
        p.orderRecipient = _b32(recipient);
        p.adId = AD_ID;
        p.adCreator = _b32(maker);
        p.adRecipient = _b32(adRecipient);
        p.salt = salt;
        p.orderDecimals = 18;
        p.adDecimals = 18;
        p.deadline = block.timestamp + 1 days;
        p.adSettlementSigner = _b32(maker);
    }

    function _orderParams(uint256 salt) internal view returns (IOrderPortal.OrderParams memory p) {
        p.orderChainToken = _b32(address(orderToken));
        p.adChainToken = _b32(address(adToken));
        p.amount = AMOUNT;
        p.bridger = _b32(bridger);
        p.orderRecipient = _b32(recipient);
        p.adChainId = AD_CHAIN;
        p.adManager = _b32(address(adManager));
        p.adId = AD_ID;
        p.adCreator = _b32(maker);
        p.adRecipient = _b32(adRecipient);
        p.salt = salt;
        p.orderDecimals = 18;
        p.adDecimals = 18;
        p.deadline = block.timestamp + 1 days;
        p.adSettlementSigner = _b32(maker);
    }

    function _lock(uint256 salt) internal returns (IAdManager.OrderParams memory p) {
        p = _adParams(salt);
        vm.prank(maker);
        adManager.lockForOrder(p, 0);
    }

    function _create(uint256 salt) internal returns (IOrderPortal.OrderParams memory p) {
        p = _orderParams(salt);
        vm.prank(bridger);
        portal.createOrder(p);
    }

    function _fileAs(IAdManager.OrderParams memory p, address who) internal {
        uint256 bond = 1 ether;
        vm.deal(who, bond);
        if (block.timestamp < p.deadline) vm.warp(p.deadline);
        vm.prank(who);
        adManager.dispute{value: bond}(p, bytes32("evidence"));
    }

    function _adHash(IAdManager.OrderParams memory p) internal view returns (bytes32) {
        return OrderHash.digest(
            OrderHash.Order({
                orderChainToken: p.orderChainToken,
                adChainToken: p.adChainToken,
                amount: p.amount,
                bridger: p.bridger,
                orderChainId: p.orderChainId,
                orderPortal: p.srcOrderPortal,
                orderRecipient: p.orderRecipient,
                adChainId: block.chainid,
                adManager: _b32(address(adManager)),
                adId: p.adId,
                adCreator: p.adCreator,
                adRecipient: p.adRecipient,
                salt: p.salt,
                orderDecimals: p.orderDecimals,
                adDecimals: p.adDecimals,
                deadline: p.deadline,
                adSettlementSigner: p.adSettlementSigner,
                lpFeeBps: p.lpFeeBps,
                protocolFeeBps: p.protocolFeeBps
            })
        );
    }

    function _b32(address a) internal pure returns (bytes32) {
        return bytes32(uint256(uint160(a)));
    }
}
