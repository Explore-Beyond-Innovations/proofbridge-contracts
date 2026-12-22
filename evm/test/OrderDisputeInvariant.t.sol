// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.34;

import {Artifacts, IMerkleManagerFull} from "test/utils/Artifacts.sol";
import {Test} from "forge-std/Test.sol";
import {IEscrow} from "src/interfaces/IEscrow.sol";
import {IOrderPortal} from "src/interfaces/IOrderPortal.sol";
import {IDisputeManager} from "src/interfaces/IDisputeManager.sol";
import {IVerifier} from "src/interfaces/IVerifier.sol";
import {IMerkleManager} from "src/interfaces/IMerkleManager.sol";
import {IwNativeToken, wNativeToken} from "src/wNativeToken.sol";
import {OrderPortal} from "src/OrderPortal.sol";
import {DisputeManager} from "src/DisputeManager.sol";
import {Dispute} from "src/libraries/Dispute.sol";
import {RouteTiming} from "src/libraries/RouteTiming.sol";
import {FieldElement} from "src/libraries/FieldElement.sol";
import {Genesis} from "src/libraries/Genesis.sol";
import {MockVerifier} from "test/mocks/MockVerifier.sol";
import {MockRootVerifier} from "./mocks/MockRootVerifier.sol";
import {ERC20Mock} from "@openzeppelin/contracts/mocks/token/ERC20Mock.sol";
import {statusOf} from "test/utils/OrderStatus.sol";

/*//////////////////////////////////////////////////////////////
   The order chain's dispute path, over arbitrary sequences
//////////////////////////////////////////////////////////////*/

/// The ad leg's campaigns (`DisputeInvariant`, `EscrowConservation`) never touch the OrderPortal's
/// request, objection and extension. This one drives only those: deposits, refund requests, objections
/// by anyone, every ruling, suspensions, unlocks before the deadline and inside an extension, and
/// both finalizes. It holds four things over every sequence:
///
///   1. conservation: the portal holds exactly the live deposits, and each deposit ends with exactly
///      one of its two owners (the maker's recipient by an unlock, the bridger by the clock);
///   2. the bond: the module holds exactly the open disputes' bonds plus its credits;
///   3. no stuck order: every disputed order's clock exit is bounded, and at the end of every run each
///      live order is closed by the clock alone, with no arbiter;
///   4. the arbiter moves no principal: no ruling changes any balance.
contract OrderPortalDisputeInvariantTest is Test {
    OrderPortal internal portal;
    DisputeManager internal dm;
    wNativeToken internal wNative;
    ERC20Mock internal orderToken;

    address internal admin = makeAddr("admin");
    address internal bridger = makeAddr("bridger");
    address internal adRecipient = makeAddr("adRecipient"); // the maker's payout on this chain
    address internal stranger = makeAddr("stranger");
    address internal arbiter = makeAddr("arbiter");
    address internal adManager = makeAddr("adManager");
    bytes32 internal adToken = bytes32(uint256(uint160(makeAddr("adToken"))));

    uint256 internal constant AD_CHAIN = 11155111;
    uint256 internal constant AMOUNT = 1 ether;
    uint256 internal constant START = 1_000_000 ether;
    uint64 internal constant BUFFER = 1 hours;
    uint64 internal constant CHALLENGE = 2 hours;
    uint128 internal constant BOND = 1 ether;
    uint256 internal constant MAX_ORDERS = 48;
    /// Kept free for the one step that lands every ending, so random creates never crowd it out.
    uint256 internal constant RESERVED = 8;

    IOrderPortal.OrderParams[] internal orders;
    bytes32[] internal hashes;
    /// Ghosts.
    uint256 internal filled;
    uint256 internal cancelled;
    mapping(bytes32 => uint256) internal filedAt;
    mapping(bytes32 => address) internal objectorOf;
    uint256 internal rulings;
    uint256 internal rulingsThatMovedFunds;
    uint256 internal bondsToObjector;
    uint256 internal bondsToBridger;
    uint256 internal arbiterNonce;

    OrderDisputeHandler internal handler;

    function setUp() public {
        IMerkleManagerFull mmr = Artifacts.merkleManager(admin, Artifacts.poseidon2());
        wNative = new wNativeToken("Wrapped Native Token", "WNATIVE", 18);
        portal = new OrderPortal(
            admin,
            IVerifier(address(new MockVerifier(true))),
            IMerkleManager(address(mmr)),
            IwNativeToken(address(wNative))
        );
        dm = new DisputeManager(admin, IwNativeToken(address(wNative)));
        orderToken = new ERC20Mock();

        vm.startPrank(admin);
        mmr.setManager(address(portal), true);
        portal.setRootVerifier(AD_CHAIN, address(new MockRootVerifier(true)), bytes32(0), "");
        portal.setRouteTiming(AD_CHAIN, RouteTiming.Timing(25 minutes, BUFFER));
        portal.setPeerEscrow(AD_CHAIN, bytes32(uint256(uint160(adManager))));
        portal.setTokenRoute(address(orderToken), AD_CHAIN, adToken);
        portal.setDisputeManager(IDisputeManager(address(dm)));
        dm.setEscrow(address(portal), true);
        dm.setArbiter(arbiter);
        dm.setDisputeParams(AD_CHAIN, Dispute.Params(CHALLENGE, BOND));
        vm.stopPrank();

        orderToken.mint(bridger, START);
        vm.prank(bridger);
        orderToken.approve(address(portal), type(uint256).max);

        handler = new OrderDisputeHandler(this);
        targetContract(address(handler));
    }

    /*//////////////////// what the handler may do ////////////////////*/

    function handlerCreate(uint256 seed) external returns (uint256 i) {
        require(orders.length < MAX_ORDERS - RESERVED, "full");
        i = _create(seed);
    }

    function _create(uint256 seed) internal returns (uint256 i) {
        require(orders.length < MAX_ORDERS, "full");
        IOrderPortal.OrderParams memory p;
        p.orderChainToken = bytes32(uint256(uint160(address(orderToken))));
        p.adChainToken = adToken;
        p.amount = AMOUNT;
        p.bridger = bytes32(uint256(uint160(bridger)));
        p.orderRecipient = bytes32(uint256(uint160(makeAddr("order-recipient"))));
        p.adChainId = AD_CHAIN;
        p.adManager = bytes32(uint256(uint160(adManager)));
        p.adId = "ad";
        p.adCreator = bytes32(uint256(0xACAC));
        p.adRecipient = bytes32(uint256(uint160(adRecipient)));
        p.salt = orders.length + 1;
        p.orderDecimals = 18;
        p.adDecimals = 18;
        // Inside the longest order window (2 days), so no create is refused for its deadline.
        p.deadline = block.timestamp + 1 hours + seed % 1 days;
        p.adSettlementSigner = p.adCreator;
        vm.prank(bridger);
        bytes32 h = portal.createOrder(p);
        orders.push(p);
        hashes.push(h);
        i = orders.length - 1;
    }

    /// The co-signed unlock: before the deadline, or inside a granted extension. Anyone sends it.
    function handlerUnlock(uint256 pick) external returns (bool wasDisputed) {
        uint256 i = _pickInTime(pick);
        wasDisputed = _status(i) == IEscrow.Status.Disputed;
        address objector = objectorOf[hashes[i]];
        uint256 before = objector.balance;
        vm.prank(stranger);
        portal.unlock(orders[i], _nullifier(i), bytes32(uint256(1)), Genesis.ROOT, hex"", hex"");
        filled++;
        if (wasDisputed) {
            require(objector.balance == before + BOND, "a used extension did not return the bond");
            bondsToObjector++;
        }
    }

    function handlerRequest(uint256 pick) external {
        uint256 i = _pick(pick, _mask(IEscrow.Status.Open));
        _warpTo(orders[i].deadline);
        vm.prank(stranger); // a request is anyone's to send
        portal.claimRefund(orders[i]);
    }

    function handlerFinalizeRefund(uint256 pick) external {
        uint256 i = _pick(pick, _mask(IEscrow.Status.Claimed));
        _warpTo(portal.refundOpensAt(orders[i]));
        portal.finalizeRefund(orders[i]);
        cancelled++;
    }

    /// An objection by anyone: a stranger, the maker's side, or the bridger itself. On an `Open` order
    /// the one call opens the request too.
    function handlerObject(uint256 pick, uint8 whoSeed) external returns (uint8 who) {
        uint256 i = _pick(pick, _mask(IEscrow.Status.Open) | _mask(IEscrow.Status.Claimed));
        who = whoSeed % 3;
        _object(i, who);
    }

    function _object(uint256 i, uint8 who) internal {
        address objector = [stranger, adRecipient, bridger][who];
        _warpTo(orders[i].deadline);
        vm.deal(objector, objector.balance + BOND);
        vm.prank(objector);
        portal.dispute{value: BOND}(orders[i], bytes32("e"));
        filedAt[hashes[i]] = block.timestamp;
        objectorOf[hashes[i]] = objector;
    }

    function handlerRule(uint256 pick, uint8 outcome) external {
        _rule(_pick(pick, _mask(IEscrow.Status.Disputed)), Dispute.Outcome(outcome % 3));
    }

    /// The arbiter rules; every balance in the campaign is compared across the call.
    function _rule(uint256 i, Dispute.Outcome outcome) internal {
        bytes32 before = _money();
        vm.prank(arbiter);
        dm.resolveDispute(hashes[i], outcome);
        rulings++;
        if (_money() != before) rulingsThatMovedFunds++;
    }

    /// Suspend the arbiter and name a new one: an extension its yes started, still running, ends here.
    function handlerSuspend() external {
        vm.prank(admin);
        dm.suspendArbiter();
        vm.warp(block.timestamp + 1);
        arbiter = makeAddr(string.concat("arbiter", vm.toString(++arbiterNonce)));
        vm.prank(admin);
        dm.setArbiter(arbiter);
    }

    /// Run the dispute out and finalize: the refund goes ahead, and the bond goes where the standing
    /// ruling says. Returns that ruling.
    function handlerFinalizeDispute(uint256 pick) external returns (uint8 outcome) {
        outcome = _finalizeDispute(_pick(pick, _mask(IEscrow.Status.Disputed)));
    }

    function _finalizeDispute(uint256 i) internal returns (uint8 outcome) {
        _warpTo(portal.refundOpensAt(orders[i]));
        (Dispute.Outcome o,,) = dm.outcomeOf(hashes[i]);
        address objector = objectorOf[hashes[i]];
        uint256 objectorBefore = objector.balance;
        uint256 bridgerBefore = bridger.balance;
        portal.finalizeDispute(orders[i]);
        cancelled++;
        // The bond follows the answer: a no pays the bridger it held up; a yes or silence returns it.
        if (o != Dispute.Outcome.MutualRefund || objector == bridger) {
            require(objector.balance == objectorBefore + BOND, "the bond did not return to the objector");
            if (o != Dispute.Outcome.MutualRefund) bondsToObjector++;
            else bondsToBridger++;
        } else {
            require(bridger.balance == bridgerBefore + BOND, "the bond did not pay the bridger");
            require(objector.balance == objectorBefore, "the objector was paid too");
            bondsToBridger++;
        }
        outcome = uint8(o);
    }

    /// Every ending in one step, so each is reached in every run: a no, an unused yes, silence, a yes
    /// used inside its extension, and a yes whose arbiter is then suspended.
    function handlerEveryEnding(uint256 seed) external returns (uint8[4] memory finalized) {
        uint256 i = _create(seed);
        _object(i, 0);
        _rule(i, Dispute.Outcome.MutualRefund);
        finalized[0] = _finalizeDispute(i);

        i = _create(seed + 1);
        _object(i, 1);
        _rule(i, Dispute.Outcome.TradeProceeds);
        finalized[1] = _finalizeDispute(i);

        i = _create(seed + 2);
        _object(i, 2);
        finalized[2] = _finalizeDispute(i);

        i = _create(seed + 3);
        _object(i, 0);
        _rule(i, Dispute.Outcome.TradeProceeds);
        uint256 extensionEnds = vm.getBlockTimestamp() + Dispute.EXTENSION_PERIOD;
        this.handlerSuspend();
        (, uint64 requestEnds) = portal.claims(hashes[i]);
        require(
            portal.refundOpensAt(orders[i]) == (extensionEnds > requestEnds ? extensionEnds : requestEnds),
            "a suspension shortened a granted extension"
        );
        finalized[3] = _finalizeDispute(i);
        require(finalized[3] == uint8(Dispute.Outcome.TradeProceeds), "the answer on record changed");

        i = _create(seed + 4);
        _object(i, 1);
        _rule(i, Dispute.Outcome.TradeProceeds);
        (uint256 from,) = dm.extensionWindow(hashes[i]);
        _warpTo(from);
        this.handlerUnlock(i);
    }

    function handlerPauseFor(uint32 secs) external {
        vm.prank(admin);
        portal.pause();
        vm.warp(block.timestamp + secs % 1 days);
        vm.prank(admin);
        portal.unpause();
    }

    function handlerWarp(uint32 by) external {
        vm.warp(block.timestamp + by % 2 days);
    }

    /*//////////////////////////// helpers ////////////////////////////*/

    function _status(uint256 i) internal view returns (IEscrow.Status) {
        return statusOf(address(portal), hashes[i]);
    }

    function _mask(IEscrow.Status s) internal pure returns (uint256) {
        return 1 << uint256(s);
    }

    function _pick(uint256 pick, uint256 mask) internal view returns (uint256) {
        uint256 n = orders.length;
        require(n > 0, "none");
        for (uint256 k = 0; k < n; k++) {
            uint256 i = (pick % n + k) % n;
            if (mask & _mask(_status(i)) != 0) return i;
        }
        revert("no order in that state");
    }

    /// An order whose unlock is open now: `Open` before its deadline, or `Disputed` inside an extension.
    function _pickInTime(uint256 pick) internal view returns (uint256) {
        uint256 n = orders.length;
        for (uint256 k = 0; k < n; k++) {
            uint256 i = (pick % n + k) % n;
            IEscrow.Status st = _status(i);
            if (st == IEscrow.Status.Open && block.timestamp < orders[i].deadline) return i;
            if (st != IEscrow.Status.Disputed) continue;
            (uint256 from, uint256 until) = dm.extensionWindow(hashes[i]);
            if (block.timestamp >= from && block.timestamp < until) return i;
        }
        revert("nothing in time");
    }

    function _warpTo(uint256 t) internal {
        if (block.timestamp < t) vm.warp(t);
    }

    function _nullifier(uint256 i) internal pure returns (bytes32) {
        return bytes32(uint256(keccak256(abi.encode("order-dispute-nullifier", i))) % FieldElement.prime());
    }

    function _liveCount() internal view returns (uint256 n) {
        for (uint256 i = 0; i < hashes.length; i++) {
            IEscrow.Status st = _status(i);
            if (st == IEscrow.Status.Open || st == IEscrow.Status.Claimed || st == IEscrow.Status.Disputed) n++;
        }
    }

    /// Every balance a ruling could touch: the deposits, each party's tokens and native, the bonds.
    function _money() internal view returns (bytes32) {
        return keccak256(
            abi.encode(
                orderToken.balanceOf(address(portal)),
                orderToken.balanceOf(bridger),
                orderToken.balanceOf(adRecipient),
                orderToken.balanceOf(stranger),
                orderToken.balanceOf(arbiter),
                wNative.balanceOf(address(dm)),
                bridger.balance,
                adRecipient.balance,
                stranger.balance,
                arbiter.balance,
                dm.claimable(bridger) + dm.claimable(adRecipient) + dm.claimable(stranger)
            )
        );
    }

    /*//////////////////////// the invariants ////////////////////////*/

    /// The portal holds exactly the live deposits: nothing stranded, nothing owed that it lacks.
    function invariant_portalHoldsExactlyTheLiveDeposits() public view {
        uint256 credits =
            portal.claimable(bridger, address(orderToken)) + portal.claimable(adRecipient, address(orderToken));
        assertEq(
            orderToken.balanceOf(address(portal)), _liveCount() * AMOUNT + credits, "portal holds other than it owes"
        );
        assertEq(portal.inFlightOf(bytes32(uint256(uint160(bridger)))), _liveCount(), "in-flight count drifted");
    }

    /// Each deposit ends with exactly one owner: the maker's recipient by an unlock, or the bridger by
    /// the clock. No objector and no arbiter ever holds a deposit.
    function invariant_everyDepositEndsWithOneOfItsTwoOwners() public view {
        assertEq(orders.length, _liveCount() + filled + cancelled, "an order ended twice or not at all");
        assertEq(
            orderToken.balanceOf(adRecipient), filled * AMOUNT, "the maker's recipient holds other than the unlocks"
        );
        assertEq(
            orderToken.balanceOf(bridger),
            START - (_liveCount() + filled) * AMOUNT,
            "the bridger holds other than its refunds"
        );
        assertEq(orderToken.balanceOf(stranger) + orderToken.balanceOf(arbiter), 0, "a third party holds a deposit");
        assertEq(orderToken.balanceOf(address(dm)), 0, "the module holds a deposit");
    }

    /// The module holds exactly the open disputes' bonds plus its credits, and an order is `Disputed`
    /// if and only if the module has its record.
    function invariant_theModuleHoldsExactlyTheOpenBonds() public view {
        uint256 open;
        for (uint256 i = 0; i < hashes.length; i++) {
            bool disputed = _status(i) == IEscrow.Status.Disputed;
            assertEq(disputed, dm.isDisputed(hashes[i]), "escrow and module disagree");
            if (disputed) open++;
        }
        uint256 credits = dm.claimable(bridger) + dm.claimable(adRecipient) + dm.claimable(stranger);
        assertEq(wNative.balanceOf(address(dm)), open * BOND + credits, "the module holds other than its bonds");
        assertEq(address(dm).balance, 0, "raw native rests in the module");
    }

    /// The arbiter's only power is an extension: no ruling moved any balance.
    function invariant_noRulingMovesFunds() public view {
        assertEq(rulingsThatMovedFunds, 0, "a ruling moved funds");
    }

    /// No arbiter can hold a refund for good: a disputed order's clock exit is never later than its
    /// filing plus the dispute period plus one extension, and never earlier than the request's wait.
    function invariant_aDisputedOrdersExitIsBounded() public view {
        for (uint256 i = 0; i < hashes.length; i++) {
            if (_status(i) != IEscrow.Status.Disputed) continue;
            uint256 at = portal.refundOpensAt(orders[i]);
            (, uint64 requestEnds) = portal.claims(hashes[i]);
            assertGe(at, requestEnds, "a dispute could finalize before the request's own wait");
            assertGe(requestEnds, orders[i].deadline + BUFFER, "a request ended before deadline + buffer");
            uint256 latest = filedAt[hashes[i]] + CHALLENGE + Dispute.EXTENSION_PERIOD;
            assertLe(at, latest > requestEnds ? latest : requestEnds, "the arbiter can hold a refund past its bound");
        }
    }

    /// Vacuity, then the stuck-order check: with the arbiter gone for good, the clock alone closes
    /// every live order and empties both contracts.
    function afterInvariant() public {
        assertGt(handler.unlocksInExtension(), 0, "no unlock landed inside an extension");
        assertGt(handler.unlocks(), handler.unlocksInExtension(), "no unlock landed before a deadline");
        assertGt(handler.refunds(), 0, "no unobjected refund finalized");
        assertGt(handler.finalizedAs(uint8(Dispute.Outcome.None)), 0, "no dispute finalized unruled");
        assertGt(handler.finalizedAs(uint8(Dispute.Outcome.MutualRefund)), 0, "no dispute finalized on a no");
        assertGt(handler.finalizedAs(uint8(Dispute.Outcome.TradeProceeds)), 0, "no dispute finalized on an unused yes");
        assertGt(handler.suspensions(), 0, "the arbiter was never suspended");
        assertGt(rulings, 0, "the arbiter never ruled");
        assertGt(bondsToObjector, 0, "no bond returned to its objector");
        assertGt(bondsToBridger, 0, "no bond paid the bridger");
        for (uint8 w = 0; w < 3; w++) {
            assertGt(handler.objectionsBy(w), 0, "one kind of objector never filed");
        }

        _closeEverythingByTheClock();
    }

    function _closeEverythingByTheClock() internal {
        vm.prank(admin);
        dm.suspendArbiter(); // no arbiter from here on
        for (uint256 i = 0; i < hashes.length; i++) {
            IEscrow.Status st = _status(i);
            if (st == IEscrow.Status.Open) {
                _warpTo(orders[i].deadline);
                portal.claimRefund(orders[i]);
                st = IEscrow.Status.Claimed;
            }
            if (st == IEscrow.Status.Claimed) {
                _warpTo(portal.refundOpensAt(orders[i]));
                portal.finalizeRefund(orders[i]);
                cancelled++;
            } else if (st == IEscrow.Status.Disputed) {
                _warpTo(portal.refundOpensAt(orders[i]));
                portal.finalizeDispute(orders[i]);
                cancelled++;
            }
        }
        assertEq(_liveCount(), 0, "an order has no clock exit");
        assertEq(orderToken.balanceOf(address(portal)), 0, "a deposit is stuck in the portal");
        assertEq(wNative.balanceOf(address(dm)), 0, "a bond is stuck in the module");
        assertEq(
            orderToken.balanceOf(bridger) + orderToken.balanceOf(adRecipient), START, "a deposit left its two owners"
        );
    }

    /*//////////////////// the harness reaches its states ////////////////////*/

    /// Each step lands from a fresh campaign, and the end-of-run sweep closes what is left.
    function test_everyEndingIsReachable_andTheClockClosesTheRest() public {
        handler.everyEnding(7);
        assertEq(handler.finalizedAs(uint8(Dispute.Outcome.None)), 1, "silence");
        assertEq(handler.finalizedAs(uint8(Dispute.Outcome.MutualRefund)), 1);
        assertEq(
            handler.finalizedAs(uint8(Dispute.Outcome.TradeProceeds)),
            2,
            "the unused yes, and the one whose arbiter was suspended"
        );
        assertEq(handler.unlocksInExtension(), 1);
        assertEq(rulings, 4);

        handler.create(1); // order 5: unlocked before its deadline
        handler.unlock(5);
        handler.create(2); // order 6: requested and refunded
        handler.request(6);
        handler.finalizeRefund(6);
        handler.create(3); // order 7: left disputed, ruled yes
        handler.object(7, 0);
        handler.rule(7, uint8(Dispute.Outcome.TradeProceeds));
        handler.create(4); // order 8: left open
        handler.create(5); // order 9: left requested
        handler.request(9);

        invariant_portalHoldsExactlyTheLiveDeposits();
        invariant_everyDepositEndsWithOneOfItsTwoOwners();
        invariant_theModuleHoldsExactlyTheOpenBonds();
        invariant_noRulingMovesFunds();
        invariant_aDisputedOrdersExitIsBounded();
        afterInvariant();
    }

    /// A handler that swallowed every revert would leave the invariants green over nothing.
    function test_theHandlerObjectsForReal() public {
        handler.create(1);
        handler.object(0, 0);
        assertEq(handler.objectionsBy(0), 1, "the objection did not land");
        assertEq(uint8(_status(0)), uint8(IEscrow.Status.Disputed));
        assertEq(wNative.balanceOf(address(dm)), BOND);
    }
}

/// Drives the order chain's dispute surface, swallowing reverts so only successful paths shape state,
/// and counting every success so `afterInvariant` can tell a campaign that explored from one that did not.
contract OrderDisputeHandler {
    OrderPortalDisputeInvariantTest internal immutable t;

    uint256 public unlocks;
    uint256 public unlocksInExtension;
    uint256 public refunds;
    uint256 public suspensions;
    mapping(uint8 => uint256) public finalizedAs;
    mapping(uint8 => uint256) public objectionsBy;
    bool internal everyEndingLanded;

    constructor(OrderPortalDisputeInvariantTest t_) {
        t = t_;
    }

    function create(uint256 seed) external {
        try t.handlerCreate(seed) {} catch {}
    }

    function unlock(uint256 pick) external {
        try t.handlerUnlock(pick) returns (bool wasDisputed) {
            unlocks++;
            if (wasDisputed) unlocksInExtension++;
        } catch {}
    }

    function request(uint256 pick) external {
        try t.handlerRequest(pick) {} catch {}
    }

    function finalizeRefund(uint256 pick) external {
        try t.handlerFinalizeRefund(pick) {
            refunds++;
        } catch {}
    }

    function object(uint256 pick, uint8 who) external {
        try t.handlerObject(pick, who) returns (uint8 by) {
            objectionsBy[by]++;
        } catch {}
    }

    function rule(uint256 pick, uint8 outcome) external {
        try t.handlerRule(pick, outcome) {} catch {}
    }

    function suspend() external {
        try t.handlerSuspend() {
            suspensions++;
        } catch {}
    }

    function finalizeDispute(uint256 pick) external {
        try t.handlerFinalizeDispute(pick) returns (uint8 outcome) {
            finalizedAs[outcome]++;
        } catch {}
    }

    function everyEnding(uint256 seed) external {
        if (everyEndingLanded) return;
        try t.handlerEveryEnding(seed) returns (uint8[4] memory finalized) {
            everyEndingLanded = true;
            for (uint256 k = 0; k < 4; k++) {
                finalizedAs[finalized[k]]++;
            }
            objectionsBy[0] += 2;
            objectionsBy[1] += 2;
            objectionsBy[2] += 1;
            suspensions++;
            unlocks++;
            unlocksInExtension++;
        } catch {}
    }

    function pauseFor(uint32 secs) external {
        try t.handlerPauseFor(secs) {} catch {}
    }

    function warp(uint32 by) external {
        try t.handlerWarp(by) {} catch {}
    }
}
