// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.34;

import {adSalt} from "./utils/AdIds.sol";
import {Artifacts, IMerkleManagerFull} from "test/utils/Artifacts.sol";
import {Test} from "forge-std/Test.sol";
import {IEscrow} from "src/interfaces/IEscrow.sol";
import {IAdManager} from "src/interfaces/IAdManager.sol";
import {IOrderPortal} from "src/interfaces/IOrderPortal.sol";
import {IAdminTimelock} from "src/interfaces/IAdminTimelock.sol";
import {IDisputeManager} from "src/interfaces/IDisputeManager.sol";
import {IRootVerifier} from "src/interfaces/IRootVerifier.sol";
import {IVerifier} from "src/interfaces/IVerifier.sol";
import {IMerkleManager} from "src/interfaces/IMerkleManager.sol";
import {IwNativeToken, wNativeToken} from "src/wNativeToken.sol";
import {AdManager} from "src/AdManager.sol";
import {OrderPortal} from "src/OrderPortal.sol";
import {DisputeManager} from "src/DisputeManager.sol";
import {Dispute} from "src/libraries/Dispute.sol";
import {FieldElement} from "src/libraries/FieldElement.sol";
import {Genesis} from "src/libraries/Genesis.sol";
import {RootVerifierRegistry} from "src/libraries/RootVerifierRegistry.sol";
import {RouteTiming} from "src/libraries/RouteTiming.sol";
import {TwoStepAdmin} from "src/libraries/TwoStepAdmin.sol";
import {MockVerifier} from "test/mocks/MockVerifier.sol";
import {MockKeyRegistry} from "./mocks/MockKeyRegistry.sol";
import {MockRootVerifier} from "./mocks/MockRootVerifier.sol";
import {ERC20Mock} from "@openzeppelin/contracts/mocks/token/ERC20Mock.sol";

/*//////////////////////////////////////////////////////////////
     Which root is believed, over arbitrary sequences
//////////////////////////////////////////////////////////////*/

/// Random sequences of admin and stranger calls against both real escrows: verifier changes proposed,
/// executed and cancelled with every kind of sample, the brake, orders opened, unlocked, requested,
/// objected to, ruled on and finalized, and the clock stepped to exact boundary seconds. A short model
/// of the rules predicts every call; the first wrong prediction lands in `broken`. It holds:
///
///   1. the wait: no verifier comes in under 24 hours, and under 7 days unless the route is paused and
///      a sample is given;
///   2. the sample: a sample that fails (not a root a trade paid under, the genesis root, or one the
///      new verifier refuses) is refused, however long the proposal waited;
///   3. the pause: a route with no verifier never unlocks and never finalizes;
///   4. the hold: for 24 hours after a verifier is back nothing finalizes, and requests stay open to objection;
///   5. the views (`routePaused`, `routeHeldUntil`, `rootVerifierBackAt`, `rootVerifier`) equal the model;
///   6. a stranger changes nothing, except by sending a change the admin proposed, once it is ripe;
///   7. the book of accepted roots only grows, and only by an unlock that paid.
///
/// The root verifiers are stubs: what a real verifier accepts is `RoutePause.t.sol`'s subject.
contract RootVerifierRouteInvariantTest is Test {
    RouteHandler internal h;
    uint256 internal constant WINDOW = 6;

    function setUp() public {
        vm.warp(1_700_000_000);
        h = new RouteHandler();
        targetContract(address(h));
    }

    /// One campaign for both escrows. After every call: its prediction, the route's views, and a moving
    /// window over the book, the proposals and the orders (the call's own entries were checked in it).
    function invariant_routeFollowsItsRules() public view {
        assertEq(h.broken(), "");
        assertEq(h.sweep(0, WINDOW), "", "AdManager");
        assertEq(h.sweep(1, WINDOW), "", "OrderPortal");
    }

    /// Every run must reach the states the rules are about, or they were checked over nothing.
    function afterInvariant() public {
        _writeStats();
        // Everything, once more, in full.
        assertEq(h.sweep(0, type(uint256).max), "", "AdManager");
        assertEq(h.sweep(1, type(uint256).max), "", "OrderPortal");
        assertGt(h.done(uint256(RouteHandler.Act.Brake)), 3, "the brake was not pulled twice on each escrow");
        assertGt(h.fastChanges(), 1, "no verifier came back the fast way on each escrow");
        assertGt(h.slowChanges(), 1, "no verifier came in the long way on each escrow");
        assertGt(h.samplesRefused(), 5, "too few failing samples were offered");
        assertGt(h.oneSecondEarly(), 5, "too few calls landed one second early");
        assertGt(h.onTheSecond(), 3, "too few calls landed on the very second");
        assertGt(h.done(uint256(RouteHandler.Act.Unlock)), 1, "no trade paid on each escrow");
        assertGt(h.done(uint256(RouteHandler.Act.Finalize)), 1, "nothing finalized on each escrow");
        assertGt(h.refused(uint256(RouteHandler.Act.Stranger)), 0, "no stranger ever tried");
        assertGt(h.refusedWhilePaused(), 1, "a paused route was never asked for anything");
        assertGt(h.refusedInTheHold(), 3, "no finalize was tried inside the hold");
    }

    /// With `INVARIANT_STATS` naming a file, append this run's counts to it: how the numbers in a
    /// campaign report are made. Off otherwise.
    function _writeStats() internal {
        string memory path = vm.envOr("INVARIANT_STATS", string(""));
        if (bytes(path).length == 0) return;
        string[] memory cmd = new string[](3);
        cmd[0] = "sh";
        cmd[1] = "-c";
        cmd[2] = string.concat("echo '", h.stats(), "' >> '", path, "'");
        vm.ffi(cmd);
    }
}

/// Says yes to a root whose last bit is 0: a verifier that passes some samples and fails others.
contract EvenRootVerifier is IRootVerifier {
    function isRootValid(uint256, bytes32 root, bytes calldata) external pure returns (bool) {
        return uint256(root) & 1 == 0;
    }
}

contract RouteHandler is Test {
    enum Act {
        Propose,
        Execute,
        Cancel,
        Brake,
        Stranger,
        Open,
        Unlock,
        Request,
        Object,
        Rule,
        Finalize
    }

    /// The model of one escrow's route.
    struct Route {
        address verifier;
        uint64 backAt;
        uint64 brakedAt;
        bool paused;
    }

    struct Proposal {
        uint64 madeAt;
        uint64 eta;
        bool exists;
    }

    /// One verifier change, as it is sent.
    struct Change {
        bytes data;
        address verifier;
        bytes32 root;
    }

    /// The model of one order's leg.
    struct Ord {
        IEscrow.Status status;
        uint64 deadline;
        uint64 finalizeAt;
        /// The arbiter's time: the period's end, then the moment of its answer.
        uint64 answerBy;
        Dispute.Outcome ruling;
    }

    uint256 public constant PEER = 11155111;
    /// A chain no verifier was ever set for.
    uint256 public constant UNWIRED = 4242;

    // The rules' numbers, written out here and not read from the contracts.
    uint256 internal constant SHORT_WAIT = 24 hours;
    uint256 internal constant LONG_WAIT = 7 days;
    uint256 internal constant GRACE = 14 days;
    uint256 internal constant HOLD = 24 hours;
    uint256 internal constant EXTENSION = 24 hours;
    uint64 internal constant BUFFER = 1 hours;
    uint64 internal constant CHALLENGE = 6 hours;
    uint128 internal constant BOND = 1 ether;
    uint256 internal constant AMOUNT = 1 ether;
    uint256 internal constant NEVER = type(uint256).max;

    uint256 internal constant MAX_ORDERS = 48;
    /// Kept free for the one step that tells a whole story, so random opens never crowd it out.
    uint256 internal constant RESERVED = 4;
    uint256 internal constant MAX_ROOTS = 32;
    uint256 internal constant MAX_CHANGES = 40;

    AdManager public adManager;
    OrderPortal public portal;
    DisputeManager[2] internal dm;
    ERC20Mock internal adToken;
    ERC20Mock internal orderToken;
    string internal adId;
    /// Two that accept every root, one that accepts none, one that accepts even roots.
    address[4] public verifiers;

    address internal admin = makeAddr("admin");
    address internal stranger = makeAddr("stranger");
    address internal maker = makeAddr("maker");
    address internal bridger = makeAddr("bridger");
    address internal arbiter = makeAddr("arbiter");
    address internal recipient = makeAddr("recipient");
    address internal adRecipient = makeAddr("adRecipient");

    string public broken;
    /// Calls so far: where the campaign's moving window starts.
    uint256 public steps;
    bool internal storyTold;

    // The model, per escrow: 0 is the AdManager, 1 the OrderPortal.
    Route[2] internal route;
    mapping(uint256 => mapping(bytes32 => Proposal)) internal proposal;
    mapping(uint256 => Change[]) internal changes;
    mapping(uint256 => mapping(bytes32 => bool)) internal changeKnown;
    mapping(uint256 => mapping(bytes32 => bool)) internal inBook;
    mapping(uint256 => bytes32[]) internal book;
    /// Every root ever offered to the escrow, accepted or not.
    mapping(uint256 => bytes32[]) internal offered;
    mapping(uint256 => mapping(bytes32 => bool)) internal offeredKnown;
    mapping(uint256 => Ord[]) internal ords;
    mapping(uint256 => bytes32[]) internal hashes;
    IAdManager.OrderParams[] internal adOrders;
    IOrderPortal.OrderParams[] internal portalOrders;

    uint256[11] public done;
    uint256[11] public refused;
    uint256 public fastChanges;
    uint256 public slowChanges;
    uint256 public samplesRefused;
    uint256 public voidedByBrake;
    uint256 public oneSecondEarly;
    uint256 public onTheSecond;
    uint256 public refusedWhilePaused;
    uint256 public refusedInTheHold;
    uint256 public objectionsInTheHold;
    uint256 public unlocksInAnExtension;

    constructor() {
        wNativeToken wNative = new wNativeToken("Wrapped Native Token", "WNATIVE", 18);
        IVerifier zk = IVerifier(address(new MockVerifier(true)));
        address hasher = Artifacts.poseidon2();
        IMerkleManagerFull mmA = Artifacts.merkleManager(admin, hasher);
        IMerkleManagerFull mmO = Artifacts.merkleManager(admin, hasher);
        MockKeyRegistry keys = new MockKeyRegistry();
        keys.set(_b32(maker), true);
        adToken = new ERC20Mock();
        orderToken = new ERC20Mock();
        verifiers = [
            address(new MockRootVerifier(true)),
            address(new MockRootVerifier(true)),
            address(new MockRootVerifier(false)),
            address(new EvenRootVerifier())
        ];

        adManager = new AdManager(admin, zk, IMerkleManager(address(mmA)), IwNativeToken(address(wNative)));
        portal = new OrderPortal(admin, zk, IMerkleManager(address(mmO)), IwNativeToken(address(wNative)));
        dm[0] = new DisputeManager(admin, IwNativeToken(address(wNative)));
        dm[1] = new DisputeManager(admin, IwNativeToken(address(wNative)));

        RouteTiming.Timing memory timing = RouteTiming.Timing(25 minutes, BUFFER);
        vm.startPrank(admin);
        mmA.setManager(address(adManager), true);
        mmO.setManager(address(portal), true);
        adManager.setKeyRegistry(keys);
        adManager.setPeerEscrow(PEER, _b32(address(portal)));
        adManager.setTokenRoute(address(adToken), PEER, _b32(address(orderToken)));
        portal.setPeerEscrow(PEER, _b32(address(adManager)));
        portal.setTokenRoute(address(orderToken), PEER, _b32(address(adToken)));
        for (uint256 e = 0; e < 2; e++) {
            IEscrow escrow = IEscrow(_escrow(e));
            escrow.setRootVerifier(PEER, verifiers[0], bytes32(0), "");
            escrow.setRouteTiming(PEER, timing);
            dm[e].setEscrow(address(escrow), true);
            dm[e].setArbiter(arbiter);
            dm[e].setDisputeParams(PEER, Dispute.Params(CHALLENGE, BOND));
            route[e].verifier = verifiers[0];
        }
        adManager.setDisputeManager(IDisputeManager(address(dm[0])));
        portal.setDisputeManager(IDisputeManager(address(dm[1])));
        // From here every verifier change goes through the delay.
        adManager.activateTimelock();
        portal.activateTimelock();
        vm.stopPrank();

        adToken.mint(maker, 1_000_000 ether);
        orderToken.mint(bridger, 1_000_000 ether);
        vm.startPrank(maker);
        adToken.approve(address(adManager), type(uint256).max);
        adId = adManager.createAd(adSalt("route"), address(adToken), 500_000 ether, PEER, _b32(recipient), _b32(maker));
        vm.stopPrank();
        vm.prank(bridger);
        orderToken.approve(address(portal), type(uint256).max);
        vm.deal(stranger, 1_000_000 ether);
        vm.deal(bridger, 1_000_000 ether);
    }

    /*//////////////////////// the admin's levers ////////////////////////*/

    /// Propose a verifier with no sample, a passing one or a failing one. Only the admin can.
    function propose(uint256 e, uint256 v, uint256 kind, uint256 pick, uint256 who) external {
        steps++;
        _propose(e % 2, _change(e % 2, v, kind, pick), who % 4 == 0);
    }

    function _propose(uint256 e, Change memory c, bool byStranger) internal {
        bytes32 id = keccak256(c.data);
        Proposal storage p = proposal[e][id];
        bool waiting = p.exists && _now() <= uint256(p.eta) + GRACE;
        vm.prank(byStranger ? stranger : admin);
        try IAdminTimelock(_escrow(e)).proposeAction(c.data) {
            _expect(!byStranger, "a stranger proposed a verifier");
            _expect(!waiting, "one change was proposed twice");
            // Rule 1: 24 hours only for a sample on a paused route.
            uint256 wait = c.root != bytes32(0) && route[e].paused ? SHORT_WAIT : LONG_WAIT;
            proposal[e][id] = Proposal(uint64(_now()), uint64(_now() + wait), true);
            _expect(IAdminTimelock(_escrow(e)).timelockEta(id) == _now() + wait, "the wait a proposal was given");
            _track(e, c);
            done[uint256(Act.Propose)]++;
        } catch (bytes memory err) {
            _expect(byStranger || waiting, "a proposal was refused");
            _refusedAs(
                err, byStranger ? TwoStepAdmin.NotAdmin.selector : IAdminTimelock.Timelock__AlreadyProposed.selector
            );
            refused[uint256(byStranger ? Act.Stranger : Act.Propose)]++;
        }
    }

    /// Send a verifier change: one that is waiting, or one nobody proposed. Anyone may send it.
    function execute(uint256 e, uint256 v, uint256 kind, uint256 pick, bool waiting, bool byStranger) external {
        steps++;
        e %= 2;
        _execute(e, waiting && changes[e].length != 0 ? _waiting(e, pick) : _change(e, v, kind, pick), byStranger);
    }

    function _execute(uint256 e, Change memory c, bool byStranger) internal {
        bytes32 id = keccak256(c.data);
        Proposal memory p = proposal[e][id];
        Route storage r = route[e];
        bool sampled = c.root != bytes32(0);
        bool fast = sampled && r.paused;
        bool goodSample = inBook[e][c.root] && _accepts(c.verifier, c.root);

        bytes4 want;
        if (!fast && p.exists && _now() < uint256(p.madeAt) + LONG_WAIT) {
            want = IAdminTimelock.Timelock__TooEarly.selector;
        } else if (sampled && !inBook[e][c.root]) {
            want = RootVerifierRegistry.RootNotAccepted.selector;
        } else if (sampled && !goodSample) {
            want = RootVerifierRegistry.SampleRefused.selector;
        } else if (!p.exists) {
            want = IAdminTimelock.Timelock__NotProposed.selector;
        } else if (_now() < p.eta) {
            want = IAdminTimelock.Timelock__TooEarly.selector;
        } else if (_now() > uint256(p.eta) + GRACE) {
            want = IAdminTimelock.Timelock__Expired.selector;
        } else if (p.madeAt <= r.brakedAt) {
            want = IAdminTimelock.Timelock__CancelledByBrake.selector;
        }

        vm.prank(byStranger ? stranger : admin);
        (bool ok, bytes memory err) = _escrow(e).call(c.data);
        if (!ok) {
            _expect(want != bytes4(0), "a ripe verifier change was refused");
            _refusedAs(err, want);
            if (want == RootVerifierRegistry.SampleRefused.selector) samplesRefused++;
            if (want == RootVerifierRegistry.RootNotAccepted.selector) samplesRefused++;
            if (want == IAdminTimelock.Timelock__CancelledByBrake.selector) voidedByBrake++;
            if (p.exists && (_now() + 1 == p.eta || _now() + 1 == uint256(p.madeAt) + LONG_WAIT)) oneSecondEarly++;
            refused[uint256(Act.Execute)]++;
            return;
        }
        _expect(want == bytes4(0), "a verifier change ran that the rules refuse");
        // The rules in plain words, apart from the prediction above.
        _expect(p.exists, "a verifier came in that the admin never proposed");
        _expect(_now() >= uint256(p.madeAt) + SHORT_WAIT, "a verifier came in under 24 hours");
        _expect(fast || _now() >= uint256(p.madeAt) + LONG_WAIT, "a verifier came in under 7 days off the fast path");
        _expect(!sampled || goodSample, "a failing sample let a verifier in");
        _expect(c.root != Genesis.ROOT, "the genesis root was taken as a sample");
        if (_now() == p.eta || _now() == uint256(p.madeAt) + LONG_WAIT) onTheSecond++;
        if (fast && _now() < uint256(p.madeAt) + LONG_WAIT) fastChanges++;
        else slowChanges++;

        // A verifier back on a paused route starts the hold.
        if (r.paused) r.backAt = uint64(_now());
        r.paused = false;
        r.verifier = c.verifier;
        delete proposal[e][id];
        done[uint256(Act.Execute)]++;
    }

    /// Withdraw a proposal. Only the admin can, and here does one time in four; a stranger tries as often.
    function cancelProposal(uint256 e, uint256 pick, uint256 seed) external {
        steps++;
        e %= 2;
        if (changes[e].length == 0 || seed % 4 > 1) return;
        bool byStranger = seed % 4 == 1;
        bytes32 id = keccak256(_waiting(e, pick).data);
        bool exists = proposal[e][id].exists;
        vm.prank(byStranger ? stranger : admin);
        try IAdminTimelock(_escrow(e)).cancelAction(id) {
            _expect(!byStranger, "a stranger cancelled a proposal");
            _expect(exists, "a proposal that was never made was cancelled");
            delete proposal[e][id];
            done[uint256(Act.Cancel)]++;
        } catch (bytes memory err) {
            _expect(byStranger || !exists, "a cancel was refused");
            _refusedAs(err, byStranger ? TwoStepAdmin.NotAdmin.selector : IAdminTimelock.Timelock__NotProposed.selector);
            refused[uint256(byStranger ? Act.Stranger : Act.Cancel)]++;
        }
    }

    /// The brake: remove the route's verifier at once. Pulled one time in six, so routes also live.
    function brake(uint256 e, uint256 seed, bytes32 junk) external {
        steps++;
        if (seed % 6 == 0) _brake(e % 2, junk);
    }

    function _brake(uint256 e, bytes32 junk) internal {
        vm.prank(admin);
        // A sample given with a removal is ignored.
        try IEscrow(_escrow(e)).setRootVerifier(PEER, address(0), junk, abi.encode(junk)) {
            route[e].verifier = address(0);
            route[e].paused = true;
            route[e].brakedAt = uint64(_now());
            done[uint256(Act.Brake)]++;
        } catch {
            _expect(false, "the brake was refused");
        }
    }

    /// Everything a stranger could try on the route. All of it must be refused.
    function strangerTries(uint256 e, uint256 what, uint256 v) external {
        steps++;
        e %= 2;
        IEscrow escrow = IEscrow(_escrow(e));
        address verifier = verifiers[v % 4];
        vm.startPrank(stranger);
        bool went;
        if (what % 5 == 0) {
            try escrow.setRootVerifier(PEER, address(0), bytes32(0), "") {
                went = true;
            } catch {}
        } else if (what % 5 == 1) {
            // Never proposed: this envelope is the stranger's own.
            try escrow.setRootVerifier(PEER, verifier, bytes32(0), "stranger") {
                went = true;
            } catch {}
        } else if (what % 5 == 2) {
            try escrow.setRootVerifier(UNWIRED, verifier, bytes32(0), "") {
                went = true;
            } catch {}
        } else if (what % 5 == 3) {
            try escrow.setRootVerifier(UNWIRED, address(0), bytes32(0), "") {
                went = true;
            } catch {}
        } else {
            try IAdminTimelock(address(escrow)).activateTimelock() {
                went = true;
            } catch {}
        }
        vm.stopPrank();
        _expect(!went, "a stranger changed the route");
        refused[uint256(Act.Stranger)]++;
    }

    /*//////////////////////////// orders ////////////////////////////*/

    /// A fresh order. Opening is refused while the route is paused, and only then.
    function open(uint256 e, uint256 seed) external {
        steps++;
        if (ords[e % 2].length < MAX_ORDERS - RESERVED) _open(e % 2, seed);
    }

    function _open(uint256 e, uint256 seed) internal returns (uint256 i) {
        i = ords[e].length;
        if (i >= MAX_ORDERS) return i;
        uint256 deadline = _now() + 1 hours + seed % 46 hours;
        bytes32 h;
        if (e == 0) {
            IAdManager.OrderParams memory p = _adParams(i, deadline);
            vm.prank(maker);
            try adManager.lockForOrder(p, 0) returns (bytes32 h_) {
                h = h_;
                adOrders.push(p);
            } catch (bytes memory err) {
                _refusedEntry(e, err, "a lock was refused");
                return i;
            }
        } else {
            IOrderPortal.OrderParams memory p = _portalParams(i, deadline);
            vm.prank(bridger);
            try portal.createOrder(p) returns (bytes32 h_) {
                h = h_;
                portalOrders.push(p);
            } catch (bytes memory err) {
                _refusedEntry(e, err, "a deposit was refused");
                return i;
            }
        }
        _expect(!route[e].paused, "a paused route took new money");
        hashes[e].push(h);
        ords[e].push(Ord(IEscrow.Status.Open, uint64(deadline), 0, 0, Dispute.Outcome.None));
        done[uint256(Act.Open)]++;
    }

    /// The co-signed unlock, by whoever holds the package, under a root of the handler's choosing.
    function unlock(uint256 e, uint256 pick, uint256 aim, uint256 targetKind, uint256 prevKind) external {
        steps++;
        _unlock(e % 2, pick, aim % 4 != 0, targetKind, prevKind);
    }

    function _unlock(uint256 e, uint256 pick, bool aim, uint256 targetKind, uint256 prevKind) internal {
        if (ords[e].length == 0) return;
        uint256 i = aim ? _aim(e, pick, Act.Unlock) : pick % ords[e].length;
        _unlockAt(e, i, _targetRoot(e, targetKind, pick), _prevRoot(e, prevKind, pick));
    }

    function _unlockAt(uint256 e, uint256 i, bytes32 target, bytes32 prev) internal {
        Ord storage o = ords[e][i];
        Route storage r = route[e];
        _offer(e, target);
        _offer(e, prev);

        bool disputed = o.status == IEscrow.Status.Disputed;
        bool ok = _unlockOpen(e, o) && (prev == Genesis.ROOT || inBook[e][prev]) && r.verifier != address(0)
            && _accepts(r.verifier, target);
        bool went = _sendUnlock(e, i, target, prev);
        _expect(went == ok, went ? "an unlock paid that the rules refuse" : "an unlock was refused");
        // Rule 3, in plain words.
        _expect(!(went && r.paused), "a paused route paid out");
        if (!went) {
            if (r.paused) refusedWhilePaused++;
            refused[uint256(Act.Unlock)]++;
        } else {
            o.status = IEscrow.Status.Filled;
            // Rule 7: the one way into the book.
            if (target != Genesis.ROOT && !inBook[e][target]) {
                inBook[e][target] = true;
                book[e].push(target);
            }
            if (disputed) unlocksInAnExtension++;
            done[uint256(Act.Unlock)]++;
        }
        _orderMatches(e, i);
    }

    /// The refund request: the ad chain's cancel, the order chain's refund. From the deadline.
    function request(uint256 e, uint256 pick, uint256 aim) external {
        steps++;
        _request(e % 2, pick, aim % 4 != 0);
    }

    function _request(uint256 e, uint256 pick, bool aim) internal {
        if (ords[e].length == 0) return;
        _requestAt(e, aim ? _aim(e, pick, Act.Request) : pick % ords[e].length);
    }

    function _requestAt(uint256 e, uint256 i) internal {
        Ord storage o = ords[e][i];
        bool ok = o.status == IEscrow.Status.Open && _now() >= o.deadline;
        bool went;
        vm.prank(stranger);
        if (e == 0) {
            try adManager.claimCancel(adOrders[i]) {
                went = true;
            } catch {}
        } else {
            try portal.claimRefund(portalOrders[i]) {
                went = true;
            } catch {}
        }
        _expect(went == ok, went ? "a request opened early" : "a request was refused");
        if (went) {
            o.status = IEscrow.Status.Claimed;
            o.finalizeAt = uint64(_now()) + BUFFER;
        }
        _count(Act.Request, went);
        _orderMatches(e, i);
    }

    /// An objection, with the bond. Accepted until the request's wait is over, and for as long as the
    /// route holds the request from finalizing.
    function object(uint256 e, uint256 pick, uint256 aim, bool byBridger) external {
        steps++;
        _object(e % 2, pick, aim % 4 != 0, byBridger);
    }

    function _object(uint256 e, uint256 pick, bool aim, bool byBridger) internal {
        if (ords[e].length == 0) return;
        uint256 i = aim ? _aim(e, pick, Act.Object) : pick % ords[e].length;
        Ord storage o = ords[e][i];
        bool opens = o.status == IEscrow.Status.Open && _now() >= o.deadline;
        bool inTime = o.status == IEscrow.Status.Claimed && _now() < _heldTo(e, o.finalizeAt);
        bool ok = opens || inTime;
        bool went;
        vm.prank(byBridger ? bridger : stranger);
        if (e == 0) {
            try adManager.dispute{value: BOND}(adOrders[i], bytes32("e")) {
                went = true;
            } catch {}
        } else {
            try portal.dispute{value: BOND}(portalOrders[i], bytes32("e")) {
                went = true;
            } catch {}
        }
        _expect(went == ok, went ? "a late objection was taken" : "an objection in time was refused");
        if (went) {
            // Rule 4: taken after the request's own wait, because the route still holds it.
            if (inTime && _now() >= o.finalizeAt) objectionsInTheHold++;
            if (opens) o.finalizeAt = uint64(_now()) + BUFFER;
            o.status = IEscrow.Status.Disputed;
            o.answerBy = uint64(_now()) + CHALLENGE;
            o.ruling = Dispute.Outcome.None;
        }
        _count(Act.Object, went);
        _orderMatches(e, i);
    }

    /// The arbiter answers: a yes starts the extension, a no ends the dispute.
    function rule(uint256 e, uint256 pick, uint256 aim, bool yes) external {
        steps++;
        _rule(e % 2, pick, aim % 4 != 0, yes);
    }

    function _rule(uint256 e, uint256 pick, bool aim, bool yes) internal {
        if (ords[e].length == 0) return;
        uint256 i = aim ? _aim(e, pick, Act.Rule) : pick % ords[e].length;
        Ord storage o = ords[e][i];
        bool ok = o.status == IEscrow.Status.Disputed && o.ruling == Dispute.Outcome.None && _now() < o.answerBy;
        Dispute.Outcome answer = yes ? Dispute.Outcome.TradeProceeds : Dispute.Outcome.MutualRefund;
        vm.prank(arbiter);
        try dm[e].resolveDispute(hashes[e][i], answer) {
            _expect(ok, "a late or second answer was taken");
            o.ruling = answer;
            o.answerBy = uint64(_now());
            done[uint256(Act.Rule)]++;
        } catch {
            _expect(!ok, "an answer in time was refused");
            refused[uint256(Act.Rule)]++;
        }
        _orderMatches(e, i);
    }

    /// One of the three finalize calls: the plain cancel or refund, or the disputed one.
    function finalize(uint256 e, uint256 pick, uint256 aim, bool disputedDoor) external {
        steps++;
        _finalize(e % 2, pick, aim % 4 != 0, disputedDoor);
    }

    function _finalize(uint256 e, uint256 pick, bool aim, bool disputedDoor) internal {
        if (ords[e].length == 0) return;
        uint256 i = aim ? _aim(e, pick, Act.Finalize) : pick % ords[e].length;
        // Aimed, it knocks on the door the order is at.
        _finalizeAt(e, i, aim ? ords[e][i].status == IEscrow.Status.Disputed : disputedDoor);
    }

    function _finalizeAt(uint256 e, uint256 i, bool disputedDoor) internal {
        Ord storage o = ords[e][i];
        Route storage r = route[e];

        bytes4 want;
        if (!disputedDoor && o.status != IEscrow.Status.Claimed) {
            want = IEscrow.Escrow__NotClaimed.selector;
        } else if (disputedDoor && o.status != IEscrow.Status.Disputed) {
            want = IEscrow.Escrow__NotClaimable.selector;
        } else if (disputedDoor && _now() < _disputeEnds(o)) {
            want = IEscrow.Escrow__DisputeNotResolved.selector;
        } else if (_now() < o.finalizeAt) {
            want = IEscrow.Escrow__TooEarly.selector;
        } else if (r.paused) {
            // Rule 3: its own waits are over, and the route has no verifier.
            want = RootVerifierRegistry.RoutePaused.selector;
            refusedWhilePaused++;
        } else if (_now() < _held(e)) {
            // Rule 4: a verifier is back, and the 24 hours are not over.
            want = IEscrow.Escrow__TooEarly.selector;
            refusedInTheHold++;
            if (_now() + 1 == _held(e)) oneSecondEarly++;
        }

        (bool went, bytes memory err) = _sendFinalize(e, i, disputedDoor);
        if (!went) {
            _expect(want != bytes4(0), "a finalize that was due was refused");
            _refusedAs(err, want);
            refused[uint256(Act.Finalize)]++;
        } else {
            _expect(want == bytes4(0), "a finalize ran that the rules refuse");
            // Rules 3 and 4, in plain words.
            _expect(!r.paused, "a paused route finalized");
            _expect(r.backAt == 0 || _now() >= uint256(r.backAt) + HOLD, "a finalize ran inside the hold");
            if (r.backAt != 0 && _now() == uint256(r.backAt) + HOLD) onTheSecond++;
            o.status = IEscrow.Status.Cancelled;
            done[uint256(Act.Finalize)]++;
        }
        _orderMatches(e, i);
    }

    /// Both escrows' whole story in one step, once, so every run reaches each rule's edge whatever the
    /// rest of it does; called again, it nudges.
    function wholeStory(uint256 seed, uint256 pick) external {
        steps++;
        if (storyTold) {
            _nudge(seed % 2, seed >> 8, pick);
        } else {
            storyTold = true;
            _story(0, seed);
            _story(1, seed >> 16);
        }
    }

    function _story(uint256 e, uint256 seed) internal {
        // The brake, then the long way back: refused one second early, taken on the second, sent by a stranger.
        _brake(e, bytes32(seed));
        vm.warp(_now() + 1);
        Change memory slow = _made(verifiers[0], bytes32(0), "story");
        _propose(e, slow, false);
        vm.warp(_now() + LONG_WAIT - 1);
        _execute(e, slow, true);
        vm.warp(_now() + 1);
        _execute(e, slow, true);
        // A broken rule ends the story: its later steps assume the earlier ones went as told.
        if (bytes(broken).length != 0) return;

        // One trade pays, so the book has a root. Another is left to its refund request.
        bytes32 paid = keccak256(abi.encode("the story's root", e));
        _unlockAt(e, _open(e, seed), paid, Genesis.ROOT);
        uint256 left_ = _open(e, 0);
        vm.warp(ords[e][left_].deadline);
        _requestAt(e, left_);
        // Its own wait is over inside the hold: refused then, and one second before the hold ends; done at its end.
        vm.warp(ords[e][left_].finalizeAt);
        _finalizeAt(e, left_, false);
        if (bytes(broken).length != 0) return;
        vm.warp(_held(e) - 1);
        _finalizeAt(e, left_, false);
        vm.warp(_held(e));
        _finalizeAt(e, left_, false);
        if (bytes(broken).length != 0) return;

        // The brake again. A paused route pays nothing.
        uint256 stuck = _open(e, seed >> 8);
        _brake(e, bytes32(0));
        vm.warp(_now() + 1);
        _unlockAt(e, stuck, keccak256(abi.encode("never paid", e)), paid);
        // Back the fast way, with the paid root as the sample. A verifier that refuses it and the
        // genesis root as a sample are both turned away.
        Change memory fast = _made(verifiers[1], paid, "story");
        Change memory refuses = _made(verifiers[2], paid, "story");
        Change memory genesis = _made(verifiers[1], Genesis.ROOT, "story");
        _propose(e, fast, false);
        _propose(e, refuses, false);
        _propose(e, genesis, false);
        vm.warp(_now() + SHORT_WAIT - 1);
        _execute(e, fast, false);
        vm.warp(_now() + 1);
        _execute(e, refuses, false);
        _execute(e, genesis, false);
        _execute(e, fast, true);
        // A failing sample is not the long way in: still refused once 7 days have passed.
        vm.warp(_now() + LONG_WAIT - SHORT_WAIT);
        _execute(e, refuses, false);
    }

    /// The next step of whatever the route is in the middle of, so every run gets through whole
    /// stories: a change proposed, tried one second early, sent on the second; a route asked to pay
    /// or finalize while paused; a finalize tried inside the hold, one second before its end, and at it.
    function nudge(uint256 e, uint256 seed, uint256 pick) external {
        steps++;
        _nudge(e % 2, seed, pick);
    }

    function _nudge(uint256 e, uint256 seed, uint256 pick) internal {
        Route storage r = route[e];
        (bool found, Change memory c) = _runnable(e, pick);
        if (found) {
            Proposal memory p = proposal[e][keccak256(c.data)];
            uint256 ripe = c.root != bytes32(0) && r.paused ? p.eta : uint256(p.madeAt) + LONG_WAIT;
            if (_now() >= ripe) {
                _execute(e, c, seed % 2 == 0);
            } else if (seed % 4 == 0) {
                _finalize(e, pick, true, false);
            } else if (seed % 4 == 1) {
                _unlock(e, pick, true, 2, 3);
            } else {
                vm.warp(seed % 4 == 2 ? ripe - 1 : ripe);
                _execute(e, c, seed % 8 < 4);
            }
        } else if (!r.paused && _now() < _held(e)) {
            if (seed % 4 == 1) _object(e, pick, true, seed % 8 < 4);
            if (seed % 4 > 1) vm.warp(seed % 4 == 2 ? _held(e) - 1 : _held(e));
            if (seed % 4 != 1) _finalize(e, pick, true, false);
        } else if (r.paused) {
            // Back with a sample from the book two times in three, else the long way.
            _propose(e, _change(e, seed >> 8, seed % 3 == 0 ? 0 : 5 + seed % 3, pick), false);
        } else if (seed % 6 == 0) {
            _propose(e, _change(e, seed >> 8, seed >> 16, pick), false);
        } else if (seed % 6 == 1) {
            if (ords[e].length < MAX_ORDERS - RESERVED) _open(e, seed >> 8);
        } else if (seed % 6 == 2) {
            _unlock(e, pick, true, 2, 3);
        } else if (seed % 6 == 3) {
            _request(e, pick, true);
        } else if (seed % 6 == 4) {
            _object(e, pick, true, seed % 12 < 6);
        } else {
            _rule(e, pick, true, true);
        }
    }

    /*//////////////////////////// the clock ////////////////////////////*/

    /// Mostly minutes, so orders live; one time in eight, days.
    function wait_(uint256 t, uint256 seed) external {
        steps++;
        vm.warp(_now() + bound(t, 1, seed % 8 == 0 ? 3 days : 1 hours));
    }

    /// To the very second something becomes due, or the second before it.
    function waitToTheEdge(uint256 e, uint256 what, uint256 pick, bool secondBefore) external {
        steps++;
        e %= 2;
        uint256 to;
        what %= 8;
        if (what < 3) {
            if (changes[e].length == 0) return;
            Proposal memory p = proposal[e][keccak256(_waiting(e, pick).data)];
            if (!p.exists) return;
            // Its own wait, the long wait, and the first second it has expired.
            to = what == 0 ? p.eta : what == 1 ? uint256(p.madeAt) + LONG_WAIT : uint256(p.eta) + GRACE + 1;
        } else if (what == 3) {
            if (route[e].backAt == 0) return;
            to = uint256(route[e].backAt) + HOLD;
        } else {
            if (ords[e].length == 0) return;
            Ord memory o = ords[e][pick % ords[e].length];
            to = what == 4 ? o.deadline : what == 5 ? o.finalizeAt : what == 6 ? o.answerBy : _disputeEnds(o);
        }
        if (secondBefore && to != 0) to -= 1;
        if (to > _now()) vm.warp(to);
    }

    /*//////////////////////// the rules, restated ////////////////////////*/

    /// Until when nothing finalizes: forever while paused, then 24 hours from the verifier's return.
    function _held(uint256 e) internal view returns (uint256) {
        if (route[e].paused) return NEVER;
        return route[e].backAt == 0 ? 0 : uint256(route[e].backAt) + HOLD;
    }

    function _heldTo(uint256 e, uint256 at) internal view returns (uint256) {
        uint256 held = _held(e);
        return held > at ? held : at;
    }

    /// No answer: the period's end. A no: the answer. A yes: the answer plus the extension.
    function _disputeEnds(Ord memory o) internal pure returns (uint256) {
        return o.ruling == Dispute.Outcome.TradeProceeds ? uint256(o.answerBy) + EXTENSION : o.answerBy;
    }

    /// Before the deadline; after it only inside a yes's extension, which the route's hold stretches.
    function _unlockOpen(uint256 e, Ord memory o) internal view returns (bool) {
        if (o.status == IEscrow.Status.Open) return _now() < o.deadline;
        if (o.status != IEscrow.Status.Disputed || o.ruling != Dispute.Outcome.TradeProceeds) return false;
        return _now() < _heldTo(e, uint256(o.answerBy) + EXTENSION);
    }

    function _accepts(address verifier, bytes32 root) internal view returns (bool) {
        if (verifier == verifiers[0] || verifier == verifiers[1]) return true;
        return verifier == verifiers[3] && uint256(root) % 2 == 0;
    }

    /*//////////////////////// model against contract ////////////////////////*/

    /// One escrow against the model: the route's views in full, then `window` entries of each list
    /// from a start that moves with every call (all of them when the window is that wide). Empty
    /// when they agree.
    function sweep(uint256 e, uint256 window) external view returns (string memory) {
        RootVerifierRegistry reg = RootVerifierRegistry(_escrow(e));
        Route memory r = route[e];
        if (address(reg.rootVerifier(PEER)) != r.verifier) return "rootVerifier";
        if (reg.rootVerifierBackAt(PEER) != r.backAt) return "rootVerifierBackAt";
        if (reg.routePaused(PEER) != r.paused) return "routePaused";
        if (reg.routePaused(PEER) != (r.verifier == address(0))) return "paused without the verifier gone";
        if (reg.routeHeldUntil(PEER) != _held(e)) return "routeHeldUntil";
        if (!IAdminTimelock(address(reg)).timelockActive()) return "the delay was switched off";
        // Rule 6: nobody but the admin touched the chain only strangers aim at.
        if (address(reg.rootVerifier(UNWIRED)) != address(0) || reg.routePaused(UNWIRED)) return "the unwired chain";
        if (reg.routeHeldUntil(UNWIRED) != 0 || reg.wiredChains().length != 1) return "the unwired chain's hold";

        // Rule 7: a root is in the book if and only if an unlock paid under it.
        if (!reg.isRootAccepted(PEER, Genesis.ROOT)) return "the genesis root left the book";
        bytes32[] storage roots = offered[e];
        uint256 n = roots.length;
        for (uint256 k = 0; k < n && k < window; k++) {
            bytes32 root = roots[(steps + k) % n];
            bool want = root == Genesis.ROOT || inBook[e][root];
            if (reg.isRootAccepted(PEER, root) != want) return want ? "a root left the book" : "a root joined unpaid";
        }

        Change[] storage cs = changes[e];
        n = cs.length;
        for (uint256 k = 0; k < n && k < window; k++) {
            bytes32 id = keccak256(cs[(steps + k) % n].data);
            Proposal memory p = proposal[e][id];
            uint256 eta = p.exists && _now() <= uint256(p.eta) + GRACE ? p.eta : 0;
            if (IAdminTimelock(address(reg)).timelockEta(id) != eta) return "a proposal's eta";
        }

        Ord[] storage os = ords[e];
        n = os.length;
        for (uint256 k = 0; k < n && k < window; k++) {
            uint256 i = (steps + k) % n;
            (IEscrow.Status s,,,) = IEscrow(address(reg)).orders(hashes[e][i]);
            if (s != os[i].status) return "an order's status";
        }
        return "";
    }

    /// The finalize views of one order: each is the door's own clock, never before the route's hold ends.
    function _orderMatches(uint256 e, uint256 i) internal {
        Ord memory o = ords[e][i];
        uint256 plain = o.status == IEscrow.Status.Claimed ? _heldTo(e, o.finalizeAt) : 0;
        uint256 ends = _disputeEnds(o);
        uint256 disputed =
            o.status == IEscrow.Status.Disputed ? _heldTo(e, ends > o.finalizeAt ? ends : o.finalizeAt) : 0;
        if (e == 0) {
            _expect(adManager.cancelFinalizesAt(adOrders[i]) == plain, "cancelFinalizesAt");
            _expect(adManager.disputeFinalizesAt(adOrders[i]) == disputed, "disputeFinalizesAt");
        } else {
            uint256 opens =
                o.status == IEscrow.Status.Open ? _heldTo(e, uint256(o.deadline) + BUFFER) : plain + disputed;
            _expect(portal.refundOpensAt(portalOrders[i]) == opens, "refundOpensAt");
        }
    }

    /*//////////////////////////// plumbing ////////////////////////////*/

    function _now() internal view returns (uint256) {
        return vm.getBlockTimestamp();
    }

    function _escrow(uint256 e) internal view returns (address) {
        return e == 0 ? address(adManager) : address(portal);
    }

    function _b32(address a) internal pure returns (bytes32) {
        return bytes32(uint256(uint160(a)));
    }

    /// A verifier change from a small space, so the same one comes up again: no sample, an envelope
    /// with no root, the genesis root, a root no trade paid under, or a root from the book.
    function _change(uint256 e, uint256 v, uint256 kind, uint256 pick) internal view returns (Change memory c) {
        c.verifier = verifiers[v % 4];
        bytes memory envelope = "sample";
        kind %= 8;
        if (kind < 2) {
            envelope = kind == 0 ? bytes("") : bytes(hex"01");
        } else if (kind == 2) {
            c.root = Genesis.ROOT;
        } else if (kind == 3) {
            c.root = keccak256(abi.encode("no trade paid under this", pick % 2));
        } else if (book[e].length == 0) {
            envelope = "";
        } else {
            uint256 n = book[e].length;
            c.root = book[e][pick % (kind < 6 && n > 3 ? 3 : n)];
        }
        c.data = abi.encodeCall(IEscrow.setRootVerifier, (PEER, c.verifier, c.root, envelope));
    }

    function _made(address verifier, bytes32 root, bytes memory envelope) internal pure returns (Change memory) {
        return Change(abi.encodeCall(IEscrow.setRootVerifier, (PEER, verifier, root, envelope)), verifier, root);
    }

    /// A change already seen, a waiting one first.
    function _waiting(uint256 e, uint256 pick) internal view returns (Change memory) {
        Change[] storage cs = changes[e];
        for (uint256 k = 0; k < cs.length; k++) {
            uint256 i = (pick % cs.length + k) % cs.length;
            if (proposal[e][keccak256(cs[i].data)].exists) return cs[i];
        }
        return cs[pick % cs.length];
    }

    /// A waiting change the rules will let through once its wait is over, if there is one.
    function _runnable(uint256 e, uint256 pick) internal view returns (bool found, Change memory c) {
        Change[] storage cs = changes[e];
        for (uint256 k = 0; k < cs.length; k++) {
            c = cs[(pick % cs.length + k) % cs.length];
            Proposal memory p = proposal[e][keccak256(c.data)];
            if (!p.exists || p.madeAt <= route[e].brakedAt || _now() > uint256(p.eta) + GRACE) continue;
            if (c.root == bytes32(0) || (inBook[e][c.root] && _accepts(c.verifier, c.root))) return (true, c);
        }
    }

    function _track(uint256 e, Change memory c) internal {
        bytes32 id = keccak256(c.data);
        if (changeKnown[e][id] || changes[e].length >= MAX_CHANGES) return;
        changeKnown[e][id] = true;
        changes[e].push(c);
    }

    function _offer(uint256 e, bytes32 root) internal {
        if (offeredKnown[e][root] || offered[e].length >= MAX_ROOTS) return;
        offeredKnown[e][root] = true;
        offered[e].push(root);
    }

    /// The root an unlock pays under: one of sixteen fresh ones, the genesis root, or one already in the book.
    function _targetRoot(uint256 e, uint256 kind, uint256 pick) internal view returns (bytes32) {
        kind %= 6;
        if (kind == 0) return Genesis.ROOT;
        if (kind == 1 && book[e].length != 0) return book[e][pick % book[e].length];
        return keccak256(abi.encode("a root the parties signed", e, pick % 16));
    }

    /// The older root an unlock links to: the genesis root, one from the book, or one in neither.
    function _prevRoot(uint256 e, uint256 kind, uint256 pick) internal view returns (bytes32) {
        kind %= 6;
        if (kind == 0) return keccak256(abi.encode("no trade paid under this", pick % 2));
        if (kind < 3 && book[e].length != 0) return book[e][pick % book[e].length];
        return Genesis.ROOT;
    }

    /// An order the action can land on, if there is one: the model says its own clocks allow it.
    function _aim(uint256 e, uint256 pick, Act act) internal view returns (uint256) {
        Ord[] storage os = ords[e];
        uint256 n = os.length;
        // An unlock goes first to an order inside an extension: the rarer of the two it can land on.
        for (uint256 k = 0; k < n && act == Act.Unlock; k++) {
            uint256 i = (pick % n + k) % n;
            if (os[i].status == IEscrow.Status.Disputed && _unlockOpen(e, os[i])) return i;
        }
        for (uint256 k = 0; k < n; k++) {
            uint256 i = (pick % n + k) % n;
            Ord memory o = os[i];
            bool fits;
            if (act == Act.Unlock) {
                fits = _unlockOpen(e, o);
            } else if (act == Act.Request) {
                fits = o.status == IEscrow.Status.Open && _now() >= o.deadline;
            } else if (act == Act.Object) {
                fits = o.status == IEscrow.Status.Claimed || (o.status == IEscrow.Status.Open && _now() >= o.deadline);
            } else if (act == Act.Rule) {
                fits = o.status == IEscrow.Status.Disputed && o.ruling == Dispute.Outcome.None && _now() < o.answerBy;
            } else {
                // Its own waits are over; whether the route lets it through is the question asked.
                fits = (o.status == IEscrow.Status.Claimed && _now() >= o.finalizeAt)
                    || (o.status == IEscrow.Status.Disputed && _now() >= _disputeEnds(o) && _now() >= o.finalizeAt);
            }
            if (fits) return i;
        }
        return pick % n;
    }

    function _sendUnlock(uint256 e, uint256 i, bytes32 target, bytes32 prev) internal returns (bool went) {
        bytes32 nullifier = bytes32(uint256(keccak256(abi.encode("route-nullifier", e, i))) % FieldElement.prime());
        vm.prank(stranger);
        if (e == 0) {
            try adManager.unlock(adOrders[i], nullifier, target, prev, hex"", hex"") {
                went = true;
            } catch {}
        } else {
            try portal.unlock(portalOrders[i], nullifier, target, prev, hex"", hex"") {
                went = true;
            } catch {}
        }
    }

    function _sendFinalize(uint256 e, uint256 i, bool disputedDoor) internal returns (bool went, bytes memory err) {
        vm.prank(stranger);
        if (e == 0 && disputedDoor) {
            try adManager.finalizeDispute(adOrders[i]) {
                went = true;
            } catch (bytes memory err_) {
                err = err_;
            }
        } else if (e == 0) {
            try adManager.finalizeCancel(adOrders[i]) {
                went = true;
            } catch (bytes memory err_) {
                err = err_;
            }
        } else if (disputedDoor) {
            try portal.finalizeDispute(portalOrders[i]) {
                went = true;
            } catch (bytes memory err_) {
                err = err_;
            }
        } else {
            try portal.finalizeRefund(portalOrders[i]) {
                went = true;
            } catch (bytes memory err_) {
                err = err_;
            }
        }
    }

    function _adParams(uint256 salt, uint256 deadline) internal view returns (IAdManager.OrderParams memory p) {
        p.orderChainToken = _b32(address(orderToken));
        p.adChainToken = _b32(address(adToken));
        p.amount = AMOUNT;
        p.bridger = _b32(bridger);
        p.orderChainId = PEER;
        p.srcOrderPortal = _b32(address(portal));
        p.orderRecipient = _b32(recipient);
        p.adId = adId;
        p.adCreator = _b32(maker);
        p.adRecipient = _b32(recipient);
        p.salt = salt;
        p.orderDecimals = 18;
        p.adDecimals = 18;
        p.deadline = deadline;
        p.adSettlementSigner = _b32(maker);
    }

    function _portalParams(uint256 salt, uint256 deadline) internal view returns (IOrderPortal.OrderParams memory p) {
        p.orderChainToken = _b32(address(orderToken));
        p.adChainToken = _b32(address(adToken));
        p.amount = AMOUNT;
        p.bridger = _b32(bridger);
        p.orderRecipient = _b32(recipient);
        p.adChainId = PEER;
        p.adManager = _b32(address(adManager));
        p.adId = adId;
        p.adCreator = _b32(maker);
        p.adRecipient = _b32(adRecipient);
        p.salt = salt;
        p.orderDecimals = 18;
        p.adDecimals = 18;
        p.deadline = deadline;
        p.adSettlementSigner = _b32(maker);
    }

    function _count(Act act, bool went) internal {
        if (went) done[uint256(act)]++;
        else refused[uint256(act)]++;
    }

    function _refusedAs(bytes memory err, bytes4 want) internal {
        _expect(bytes4(err) == want, "a call was refused for the wrong reason");
    }

    /// A new order or lock may be refused for one reason: its route is paused.
    function _refusedEntry(uint256 e, bytes memory err, string memory what) internal {
        _expect(route[e].paused && bytes4(err) == RootVerifierRegistry.RoutePaused.selector, what);
        if (route[e].paused) refusedWhilePaused++;
        refused[uint256(Act.Open)]++;
    }

    function _expect(bool ok, string memory what) internal {
        if (!ok && bytes(broken).length == 0) broken = what;
    }

    /// This run's counts, in one line: each action's accepted and refused calls, then the states reached.
    function stats() external view returns (string memory line) {
        for (uint256 a = 0; a < 11; a++) {
            line = string.concat(line, vm.toString(done[a]), " ", vm.toString(refused[a]), " ");
        }
        uint256[10] memory more = [
            fastChanges,
            slowChanges,
            samplesRefused,
            voidedByBrake,
            oneSecondEarly,
            onTheSecond,
            refusedWhilePaused,
            refusedInTheHold,
            objectionsInTheHold,
            unlocksInAnExtension
        ];
        for (uint256 k = 0; k < more.length; k++) {
            line = string.concat(line, vm.toString(more[k]), " ");
        }
    }
}
