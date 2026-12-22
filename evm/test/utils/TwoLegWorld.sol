// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.34;

import {Artifacts, IMerkleManagerFull} from "test/utils/Artifacts.sol";
import {Test} from "forge-std/Test.sol";
import {TestField} from "test/utils/TestField.sol";

import {IEscrow} from "src/interfaces/IEscrow.sol";
import {IAdManager} from "src/interfaces/IAdManager.sol";
import {IOrderPortal} from "src/interfaces/IOrderPortal.sol";
import {IVerifier} from "src/interfaces/IVerifier.sol";
import {IMerkleManager} from "src/interfaces/IMerkleManager.sol";
import {IDisputeManager} from "src/interfaces/IDisputeManager.sol";
import {IwNativeToken, wNativeToken} from "src/wNativeToken.sol";
import {DisputeManager} from "src/DisputeManager.sol";
import {Dispute} from "src/libraries/Dispute.sol";
import {RouteTiming} from "src/libraries/RouteTiming.sol";
import {ERC20Mock} from "@openzeppelin/contracts/mocks/token/ERC20Mock.sol";

import {MockAdManager} from "../Admanager.t.sol";
import {MockOrderPortal} from "../OrderPortal.t.sol";
import {MockVerifier} from "../mocks/MockVerifier.sol";
import {MockRootVerifier} from "../mocks/MockRootVerifier.sol";
import {MockKeyRegistry} from "../mocks/MockKeyRegistry.sol";
import {statusOf} from "test/utils/OrderStatus.sol";
import {Genesis} from "src/libraries/Genesis.sol";

/// One world holding both legs of a trade, and the interpreter for the shared scenario fixtures
/// (`test-vectors/dispute-scenarios.json`, `joint-outcomes-two-clock.json`): the SAME steps the Soroban
/// drivers interpret. The AdManager and the OrderPortal each have their own dispute module and arbiter.
///
/// Every param comes from the fixture header, and every time a step warps to is computed here from
/// the header and the times this driver recorded, then checked against the chain's own view: two
/// implementations that disagreed about a clock would otherwise each warp to their own answer.
/// Both verifiers are the permissive mock; a package's soundness is `BearerPackage`'s subject.
abstract contract TwoLegWorld is Test {
    address internal admin;
    address internal maker = address(0xA11CE);
    address internal bridger = address(0xB0B);
    address internal orderRecipient = address(0xFEED);
    address internal adRecipient = address(0xCAFE);
    address internal stranger = address(0x57A6E);
    address internal sender = address(0x5E1D); // sends every unlock, request and finalize: a third party
    address internal arbiter;

    IMerkleManagerFull internal mmP;
    IMerkleManagerFull internal mmF;
    MockAdManager internal adManager;
    MockOrderPortal internal portal;
    wNativeToken internal wnat;
    DisputeManager internal dmP; // the ad chain's module
    DisputeManager internal dmF; // the order chain's module
    ERC20Mock internal adToken;
    ERC20Mock internal orderToken;

    // fixture params, in chain units
    uint256 internal scale;
    uint64 internal challenge;
    uint64 internal buffer;
    uint64 internal extension;
    uint256 internal amountWei;
    uint256 internal bondWei;

    uint256 internal constant AD = 0;
    uint256 internal constant ORDER = 1;

    function _fixture() internal view virtual returns (string memory);

    function setUp() public {
        (admin,) = makeAddrAndKey("admin");
        address poseidon = Artifacts.poseidon2();
        mmP = Artifacts.merkleManager(admin, poseidon);
        mmF = Artifacts.merkleManager(admin, poseidon);
        wnat = new wNativeToken("Wrapped Native Token", "WNATIVE", 18);
        adManager = new MockAdManager(
            admin,
            IVerifier(address(new MockVerifier(true))),
            IMerkleManager(address(mmP)),
            IwNativeToken(address(wnat))
        );
        portal = new MockOrderPortal(
            admin,
            IVerifier(address(new MockVerifier(true))),
            IMerkleManager(address(mmF)),
            IwNativeToken(address(wnat))
        );
        MockKeyRegistry keyRegistry = new MockKeyRegistry();
        keyRegistry.set(_b32(maker), true);

        string memory v = _fixture();
        scale = 10 ** vm.parseJsonUint(v, ".header.evmScaleExp");
        challenge = uint64(vm.parseJsonUint(v, ".header.challengePeriodS"));
        buffer = uint64(vm.parseJsonUint(v, ".header.bufferS"));
        extension = uint64(vm.parseJsonUint(v, ".header.extensionS"));
        assertEq(extension, Dispute.EXTENSION_PERIOD, "the fixture's extension is this chain's constant");
        amountWei = vm.parseJsonUint(v, ".header.orderAmountUnits") * scale;
        bondWei = vm.parseJsonUint(v, ".header.bondUnits") * scale;
        uint128 floorWei = uint128(vm.parseJsonUint(v, ".header.bondFloorUnits") * scale);

        dmP = new DisputeManager(admin, IwNativeToken(address(wnat)));
        dmF = new DisputeManager(admin, IwNativeToken(address(wnat)));
        adToken = new ERC20Mock();
        orderToken = new ERC20Mock();

        vm.startPrank(admin);
        mmP.setManager(address(adManager), true);
        mmF.setManager(address(portal), true);
        adManager.setRootVerifier(block.chainid, address(new MockRootVerifier(true)), bytes32(0), "");
        portal.setRootVerifier(block.chainid, address(new MockRootVerifier(true)), bytes32(0), "");
        adManager.setRouteTiming(block.chainid, RouteTiming.Timing(25 minutes, buffer));
        portal.setRouteTiming(block.chainid, RouteTiming.Timing(25 minutes, buffer));
        adManager.setKeyRegistry(keyRegistry);
        dmP.setEscrow(address(adManager), true);
        dmF.setEscrow(address(portal), true);
        dmP.setDisputeParams(block.chainid, Dispute.Params(challenge, floorWei));
        dmF.setDisputeParams(block.chainid, Dispute.Params(challenge, floorWei));
        adManager.setDisputeManager(IDisputeManager(address(dmP)));
        portal.setDisputeManager(IDisputeManager(address(dmF)));
        adManager.setPeerEscrow(block.chainid, _b32(address(portal)));
        adManager.setTokenRoute(address(adToken), block.chainid, _b32(address(orderToken)));
        portal.setPeerEscrow(block.chainid, _b32(address(adManager)));
        portal.setTokenRoute(address(orderToken), block.chainid, _b32(address(adToken)));
        vm.stopPrank();
        assertEq(dmP.bondFor(block.chainid), bondWei, "the header's bond must be exact in chain units");

        adToken.mint(maker, 1_000_000 ether);
        orderToken.mint(bridger, 1_000_000 ether);
    }

    // ── the trade under test ─────────────────────────────────────────────
    struct World {
        string at; // json pointer to the scenario
        string name;
        IAdManager.OrderParams pP;
        IOrderPortal.OrderParams pF;
        string adId;
        bytes32 h; // the ONE canonical hash, both legs
        bytes32[2] nf;
        uint256 widthP;
        uint256 widthF;
        uint256 sumBefore;
        // per leg: when its request and its objection were made, and who objected
        uint64[2] requestedAt;
        uint64[2] filedAt;
        uint64[2] ruledAt;
        address[2] objector;
        // balances before the steps: [maker, bridger, orderRecipient, adRecipient, stranger]
        uint256[5] nativeBase;
        uint256 recipientAdTokenBase;
        uint256 adRecipientOrderTokenBase;
        uint256 bridgerOrderTokenBase; // before the deposit
        uint256 adBalanceBase; // the ad's balance before the lock
    }

    function _parties() internal view returns (address[5] memory) {
        return [maker, bridger, orderRecipient, adRecipient, stranger];
    }

    /// Opens both legs of one trade, deals each objector its bond, and takes the baselines.
    function _begin(string memory v, uint256 i, uint256 saltBase) internal returns (World memory w) {
        w.at = string.concat(".scenarios[", vm.toString(i), "]");
        w.name = vm.parseJsonString(v, string.concat(w.at, ".name"));

        // A fresh arbiter per scenario: a suspended one can never be named again.
        arbiter = address(uint160(uint256(keccak256(abi.encode("arbiter", saltBase, i)))));
        vm.startPrank(admin);
        dmP.setArbiter(arbiter);
        dmF.setArbiter(arbiter);
        vm.stopPrank();

        w.bridgerOrderTokenBase = orderToken.balanceOf(bridger);
        _openJointTrade(w, saltBase + i);
        w.recipientAdTokenBase = adToken.balanceOf(orderRecipient);
        w.adRecipientOrderTokenBase = orderToken.balanceOf(adRecipient);

        // Each bond's native is dealt BEFORE the baselines, so conservation holds across the scenario.
        uint256 steps = _stepCount(v, w.at);
        for (uint256 s = 0; s < steps; s++) {
            string memory sAt = string.concat(w.at, ".steps[", vm.toString(s), "]");
            if (!_eq(vm.parseJsonString(v, string.concat(sAt, ".action")), "object")) continue;
            address by = _objector(v, sAt, _leg(v, w.at, sAt));
            vm.deal(by, by.balance + bondWei);
        }
        address[5] memory p = _parties();
        for (uint256 k = 0; k < 5; k++) {
            w.nativeBase[k] = _spendableNative(p[k]);
        }
        w.sumBefore = _worldSum();
    }

    function _runSteps(string memory v, World memory w) internal {
        uint256 steps = _stepCount(v, w.at);
        for (uint256 s = 0; s < steps; s++) {
            _step(v, string.concat(w.at, ".steps[", vm.toString(s), "]"), w);
        }
        assertEq(mmP.getWidth(), w.widthP, string.concat(w.name, ": no leaf after the lock (ad leg)"));
        assertEq(mmF.getWidth(), w.widthF, string.concat(w.name, ": no leaf after the deposit (order leg)"));
    }

    /// One canonical order, projected into both legs' param structs: one hash, two legs.
    function _openJointTrade(World memory w, uint256 salt) internal {
        vm.startPrank(maker);
        adToken.approve(address(adManager), amountWei);
        w.adId = adManager.createAd(
            bytes32(salt), address(adToken), amountWei, block.chainid, _b32(adRecipient), _b32(maker)
        );
        vm.stopPrank();
        w.adBalanceBase = _adBalance(w);

        uint256 deadline = block.timestamp + 2 days;

        w.pP.orderChainToken = _b32(address(orderToken));
        w.pP.adChainToken = _b32(address(adToken));
        w.pP.amount = amountWei;
        w.pP.bridger = _b32(bridger);
        w.pP.orderChainId = block.chainid;
        w.pP.srcOrderPortal = _b32(address(portal));
        w.pP.orderRecipient = _b32(orderRecipient);
        w.pP.adId = w.adId;
        w.pP.adCreator = _b32(maker);
        w.pP.adRecipient = _b32(adRecipient);
        w.pP.salt = salt;
        w.pP.orderDecimals = 18;
        w.pP.adDecimals = 18;
        w.pP.deadline = deadline;
        w.pP.adSettlementSigner = _b32(maker);

        w.pF.orderChainToken = _b32(address(orderToken));
        w.pF.adChainToken = _b32(address(adToken));
        w.pF.amount = amountWei;
        w.pF.bridger = _b32(bridger);
        w.pF.orderRecipient = _b32(orderRecipient);
        w.pF.adChainId = block.chainid;
        w.pF.adManager = _b32(address(adManager));
        w.pF.adId = w.adId;
        w.pF.adCreator = _b32(maker);
        w.pF.adRecipient = _b32(adRecipient);
        w.pF.salt = salt;
        w.pF.orderDecimals = 18;
        w.pF.adDecimals = 18;
        w.pF.deadline = deadline;
        w.pF.adSettlementSigner = _b32(maker);

        w.h = adManager.hashOrderPublic(w.pP);
        assertEq(w.h, portal.hashOrderPublic(w.pF), string.concat(w.name, ": ONE canonical hash across both legs"));
        w.nf[AD] = TestField.fe(string.concat("nfP-", w.name));
        w.nf[ORDER] = TestField.fe(string.concat("nfF-", w.name));

        vm.startPrank(bridger);
        orderToken.approve(address(portal), amountWei);
        portal.createOrder(w.pF);
        vm.stopPrank();
        vm.prank(maker);
        adManager.lockForOrder(w.pP, 0);
        w.widthP = mmP.getWidth();
        w.widthF = mmF.getWidth();
    }

    // ── the step interpreter ─────────────────────────────────────────────

    /// The step's leg; a single-leg fixture names it once, on the scenario.
    function _leg(string memory v, string memory at, string memory sAt) internal view returns (uint256) {
        string memory key = string.concat(sAt, ".leg");
        string memory leg = vm.parseJsonString(v, vm.keyExistsJson(v, key) ? key : string.concat(at, ".leg"));
        if (_eq(leg, "ad")) return AD;
        require(_eq(leg, "order"), "unknown leg");
        return ORDER;
    }

    function _objector(string memory v, string memory sAt, uint256 leg) internal view returns (address) {
        string memory by = vm.parseJsonString(v, string.concat(sAt, ".by"));
        if (_eq(by, "STRANGER")) return stranger;
        require(_eq(by, "COUNTERPARTY"), "unknown objector");
        // Whoever the leg's refund leaves short: the bridger's recipient on the ad leg, the maker's on the order leg.
        return leg == AD ? orderRecipient : adRecipient;
    }

    function _module(uint256 leg) internal view returns (DisputeManager) {
        return leg == AD ? dmP : dmF;
    }

    function _legStatus(World memory w, uint256 leg) internal view returns (IEscrow.Status) {
        return statusOf(leg == AD ? address(adManager) : address(portal), w.h);
    }

    function _step(string memory v, string memory sAt, World memory w) internal {
        string memory action = vm.parseJsonString(v, string.concat(sAt, ".action"));
        uint256 leg = _leg(v, w.at, sAt);
        // Armed immediately before each TARGET call, never earlier.
        string memory reason = vm.keyExistsJson(v, string.concat(sAt, ".expectRevert"))
            ? vm.parseJsonString(v, string.concat(sAt, ".expectRevert"))
            : "";
        bool neg = bytes(reason).length != 0;

        if (_eq(action, "warp")) {
            _warp(v, sAt, w, leg);
        } else if (_eq(action, "unlock")) {
            if (neg) _expectNamedRevert(reason, w);
            vm.prank(sender);
            if (leg == AD) adManager.unlock(w.pP, w.nf[AD], bytes32(uint256(5)), Genesis.ROOT, hex"", hex"");
            else portal.unlock(w.pF, w.nf[ORDER], bytes32(uint256(6)), Genesis.ROOT, hex"", hex"");
        } else if (_eq(action, "request")) {
            if (neg) _expectNamedRevert(reason, w);
            vm.prank(sender);
            if (leg == AD) adManager.claimCancel(w.pP);
            else portal.claimRefund(w.pF);
            if (!neg) _requested(w, leg);
        } else if (_eq(action, "finalizeRequest")) {
            if (neg) _expectNamedRevert(reason, w);
            vm.prank(sender);
            if (leg == AD) adManager.finalizeCancel(w.pP);
            else portal.finalizeRefund(w.pF);
        } else if (_eq(action, "object")) {
            address by = _objector(v, sAt, leg);
            bool opens = _legStatus(w, leg) == IEscrow.Status.Open;
            if (neg) _expectNamedRevert(reason, w);
            vm.prank(by);
            if (leg == AD) adManager.dispute{value: bondWei}(w.pP, bytes32("evidence"));
            else portal.dispute{value: bondWei}(w.pF, bytes32("evidence"));
            if (neg) return;
            if (opens) _requested(w, leg);
            w.filedAt[leg] = uint64(block.timestamp);
            w.objector[leg] = by;
            assertEq(
                _module(leg).effectiveChallengeDeadline(w.h),
                uint256(w.filedAt[leg]) + challenge,
                string.concat(w.name, ": the dispute period is the objection time plus the header's period")
            );
        } else if (_eq(action, "rule")) {
            Dispute.Outcome o = _outcome(vm.parseJsonString(v, string.concat(sAt, ".outcome")));
            uint256 sum = _worldSum();
            vm.prank(arbiter);
            _module(leg).resolveDispute(w.h, o);
            assertEq(_worldSum(), sum, string.concat(w.name, ": a ruling moved funds"));
            w.ruledAt[leg] = uint64(vm.getBlockTimestamp());
            if (o == Dispute.Outcome.TradeProceeds) {
                (uint256 from, uint256 until) = _module(leg).extensionWindow(w.h);
                assertEq(from, w.ruledAt[leg], string.concat(w.name, ": the extension starts at the answer"));
                assertEq(until, from + extension, string.concat(w.name, ": extension end"));
            }
        } else if (_eq(action, "suspendArbiter")) {
            vm.prank(admin);
            _module(leg).suspendArbiter();
        } else if (_eq(action, "finalizeDispute")) {
            if (neg) _expectNamedRevert(reason, w);
            vm.prank(sender);
            if (leg == AD) adManager.finalizeDispute(w.pP);
            else portal.finalizeDispute(w.pF);
        } else {
            revert(string.concat("unknown step: ", action));
        }
    }

    function _requested(World memory w, uint256 leg) internal view {
        w.requestedAt[leg] = uint64(block.timestamp);
        (, uint64 onChain) = leg == AD ? adManager.claims(w.h) : portal.claims(w.h);
        assertEq(
            onChain, block.timestamp + buffer, string.concat(w.name, ": the wait is the request time plus the buffer")
        );
    }

    /// The time a `warp` names, from the header and the times recorded here. Forward only.
    function _warp(string memory v, string memory sAt, World memory w, uint256 leg) internal {
        string memory to = vm.parseJsonString(v, string.concat(sAt, ".to"));
        uint256 t;
        if (_eq(to, "deadline")) {
            t = leg == AD ? w.pP.deadline : w.pF.deadline;
        } else if (_eq(to, "requestEnd")) {
            require(w.requestedAt[leg] != 0, "requestEnd before any request");
            t = uint256(w.requestedAt[leg]) + buffer;
        } else if (_eq(to, "periodEnd")) {
            require(w.filedAt[leg] != 0, "periodEnd before any objection");
            t = uint256(w.filedAt[leg]) + challenge;
        } else {
            require(w.ruledAt[leg] != 0, "an answer time before any answer");
            t = w.ruledAt[leg];
            if (_eq(to, "extensionEnd")) t += extension;
            else require(_eq(to, "answer"), "unknown warp target");
        }
        string memory off = string.concat(sAt, ".offsetS");
        if (vm.keyExistsJson(v, off)) t = uint256(int256(t) + vm.parseJsonInt(v, off));
        require(t >= block.timestamp, string.concat(w.name, ": a warp must not go back"));
        vm.warp(t);
    }

    /// The fixture NAMES the reason; a bare expectRevert lets a row pass on whichever guard fired first.
    function _expectNamedRevert(string memory reason, World memory w) internal {
        if (_eq(reason, "tooEarly")) {
            vm.expectPartialRevert(IEscrow.Escrow__TooEarly.selector);
        } else if (_eq(reason, "expired")) {
            vm.expectPartialRevert(IEscrow.Escrow__OrderExpired.selector);
        } else if (_eq(reason, "notClaimable")) {
            vm.expectPartialRevert(IEscrow.Escrow__NotClaimable.selector);
        } else if (_eq(reason, "notDisputable")) {
            vm.expectPartialRevert(IEscrow.Escrow__NotDisputable.selector);
        } else if (_eq(reason, "disputeWindowClosed")) {
            vm.expectPartialRevert(IEscrow.Escrow__DisputeWindowClosed.selector);
        } else if (_eq(reason, "disputeNotResolved")) {
            vm.expectRevert(abi.encodeWithSelector(IEscrow.Escrow__DisputeNotResolved.selector, w.h));
        } else if (_eq(reason, "notClaimed")) {
            vm.expectRevert(abi.encodeWithSelector(IEscrow.Escrow__NotClaimed.selector, w.h));
        } else if (_eq(reason, "orderNotOpen")) {
            vm.expectRevert(abi.encodeWithSelector(IEscrow.Escrow__OrderNotOpen.selector, w.h));
        } else if (_eq(reason, "nullifierUsed")) {
            vm.expectPartialRevert(IEscrow.Escrow__NullifierUsed.selector);
        } else {
            revert(string.concat("unmapped expectRevert reason: ", reason));
        }
    }

    // ── one leg's normalized record ──────────────────────────────────────

    function _assertLeg(
        World memory w,
        uint256 leg,
        string memory status,
        bool nullifierConsumed,
        string memory fundsTo,
        string memory tag
    ) internal view {
        assertEq(uint8(_legStatus(w, leg)), _status(status), string.concat(w.name, tag, ": status"));
        assertFalse(_module(leg).isDisputed(w.h), string.concat(w.name, tag, ": still disputed"));
        bool used = leg == AD ? adManager.nullifierUsed(w.nf[AD]) : portal.nullifierUsed(w.nf[ORDER]);
        assertEq(used, nullifierConsumed, string.concat(w.name, tag, ": nullifier"));

        // Where the leg's funds are, in chain units: with its recipient, back with its owner, or still held.
        uint256 paid = leg == AD
            ? adToken.balanceOf(orderRecipient) - w.recipientAdTokenBase
            : orderToken.balanceOf(adRecipient) - w.adRecipientOrderTokenBase;
        uint256 owner = leg == AD
            ? _adBalance(w) - _adLocked(w)
            : orderToken.balanceOf(bridger) + amountWei - w.bridgerOrderTokenBase;
        if (_eq(fundsTo, "recipient")) {
            assertEq(paid, amountWei, string.concat(w.name, tag, ": the recipient was not paid in full"));
            assertEq(owner, 0, string.concat(w.name, tag, ": the owner kept funds a recipient was paid"));
        } else if (_eq(fundsTo, "owner")) {
            assertEq(paid, 0, string.concat(w.name, tag, ": the recipient was paid on a refund"));
            assertEq(owner, amountWei, string.concat(w.name, tag, ": the refund did not reach its owner in full"));
        } else {
            require(_eq(fundsTo, "escrow"), "unknown fundsTo");
            assertEq(paid, 0, string.concat(w.name, tag, ": paid while still held"));
            assertEq(owner, 0, string.concat(w.name, tag, ": refunded while still held"));
        }
        if (leg == AD) {
            assertEq(_adLocked(w), _eq(fundsTo, "escrow") ? amountWei : 0, string.concat(w.name, tag, ": lock"));
        }
    }

    /// Both bonds at once, as each party's native movement since the baseline: an objector is down its
    /// bond unless it came back, and a refund's owner is up a bond it was paid. Nobody else moves.
    function _assertBonds(World memory w, string memory adBond, string memory orderBond) internal {
        address[5] memory p = _parties();
        for (uint256 k = 0; k < 5; k++) {
            if (dmP.claimable(p[k]) > 0) dmP.claim(p[k]);
            if (dmF.claimable(p[k]) > 0) dmF.claim(p[k]);
        }
        int256[5] memory want;
        string[2] memory bond = [adBond, orderBond];
        for (uint256 leg = 0; leg < 2; leg++) {
            string memory tag = leg == AD ? " (ad leg)" : " (order leg)";
            if (_eq(bond[leg], "none")) {
                assertEq(
                    w.objector[leg],
                    address(0),
                    string.concat(w.name, tag, ": an objection landed on a row with no bond")
                );
                continue;
            }
            require(w.objector[leg] != address(0), string.concat(w.name, tag, ": no objection landed"));
            if (_eq(bond[leg], "objector")) continue; // posted and returned: net zero
            require(_eq(bond[leg], "beneficiary"), "unknown bond destination");
            want[_index(w.objector[leg])] -= int256(bondWei);
            want[leg == AD ? 0 : 1] += int256(bondWei); // the ad's maker, or the bridger
        }
        for (uint256 k = 0; k < 5; k++) {
            assertEq(
                int256(_spendableNative(p[k])) - int256(w.nativeBase[k]),
                want[k],
                string.concat(w.name, ": bond movement of party ", vm.toString(k))
            );
        }
        assertEq(
            wnat.balanceOf(address(dmP)) + wnat.balanceOf(address(dmF)),
            0,
            string.concat(w.name, ": a bond stayed in a module")
        );
        assertEq(_worldSum(), w.sumBefore, string.concat(w.name, ": conservation"));
    }

    function _index(address who) internal view returns (uint256) {
        address[5] memory p = _parties();
        for (uint256 k = 0; k < 5; k++) {
            if (p[k] == who) return k;
        }
        revert("not a party");
    }

    function _adBalance(World memory w) internal view returns (uint256 balance) {
        (,,,,,,, balance,,) = adManager.ads(w.adId);
    }

    function _adLocked(World memory w) internal view returns (uint256 locked) {
        (,,,,,,,, locked,) = adManager.ads(w.adId);
    }

    /// Everything a scenario can move, all doors: both tokens, wrapped, native, escrow pull-credits and
    /// module credits, over every actor AND the contracts themselves.
    function _worldSum() internal view returns (uint256 sum) {
        address[12] memory all = [
            maker,
            bridger,
            orderRecipient,
            adRecipient,
            stranger,
            sender,
            arbiter,
            admin,
            address(adManager),
            address(portal),
            address(dmP),
            address(dmF)
        ];
        for (uint256 i = 0; i < all.length; i++) {
            sum += adToken.balanceOf(all[i]) + orderToken.balanceOf(all[i]) + wnat.balanceOf(all[i]) + all[i].balance;
            sum += dmP.claimable(all[i]) + dmF.claimable(all[i]);
            sum += adManager.claimable(all[i], address(adToken)) + adManager.claimable(all[i], address(0));
            sum += portal.claimable(all[i], address(orderToken)) + portal.claimable(all[i], address(0));
        }
    }

    function _spendableNative(address who) internal view returns (uint256) {
        return who.balance + wnat.balanceOf(who) + dmP.claimable(who) + dmF.claimable(who);
    }

    // ── small utils ──────────────────────────────────────────────────────

    function _stepCount(string memory v, string memory at) internal view returns (uint256 n) {
        while (vm.keyExistsJson(v, string.concat(at, ".steps[", vm.toString(n), "].action"))) {
            n++;
        }
    }

    function _outcome(string memory s) internal pure returns (Dispute.Outcome) {
        if (_eq(s, "MutualRefund")) return Dispute.Outcome.MutualRefund;
        if (_eq(s, "TradeProceeds")) return Dispute.Outcome.TradeProceeds;
        revert("unknown outcome");
    }

    function _status(string memory s) internal pure returns (uint8) {
        if (_eq(s, "Open")) return uint8(IEscrow.Status.Open);
        if (_eq(s, "Filled")) return uint8(IEscrow.Status.Filled);
        if (_eq(s, "Cancelled")) return uint8(IEscrow.Status.Cancelled);
        revert("unknown status");
    }

    function _b32(address a) internal pure returns (bytes32) {
        return bytes32(uint256(uint160(a)));
    }

    function _eq(string memory a, string memory b) internal pure returns (bool) {
        return keccak256(bytes(a)) == keccak256(bytes(b));
    }
}
