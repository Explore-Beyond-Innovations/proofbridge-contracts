// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.34;

import {adSalt} from "./utils/AdIds.sol";
import {Artifacts, IMerkleManagerFull} from "test/utils/Artifacts.sol";
import {Test} from "forge-std/Test.sol";
import {IEscrow} from "src/interfaces/IEscrow.sol";
import {IAdManager} from "src/interfaces/IAdManager.sol";
import {IDisputeManager} from "src/interfaces/IDisputeManager.sol";
import {IVerifier} from "src/interfaces/IVerifier.sol";
import {IMerkleManager} from "src/interfaces/IMerkleManager.sol";
import {IwNativeToken, wNativeToken} from "src/wNativeToken.sol";
import {AdManager} from "src/AdManager.sol";
import {DisputeManager} from "src/DisputeManager.sol";
import {Dispute} from "src/libraries/Dispute.sol";
import {FieldElement} from "src/libraries/FieldElement.sol";
import {RouteTiming} from "src/libraries/RouteTiming.sol";
import {MockVerifier} from "test/mocks/MockVerifier.sol";
import {MockKeyRegistry} from "./mocks/MockKeyRegistry.sol";
import {MockRootVerifier} from "./mocks/MockRootVerifier.sol";
import {ERC20Mock} from "@openzeppelin/contracts/mocks/token/ERC20Mock.sol";
import {statusOf} from "test/utils/OrderStatus.sol";
import {Genesis} from "../src/libraries/Genesis.sol";

/*//////////////////////////////////////////////////////////////
       2.3g — the escrow/module correspondence, over sequences
//////////////////////////////////////////////////////////////*/

/// Deliberately standalone rather than extending the AdManager suite.
///
/// In Foundry, inheriting a test contract inherits its *tests*, so a harness built by subclassing
/// re-runs every inherited test under a `setUp` they were not written for — and re-runs the
/// invariants for each subclass too. Both happened here before this file existed: 46 failures and a
/// suite that took minutes. A harness gets its own fixture.
///
/// C-18: the handler used to only file, rule and warp, so no order ever reached a terminal state
/// and `invariant_noTerminalOrderKeepsItsDispute` checked nothing. It now also finalizes,
/// unlocks, cancels, claims and pauses (then unpauses); the bridger's side or a stranger objects; and
/// `afterInvariant` fails the run if any terminal state was never reached. Every ruling is checked
/// to move no balance at all (`invariant_noRulingMovesFunds`).
///
/// 49E-4: the admin may also swap the dispute module mid-campaign (C-11: an open dispute stays on
/// the module it was filed under), the recipient refuses native so its bond refunds are credited,
/// and it withdraws them with `claimTo` (C-16). `afterInvariant` requires every finalized outcome,
/// a swap with a dispute finalized on an older module, and a `claimTo`.
contract DisputeInvariantTest is Test {
    string internal AD_ID;
    AdManager internal adManager;
    DisputeManager internal dm;
    IMerkleManagerFull internal merkleManager;
    wNativeToken internal wNative;
    ERC20Mock internal adToken;

    address internal admin = makeAddr("admin");
    address internal maker = makeAddr("maker");
    address internal bridger = makeAddr("bridger");
    /// A contract that refuses native, so the module credits its bond refunds (set in setUp).
    address internal recipient;
    /// Where the recipient's credit goes with `claimTo`; only that call ever pays it.
    address internal recipientWallet = makeAddr("recipientWallet");
    address internal arbiter = makeAddr("arbiter");
    /// Anyone may object: the non-bridger filings come from this address.
    address internal stranger = makeAddr("stranger");
    address internal orderPortal = makeAddr("orderPortal");
    address internal orderToken = makeAddr("orderToken");

    uint256 internal orderChainId = 11155111;
    uint64 internal constant CHALLENGE = 2 hours;
    uint128 internal constant BOND_FLOOR = 1 ether;
    uint256 internal constant LOCK = 1 ether;
    /// Bounded so every invariant's loop stays cheap.
    /// The last slots only the steps `afterInvariant` counts on (outcomes, swap, unlock,
    /// cancel) may use, so the general locks never crowd them out.
    uint256 internal constant MAX_ORDERS = 64;
    uint256 internal constant RESERVED = 16;
    /// Past the cap, one slot each for the steps `afterInvariant` needs that must not depend on room:
    /// each is taken at most once (`targetedUsed`), so none can crowd out another.
    uint256 internal constant SLOT_SWAP = 1;
    uint256 internal constant SLOT_CREDIT = 2;
    uint256 internal constant SLOT_UNLOCK = 4;
    uint256 internal constant SLOT_CANCEL = 8;
    uint256 internal constant SLOT_TOKEN_BOND = 16;
    uint256 internal constant TARGETED = 5;
    /// One swap is what C-11 needs (a dispute left on the old module); every invariant walks each
    /// module, so more would only slow the campaign.
    uint256 internal constant MAX_MODULES = 2;
    /// One notarized root, reused: the mock verifier accepts any event proof against it.

    DisputeHandler internal handler;

    IAdManager.OrderParams[] internal orders;
    bytes32[] internal hashes;
    uint256 internal nonce;
    /// Every module the escrow was ever wired to, the first included.
    DisputeManager[] internal modules;
    /// Ghost (#586): filings that posted a token bond.
    uint256 internal tokenBondsFiled;
    /// Ghost: the total `claimTo` moved to `recipientWallet`.
    uint256 internal claimedTo;
    /// Which of the slots past the cap have been taken (`SLOT_*` bits).
    uint256 internal targetedUsed;
    /// Ghost: rulings made, and rulings after which any balance differed (must stay 0).
    uint256 internal rulings;
    uint256 internal rulingsThatMovedFunds;

    function setUp() public {
        recipient = address(new NativeRefuser());
        merkleManager = Artifacts.merkleManager(admin, Artifacts.poseidon2());
        wNative = new wNativeToken("Wrapped Native Token", "WNATIVE", 18);
        MockKeyRegistry keyRegistry = new MockKeyRegistry();
        keyRegistry.set(bytes32(uint256(uint160(maker))), true);

        adManager = new AdManager(
            admin,
            IVerifier(address(new MockVerifier(true))),
            IMerkleManager(address(merkleManager)),
            IwNativeToken(address(wNative))
        );
        dm = new DisputeManager(admin, IwNativeToken(address(wNative)));
        modules.push(dm);

        vm.startPrank(admin);
        merkleManager.setManager(address(adManager), true);
        adManager.setRootVerifier(orderChainId, address(new MockRootVerifier(true)), bytes32(0), "");
        adManager.setRouteTiming(orderChainId, RouteTiming.Timing(25 minutes, 1 hours));
        adManager.setKeyRegistry(keyRegistry);
        adManager.setPeerEscrow(orderChainId, bytes32(uint256(uint160(orderPortal))));
        adManager.setDisputeManager(IDisputeManager(address(dm)));
        dm.setEscrow(address(adManager), true);
        dm.setArbiter(arbiter);
        dm.setDisputeParams(orderChainId, Dispute.Params(CHALLENGE, BOND_FLOOR));
        vm.stopPrank();

        adToken = new ERC20Mock();
        adToken.mint(maker, 1_000_000 ether);
        // #586: the parties' own stock for token bonds (`handlerToggleTokenBond`).
        adToken.mint(recipient, 1_000_000 ether);
        adToken.mint(stranger, 1_000_000 ether);
        vm.startPrank(admin);
        adManager.setTokenRoute(address(adToken), orderChainId, bytes32(uint256(uint160(orderToken))));
        vm.stopPrank();

        vm.startPrank(maker);
        adToken.approve(address(adManager), type(uint256).max);
        AD_ID = adManager.createAd(
            adSalt("inv"),
            address(adToken),
            500_000 ether,
            orderChainId,
            bytes32(uint256(uint160(recipient))),
            bytes32(uint256(uint160(maker)))
        );
        vm.stopPrank();

        handler = new DisputeHandler(this);
        targetContract(address(handler));
    }

    /*//////////////////// what the handler may do ////////////////////*/

    /// A fresh order. Each gets its own salt and deadline, fixed here, so later actions rebuild the
    /// same hash however far the clock has moved.
    function handlerLock(uint256 seed) public returns (uint256 i) {
        require(orders.length < MAX_ORDERS - RESERVED, "full");
        i = _lockOrder(seed);
    }

    function _lockOrder(uint256 seed) internal returns (uint256 i) {
        i = _lockOrderWithin(seed, MAX_ORDERS);
    }

    /// One of the slots past the cap, once.
    function _lockTargeted(uint256 seed, uint256 slot) internal returns (uint256 i) {
        require(targetedUsed & slot == 0, "slot used");
        targetedUsed |= slot;
        i = _lockOrderWithin(seed, MAX_ORDERS + TARGETED);
    }

    function _lockOrderWithin(uint256 seed, uint256 cap) internal returns (uint256 i) {
        require(orders.length < cap, "full");
        IAdManager.OrderParams memory p = _params(nonce++, block.timestamp + 1 hours + seed % 6 days);
        // The maker locks its own ad's liquidity; the suite pranks for the same reason.
        vm.prank(maker);
        bytes32 h = adManager.lockForOrder(p, 0);
        orders.push(p);
        hashes.push(h);
        i = orders.length - 1;
    }

    /// Lock and file in one step, by the bridger's side or by a stranger (anyone may object).
    function handlerLockAndFile(uint256 seed, bool byBridger) external returns (bool bridgerFiled) {
        bridgerFiled = _file(handlerLock(seed), byBridger);
    }

    /// File on an order that is already live (Open or Claimed), not only a fresh one.
    function handlerFile(uint256 pick, bool byBridger) external returns (bool bridgerFiled) {
        bridgerFiled = _file(_pick(pick, _mask(IEscrow.Status.Open) | _mask(IEscrow.Status.Claimed)), byBridger);
    }

    function handlerRule(uint256 pick, uint8 outcome) external {
        uint256 i = _pick(pick, _mask(IEscrow.Status.Disputed));
        _rule(i, Dispute.Outcome(outcome % 3));
    }

    /// The arbiter rules; every balance a ruling could touch is compared across the call.
    function _rule(uint256 i, Dispute.Outcome outcome) internal {
        DisputeManager m = _moduleOf(i); // read before the prank, which the next call consumes
        bytes32 before = _money();
        vm.prank(arbiter);
        m.resolveDispute(hashes[i], outcome);
        rulings++;
        if (_money() != before) rulingsThatMovedFunds++;
    }

    /// Every balance in the campaign: the escrow's, the ad's books, each party's, each module's.
    function _money() internal view returns (bytes32 h) {
        (,,,,,,, uint256 balance, uint256 locked,) = adManager.ads(AD_ID);
        h = keccak256(
            abi.encode(
                balance,
                locked,
                adToken.balanceOf(address(adManager)),
                adToken.balanceOf(maker),
                adToken.balanceOf(recipient),
                adToken.balanceOf(stranger),
                maker.balance,
                recipient.balance,
                stranger.balance,
                recipientWallet.balance
            )
        );
        for (uint256 k = 0; k < modules.length; k++) {
            DisputeManager m = modules[k];
            h = keccak256(
                abi.encode(
                    h,
                    wNative.balanceOf(address(m)),
                    adToken.balanceOf(address(m)),
                    m.claimable(maker),
                    m.claimable(recipient),
                    m.claimable(stranger)
                )
            );
        }
    }

    /// Run the dispute out and finalize. Returns the outcome applied (none, no, or an unused yes),
    /// and whether the dispute was filed under a module the escrow has since swapped out.
    function handlerFinalize(uint256 pick) external returns (uint8 outcome, bool onOldModule) {
        return _finalize(_pick(pick, _mask(IEscrow.Status.Disputed)));
    }

    /// Every finalize outcome in one step (a no, an unused yes, and no ruling), so each is reached in
    /// every run: ruling needs an open dispute period, which the warps elsewhere close.
    function handlerEveryOutcome(uint256 seed) external returns (bool onOldModule) {
        bool a;
        bool b;
        bool c;
        (, a) = _fileRuleFinalize(seed, Dispute.Outcome.MutualRefund);
        (, b) = _fileRuleFinalize(seed + 1, Dispute.Outcome.TradeProceeds);
        (, c) = _fileRuleFinalize(seed + 2, Dispute.Outcome.None);
        onOldModule = a || b || c;
    }

    /// File, have the arbiter grant the extension, and close the dispute with the co-signed unlock
    /// inside it, in one step: the only way an unlock meets a dispute, reachable in every run.
    function handlerFileAndUnlock(uint256 seed, bool byBridger) external {
        uint256 i = _lockOrder(seed);
        _file(i, byBridger);
        DisputeManager m = _moduleOf(i);
        _rule(i, Dispute.Outcome.TradeProceeds);
        (uint256 from,) = m.extensionWindow(hashes[i]);
        _warpTo(from);
        vm.prank(bridger);
        adManager.unlock(orders[i], _nullifier(hashes[i]), bytes32(uint256(1)), Genesis.ROOT, hex"", hex"");
    }

    /// A stranger objects on the unused-yes path, the bridger's side otherwise; `None` leaves it unruled.
    function _fileRuleFinalize(uint256 seed, Dispute.Outcome ruling)
        internal
        returns (uint8 outcome, bool onOldModule)
    {
        uint256 i = _lockOrder(seed);
        _file(i, ruling != Dispute.Outcome.TradeProceeds);
        if (ruling != Dispute.Outcome.None) _rule(i, ruling);
        (outcome, onOldModule) = _finalize(i);
        require(outcome == uint8(ruling), "ruling lost");
    }

    function _finalize(uint256 i) internal returns (uint8 outcome, bool onOldModule) {
        DisputeManager m = _moduleOf(i);
        onOldModule = address(m) != address(adManager.disputeManager());
        _warpTo(adManager.disputeFinalizesAt(orders[i]));
        (Dispute.Outcome o,,) = m.outcomeOf(hashes[i]);
        adManager.finalizeDispute(orders[i]);
        outcome = uint8(o);
    }

    /// C-11: the admin wires a fresh module. New filings go to it; open disputes stay where they are.
    /// One left-behind dispute is finalized in the same step (so every run reaches that path); any
    /// others stay open on the old module for the rest of the campaign.
    function handlerSwapModule(uint256 pick) external returns (uint8 outcome) {
        require(modules.length < MAX_MODULES, "enough modules");
        // With a dispute open on the old module, filed here if there is none, so one is left behind.
        if (!_hasAny(_mask(IEscrow.Status.Disputed))) {
            // Its own slot past the cap: the swap happens once, and must not depend on room.
            _file(_lockTargeted(pick, SLOT_SWAP), false);
        }
        DisputeManager next = new DisputeManager(admin, IwNativeToken(address(wNative)));
        vm.startPrank(admin);
        next.setEscrow(address(adManager), true);
        next.setArbiter(arbiter);
        next.setDisputeParams(orderChainId, Dispute.Params(CHALLENGE, BOND_FLOOR));
        adManager.setDisputeManager(IDisputeManager(address(next)));
        vm.stopPrank();
        modules.push(next);
        bool onOldModule;
        (outcome, onOldModule) = _finalize(_pick(pick, _mask(IEscrow.Status.Disputed)));
        require(onOldModule, "finalized on the new module");
    }

    /// C-16: the recipient refuses native, so its refunds are credited; it redirects its own credit.
    function handlerClaimTo(uint256 pick) external {
        DisputeManager m = modules[pick % modules.length];
        uint256 amount = m.claimable(recipient);
        vm.prank(recipient);
        m.claimTo(recipientWallet);
        claimedTo += amount;
    }

    /// 49E-4: a credit redirected with `claimTo`, in one step, since the random sequence does not
    /// always claim after a credit. Claims an existing credit; with none, mints one in its own slot
    /// (the bridger side objects, nobody rules, and its refused bond refund is credited).
    function handlerCreditThenClaimTo(uint256 seed) external returns (bool minted, bool onOldModule) {
        uint256 k = _moduleWithCredit();
        if (k == type(uint256).max) {
            minted = true;
            uint256 i = _lockTargeted(seed, SLOT_CREDIT);
            require(_file(i, true), "not filed by the bridger side");
            uint8 outcome;
            (outcome, onOldModule) = _finalize(i);
            require(outcome == uint8(Dispute.Outcome.None), "ruled");
            k = _moduleWithCredit();
            require(k != type(uint256).max, "the refused refund was not credited");
        }
        this.handlerClaimTo(k);
        require(modules[k].claimable(recipient) == 0, "claimTo left credit behind");
    }

    function _moduleWithCredit() internal view returns (uint256) {
        for (uint256 k = 0; k < modules.length; k++) {
            if (modules[k].claimable(recipient) > 0) return k;
        }
        return type(uint256).max;
    }

    /// The co-signed unlock: the one payout, and it closes an open dispute.
    function handlerUnlock(uint256 pick) external returns (bool wasDisputed) {
        uint256 i = _pickInTime(pick);
        // The reserve too: with the general slots full, the exit paths must stay reachable. Past
        // the reserve, its own slot once: after a long warp nothing older is in time.
        if (i == type(uint256).max) {
            i = orders.length < MAX_ORDERS ? _lockOrder(pick) : _lockTargeted(pick, SLOT_UNLOCK);
        }
        wasDisputed = statusOf(address(adManager), hashes[i]) == IEscrow.Status.Disputed;
        vm.prank(bridger);
        adManager.unlock(orders[i], _nullifier(hashes[i]), bytes32(uint256(1)), Genesis.ROOT, hex"", hex"");
    }

    /// The clock path: claim at the deadline, finalize once the window is over.
    function handlerCancel(uint256 pick) external {
        // Open orders are what every other action consumes, so lock one when none is left.
        // The reserve too: with the general slots full, the exit paths must stay reachable.
        // Past the reserve, its own slot once.
        uint256 i = _hasAny(_mask(IEscrow.Status.Open))
            ? _pick(pick, _mask(IEscrow.Status.Open))
            : orders.length < MAX_ORDERS ? _lockOrder(pick) : _lockTargeted(pick, SLOT_CANCEL);
        _warpTo(orders[i].deadline);
        adManager.claimCancel(orders[i]);
        _warpTo(adManager.cancelFinalizesAt(orders[i]));
        adManager.finalizeCancel(orders[i]);
    }

    /// Pause, let time pass, unpause. One step, so a campaign is never left frozen for the rest of
    /// its run. A pause stops entries only, so every window must hold through it unchanged.
    function handlerPauseFor(uint32 secs) external {
        vm.prank(admin);
        adManager.pause();
        vm.warp(block.timestamp + secs % 1 days);
        vm.prank(admin);
        adManager.unpause();
    }

    function handlerWarp(uint32 by) external {
        vm.warp(block.timestamp + by);
    }

    /// #586: one filing under a token bond on its own slot, so every run posts one whatever the
    /// toggles did. Leaves the route's mode as it found it.
    function handlerTokenBondFiling(uint256 seed, bool byBridger) external {
        DisputeManager m = DisputeManager(payable(address(adManager.disputeManager())));
        (uint128 minBond,) = m.bondConfig(address(adToken), orderChainId);
        if (minBond == 0) this.handlerToggleTokenBond();
        _file(_lockTargeted(seed, SLOT_TOKEN_BOND), byBridger);
        if (minBond == 0) this.handlerToggleTokenBond();
    }

    /// #586: switch the live module's route between the native floor and a token bond in the ad
    /// token (`max(1 token, 0.5%)`). Open disputes keep the token they were posted in.
    function handlerToggleTokenBond() external {
        IDisputeManager live = adManager.disputeManager();
        DisputeManager m = DisputeManager(payable(address(live)));
        (uint128 minBond,) = m.bondConfig(address(adToken), orderChainId);
        vm.prank(admin);
        m.setBondConfig(
            address(adToken), orderChainId, minBond == 0 ? Dispute.BondConfig(1 ether, 50) : Dispute.BondConfig(0, 0)
        );
    }

    /// Returns whether the module recorded the bridger-side party as the filer.
    function _file(uint256 i, bool byBridger) internal returns (bool bridgerFiled) {
        // A dispute objects to the maker's cancel request: anyone may file, and only from the
        // deadline (the filing opens the request itself when nobody has).
        address who = byBridger ? recipient : stranger;
        _warpTo(orders[i].deadline);
        // #586: quote the route's bond; a token bond is approved to the module, native is sent.
        DisputeManager live = DisputeManager(payable(address(adManager.disputeManager())));
        (address bondToken, uint256 bond) = live.routeBond(orderChainId, address(adToken), LOCK);
        if (bondToken != address(0)) {
            vm.prank(who);
            adToken.approve(address(live), bond);
            vm.prank(who);
            adManager.dispute(orders[i], bytes32("e"));
            tokenBondsFiled++;
        } else {
            // C-17: the bond is paid exactly; any other value is refused.
            vm.deal(who, bond);
            vm.prank(who);
            adManager.dispute{value: bond}(orders[i], bytes32("e"));
        }
        bridgerFiled = _moduleOf(i).initiatorOf(hashes[i]) == recipient;
    }

    /// The first order at or after `pick` (mod the count) whose status is in `mask`.
    function _pick(uint256 pick, uint256 mask) internal view returns (uint256) {
        uint256 n = orders.length;
        require(n > 0, "none");
        for (uint256 k = 0; k < n; k++) {
            uint256 i = (pick % n + k) % n;
            if (mask & _mask(statusOf(address(adManager), hashes[i])) != 0) return i;
        }
        revert("no order in that state");
    }

    /// Like `_pick` over live orders, skipping any whose unlock cutoff has already passed; max if none.
    function _pickInTime(uint256 pick) internal view returns (uint256) {
        uint256 n = orders.length;
        for (uint256 k = 0; k < n; k++) {
            uint256 i = (pick % n + k) % n;
            IEscrow.Status st = statusOf(address(adManager), hashes[i]);
            // Before the deadline, or inside an extension the arbiter granted.
            if (st == IEscrow.Status.Open && block.timestamp < orders[i].deadline) return i;
            if (st != IEscrow.Status.Disputed) continue;
            (uint256 from, uint256 until) = _moduleOf(i).extensionWindow(hashes[i]);
            if (block.timestamp >= from && block.timestamp < until) return i;
        }
        return type(uint256).max;
    }

    function _hasAny(uint256 mask) internal view returns (bool) {
        for (uint256 i = 0; i < hashes.length; i++) {
            if (mask & _mask(statusOf(address(adManager), hashes[i])) != 0) return true;
        }
        return false;
    }

    /// The module the order's dispute was filed under (D5); zero if it never was.
    function _moduleOf(uint256 i) internal view returns (DisputeManager) {
        return DisputeManager(payable(address(adManager.disputeModuleOf(hashes[i]))));
    }

    /// Whether any module the escrow was ever wired to holds a record for `h`.
    function _anyRecord(bytes32 h) internal view returns (bool) {
        for (uint256 k = 0; k < modules.length; k++) {
            if (modules[k].isDisputed(h)) return true;
        }
        return false;
    }

    function _mask(IEscrow.Status s) internal pure returns (uint256) {
        return uint256(1) << uint8(s);
    }

    function _live() internal pure returns (uint256) {
        return _mask(IEscrow.Status.Open) | _mask(IEscrow.Status.Claimed) | _mask(IEscrow.Status.Disputed);
    }

    function _warpTo(uint256 t) internal {
        if (block.timestamp < t) vm.warp(t);
    }

    function _nullifier(bytes32 h) internal pure returns (bytes32) {
        return bytes32(uint256(keccak256(abi.encode("inv-nullifier", h))) % FieldElement.prime());
    }

    function _params(uint256 salt, uint256 deadline) internal view returns (IAdManager.OrderParams memory p) {
        p.orderChainToken = bytes32(uint256(uint160(orderToken)));
        p.adChainToken = bytes32(uint256(uint160(address(adToken))));
        p.amount = LOCK;
        p.bridger = bytes32(uint256(uint160(bridger)));
        p.orderChainId = orderChainId;
        p.srcOrderPortal = bytes32(uint256(uint160(orderPortal)));
        p.orderRecipient = bytes32(uint256(uint160(recipient)));
        p.adId = AD_ID;
        p.adCreator = bytes32(uint256(uint160(maker)));
        p.adRecipient = bytes32(uint256(uint160(recipient)));
        p.salt = salt;
        p.orderDecimals = 18;
        p.adDecimals = 18;
        p.deadline = deadline;
        p.adSettlementSigner = bytes32(uint256(uint160(maker)));
    }

    /*//////////////////////// the invariants ////////////////////////*/

    /// An order is `Disputed` on the escrow if and only if the module holds a record for it.
    ///
    /// This is the property the two-contract split created the need for, and it is stronger than a
    /// targeted regression test: that proves one specific mistake is caught, this proves no
    /// reachable sequence breaks the correspondence — including paths nobody thought of.
    function invariant_disputedIffModuleHasARecord() public view {
        for (uint256 i = 0; i < hashes.length; i++) {
            bytes32 h = hashes[i];
            bool disputed = statusOf(address(adManager), h) == IEscrow.Status.Disputed;
            assertEq(disputed, _anyRecord(h), "escrow and modules disagree");
            // C-11: and the record is on the module the order was filed under, whatever is wired now.
            if (disputed) assertTrue(_moduleOf(i).isDisputed(h), "the record is not on the order's own module");
        }
    }

    /// Every bond the module recorded, and every payout it credited, is backed by wrapped native it
    /// holds.
    /// Per module, swapped-out ones included: exactly, since a module takes in nothing but bonds.
    function invariant_moduleIsSolventForItsBonds() public view {
        for (uint256 k = 0; k < modules.length; k++) {
            DisputeManager m = modules[k];
            uint256 owed = m.claimable(maker) + m.claimable(recipient) + m.claimable(stranger);
            uint256 tokenOwed = m.tokenClaimable(maker, address(adToken))
                + m.tokenClaimable(recipient, address(adToken)) + m.tokenClaimable(stranger, address(adToken));
            for (uint256 i = 0; i < hashes.length; i++) {
                (,,, uint128 bond,, address bondToken) = m.disputes(hashes[i]);
                if (bondToken == address(0)) owed += bond;
                else tokenOwed += bond;
            }
            assertEq(wNative.balanceOf(address(m)), owed, "a module holds other than its bonds and credits");
            // #586: token bonds, likewise, in the token they were posted in.
            assertEq(adToken.balanceOf(address(m)), tokenOwed, "a module holds other than its token bonds and credits");
        }
    }

    /// The arbiter's only power is an extension: no ruling, on any module, moved any balance.
    function invariant_noRulingMovesFunds() public view {
        assertEq(rulingsThatMovedFunds, 0, "a ruling moved funds");
    }

    /// C-16: `claimTo` moves only the caller's own credit: the wallet holds exactly what it claimed.
    function invariant_claimToPaysOnlyTheCallersCredit() public view {
        assertEq(recipientWallet.balance, claimedTo, "claimTo paid other than the caller's credit");
    }

    /// No order may sit in a terminal state while the module still holds its dispute. This is the
    /// structural version of "every payout must close the dispute": a new path that forgets
    /// to strands the bond forever, because once the status leaves `Disputed` nothing can call
    /// `finalizeDispute` again. Stating it as an invariant means the next such path fails here
    /// rather than shipping — which is how the first four escaped review.
    function invariant_noTerminalOrderKeepsItsDispute() public view {
        for (uint256 i = 0; i < hashes.length; i++) {
            bytes32 h = hashes[i];
            IEscrow.Status st = statusOf(address(adManager), h);
            bool terminal = st == IEscrow.Status.Filled || st == IEscrow.Status.Cancelled;
            if (terminal) assertFalse(_anyRecord(h), "terminal order still holds a dispute");
        }
    }

    /// No dispute may finalize before the order's own deadline plus the route buffer, whatever the
    /// arbiter rules and however short the dispute period is (T-50): the request's own wait holds.
    function invariant_noDisputeFinalizesBeforeTheDeadline() public view {
        for (uint256 i = 0; i < hashes.length; i++) {
            bytes32 h = hashes[i];
            if (statusOf(address(adManager), h) != IEscrow.Status.Disputed) continue;
            assertGe(
                adManager.disputeFinalizesAt(orders[i]),
                orders[i].deadline + 1 hours,
                "a dispute could finalize before deadline + buffer"
            );
        }
    }

    /// Every live order (Open, Claimed, Disputed) holds its lock and its in-flight count, and no
    /// terminal one does, whichever path ended it.
    function invariant_onlyLiveOrdersHoldTheirLock() public view {
        uint256 live;
        for (uint256 i = 0; i < hashes.length; i++) {
            if (_live() & _mask(statusOf(address(adManager), hashes[i])) != 0) live++;
        }
        (,,,,,,,, uint256 locked,) = adManager.ads(AD_ID);
        assertEq(locked, live * LOCK, "locked liquidity does not match the live orders");
        assertEq(adManager.inFlightOf(bytes32(uint256(uint160(maker)))), live, "in-flight count drifted");
    }

    /// C-18 vacuity: every run must reach each terminal state, or the invariants above were green
    /// over states they never saw. Forge calls this once at the end of every run.
    function afterInvariant() public view {
        assertGt(handler.filedByBridger(), 0, "the bridger never filed");
        assertGt(handler.filedByStranger(), 0, "a stranger never filed");
        assertGt(rulings, 0, "the arbiter never ruled");
        assertGt(handler.resolved(), 0, "no dispute was ever finalized");
        assertGt(handler.filledByUnlock(), 0, "unlock never filled an order");
        assertGt(handler.disputesClosedByUnlock(), 0, "an unlock never closed a dispute");
        assertGt(handler.cancelled(), 0, "no order was ever cancelled");
        assertGt(handler.pauses(), 0, "the escrow was never paused");
        // 49E-4: every outcome a finalize can apply, not only "something resolved".
        assertGt(handler.resolvedAs(uint8(Dispute.Outcome.None)), 0, "no dispute finalized unruled");
        assertGt(handler.resolvedAs(uint8(Dispute.Outcome.MutualRefund)), 0, "no dispute finalized on a no");
        assertGt(handler.resolvedAs(uint8(Dispute.Outcome.TradeProceeds)), 0, "no dispute finalized on an unused yes");
        assertGt(handler.swaps(), 0, "the dispute module was never swapped");
        assertGt(handler.finalizedOnOldModule(), 0, "no dispute finalized on a swapped-out module");
        assertGt(handler.claimsTo(), 0, "claimTo never paid");
        assertGt(tokenBondsFiled, 0, "no token bond was ever posted");
    }

    /// #586: the token-bond branch is reachable through the handler, and solvency holds across it.
    function test_aTokenBondFilingIsReachable() public {
        handler.toggleTokenBond();
        handler.file(1, false);
        handler.file(2, true);
        assertEq(tokenBondsFiled, 2, "the token-bond filings did not land");
        handler.toggleTokenBond(); // back to the floor: the open disputes keep their token
        handler.file(3, false);
        assertEq(tokenBondsFiled, 2);
        invariant_moduleIsSolventForItsBonds();
        uint256 makerBefore = adToken.balanceOf(maker);
        handler.rule(1, uint8(Dispute.Outcome.MutualRefund));
        handler.finalize(1);
        handler.finalize(0);
        invariant_moduleIsSolventForItsBonds();
        invariant_noRulingMovesFunds();
        assertGt(adToken.balanceOf(maker), makerBefore, "a no pays the token bond to the maker");
    }

    /// Proves the harness reaches the state the invariants police. Without this a handler that
    /// reverts on every call yields green invariants that tested nothing — which is exactly what the
    /// first version did, silently, over 128,000 calls.
    function test_handlerFilesDisputesForReal() public {
        handler.file(1, false);
        handler.file(2, true);
        assertEq(handler.filedByStranger(), 1, "the stranger's filing did not land");
        assertEq(handler.filedByBridger(), 1, "the bridger side's filing did not land");
    }

    /// Each terminal path the campaign relies on, once, in order. A handler step that silently
    /// reverts shows up here as a zero.
    function test_everyTerminalPathIsReachable() public {
        handler.lock(3); // order 0, open
        handler.unlock(0); // before any warp, while order 0 is inside its deadline
        handler.fileAndUnlock(1, true); // order 1: disputed, extended, closed by the co-signed unlock
        handler.file(2, true); // order 2, disputed by the bridger side
        handler.rule(2, uint8(Dispute.Outcome.MutualRefund));
        handler.finalize(2);
        handler.cancel(3); // order 3, locked by the step
        handler.pauseFor(1 hours);
        assertEq(handler.disputesClosedByUnlock(), 1, "the unlock closed no dispute");
        assertEq(handler.resolved(), 1);
        assertEq(handler.resolvedAs(uint8(Dispute.Outcome.MutualRefund)), 1);
        assertEq(rulings, 2, "a yes and a no");
        invariant_noRulingMovesFunds();
        assertEq(handler.filledByUnlock(), 2);
        assertEq(handler.cancelled(), 1);
        assertEq(handler.pauses(), 1);
    }

    /// 49E-4: a swap with a dispute open on the old module, every outcome finalized, and the
    /// recipient's credited refund redirected with `claimTo`.
    function test_swapOutcomesAndClaimToAreReachable() public {
        handler.file(1, true); // order 0, filed by the bridger side on the first module
        handler.file(2, true); // order 1, the same
        handler.swapModule(0); // finalizes order 0 on the old module; order 1 stays open there
        handler.finalize(1); // and is finalized later, still on the old module
        handler.everyOutcome(3); // orders 2..4 on the new module, one per outcome
        assertEq(handler.swaps(), 1);
        assertEq(handler.finalizedOnOldModule(), 2, "orders 0 and 1 finalized on the swapped-out module");
        assertEq(handler.resolvedAs(uint8(Dispute.Outcome.None)), 3, "orders 0 and 1, and one of the three");
        assertEq(handler.resolvedAs(uint8(Dispute.Outcome.MutualRefund)), 1);
        assertEq(handler.resolvedAs(uint8(Dispute.Outcome.TradeProceeds)), 1);
        assertGt(dm.claimable(recipient), 0, "the refused refund was credited on the first module");
        handler.claimTo(0);
        assertEq(handler.claimsTo(), 1);
        assertEq(dm.claimable(recipient), 0);
        invariant_claimToPaysOnlyTheCallersCredit();
        invariant_moduleIsSolventForItsBonds();
        invariant_disputedIffModuleHasARecord();
    }

    /// The credit step mints and claims from a fresh campaign; with every general and reserved slot
    /// full, the swap, unlock and cancel each still get their own slot.
    function test_creditThenClaimToIsReachable() public {
        handler.creditThenClaimTo(7);
        assertEq(handler.claimsTo(), 1, "the step did not land on a fresh campaign");
        assertEq(dm.claimable(recipient), 0);
        while (hashes.length < MAX_ORDERS) _lockOrder(hashes.length);
        handler.everyOutcome(0); // no room left: lands nothing
        handler.creditThenClaimTo(8); // no credit and no slot: lands nothing
        assertEq(handler.claimsTo(), 1);
        handler.swapModule(0); // its own slot is still there
        assertEq(handler.swaps(), 1, "the swap lost its slot to the credit step");
        // Unlock and cancel each still have theirs, with nothing in time or Open left.
        handler.warp(type(uint32).max);
        while (_hasAny(_mask(IEscrow.Status.Open))) handler.cancel(0);
        uint256 cancelled = handler.cancelled();
        handler.unlock(0);
        handler.cancel(0);
        assertEq(handler.filledByUnlock(), 1, "unlock lost its slot");
        assertEq(handler.cancelled(), cancelled + 1, "cancel lost its slot");
        invariant_claimToPaysOnlyTheCallersCredit();
        invariant_moduleIsSolventForItsBonds();
    }
}

/// A payout address that refuses native, so its bond refunds become credits on the module.
contract NativeRefuser {
    receive() external payable {
        revert("refusing native");
    }
}

/// Drives the dispute surface, swallowing reverts so only successful paths shape state. Counts
/// every success so `afterInvariant` can tell a campaign that explored from one that did not.
contract DisputeHandler {
    DisputeInvariantTest internal immutable t;

    uint256 public filedByStranger;
    uint256 public filedByBridger;
    uint256 public resolved;
    mapping(uint8 => uint256) public resolvedAs;
    uint256 public filledByUnlock;
    uint256 public disputesClosedByUnlock;
    uint256 public cancelled;
    uint256 public pauses;
    uint256 public swaps;
    uint256 public finalizedOnOldModule;
    uint256 public claimsTo;

    constructor(DisputeInvariantTest t_) {
        t = t_;
    }

    function lock(uint256 seed) external {
        try t.handlerLock(seed) {} catch {}
    }

    function file(uint256 seed, bool byBridger) external {
        try t.handlerLockAndFile(seed, byBridger) returns (bool bridgerFiled) {
            _countFiling(bridgerFiled);
        } catch {}
    }

    function fileLive(uint256 pick, bool byBridger) external {
        try t.handlerFile(pick, byBridger) returns (bool bridgerFiled) {
            _countFiling(bridgerFiled);
        } catch {}
    }

    function rule(uint256 pick, uint8 outcome) external {
        try t.handlerRule(pick, outcome) {} catch {}
    }

    function toggleTokenBond() external {
        try t.handlerToggleTokenBond() {} catch {}
    }

    function tokenBondFiling(uint256 seed, bool byBridger) external {
        try t.handlerTokenBondFiling(seed, byBridger) {} catch {}
    }

    function finalize(uint256 pick) external {
        try t.handlerFinalize(pick) returns (uint8 outcome, bool onOldModule) {
            resolved++;
            resolvedAs[outcome]++;
            if (onOldModule) finalizedOnOldModule++;
        } catch {}
    }

    function unlock(uint256 pick) external {
        try t.handlerUnlock(pick) returns (bool wasDisputed) {
            filledByUnlock++;
            if (wasDisputed) disputesClosedByUnlock++;
        } catch {}
    }

    function cancel(uint256 pick) external {
        try t.handlerCancel(pick) {
            cancelled++;
        } catch {}
    }

    function pauseFor(uint32 secs) external {
        try t.handlerPauseFor(secs) {
            pauses++;
        } catch {}
    }

    function warp(uint32 by) external {
        try t.handlerWarp(by) {} catch {}
    }

    function fileAndUnlock(uint256 seed, bool byBridger) external {
        try t.handlerFileAndUnlock(seed, byBridger) {
            _countFiling(true);
            filledByUnlock++;
            disputesClosedByUnlock++;
        } catch {}
    }

    function everyOutcome(uint256 seed) external {
        try t.handlerEveryOutcome(seed) returns (bool onOldModule) {
            _countFiling(true);
            _countFiling(false);
            _countFiling(true);
            resolved += 3;
            resolvedAs[uint8(Dispute.Outcome.MutualRefund)]++;
            resolvedAs[uint8(Dispute.Outcome.TradeProceeds)]++;
            resolvedAs[uint8(Dispute.Outcome.None)]++;
            if (onOldModule) finalizedOnOldModule++;
        } catch {}
    }

    function swapModule(uint256 pick) external {
        try t.handlerSwapModule(pick) returns (uint8 outcome) {
            swaps++;
            resolved++;
            resolvedAs[outcome]++;
            finalizedOnOldModule++;
        } catch {}
    }

    function claimTo(uint256 pick) external {
        try t.handlerClaimTo(pick) {
            claimsTo++;
        } catch {}
    }

    function creditThenClaimTo(uint256 seed) external {
        try t.handlerCreditThenClaimTo(seed) returns (bool minted, bool onOldModule) {
            claimsTo++;
            if (minted) {
                _countFiling(true);
                resolved++;
                resolvedAs[uint8(Dispute.Outcome.None)]++;
                if (onOldModule) finalizedOnOldModule++;
            }
        } catch {}
    }

    function _countFiling(bool byBridger) internal {
        if (byBridger) filedByBridger++;
        else filedByStranger++;
    }
}
