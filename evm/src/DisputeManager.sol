// SPDX-License-Identifier: MIT
pragma solidity ^0.8.34;

import {IERC20} from "@openzeppelin/contracts/token/ERC20/IERC20.sol";
import {SafeERC20} from "@openzeppelin/contracts/token/ERC20/utils/SafeERC20.sol";
import {SafeCast} from "@openzeppelin/contracts/utils/math/SafeCast.sol";
import {IwNativeToken, SafeNativeToken} from "./wNativeToken.sol";
import {IDisputeManager} from "./interfaces/IDisputeManager.sol";
import {AddressCast} from "./libraries/AddressCast.sol";
import {AdminTimelock} from "./libraries/AdminTimelock.sol";
import {Dispute} from "./libraries/Dispute.sol";

/**
 * @title DisputeManager (Proofbridge)
 * @author Proofbridge
 * @custom:security-contact security@proofbridge.xyz
 * @notice The dispute lifecycle for both escrows on a chain: the filing, the bond, the arbiter's
 *         ruling, the clock, and the fallback when nobody rules (2.3g).
 * @dev A module contract: the escrows *read* it and apply their own
 *      half of the outcome. It never moves their funds and never writes their state at all — the
 *      trust edge runs one way and carries no callback. An earlier draft gave it a permissioned
 *      `setDisputeOpen` write; it turned out not to need one, because filing has to start at the
 *      escrow anyway (only the escrow can hash an order and vouch for its amount), so the escrow
 *      sets its own status on the way through.
 *
 *      Three rules carry the design, and each is enforced somewhere below:
 *
 *      1. **Evidence beats arbitration.** A proof that the trade settled terminates a dispute
 *         immediately. The escrow's evidence paths accept `Disputed` and clear the record; nothing
 *         here can stop them, and no ruling survives one.
 *      2. **The arbiter rules only the vacuum.** {resolveDispute} refuses `TradeProceeds` under any
 *         input — that outcome is reachable by evidence alone.
 *      3. **A ruling opens a window; it does not pay.** Evidence inside that window overrides it.
 *
 *      Why one module for both escrows: the inline draft duplicated all five entry points across
 *      AdManager and OrderPortal, on both chains. One implementation means one outcome table to
 *      audit, one arbiter key, and one bond pot — and it is what returned AdManager's size margin.
 */
contract DisputeManager is IDisputeManager, AdminTimelock {
    using SafeNativeToken for IwNativeToken;
    using SafeERC20 for IERC20;
    using Dispute for mapping(uint256 => Dispute.Params);

    /*//////////////////////////////////////////////////////////////
                                 STATE
    //////////////////////////////////////////////////////////////*/

    /// @notice Bonds are wrapped native, held here and never co-mingled with an escrow's order funds.
    IwNativeToken public immutable i_wNativeToken;

    /// @notice Whether the arbiter may rule a forfeit. Fixed at deployment; there is no setter.
    bool public immutable forfeitsEnabled;

    /// @notice The escrows allowed to open disputes and settle bonds. Set once per escrow by the admin.
    mapping(address escrow => bool) public isEscrow;

    /// @notice Per-peer-chain parameters (2.3g D1), validated at the write, fail-closed when unset.
    mapping(uint256 chainId => Dispute.Params) public disputeParams;

    /// @notice The open dispute per order.
    mapping(bytes32 orderHash => Dispute.Record) public disputes;

    /// @dev What `suspendArbiter` de-trusts: any proposal to name an arbiter.
    bytes32 private constant ARBITER_KEY = keccak256("DisputeManager.arbiter");

    /// @notice The escrow that opened each dispute — the only one allowed to finalize it.
    mapping(bytes32 orderHash => address) public disputeEscrow;

    /// @notice Where forfeited bonds are credited.
    address public protocolFeePool;

    /// @notice The only account that may rule. Never an agent key, and never the admin: an arbiter
    ///         must not be able to pause an escrow, re-route tokens or re-point the anchor, and
    ///         keeping it on this contract is what bounds its blast radius.
    address public arbiter;

    /// @notice How many times the arbiter has been suspended. A forfeit ruled under an older count is void.
    uint24 public arbiterEpoch;

    /// @notice 123-1: keys that have ever been suspended, so a compromised arbiter can never be named
    ///         again — not even by a fresh timelock proposal.
    mapping(address arbiter => bool) public suspendedArbiter;

    /// @notice Payouts that could not be pushed, claimable later. Mirrors the escrows' ledger so a
    ///         reverting recipient can never brick a resolution (D8).
    mapping(address recipient => uint256) public claimable;

    /// @notice Per-route bonds in the order's own token (`Dispute.BondConfig`): local token → peer
    ///         chain → config. Unset routes post the flat `bondFloor` in wrapped native.
    mapping(address token => mapping(uint256 peerChainId => Dispute.BondConfig)) public bondConfig;

    /// @notice Token-bond payouts that could not be pushed: recipient → token → amount.
    mapping(address recipient => mapping(address token => uint256)) public tokenClaimable;

    /*//////////////////////////////////////////////////////////////
                             EVENTS / ERRORS
    //////////////////////////////////////////////////////////////*/

    event EscrowSet(address indexed escrow, bool allowed);
    event DisputeParamsSet(uint256 indexed chainId, Dispute.Params params);
    event ArbiterSet(address indexed arbiter);
    event ArbiterSuspended(address indexed arbiter, uint24 epoch);
    event ProtocolFeePoolSet(address indexed pool);
    event DisputeFiled(
        bytes32 indexed orderHash, address indexed initiator, uint128 bond, uint64 challengeDeadline, bytes32 evidence
    );
    event DisputeResponded(bytes32 indexed orderHash, address indexed responder, bytes32 evidence);
    event DisputeRuled(bytes32 indexed orderHash, Dispute.Outcome outcome, uint64 finalizeAt);
    event BondRouted(bytes32 indexed orderHash, address indexed to, uint128 amount, bool returnedToFiler);
    event PayoutCredited(address indexed recipient, uint256 amount);
    /// @notice A credited bond payout left for `to` (`to == recipient` for `claim`). Named apart from
    ///         the escrows' `PayoutClaimed` so the two can never share a topic0 (49E-1).
    event BondClaimed(address indexed recipient, address indexed to, uint256 amount);
    event BondConfigSet(address indexed token, uint256 indexed peerChainId, Dispute.BondConfig config);
    event TokenPayoutCredited(address indexed recipient, address indexed token, uint256 amount);
    event TokenBondClaimed(address indexed recipient, address indexed to, address indexed token, uint256 amount);

    /// @notice When each arbiter epoch ended (its arbiter was suspended); 0 while it is the live one.
    mapping(uint24 epoch => uint64) public epochEndedAt;

    error DisputeManager__NotEscrow();
    error DisputeManager__NotArbiter();
    error DisputeManager__ZeroAddress();
    error DisputeManager__ArbiterSuspended();
    error DisputeManager__WiredAtDeploy();
    error DisputeManager__DisputeExists(bytes32 orderHash);
    error DisputeManager__NotDisputed(bytes32 orderHash);
    error DisputeManager__ArbiterCannotSettle();
    /// @notice This module was deployed with forfeit rulings off.
    error DisputeManager__ForfeitsOff();
    /// @notice The bond must be paid exactly (C-17): a surplus is refused, not refunded.
    error DisputeManager__NativeAmountMismatch(uint256 sent, uint256 expected);
    /// @notice Plain native sends are refused; only the wrapped-native contract's unwraps land.
    error DisputeManager__NativeNotAccepted(address sender);
    error DisputeManager__ChallengeClosed(uint256 since);
    error DisputeManager__AlreadyRuled(bytes32 orderHash);
    error DisputeManager__NotResponder();
    /// @notice D5: answers close with the challenge window, the instant the arbiter's ruling does.
    error DisputeManager__ResponseWindowClosed(uint256 since);
    /// @notice D5: the responder slot takes one answer; the first one stands.
    error DisputeManager__AlreadyResponded(bytes32 orderHash);
    /// @notice D5: an empty answer is refused, so "answered" is exactly "the slot is non-zero".
    error DisputeManager__ZeroResponse();
    error DisputeManager__NothingToClaim();
    /// @notice A token bond's pull moved a different amount than the bond (a fee-on-transfer token).
    error DisputeManager__TransferShort(uint256 expected, uint256 received);

    modifier onlyEscrow() {
        if (!isEscrow[msg.sender]) revert DisputeManager__NotEscrow();
        _;
    }

    constructor(address admin, IwNativeToken wNativeToken_, bool forfeits) {
        if (admin == address(0) || address(wNativeToken_) == address(0)) {
            revert DisputeManager__ZeroAddress();
        }
        _initAdmin(admin);
        i_wNativeToken = wNativeToken_;
        forfeitsEnabled = forfeits;
    }

    /*//////////////////////////////////////////////////////////////
                                 ADMIN
    //////////////////////////////////////////////////////////////*/

    /// @dev Allowing is setup only (fixed once the timelock is active); disallowing (stops new filings)
    ///      is a brake and stays instant.
    function setEscrow(address escrow, bool allowed) external {
        if (allowed && _timelock.active) revert DisputeManager__WiredAtDeploy();
        _timelockedUnless(!allowed, keccak256(abi.encode(this.setEscrow.selector, escrow)));
        if (escrow == address(0)) revert DisputeManager__ZeroAddress();
        isEscrow[escrow] = allowed;
        emit EscrowSet(escrow, allowed);
    }

    function setDisputeParams(uint256 chainId, Dispute.Params calldata params) external timelocked {
        Dispute.validate(params);
        disputeParams[chainId] = params;
        emit DisputeParamsSet(chainId, params);
    }

    /// @notice A route's bond in the order's own token; `{0, 0}` clears it (back to the flat floor).
    function setBondConfig(address token, uint256 peerChainId, Dispute.BondConfig calldata config) external timelocked {
        if (token == address(0)) revert DisputeManager__ZeroAddress();
        Dispute.validateBond(config);
        bondConfig[token][peerChainId] = config;
        emit BondConfigSet(token, peerChainId, config);
    }

    /// @notice Name the arbiter, on the long delay. 123-3: to replace a *compromised* arbiter, call
    ///         `suspendArbiter` first — only suspension bumps `arbiterEpoch`, which voids the old key's
    ///         un-paid forfeits. `setArbiter` alone swaps the key but leaves those forfeits payable.
    function setArbiter(address arbiter_) external {
        _timelocked(ARBITER_KEY);
        if (arbiter_ == address(0)) revert DisputeManager__ZeroAddress();
        if (suspendedArbiter[arbiter_]) revert DisputeManager__ArbiterSuspended();
        arbiter = arbiter_;
        emit ArbiterSet(arbiter_);
    }

    /// @notice Stop the arbiter at once: no more rulings, and every forfeit not yet paid ends as a refund.
    /// @dev A brake: instant for the admin, and it voids any waiting `setArbiter` proposal. 123-2: propose
    ///      the replacement in a *later* block than this call — a `setArbiter` proposed in the same block
    ///      is voided by this brake (same-timestamp), and must be cleared with `cancelAction` before it can
    ///      be proposed again.
    function suspendArbiter() external {
        _timelockedUnless(true, ARBITER_KEY);
        uint24 epoch = ++arbiterEpoch;
        epochEndedAt[epoch - 1] = uint64(block.timestamp);
        address suspended = arbiter;
        if (suspended != address(0)) suspendedArbiter[suspended] = true;
        emit ArbiterSuspended(suspended, epoch);
        arbiter = address(0);
    }

    function setProtocolFeePool(address pool) external timelocked {
        if (pool == address(0)) revert DisputeManager__ZeroAddress();
        protocolFeePool = pool;
        emit ProtocolFeePoolSet(pool);
    }

    /*//////////////////////////////////////////////////////////////
                           THE ESCROW-FACING EDGE
    //////////////////////////////////////////////////////////////*/

    /// @inheritdoc IDisputeManager
    function openDispute(
        bytes32 orderHash,
        uint256 peerChainId,
        address filer,
        bytes32 evidence,
        uint64 deadline,
        uint64 buffer,
        address token,
        uint256 amount
    ) external payable onlyEscrow returns (uint128 bond) {
        return _open(orderHash, peerChainId, filer, evidence, deadline, buffer, token, amount, false);
    }

    /// @inheritdoc IDisputeManager
    function openOrderLegDispute(
        bytes32 orderHash,
        uint256 peerChainId,
        address filer,
        bytes32 evidence,
        uint64 deadline,
        uint64 buffer,
        address token,
        uint256 amount
    ) external payable onlyEscrow returns (uint128 bond) {
        return _open(orderHash, peerChainId, filer, evidence, deadline, buffer, token, amount, true);
    }

    function _open(
        bytes32 orderHash,
        uint256 peerChainId,
        address filer,
        bytes32 evidence,
        uint64 deadline,
        uint64 buffer,
        address token,
        uint256 amount,
        bool orderLeg
    ) private returns (uint128 bond) {
        if (disputes[orderHash].initiator != address(0)) {
            revert DisputeManager__DisputeExists(orderHash);
        }

        Dispute.Params storage p = disputeParams.load(peerChainId);
        address bondToken;
        (bondToken, bond) = _takeBond(p, filer, token, peerChainId, amount);

        // The challenge period can be shorter than the order has left to run, so it is a floor on
        // how long the arbiter has, never a licence to finish early: no dispute path may complete
        // before the order's own `deadline + buffer` (D3, T-50). Without this a 1-hour challenge
        // period would let a dispute cancel an order with a week still on its clock.
        uint64 challengeDeadline = uint64(block.timestamp) + p.challengePeriod;
        uint64 floor_ = deadline + buffer;
        if (floor_ > challengeDeadline) challengeDeadline = floor_;

        disputes[orderHash] = Dispute.Record({
            initiator: filer,
            challengeDeadline: challengeDeadline,
            ruling: Dispute.Outcome.None,
            rulingEpoch: 0,
            bond: bond,
            orderDeadline: deadline,
            buffer: buffer,
            initiatorEvidence: evidence,
            responderEvidence: bytes32(0),
            bondToken: bondToken,
            orderLeg: orderLeg
        });
        disputeEscrow[orderHash] = msg.sender;
        emit DisputeFiled(orderHash, filer, bond, challengeDeadline, evidence);
    }

    /// @inheritdoc IDisputeManager
    /// @dev Keyed on `disputeEscrow[orderHash]` rather than `isEscrow`, deliberately: an escrow
    ///      de-authorised during a rotation or an incident must still be able to close the disputes
    ///      it opened, or their bonds have no exit and no admin override to give them one.
    function settleBond(bytes32 orderHash, Dispute.Outcome outcome, bool filerIsBridger, bool returnToFiler) external {
        if (disputeEscrow[orderHash] != msg.sender) revert DisputeManager__NotEscrow();
        Dispute.Record storage d = disputes[orderHash];
        if (d.initiator == address(0)) revert DisputeManager__NotDisputed(orderHash);

        uint128 bond = d.bond;
        address filer = d.initiator;
        address bondToken = d.bondToken;
        delete disputes[orderHash];
        delete disputeEscrow[orderHash];

        if (bond != 0) {
            bool toFiler = Dispute.bondReturnsToFiler(outcome, filerIsBridger, returnToFiler);
            address to = toFiler ? filer : protocolFeePool;
            // An unset fee pool must not strand the bond; the filer keeps it rather than this
            // contract holding it forever.
            if (to == address(0)) to = filer;
            _routeBond(orderHash, to, bondToken, bond, toFiler);
        }
    }

    /// @inheritdoc IDisputeManager
    /// @dev The escrow names who the delay cost: a filer who stopped the clock for nothing pays the other party.
    function settleBondTo(bytes32 orderHash, address to) external {
        if (disputeEscrow[orderHash] != msg.sender) revert DisputeManager__NotEscrow();
        Dispute.Record storage d = disputes[orderHash];
        address filer = d.initiator;
        if (filer == address(0)) revert DisputeManager__NotDisputed(orderHash);
        uint128 bond = d.bond;
        address bondToken = d.bondToken;
        delete disputes[orderHash];
        delete disputeEscrow[orderHash];
        if (to == address(0)) to = filer;
        if (bond != 0) _routeBond(orderHash, to, bondToken, bond, to == filer);
    }

    function _routeBond(bytes32 orderHash, address to, address bondToken, uint128 bond, bool toFiler) private {
        if (bondToken == address(0)) _payOrCredit(to, bond);
        else _payOrCreditToken(to, bondToken, bond);
        emit BondRouted(orderHash, to, bond, toFiler);
    }

    /*//////////////////////////////////////////////////////////////
                             THE DISPUTE ITSELF
    //////////////////////////////////////////////////////////////*/

    /// @notice Record the counterparty's evidence hash. Moves no funds, posts no bond (D11). One
    ///         non-zero answer, before the effective challenge deadline and before any ruling (D5).
    /// @dev Escrow-only. Authenticating "an address that is not the filer" here would let any
    ///      passer-by overwrite the genuine counterparty's hash — the slot is single, not an append
    ///      — so the responder's identity has to come from the side that knows the order's parties,
    ///      the same way the amount does.
    function recordResponse(bytes32 orderHash, address responder, bytes32 evidence) external {
        if (disputeEscrow[orderHash] != msg.sender) revert DisputeManager__NotEscrow();
        Dispute.Record storage d = disputes[orderHash];
        if (d.initiator == address(0)) revert DisputeManager__NotDisputed(orderHash);
        if (responder == d.initiator) revert DisputeManager__NotResponder();
        if (evidence == bytes32(0)) revert DisputeManager__ZeroResponse();
        if (d.responderEvidence != bytes32(0)) revert DisputeManager__AlreadyResponded(orderHash);
        // The ruling closes the answer window. The record's deadline becomes the ruling's finalize
        // time, so without this an answer nobody can rule on would land until then.
        if (d.ruling != Dispute.Outcome.None) revert DisputeManager__AlreadyRuled(orderHash);
        uint256 until_ = effectiveChallengeDeadline(orderHash);
        if (block.timestamp >= until_) revert DisputeManager__ResponseWindowClosed(until_);
        d.responderEvidence = evidence;
        emit DisputeResponded(orderHash, responder, evidence);
    }

    /**
     * @notice Rule the vacuum. Opens a presentation window; it does not pay (D3).
     * @dev `TradeProceeds` is refused under any input: that outcome is what evidence produces, and
     *      an arbiter reaching it would be arbitration overruling proof (D6).
     */
    function resolveDispute(bytes32 orderHash, Dispute.Outcome outcome) external {
        if (msg.sender != arbiter) revert DisputeManager__NotArbiter();
        Dispute.Record storage d = disputes[orderHash];
        // A dispute objects to a refund request and asks one fact: was the requester already paid on the
        // other chain? `TradeProceeds` is yes, `MutualRefund` is no. Forfeits are the ad leg's legacy.
        if (outcome == Dispute.Outcome.None) revert DisputeManager__ArbiterCannotSettle();
        if (d.orderLeg && Dispute.isForfeit(outcome)) revert DisputeManager__ArbiterCannotSettle();
        if (Dispute.isForfeit(outcome) && !forfeitsEnabled) revert DisputeManager__ForfeitsOff();
        if (d.initiator == address(0)) revert DisputeManager__NotDisputed(orderHash);
        // #454: one ruling per dispute, or each new one would push the end out again.
        if (d.ruling != Dispute.Outcome.None) revert DisputeManager__AlreadyRuled(orderHash);
        uint256 until_ = effectiveChallengeDeadline(orderHash);
        if (block.timestamp >= until_) revert DisputeManager__ChallengeClosed(until_);

        // D3: a ruling opens a window, it does not pay. `max(now, deadline) + buffer` is what gives
        // the forfeited party room to present a settled-leaf proof and override it — a ruling issued
        // a second before the deadline must not become payable a second after it.
        d.ruling = outcome;
        d.rulingEpoch = arbiterEpoch;
        if (!Dispute.isForfeit(outcome)) {
            // Yes: nothing moves now. At the dispute period's end it gives the objector an extension to
            // unlock in; it pays nobody and blocks nothing for longer than that. An arbiter suspended
            // inside the period voids it.
            // No: the refund may go ahead at once (the escrow still holds it to the request's own wait).
            if (outcome == Dispute.Outcome.MutualRefund) d.challengeDeadline = uint64(block.timestamp);
            emit DisputeRuled(orderHash, outcome, d.challengeDeadline);
            return;
        }
        uint64 base = uint64(block.timestamp) > d.orderDeadline ? uint64(block.timestamp) : d.orderDeadline;
        uint64 finalizeAt = base + d.buffer;
        uint64 reviewed = uint64(block.timestamp) + Dispute.FORFEIT_REVIEW;
        if (Dispute.isForfeit(outcome) && reviewed > finalizeAt) finalizeAt = reviewed;
        d.challengeDeadline = finalizeAt;
        emit DisputeRuled(orderHash, outcome, finalizeAt);
    }

    /*//////////////////////////////////////////////////////////////
                                 VIEWS
    //////////////////////////////////////////////////////////////*/

    /// @inheritdoc IDisputeManager
    function outcomeOf(bytes32 orderHash)
        external
        view
        returns (Dispute.Outcome outcome, bool windowOver, address initiator)
    {
        Dispute.Record storage d = disputes[orderHash];
        initiator = d.initiator;
        outcome = d.ruling;
        // Void once the arbiter is suspended: no ruling, which the escrows settle as a refund.
        if (Dispute.isForfeit(outcome) && d.rulingEpoch != arbiterEpoch) outcome = Dispute.Outcome.None;
        if (outcome == Dispute.Outcome.TradeProceeds && _voided(d)) outcome = Dispute.Outcome.None;
        windowOver = initiator != address(0) && block.timestamp >= _end(d);
    }

    /// @notice The exact bond a filing on `peerChainId`'s route must carry (49E-2): the bond is exact
    ///         (C-17), so clients quote it here rather than reading the raw params.
    ///         Reverts as the filing would when the route has no params.
    function bondFor(uint256 peerChainId) external view returns (uint256) {
        return Dispute.bondFor(disputeParams.load(peerChainId));
    }

    /// @notice The exact bond a filing on an order of `amount` of local `token` against
    ///         `peerChainId` must post, and its token (`address(0)` = native, sent as value; else the
    ///         ERC20 the filer approves to this module). What `openDispute` charges; reverts as it would.
    function routeBond(uint256 peerChainId, address token, uint256 amount)
        external
        view
        returns (address bondToken, uint256 bond)
    {
        (bondToken, bond) = _bondOf(disputeParams.load(peerChainId), token, peerChainId, amount);
    }

    /// @inheritdoc IDisputeManager
    function extensionWindow(bytes32 orderHash) external view returns (uint256 from, uint256 until) {
        Dispute.Record storage d = disputes[orderHash];
        if (d.ruling != Dispute.Outcome.TradeProceeds || _voided(d)) return (0, 0);
        return (d.challengeDeadline, _end(d));
    }

    /// @dev A "completed" ruling is void when the arbiter that made it was suspended inside the dispute
    ///      period. A suspension after the period's end does not reach back.
    function _voided(Dispute.Record storage d) private view returns (bool) {
        uint64 ended = epochEndedAt[d.rulingEpoch];
        return ended != 0 && ended < d.challengeDeadline;
    }

    /// @dev When the dispute is over: its period's end, plus the extension a standing "completed" grants.
    function _end(Dispute.Record storage d) private view returns (uint256) {
        if (d.ruling == Dispute.Outcome.TradeProceeds && !_voided(d)) {
            return uint256(d.challengeDeadline) + Dispute.EXTENSION_PERIOD;
        }
        return d.challengeDeadline;
    }

    /// @inheritdoc IDisputeManager
    function initiatorOf(bytes32 orderHash) external view returns (address) {
        return disputes[orderHash].initiator;
    }

    /// @inheritdoc IDisputeManager
    function isDisputed(bytes32 orderHash) external view returns (bool) {
        return disputes[orderHash].initiator != address(0);
    }

    /// @notice The challenge deadline, in plain time: the filing's, or the ruling's once ruled. A pause
    ///         stops only entries, never the parties presenting, so nothing stretches it.
    function effectiveChallengeDeadline(bytes32 orderHash) public view returns (uint256) {
        return _end(disputes[orderHash]);
    }

    /// @notice Withdraw a credited bond payout to its recipient. Permissionless.
    function claim(address recipient) external {
        _payCredit(recipient, recipient);
    }

    /// @notice Withdraw the caller's own credit to `to` (C-16): for a recipient that refuses native.
    function claimTo(address to) external {
        if (to == address(0)) revert DisputeManager__ZeroAddress();
        _payCredit(msg.sender, to);
    }

    /// @notice Withdraw a credited token-bond payout to its recipient. Permissionless.
    function claimToken(address recipient, address token) external {
        _payTokenCredit(recipient, token, recipient);
    }

    /// @notice Withdraw the caller's own token credit to `to`: for a recipient the token refuses.
    function claimTokenTo(address token, address to) external {
        if (to == address(0)) revert DisputeManager__ZeroAddress();
        _payTokenCredit(msg.sender, token, to);
    }

    /*//////////////////////////////////////////////////////////////
                                INTERNAL
    //////////////////////////////////////////////////////////////*/

    function _payCredit(address recipient, address to) private {
        uint256 amount = claimable[recipient];
        if (amount == 0) revert DisputeManager__NothingToClaim();
        claimable[recipient] = 0;
        i_wNativeToken.safeWithdrawTo(amount, to);
        emit BondClaimed(recipient, to, amount);
    }

    /// @dev The route's bond: its `BondConfig` in the order's token when set (a native-token order
    ///      posts it as native), else the flat floor in native. `address(0)` = native.
    function _bondOf(Dispute.Params storage p, address token, uint256 peerChainId, uint256 amount)
        private
        view
        returns (address bondToken, uint256 bond)
    {
        Dispute.BondConfig memory c = bondConfig[token][peerChainId];
        if (c.minBond == 0) return (address(0), Dispute.bondFor(p));
        bond = Dispute.routeBond(c, amount);
        if (!AddressCast.isNative(token)) bondToken = token;
    }

    /// @dev Take the route's bond from the filer: native as exact `msg.value`, a token by an exact pull.
    ///      A route with a token bond requires it; the native floor is not accepted instead (#586).
    function _takeBond(Dispute.Params storage p, address filer, address token, uint256 peerChainId, uint256 amount)
        private
        returns (address bondToken, uint128 bond)
    {
        uint256 required;
        (bondToken, required) = _bondOf(p, token, peerChainId, amount);
        bond = SafeCast.toUint128(required);
        if (bondToken == address(0)) {
            // Exact (C-17): an over- or under-paid bond is refused, so nothing is left to refund.
            if (msg.value != required) revert DisputeManager__NativeAmountMismatch(msg.value, required);
            i_wNativeToken.safeDeposit(required);
        } else {
            // The filer approved this module for the bond; only the transfer itself is checked.
            if (msg.value != 0) revert DisputeManager__NativeAmountMismatch(msg.value, 0);
            uint256 before = IERC20(bondToken).balanceOf(address(this));
            IERC20(bondToken).safeTransferFrom(filer, address(this), required);
            uint256 received = IERC20(bondToken).balanceOf(address(this)) - before;
            if (received != required) revert DisputeManager__TransferShort(required, received);
        }
    }

    function _payTokenCredit(address recipient, address token, address to) private {
        uint256 amount = tokenClaimable[recipient][token];
        if (amount == 0) revert DisputeManager__NothingToClaim();
        tokenClaimable[recipient][token] = 0;
        IERC20(token).safeTransfer(to, amount);
        emit TokenBondClaimed(recipient, to, token, amount);
    }

    /// @notice The token payout transfer, self-callable only so {_payOrCreditToken} can catch it.
    function directTokenPayout(address to, address token, uint256 amount) external {
        if (msg.sender != address(this)) revert DisputeManager__NotEscrow();
        IERC20(token).safeTransfer(to, amount);
    }

    /// @dev Best effort, then credit, as for native bonds: a recipient the token refuses cannot brick a resolution.
    function _payOrCreditToken(address to, address token, uint128 amount) private {
        try this.directTokenPayout{gas: 150_000}(to, token, amount) {}
        catch {
            tokenClaimable[to][token] += amount;
            emit TokenPayoutCredited(to, token, amount);
        }
    }

    /// @notice The payout transfer, self-callable only so {_payOrCredit} can catch it.
    /// @dev Same shape as the escrows' `directPayout`: a `try` needs an external call to catch.
    function directPayout(address to, uint256 amount) external {
        if (msg.sender != address(this)) revert DisputeManager__NotEscrow();
        i_wNativeToken.safeWithdrawTo(amount, to);
    }

    /// @dev Best effort, then credit — a recipient that reverts cannot brick a resolution (D8).
    function _payOrCredit(address to, uint128 amount) private {
        try this.directPayout{gas: 150_000}(to, amount) {}
        catch {
            claimable[to] += amount;
            emit PayoutCredited(to, amount);
        }
    }

    /// @dev Only the wrapper's unwraps land here; a stray send would be stranded (C-17).
    receive() external payable {
        if (msg.sender != address(i_wNativeToken)) revert DisputeManager__NativeNotAccepted(msg.sender);
    }
}
