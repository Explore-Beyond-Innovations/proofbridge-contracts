// SPDX-License-Identifier: Apache-2.0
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
 * @notice The objection to a refund request, for both escrows on a chain: the filing, the bond, the
 *         arbiter's answer and the clock.
 * @dev A module the escrows read; it never moves their funds and never writes their state. Filing
 *      starts at the escrow (only it can hash an order and vouch for its amount).
 *
 *      1. A dispute exists only as an objection to an open refund request. Anyone may post the bond.
 *      2. The arbiter's only power is to grant an extension: a "yes" lets the co-signed unlock be
 *         accepted for `Dispute.EXTENSION_PERIOD` from the moment of the answer. A "no", silence, or
 *         an unused extension all end in the refund.
 *      3. No ruling moves funds. Only the bond moves here, and only when the opening escrow says so.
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

    /// @notice The only account that may rule. Never an agent key, and never the admin: an arbiter
    ///         must not be able to pause an escrow, re-route tokens or re-point the anchor, and
    ///         keeping it on this contract is what bounds its blast radius.
    address public arbiter;

    /// @notice How many times the arbiter has been suspended; see `epochEndedAt`.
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
    event DisputeFiled(
        bytes32 indexed orderHash, address indexed initiator, uint128 bond, uint64 challengeDeadline, bytes32 evidence
    );
    /// @param periodEnds The moment of the answer: a "yes" starts the extension there, a "no" ends the dispute.
    event DisputeRuled(bytes32 indexed orderHash, Dispute.Outcome outcome, uint64 periodEnds);
    event BondRouted(bytes32 indexed orderHash, address indexed to, uint128 amount, bool returnedToObjector);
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
    /// @notice The bond must be paid exactly (C-17): a surplus is refused, not refunded.
    error DisputeManager__NativeAmountMismatch(uint256 sent, uint256 expected);
    /// @notice Plain native sends are refused; only the wrapped-native contract's unwraps land.
    error DisputeManager__NativeNotAccepted(address sender);
    error DisputeManager__ChallengeClosed(uint256 since);
    error DisputeManager__AlreadyRuled(bytes32 orderHash);
    error DisputeManager__NothingToClaim();
    /// @notice A token bond's pull moved a different amount than the bond (a fee-on-transfer token).
    error DisputeManager__TransferShort(uint256 expected, uint256 received);

    modifier onlyEscrow() {
        if (!isEscrow[msg.sender]) revert DisputeManager__NotEscrow();
        _;
    }

    constructor(address admin, IwNativeToken wNativeToken_) {
        if (admin == address(0) || address(wNativeToken_) == address(0)) {
            revert DisputeManager__ZeroAddress();
        }
        _initAdmin(admin);
        i_wNativeToken = wNativeToken_;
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

    /// @notice Name the arbiter, on the ordinary 24-hour delay. To replace a compromised arbiter, call
    ///         `suspendArbiter` first: only suspension ends an extension its "yes" has running.
    function setArbiter(address arbiter_) external {
        _timelocked(ARBITER_KEY);
        if (arbiter_ == address(0)) revert DisputeManager__ZeroAddress();
        if (suspendedArbiter[arbiter_]) revert DisputeManager__ArbiterSuspended();
        arbiter = arbiter_;
        emit ArbiterSet(arbiter_);
    }

    /// @notice Stop the arbiter at once: no more rulings, and every extension its "yes" has running ends now.
    ///         An unlock already made stands; an extension already over is untouched.
    /// @dev A brake: instant for the admin, and it voids any waiting `setArbiter` proposal. Propose the
    ///      replacement in a later block: one proposed in the same block is voided by this brake.
    function suspendArbiter() external {
        _timelockedUnless(true, ARBITER_KEY);
        uint24 epoch = ++arbiterEpoch;
        epochEndedAt[epoch - 1] = uint64(block.timestamp);
        address suspended = arbiter;
        if (suspended != address(0)) suspendedArbiter[suspended] = true;
        emit ArbiterSuspended(suspended, epoch);
        arbiter = address(0);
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
        address token,
        uint256 amount
    ) external payable onlyEscrow returns (uint128 bond) {
        if (disputes[orderHash].initiator != address(0)) {
            revert DisputeManager__DisputeExists(orderHash);
        }

        Dispute.Params storage p = disputeParams.load(peerChainId);
        address bondToken;
        (bondToken, bond) = _takeBond(p, filer, token, peerChainId, amount);

        // The dispute period: how long the arbiter has. The escrow holds its finalize to the request's own wait.
        uint64 challengeDeadline = uint64(block.timestamp) + p.challengePeriod;
        disputes[orderHash] = Dispute.Record({
            initiator: filer,
            challengeDeadline: challengeDeadline,
            ruling: Dispute.Outcome.None,
            rulingEpoch: 0,
            bond: bond,
            initiatorEvidence: evidence,
            bondToken: bondToken
        });
        disputeEscrow[orderHash] = msg.sender;
        emit DisputeFiled(orderHash, filer, bond, challengeDeadline, evidence);
    }

    /// @inheritdoc IDisputeManager
    /// @dev Keyed on `disputeEscrow[orderHash]`, not `isEscrow`: an escrow de-authorised later must
    ///      still be able to close the disputes it opened, or their bonds have no exit.
    function settleBond(bytes32 orderHash, address to) external {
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

    /// @notice The arbiter's answer to one fact: was the refund's beneficiary already paid on the other chain?
    /// @dev Moves nothing. Yes (`TradeProceeds`): the extension starts now, for `EXTENSION_PERIOD`;
    ///      suspending this arbiter ends it early. No (`MutualRefund`): the dispute ends now, and the
    ///      escrow still holds the refund to the request's own wait.
    function resolveDispute(bytes32 orderHash, Dispute.Outcome outcome) external {
        if (msg.sender != arbiter) revert DisputeManager__NotArbiter();
        Dispute.Record storage d = disputes[orderHash];
        if (outcome == Dispute.Outcome.None) revert DisputeManager__ArbiterCannotSettle();
        if (d.initiator == address(0)) revert DisputeManager__NotDisputed(orderHash);
        // One ruling per dispute: a second one could move the period's end.
        if (d.ruling != Dispute.Outcome.None) revert DisputeManager__AlreadyRuled(orderHash);
        uint256 until_ = d.challengeDeadline;
        if (block.timestamp >= until_) revert DisputeManager__ChallengeClosed(until_);

        d.ruling = outcome;
        d.rulingEpoch = arbiterEpoch;
        // The answer ends the arbiter's time at once: a "no" releases the refund, a "yes" starts the extension.
        d.challengeDeadline = uint64(block.timestamp);
        emit DisputeRuled(orderHash, outcome, d.challengeDeadline);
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
    ///         ERC20 the objector approves to this module). What `openDispute` charges; reverts as it would.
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
        if (d.ruling != Dispute.Outcome.TradeProceeds) return (0, 0);
        return (d.challengeDeadline, _end(d));
    }

    /// @dev Suspending the arbiter that said "yes" ends its extension from that moment. A suspension
    ///      after the extension's own end changes nothing.
    function _cutShort(Dispute.Record storage d) private view returns (bool) {
        uint64 ended = epochEndedAt[d.rulingEpoch];
        return ended != 0 && ended < uint256(d.challengeDeadline) + Dispute.EXTENSION_PERIOD;
    }

    /// @dev When the dispute is over. No answer: the period's end. "No": the answer. "Yes": the answer
    ///      plus the extension, or the suspension that cut it short.
    function _end(Dispute.Record storage d) private view returns (uint256) {
        if (d.ruling != Dispute.Outcome.TradeProceeds) return d.challengeDeadline;
        if (_cutShort(d)) return epochEndedAt[d.rulingEpoch];
        return uint256(d.challengeDeadline) + Dispute.EXTENSION_PERIOD;
    }

    /// @inheritdoc IDisputeManager
    function initiatorOf(bytes32 orderHash) external view returns (address) {
        return disputes[orderHash].initiator;
    }

    /// @inheritdoc IDisputeManager
    function isDisputed(bytes32 orderHash) external view returns (bool) {
        return disputes[orderHash].initiator != address(0);
    }

    /// @notice When the dispute is over, in plain time: the period's end with no answer, the answer
    ///         for a "no", the extension's end for a "yes". A pause never stretches it.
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
