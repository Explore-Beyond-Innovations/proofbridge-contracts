// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.34;

import {IERC20} from "@openzeppelin/contracts/token/ERC20/IERC20.sol";
import {SafeERC20} from "@openzeppelin/contracts/token/ERC20/utils/SafeERC20.sol";
import {Pausable} from "@openzeppelin/contracts/utils/Pausable.sol";
import {ReentrancyGuardTransient} from "@openzeppelin/contracts/utils/ReentrancyGuardTransient.sol";
import {IEscrow} from "../interfaces/IEscrow.sol";
import {IVerifier} from "../interfaces/IVerifier.sol";
import {IMerkleManager} from "../interfaces/IMerkleManager.sol";
import {IDisputeManager} from "../interfaces/IDisputeManager.sol";
import {Dispute} from "../libraries/Dispute.sol";
import {IwNativeToken, SafeNativeToken} from "../wNativeToken.sol";
import {AddressCast} from "../libraries/AddressCast.sol";
import {LeafDomain} from "../libraries/LeafDomain.sol";
import {RequestAuth} from "../libraries/RequestAuth.sol";
import {RootVerifierRegistry} from "../libraries/RootVerifierRegistry.sol";
import {RouteTiming} from "../libraries/RouteTiming.sol";
import {Termination} from "../libraries/Termination.sol";
import {AdminTimelock} from "../libraries/AdminTimelock.sol";
import {Timelock} from "../libraries/Timelock.sol";
import {ProofBridgeUtils} from "../libraries/ProofBridgeUtils.sol";

/**
 * @title EscrowBase (Proofbridge)
 * @author Proofbridge
 * @custom:security-contact security@proofbridge.xyz
 * @notice Everything the two escrows share: the admin surface (pause, peers, routes, root
 *         verifiers), the order ledger (`orders`, `nullifierUsed`, `inFlightOf`), the pull-payment
 *         escrow (`claimable`), funds in/out for ERC20 and the native sentinel, the proof core an
 *         unlock runs, the termination primitive's shared half (route timing, the claim record, the
 *         terminal transitions), and the MMR seam. `AdManager` and `OrderPortal` add their own leg.
 * @dev Storage is laid out here first; the inheritors append. Immutables never touch storage.
 *
 *      Order state machine, per leg, each on its own chain's clock:
 *
 *        AdManager:    None ──lock──▶ Open ──claimCancel──▶ Claimed ──finalizeCancel──▶ Cancelled
 *                                      └──────────── unlock ────────┘──▶ Filled
 *        OrderPortal:  None ──create──▶ Open ──claimRefund──▶ Claimed ──finalizeRefund──▶ Cancelled
 *                                       └── unlock ──▶ Filled
 *        Either:       Claimed ──dispute──▶ Disputed ──finalizeDispute──▶ Cancelled
 *                                            └── unlock (inside a granted extension) ──▶ Filled
 *
 *      `unlock` on an `Open` leg is accepted strictly before the deadline; a request is accepted
 *      from it. `Filled` and `Cancelled` are terminal. No leg reads the other chain's outcome: a payout needs
 *      the co-signed package, a refund needs only this chain's time. A pause stops entries only
 *      (`createAd`, `fundAd`, `lockForOrder`, `createOrder`); every exit stays open, so no window
 *      ever needs stretching and every clock is plain time. Each order keeps the route-timing
 *      version it opened under, so a retiming never moves a live order.
 */
abstract contract EscrowBase is IEscrow, AdminTimelock, Pausable, ReentrancyGuardTransient, RootVerifierRegistry {
    using SafeERC20 for IERC20;
    using SafeNativeToken for IwNativeToken;
    using AddressCast for address;
    using AddressCast for bytes32;
    using RouteTiming for mapping(uint256 => uint32);

    /*//////////////////////////////////////////////////////////////
                               CONSTANTS
    //////////////////////////////////////////////////////////////*/

    /// @notice Gas forwarded to the best-effort payout attempt; a failure credits `claimable`.
    uint256 private constant _PAYOUT_GAS_LIMIT = 150_000;

    /*//////////////////////////////////////////////////////////////
                                 STATE
    //////////////////////////////////////////////////////////////*/

    /// @inheritdoc IEscrow
    IVerifier public immutable i_verifier;
    /// @inheritdoc IEscrow
    IMerkleManager public immutable i_merkleManager;
    /// @inheritdoc IEscrow
    IwNativeToken public immutable i_wNativeToken;

    /// @notice Peer escrow per chain id (32-byte cross-chain id). Zero = chain not supported.
    mapping(uint256 chainId => bytes32 peer) public peerEscrow;

    /// @notice Token routes: local token → peer chain id → the peer chain's token id.
    mapping(address localToken => mapping(uint256 peerChainId => bytes32 peerToken)) public tokenRoute;

    /// @notice The order's leg by EIP-712 hash: status, open time, and the versions it is judged by.
    mapping(bytes32 orderHash => Order) internal _orders;

    /// @notice Consumed nullifiers; one settlement proof per nullifier, protocol-wide.
    mapping(bytes32 nullifierHash => bool) public nullifierUsed;

    /// @notice Open legs per universal account id — the BLSKeyRegistry revoke guard's source.
    mapping(bytes32 account => uint256) public inFlightOf;

    /// @notice Payouts awaiting `claim`: recipient → token → amount.
    mapping(address recipient => mapping(address token => uint256)) public claimable;

    /// @inheritdoc IEscrow
    mapping(uint256 chainId => uint32) public timingVersion;

    /// @inheritdoc IEscrow
    mapping(uint256 chainId => mapping(uint32 version => RouteTiming.Timing)) public routeTimingAt;

    /// @notice The open presentation window per order, if any (`Claimed` ⇔ a record exists).
    mapping(bytes32 orderHash => Termination.Claim) public claims;

    /*//////////////////////////////////////////////////////////////
                              CONSTRUCTOR
    //////////////////////////////////////////////////////////////*/

    constructor(address admin, IVerifier verifier_, IMerkleManager merkleManager_, IwNativeToken wNativeToken_) {
        if (
            admin == address(0) || address(verifier_) == address(0) || address(merkleManager_) == address(0)
                || address(wNativeToken_) == address(0)
        ) revert Escrow__ZeroAddress();
        _initAdmin(admin);
        i_verifier = verifier_;
        i_merkleManager = merkleManager_;
        i_wNativeToken = wNativeToken_;
    }

    /*//////////////////////////////////////////////////////////////
                                 ADMIN
    //////////////////////////////////////////////////////////////*/

    /// @notice Stops entries only; every exit stays open (see the contract header).
    function pause() external onlyAdmin {
        _pause();
    }

    function unpause() external onlyAdmin {
        _unpause();
    }

    /// @inheritdoc IEscrow
    function setPeerEscrow(uint256 chainId, bytes32 peer) external timelocked {
        peerEscrow[chainId] = peer;
        emit PeerEscrowSet(chainId, peer);
    }

    /// @inheritdoc IEscrow
    /// @dev Unwiring (`address(0)`) is a brake and stays instant, voids any pending re-wire of the
    ///      route, and pauses it. Wiring waits the long delay; only a paused route with a passing sample
    ///      (a non-zero `sampleRoot`) waits the ordinary one. The brake key is
    ///      the chain id, inverted so it is never zero (the "no key" value).
    function setRootVerifier(uint256 chainId, address verifier, bytes32 sampleRoot, bytes calldata sampleEnvelope)
        external
    {
        if (verifier != address(0) && _timelock.active) {
            bool sampled = sampleRoot != bytes32(0);
            // Only a sampled re-wire of a paused route takes the short wait. Any other waits the long
            // delay, whatever delay its proposal was given.
            if (!(sampled && routePaused(chainId))) {
                uint256 madeAt = _timelock.proposals[keccak256(msg.data)] >> 128;
                uint256 ripe = madeAt + Timelock.TRUST_DELAY;
                if (madeAt > 0 && block.timestamp < ripe) revert Timelock__TooEarly(ripe);
            }
            if (sampled) _requireSample(chainId, verifier, sampleRoot, sampleEnvelope);
        }
        _timelockedUnless(verifier == address(0), bytes32(~chainId));
        _setRootVerifier(chainId, verifier);
    }

    /// @inheritdoc IEscrow
    function setTokenRoute(address localToken, uint256 peerChainId, bytes32 peerToken) external timelocked {
        if (localToken == address(0) || peerToken == bytes32(0)) revert Escrow__RouteZeroAddress();
        if (peerEscrow[peerChainId] == bytes32(0)) revert Escrow__ChainNotSupported(peerChainId);
        tokenRoute[localToken][peerChainId] = peerToken;
        emit TokenRouteSet(localToken, peerChainId, peerToken);
    }

    /// @inheritdoc IEscrow
    function removeTokenRoute(address localToken, uint256 peerChainId) external timelocked {
        delete tokenRoute[localToken][peerChainId];
        emit TokenRouteRemoved(localToken, peerChainId);
    }

    /// @inheritdoc IEscrow
    function setRouteTiming(uint256 chainId, RouteTiming.Timing calldata timing) external timelocked {
        RouteTiming.validate(timing);
        uint32 v = timingVersion[chainId] + 1;
        timingVersion[chainId] = v;
        routeTimingAt[chainId][v] = timing;
        emit RouteTimingSet(chainId, v, timing);
    }

    /// @dev The timelock rules run in the linked `ProofBridgeUtils` (EIP-170 headroom).
    function _tlActivate() internal override {
        ProofBridgeUtils.timelockActivate(_timelock);
    }

    function _tlPropose(bytes calldata data) internal override {
        bytes4 setter = bytes4(data);
        uint256 delay = _delayOf(setter);
        // A verifier put back on a paused route with a sample waits the ordinary delay, not the long one.
        if (
            setter == IEscrow.setRootVerifier.selector && data.length >= 100 && bytes32(data[68:100]) != bytes32(0)
                && routePaused(uint256(bytes32(data[4:36])))
        ) delay = Timelock.DELAY;
        ProofBridgeUtils.timelockPropose(_timelock, data, delay);
    }

    /// @dev The root verifier decides which roots and co-signatures are believed. `virtual` so an escrow
    ///      with its own trust setter (AdManager's key registry) can extend this list.
    function _delayOf(bytes4 setter) internal pure virtual override returns (uint256) {
        return setter == IEscrow.setRootVerifier.selector ? Timelock.TRUST_DELAY : Timelock.DELAY;
    }

    function _tlCancel(bytes32 id) internal override {
        ProofBridgeUtils.timelockCancel(_timelock, id);
    }

    function _tlConsume(bytes32 id, bytes32 key) internal override {
        ProofBridgeUtils.timelockConsume(_timelock, id, key);
    }

    function _tlEta(bytes32 id) internal view override returns (uint256) {
        return ProofBridgeUtils.timelockEta(_timelock, id);
    }

    /*//////////////////////////////////////////////////////////////
                                PAYOUTS
    //////////////////////////////////////////////////////////////*/

    /**
     * @inheritdoc IEscrow
     * @dev Not `whenNotPaused`, like every exit: it hands an already-credited balance to the
     *      account that already owns it, so freezing it would contain nothing (2.3h D1).
     *
     *      `nonReentrant` stays, because this one does move funds.
     */
    function claim(address recipient, address token) external nonReentrant {
        emit PayoutClaimed(recipient, token, _payCredit(recipient, token, recipient));
    }

    /// @inheritdoc IEscrow
    /// @dev Not pause-gated, like `claim`. Only the credited account can redirect its own credit.
    function claimTo(address token, address to) external nonReentrant {
        if (to == address(0)) revert Escrow__ZeroAddress();
        emit PayoutClaimedTo(msg.sender, to, token, _payCredit(msg.sender, token, to));
    }

    /// @dev Zero `recipient`'s credit in `token` and send it to `to`; returns the amount.
    function _payCredit(address recipient, address token, address to) private returns (uint256 amount) {
        amount = claimable[recipient][token];
        if (amount == 0) revert Escrow__NothingToClaim();
        claimable[recipient][token] = 0;
        _pushFunds(token, to, amount);
    }

    /// @notice The payout transfer, self-callable only so `_payOrCredit` can catch it.
    function directPayout(address recipient, address token, uint256 amount) external {
        if (msg.sender != address(this)) revert Escrow__SelfCallOnly();
        _pushFunds(token, recipient, amount);
    }

    /// @dev Best-effort push; any failure (reverting recipient, gas, blacklist) credits `claimable`
    ///      instead, so a recipient can never block settlement.
    function _payOrCredit(address recipient, address token, uint256 amount) internal {
        try this.directPayout{gas: _PAYOUT_GAS_LIMIT}(recipient, token, amount) {}
        catch {
            claimable[recipient][token] += amount;
            emit PayoutCredited(recipient, token, amount);
        }
    }

    /// @dev Take `amount` of `token` from the caller: native (exact `msg.value` wrapped) or ERC20.
    ///      An ERC20 pull must raise this escrow's balance by exactly `amount`: a fee-on-transfer
    ///      token would otherwise leave it short, paid later from other users' tokens, and an
    ///      over-credit is a balance nothing accounts for. Only the transfer itself is checked; a
    ///      token that rebases later is kept out by route admission, not by this check.
    function _pullFunds(address token, uint256 amount) internal {
        if (token.isNative()) {
            // Exact: a surplus would be wrapped nowhere and stranded here (C-17).
            if (msg.value != amount) revert Escrow__NativeAmountMismatch(msg.value, amount);
            i_wNativeToken.safeDeposit(amount);
        } else {
            if (msg.value != 0) revert Escrow__InsufficientLiquidity();
            uint256 before = IERC20(token).balanceOf(address(this));
            IERC20(token).safeTransferFrom(msg.sender, address(this), amount);
            uint256 received = IERC20(token).balanceOf(address(this)) - before;
            if (received != amount) revert Escrow__TransferShort(amount, received);
        }
    }

    /// @dev Send `amount` of `token` to `to`: unwrap native, or ERC20 transfer.
    function _pushFunds(address token, address to, uint256 amount) internal {
        if (token.isNative()) {
            i_wNativeToken.safeWithdrawTo(amount, to);
        } else {
            IERC20(token).safeTransfer(to, amount);
        }
    }

    /*//////////////////////////////////////////////////////////////
                              ORDER LEDGER
    //////////////////////////////////////////////////////////////*/

    /// @dev `None → Open`, stamping the open time and the route-timing version every later window
    ///      of this leg reads; a second lock/create of the same hash reverts.
    function _openOrder(bytes32 orderHash, uint32 version) internal returns (Order storage o) {
        o = _orders[orderHash];
        if (o.status != Status.None) revert Escrow__OrderExists(orderHash);
        o.status = Status.Open;
        o.lockedAt = uint64(block.timestamp);
        o.timingVersion = version;
    }

    /// @dev Append this leg's leaf to the chain's MMR under `domain` (a `LeafDomain` constant).
    function _appendLeaf(bytes32 orderHash, uint256 domain) internal {
        i_merkleManager.appendOrderHash(orderHash, domain);
    }

    /// @dev One more open leg for `account`. Unchecked: bounded by gas long before 2^256.
    function _countIn(bytes32 account) internal {
        unchecked {
            inFlightOf[account]++;
        }
    }

    /// @dev One fewer open leg. Checked on purpose: an underflow here means the increments and
    ///      decrements no longer mirror, which must surface as a revert, never wrap.
    function _countOut(bytes32 account) internal {
        inFlightOf[account]--;
    }

    /// @dev The order's own clocks: the version it opened under, never the live one.
    function _orderTiming(bytes32 orderHash, uint256 chainId) internal view returns (RouteTiming.Timing storage) {
        return routeTimingAt[chainId][_orders[orderHash].timingVersion];
    }

    /// @dev `now + minWindow ≤ deadline ≤ now + MAX_ORDER_WINDOW` at every lock/create, against the
    ///      route's current version, which it returns for the new leg to keep. Fails closed when the
    ///      route has no timing. The floor (2.3e D5) means no lock can follow the deadline; the
    ///      ceiling (#453) bounds an order's life. The one entry check both escrows share, so it also
    ///      refuses a paused route.
    function _requireMinWindow(uint256 chainId, uint256 deadline) internal view returns (uint32 v) {
        // No new order or lock on a paused route: its money could not be paid or refunded until the pause lifts.
        if (routePaused(chainId)) revert RoutePaused(chainId);
        v = timingVersion.current(chainId);
        uint256 minAllowed = block.timestamp + routeTimingAt[chainId][v].minWindow;
        if (deadline < minAllowed) revert Escrow__DeadlineTooSoon(deadline, minAllowed);
        uint256 maxAllowed = block.timestamp + RouteTiming.MAX_ORDER_WINDOW;
        if (deadline > maxAllowed) revert Escrow__DeadlineTooFar(deadline, maxAllowed);
    }

    /// @dev Reverts unless `at` has been reached.
    function _requireReached(uint256 at) internal view {
        if (block.timestamp < at) revert Escrow__TooEarly(at);
    }

    /// @dev Nothing finalizes on a route while it has no verifier, nor in the fresh period after one is back.
    function _requireRouteOpen(uint256 chainId) internal view {
        uint256 held = routeHeldUntil(chainId);
        if (held > type(uint64).max) revert RoutePaused(chainId);
        _requireReached(held);
    }

    /// @dev `at`, or the end of the route's hold if that is later.
    function _heldTo(uint256 chainId, uint256 at) internal view returns (uint256) {
        uint256 held = routeHeldUntil(chainId);
        return held > at ? held : at;
    }

    /// @dev The leg must be exactly `expected` (`Open` before a claim or a refund).
    function _requireStatus(bytes32 orderHash, Status expected) internal view {
        Status s = _orders[orderHash].status;
        if (s != expected) revert Escrow__NotClaimable(orderHash, s);
    }

    /*//////////////////////////////////////////////////////////////
                               PROOF CORE
    //////////////////////////////////////////////////////////////*/

    /// @dev Cheap gates first: the nullifier is fresh and the leg is still settleable (`Open`, or
    ///      `Claimed` — the co-signed unlock is the presentation, 2.3e D2).
    function _requireSettleable(bytes32 orderHash, bytes32 nullifierHash) internal view {
        if (nullifierUsed[nullifierHash]) revert Escrow__NullifierUsed(nullifierHash);
        Status s = _orders[orderHash].status;
        // `Disputed` too: the caller admits it only inside a granted extension.
        if (s != Status.Open && s != Status.Claimed && s != Status.Disputed) {
            revert Escrow__OrderNotOpen(orderHash);
        }
    }

    /**
     * @dev The ZK deposit proof over `[nullifier, orderHash % r, root, side, prevRoot]`: the deposit is
     *      in `targetRoot`, which grew out of `prevRoot`, and came after it. Callers run
     *      `_requireRootAccepted` on `prevRoot` and
     *      `_requireRootValid` (gate 2, the co-signed root) first; kept as separate calls so an
     *      unlock's frame stays inside the EVM's 16-slot stack.
     * @param side The proof's chain flag (1 = ad chain, 0 = order chain).
     */
    function _requireDepositProof(
        bytes32 orderHash,
        bytes32 nullifierHash,
        bytes32 targetRoot,
        bytes32 prevRoot,
        bytes calldata proof,
        uint256 side
    ) internal view {
        bytes32[] memory publicInputs =
            RequestAuth.buildPublicInputs(nullifierHash, targetRoot, orderHash, side, prevRoot);
        if (!i_verifier.verify(proof, publicInputs)) revert Escrow__InvalidProof();
    }

    /// @dev The state half of a co-signed settlement: consume the nullifier, then `_fill`.
    function _settle(bytes32 orderHash, bytes32 nullifierHash, bytes32 account) internal {
        nullifierUsed[nullifierHash] = true;
        _fill(orderHash, account);
    }

    /// @dev `Open | Claimed | Disputed → Filled`: the window, if any, closes; count out.
    function _fill(bytes32 orderHash, bytes32 account) internal {
        _orders[orderHash].status = Status.Filled;
        delete claims[orderHash];
        _countOut(account);
        emit OrderSettled(orderHash);
    }

    /// @dev Open a presentation window on an `Open` leg; only a `finalize*` or the unlock closes it.
    function _openClaim(bytes32 orderHash, uint256 finalizeAt) internal {
        claims[orderHash] = Termination.Claim(uint64(block.timestamp), uint64(finalizeAt));
        _orders[orderHash].status = Status.Claimed;
        emit ClaimOpened(orderHash, uint64(finalizeAt));
    }

    /// @dev When the leg opened on this chain (0 for a leg that never did).
    function _lockedAt(bytes32 orderHash) internal view returns (uint64) {
        return _orders[orderHash].lockedAt;
    }

    /// @dev The leg's status, for children that gate a view on it.
    function _statusOf(bytes32 orderHash) internal view returns (Status) {
        return _orders[orderHash].status;
    }

    /// @dev The leg must be `Claimed` and its window over; returns nothing, the caller then `_cancel`s.
    function _requireFinalizable(bytes32 orderHash) internal view {
        if (_orders[orderHash].status != Status.Claimed) revert Escrow__NotClaimed(orderHash);
        _requireReached(claims[orderHash].finalizeAt);
    }

    /// @dev `→ Cancelled`: close the window, count out. The leaf and the funds are the caller's.
    function _cancel(bytes32 orderHash, bytes32 account) internal {
        _orders[orderHash].status = Status.Cancelled;
        delete claims[orderHash];
        _countOut(account);
        emit OrderCancelled(orderHash);
    }

    /*//////////////////////////////////////////////////////////////
                                 VIEWS
    //////////////////////////////////////////////////////////////*/

    /// @inheritdoc IEscrow
    function orders(bytes32 orderHash) external view returns (Status, uint32, uint32, uint32) {
        Order storage o = _orders[orderHash];
        return (o.status, o.timingVersion, o.registryEpoch, o.pinnedSlot);
    }

    /// @inheritdoc IEscrow
    function orderLock(bytes32 orderHash) external view returns (uint64, uint32, uint32, bool) {
        Order storage o = _orders[orderHash];
        return (o.lockedAt, o.pinnedSlot, o.prevSlot, o.repinned);
    }

    /// @inheritdoc IEscrow
    function hasOpenPositions(bytes32 account) external view returns (bool) {
        return inFlightOf[account] > 0;
    }

    /// @inheritdoc IEscrow
    function getHistoricalRoot(uint256 index) external view returns (bytes32) {
        return i_merkleManager.getRootAtIndex(index);
    }

    /// @inheritdoc IEscrow
    function getMerkleLeafCount() external view returns (uint256) {
        return i_merkleManager.getWidth();
    }

    /// @dev Native unwraps land here, and only those: a stray send would be stranded (C-17). No
    ///      `fallback`: an unknown selector reverts instead of silently accepting value.
    receive() external payable {
        if (msg.sender != address(i_wNativeToken)) revert Escrow__NativeNotAccepted(msg.sender);
    }
}
