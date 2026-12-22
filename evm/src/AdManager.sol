// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.34;

import {EscrowBase} from "./escrow/EscrowBase.sol";
import {IAdManager} from "./interfaces/IAdManager.sol";
import {IDisputeManager} from "./interfaces/IDisputeManager.sol";
import {IKeyRegistry} from "./interfaces/IKeyRegistry.sol";
import {IVerifier} from "./interfaces/IVerifier.sol";
import {IMerkleManager} from "./interfaces/IMerkleManager.sol";
import {IwNativeToken} from "./wNativeToken.sol";
import {AdId} from "./libraries/AdId.sol";
import {AddressCast} from "./libraries/AddressCast.sol";
import {LeafDomain} from "./libraries/LeafDomain.sol";
import {OrderHash} from "./libraries/OrderHash.sol";
import {ProofBridgeUtils} from "./libraries/ProofBridgeUtils.sol";
import {RequestAuth} from "./libraries/RequestAuth.sol";
import {RouteTiming} from "./libraries/RouteTiming.sol";
import {Timelock} from "./libraries/Timelock.sol";
import {Dispute} from "./libraries/Dispute.sol";

/**
 * @title AdManager (Proofbridge)
 * @author Proofbridge
 * @custom:security-contact security@proofbridge.xyz
 * @notice The maker's leg. Makers post liquidity ads, lock ad funds against EIP-712 orders, and
 *         bridgers unlock the lock on this chain with the co-signed package and a proof of their
 *         deposit on the order chain, strictly before the deadline. This chain ends its own leg on
 *         its own clock: from the deadline anyone may request the cancel; it finalizes one `buffer`
 *         after the request and releases the lock unless someone objects with a bond. Nothing here
 *         reads the order chain's outcome, and nothing a maker does after the lock makes a signed
 *         payout stop working before the deadline.
 *         Everything not specific to ads lives in {EscrowBase}.
 */
contract AdManager is EscrowBase, IAdManager {
    using AddressCast for address;
    using AddressCast for bytes32;
    using RouteTiming for mapping(uint256 => uint32);

    /*//////////////////////////////////////////////////////////////
                               CONSTANTS
    //////////////////////////////////////////////////////////////*/

    /// @notice The deposit proof's chain flag on the ad chain (not a leaf domain).
    uint256 private constant _PUBLIC_INPUT_SIDE_AD = 1;

    /*//////////////////////////////////////////////////////////////
                                 STATE
    //////////////////////////////////////////////////////////////*/

    /// @notice The BLS key registry consulted whenever an ad's settlement signer is set and at every
    ///         lock (2.3c D2). Admin-set; unset means those paths fail closed.
    IKeyRegistry public keyRegistry;

    /// @notice #465: the key-registry history. `setKeyRegistry` opens epoch `registryEpoch` with the
    ///         new registry; a lock stamps the current epoch on the order, and its denied rule reads
    ///         `registryAt[that epoch]`, so a registry migration mid-order cannot erase a kill.
    uint32 public registryEpoch;
    mapping(uint32 epoch => IKeyRegistry) public registryAt;

    /// @notice Ads by id. `maker == address(0)` means the id is free.
    mapping(string adId => Ad) public ads;

    /// @notice The maker's halt. While set, no new order can be locked against any ad this maker
    ///         owns (by the maker or an ad's operator). Custody-authorized, instant both ways, never
    ///         pause-gated. It never touches an order already locked: a payout both parties signed
    ///         stays payable, or a maker could take the deposit on the order chain and halt here.
    mapping(address maker => bool) public halted;

    /// @inheritdoc IAdManager
    FeeConfig public feeConfig;

    /*//////////////////////////////////////////////////////////////
                              CONSTRUCTOR
    //////////////////////////////////////////////////////////////*/

    constructor(address admin, IVerifier verifier_, IMerkleManager merkleManager_, IwNativeToken wNativeToken_)
        EscrowBase(admin, verifier_, merkleManager_, wNativeToken_)
    {}

    /*//////////////////////////////////////////////////////////////
                                 ADMIN
    //////////////////////////////////////////////////////////////*/

    /// @dev The key registry decides whose settlement keys are believed, so it waits the long delay too.
    function _delayOf(bytes4 setter) internal pure override returns (uint256) {
        return setter == IAdManager.setKeyRegistry.selector ? Timelock.TRUST_DELAY : super._delayOf(setter);
    }

    /// @inheritdoc IAdManager
    function setKeyRegistry(IKeyRegistry registry) external timelocked {
        if (address(registry) == address(0)) revert Escrow__ZeroAddress();
        keyRegistry = registry;
        uint32 epoch = registryEpoch + 1;
        registryEpoch = epoch;
        registryAt[epoch] = registry;
        emit KeyRegistrySet(address(registry));
        emit KeyRegistryEpoch(epoch, address(registry));
    }

    /// @inheritdoc IAdManager
    function setProtocolFeePool(address pool) external timelocked {
        if (pool == address(0)) revert Escrow__ZeroAddress();
        feeConfig.pool = pool;
        emit ProtocolFeePoolSet(pool);
    }

    /// @inheritdoc IAdManager
    function setFeeBps(uint16 lpBps, uint16 protocolBps) external timelocked {
        ProofBridgeUtils.setFeeBps(feeConfig, lpBps, protocolBps);
    }

    /*//////////////////////////////////////////////////////////////
                           MAKER ACTIONS — ADS
    //////////////////////////////////////////////////////////////*/

    /// @inheritdoc IAdManager
    function createAd(
        bytes32 salt,
        address adToken,
        uint256 initialAmount,
        uint256 orderChainId,
        bytes32 adRecipient,
        bytes32 settlementSigner
    ) external payable nonReentrant whenNotPaused returns (string memory adId) {
        if (adToken == address(0)) revert AdManager__TokenZeroAddress();
        if (adRecipient == bytes32(0)) revert AdManager__RecipientZero();
        if (initialAmount == 0) revert Escrow__ZeroAmount();

        bytes32 routedOrderToken = tokenRoute[adToken][orderChainId];
        // The ad stores the chain id in 96 bits; a larger one is refused, never cut short.
        if (routedOrderToken == bytes32(0) || orderChainId > type(uint96).max) {
            revert Escrow__ChainNotSupported(orderChainId);
        }

        adId = AdId.derive(msg.sender, salt);
        Ad storage ad = ads[adId];
        if (ad.maker != address(0)) revert AdManager__UsedAdId();
        _requireRegistered(settlementSigner, msg.sender);

        _pullFunds(adToken, initialAmount);

        ad.maker = msg.sender;
        ad.open = true;
        ad.token = adToken;
        // forge-lint: disable-next-line(unsafe-typecast)
        ad.orderChainId = uint96(orderChainId);
        ad.adRecipient = adRecipient;
        ad.orderChainToken = routedOrderToken;
        ad.settlementSigner = settlementSigner;
        ad.balance = initialAmount;

        emit AdCreated(adId, msg.sender, adToken, initialAmount, orderChainId, settlementSigner, adId);
    }

    /// @notice The ad's maker names (or clears, with zero) the one address that may act on this ad alone. Read it from `ads()`.
    function setAdOperator(string calldata adId, address operator) external {
        if (ads[adId].maker != msg.sender) revert AdManager__NotMaker(); // a missing ad has no maker
        ads[adId].operator = operator;
        emit AdOperatorSet(adId, operator, adId);
    }

    /**
     * @inheritdoc IAdManager
     * @dev Custody-authorized, callable at any time — including with locks in flight (an open order
     *      settles against the signer frozen in its own hash, never against this field, design 01
     *      §1.5) and while paused: like the registry's retirement lever, an incident lever must not
     *      be freezable, and unpause re-enables locks in the same instant it would re-enable this.
     */
    function setSettlementSigner(string calldata adId, bytes32 identity) external nonReentrant {
        Ad storage ad = _getAdOwned(adId, msg.sender);
        if (msg.sender != ad.maker) revert AdManager__NotMaker();
        _requireRegistered(identity, ad.maker);
        emit SettlementSignerSet(adId, ad.settlementSigner, identity, adId);
        ad.settlementSigner = identity;
    }

    /// @inheritdoc IAdManager
    function fundAd(string calldata adId, uint256 amount) external payable nonReentrant whenNotPaused {
        Ad storage ad = _getAdOwned(adId, msg.sender);
        if (!ad.open) revert AdManager__AdClosed();
        if (amount == 0) revert Escrow__ZeroAmount();

        _pullFunds(ad.token, amount);

        ad.balance += amount;
        emit AdFunded(adId, ad.maker, amount, ad.balance, adId);
    }

    /// @inheritdoc IAdManager
    function withdrawFromAd(string calldata adId, uint256 amount, address to) external nonReentrant {
        Ad storage ad = _getAdOwned(adId, msg.sender);
        if (msg.sender != ad.maker) to = ad.maker; // an operator pays the maker only
        if (to == address(0)) revert AdManager__RecipientZero();
        if (amount == 0) revert Escrow__ZeroAmount();
        if (amount > ad.balance - ad.locked) revert Escrow__InsufficientLiquidity();

        ad.balance -= amount;
        _pushFunds(ad.token, to, amount);

        emit AdWithdrawn(adId, ad.maker, amount, ad.balance, adId);
    }

    /**
     * @inheritdoc IAdManager
     * @dev Custody-authorized and never pause-gated, like `setSettlementSigner`: an incident lever
     *      must not be freezable. Idempotent, so a runbook that fires it twice is not an error.
     */
    function haltSettlement() external nonReentrant {
        halted[msg.sender] = true;
        emit SettlementHalted(msg.sender);
    }

    /// @inheritdoc IAdManager
    function resumeSettlement() external nonReentrant {
        if (!halted[msg.sender]) revert AdManager__NotHalted();
        halted[msg.sender] = false;
        emit SettlementResumed(msg.sender);
    }

    /// @inheritdoc IAdManager
    function closeAd(string calldata adId, address to) external nonReentrant {
        Ad storage ad = _getAdOwned(adId, msg.sender);
        if (ad.locked != 0) revert AdManager__ActiveLocks();
        if (msg.sender != ad.maker) to = ad.maker; // an operator pays the maker only
        if (to == address(0)) revert AdManager__RecipientZero();

        uint256 remaining = ad.balance;
        ad.balance = 0;
        ad.open = false;
        if (remaining > 0) _pushFunds(ad.token, to, remaining);

        emit AdClosed(adId, ad.maker, adId);
    }

    /// @inheritdoc IAdManager
    function lockForOrder(OrderParams calldata params, uint32 signerSlot)
        external
        nonReentrant
        whenNotPaused
        returns (bytes32 orderHash)
    {
        Ad storage ad = _getAdOwned(params.adId, msg.sender);
        if (halted[ad.maker]) revert AdManager__Halted(ad.maker);
        // The lock-time rules, the registry split (#464) and the liquidity check run in the linked
        // library; it returns the signed amount in ad-chain units, what the pool accounts in.
        uint256 adAmount = ProofBridgeUtils.validateLock(
            ad,
            params,
            peerEscrow[params.orderChainId],
            tokenRoute[ad.token][params.orderChainId],
            keyRegistry,
            signerSlot,
            feeConfig,
            address(rootVerifier(params.orderChainId))
        );
        orderHash = _orderHash(params);
        uint32 version = _requireMinWindow(params.orderChainId, params.deadline);

        Order storage o = _openOrder(orderHash, version);
        // #465: the registry this order is judged against, whatever is wired later.
        o.registryEpoch = registryEpoch;
        // Plan 12 C: the one slot the ad chain's co-signed unlock accepts, checked usable above.
        o.pinnedSlot = signerSlot;
        ad.locked += adAmount;
        // 2.3c D1: count the settlement identity this escrow's unlock will verify — the ad's signer,
        // asserted equal to `params.adSettlementSigner` in `_validateOrder` (and owned by the maker
        // we authenticated). The custody address needs no counter: no unlock resolves its key. The
        // bridger is counted by the OrderPortal that authenticated them.
        _countIn(params.adSettlementSigner);
        // The lock is consumed on the order side: its leaf carries the ORDER domain.
        _appendLeaf(orderHash, LeafDomain.ORDER);

        emit OrderLocked(
            params.adId, orderHash, ad.maker, ad.token, adAmount, params.bridger, params.orderRecipient, params.adId
        );
    }

    /*//////////////////////////////////////////////////////////////
                     BRIDGER ACTION — UNLOCK WITH PROOF
    //////////////////////////////////////////////////////////////*/

    /// @inheritdoc IAdManager
    function unlock(
        OrderParams calldata params,
        bytes32 nullifierHash,
        bytes32 targetRoot,
        bytes32 prevRoot,
        bytes calldata proof,
        bytes calldata cosigData
    ) external nonReentrant {
        bytes32 orderHash = _orderHash(params);
        // One limit for both sides: strictly before the deadline. After it only the extension a "yes"
        // granted re-opens the unlock.
        if (block.timestamp >= params.deadline && !_extended(orderHash, params.orderChainId)) {
            revert Escrow__OrderExpired(params.deadline);
        }
        _requireSettleable(orderHash, nullifierHash);
        // The older root the co-signed root must have grown out of: one this contract already accepted.
        _requireRootAccepted(params.orderChainId, prevRoot);
        // Gate 2 — root authenticity (the co-signed root); mandatory, reverts NoRootVerifier when unwired.
        Order storage o = _orders[orderHash];
        _requireRootValid(
            params.orderChainId,
            targetRoot,
            RequestAuth.rootEnvelope(
                params.adSettlementSigner,
                params.bridger,
                orderHash,
                o.pinnedSlot, // plan 12 C: the slot the lock pinned
                o.repinned ? o.prevSlot : o.pinnedSlot, // a re-pin adds a slot, it never removes one
                o.lockedAt, // a key that was good at the lock stays good for this order
                nullifierHash,
                uint8(_PUBLIC_INPUT_SIDE_AD),
                prevRoot, // handed over, not co-signed
                cosigData
            )
        );
        _requireDepositProof(orderHash, nullifierHash, targetRoot, prevRoot, proof, _PUBLIC_INPUT_SIDE_AD);
        // The trade pays under `targetRoot`: it joins the book.
        _acceptRoot(params.orderChainId, targetRoot);

        // `_requireSettleable` admits `Disputed`: the co-signed unlock ends a disputed order, and
        // must close its dispute.
        bool disputed = o.status == Status.Disputed;
        _settle(orderHash, nullifierHash, params.adSettlementSigner);
        _payFromAd(params, orderHash, disputed);

        emit OrderUnlocked(orderHash, params.orderRecipient, nullifierHash);
    }

    /*//////////////////////////////////////////////////////////////
                        TERMINATION — THE PRIMARY (2.3e)
    //////////////////////////////////////////////////////////////*/

    /// @inheritdoc IAdManager
    function claimCancel(OrderParams calldata params) external nonReentrant {
        bytes32 orderHash = _orderHash(params);
        _requireStatus(orderHash, Status.Open);
        _request(orderHash, params);
    }

    /// @dev The request: from the deadline. The wait starts now, so a late request still leaves the
    ///      whole buffer to object in.
    function _request(bytes32 orderHash, OrderParams calldata params) private {
        _requireReached(params.deadline);
        _openClaim(orderHash, block.timestamp + _orderTiming(orderHash, params.orderChainId).buffer);
    }

    /// @inheritdoc IAdManager
    function finalizeCancel(OrderParams calldata params) external nonReentrant {
        bytes32 orderHash = _orderHash(params);
        // `Claimed` only, and the request's wait over: a disputed leg is not `Claimed`.
        _requireFinalizable(orderHash);
        _requireRouteOpen(params.orderChainId);

        Ad storage ad = _adOf(params);
        uint256 adAmount = _adAmount(params);
        ad.locked -= adAmount;
        _cancel(orderHash, params.adSettlementSigner);

        emit LockCancelled(params.adId, orderHash, adAmount, params.adId);
    }

    /*//////////////////////////////////////////////////////////////
                              DISPUTES (2.3g)
    //////////////////////////////////////////////////////////////*/

    /// @inheritdoc IAdManager
    function dispute(OrderParams calldata params, bytes32 evidence) external payable nonReentrant {
        bytes32 orderHash = _orderHash(params);
        // Anyone may object with the bond: an extension only ever pays the order's own recipient.
        // One action for a left-behind bridger: with no request open yet, this opens it and objects to it.
        if (_statusOf(orderHash) == Status.Open) _request(orderHash, params);
        // Only an open cancel request can be objected to, and only until its wait is over.
        Status s = _statusOf(orderHash);
        if (s != Status.Claimed) revert Escrow__NotDisputable(orderHash, s);
        // A paused route keeps the request open to objection, as it keeps it from finalizing.
        uint256 closes = _heldTo(params.orderChainId, claims[orderHash].finalizeAt);
        if (block.timestamp >= closes) revert Escrow__DisputeWindowClosed(orderHash, closes);

        // The module call first: a failed filing must leave the leg as it was.
        IDisputeManager m = disputeManager;
        if (address(m) == address(0)) revert Escrow__NoDisputeManager();
        m.openDispute{value: msg.value}(
            orderHash, params.orderChainId, msg.sender, evidence, _adOf(params).token, _adAmount(params)
        );
        disputeModuleOf[orderHash] = m;
        _orders[orderHash].status = Status.Disputed;
    }

    /// @inheritdoc IAdManager
    function finalizeDispute(OrderParams calldata params) external nonReentrant {
        bytes32 orderHash = _orderHash(params);
        _requireStatus(orderHash, Status.Disputed);
        // The module the order was filed under, whatever is wired now.
        IDisputeManager m = disputeModuleOf[orderHash];
        (Dispute.Outcome outcome, bool windowOver,) = m.outcomeOf(orderHash);
        if (!windowOver) revert Escrow__DisputeNotResolved(orderHash);
        // A "no" releases the cancel at once, but never before the request's own wait is over.
        _requireReached(claims[orderHash].finalizeAt);
        _requireRouteOpen(params.orderChainId);

        Ad storage ad = _adOf(params);
        uint256 adAmount = _adAmount(params);
        ad.locked -= adAmount;
        _cancel(orderHash, params.adSettlementSigner);
        // The cancel goes ahead. The bond follows the answer: a "no" pays the maker; a "yes" (extension
        // unused) or no answer sends it back to the objector.
        m.settleBond(orderHash, outcome == Dispute.Outcome.MutualRefund ? ad.maker : address(0));

        emit LockCancelled(params.adId, orderHash, adAmount, params.adId);
        emit DisputeFinalized(orderHash, outcome);
    }

    /// @notice The dispute module. This escrow reads it and applies its own half of the outcome; the
    ///         module never moves these funds. Unset means objections are unavailable here.
    IDisputeManager public disputeManager;

    /// @notice The module each order's dispute was filed under. Every later read for the order goes
    ///         here, so `setDisputeManager` only affects new filings. Zero if never disputed.
    mapping(bytes32 orderHash => IDisputeManager) public disputeModuleOf;

    /// @inheritdoc IAdManager
    function setDisputeManager(IDisputeManager manager) external onlyAdmin {
        if (_timelock.active) revert Escrow__WiredAtDeploy();
        if (address(manager) == address(0)) revert Escrow__ZeroAddress();
        disputeManager = manager;
        emit DisputeManagerSet(address(manager));
    }

    /// @inheritdoc IAdManager
    /// @dev No `nonReentrant`: its only outside calls are registry views (STATICCALL), and it moves no funds.
    function repinOrder(OrderParams calldata params) external {
        bytes32 orderHash = _orderHash(params);
        // Q2: before the deadline; after it no new maker payout lands.
        ProofBridgeUtils.repin(_orders[orderHash], registryAt, params.adSettlementSigner, orderHash, params.deadline);
    }

    /*//////////////////////////////////////////////////////////////
                                 VIEWS
    //////////////////////////////////////////////////////////////*/

    /// @inheritdoc IAdManager
    function availableLiquidity(string calldata adId) external view returns (uint256) {
        Ad storage ad = ads[adId];
        if (ad.maker == address(0)) return 0;
        return ad.balance - ad.locked;
    }

    /*//////////////////////////////////////////////////////////////
                              INTERNAL LOGIC
    //////////////////////////////////////////////////////////////*/

    /// @dev The canonical 19-field order from this leg's params plus the ad-chain context.
    function _hashOrder(OrderParams calldata p, uint256 adChainId, address dstAdManager)
        internal
        pure
        returns (bytes32)
    {
        return ProofBridgeUtils.adOrderHash(p, adChainId, dstAdManager);
    }

    /// @dev This escrow's hash of `p`: the ad-chain context is this chain and this contract.
    function _orderHash(OrderParams calldata p) private view returns (bytes32) {
        return _hashOrder(p, block.chainid, address(this));
    }

    /// @dev The order's ad: one keccak-of-calldata-string site instead of eight (EIP-170 margin).
    function _adOf(OrderParams calldata p) private view returns (Ad storage) {
        return ads[p.adId];
    }

    /// @dev The signed amount in ad-chain units — what the lock reserved and the payout releases.
    function _adAmount(OrderParams calldata p) private pure returns (uint256) {
        return ProofBridgeUtils.scale(p.amount, p.orderDecimals, p.adDecimals);
    }

    /// @dev Pay the bridger's recipient from the ad, in the units the lock reserved, less the fee.
    function _payFromAd(OrderParams calldata p, bytes32 orderHash, bool disputed) private {
        Ad storage ad = _adOf(p);
        uint256 adAmount = _adAmount(p);
        ad.locked -= adAmount;
        (uint256 net, uint256 protocolFee) = ProofBridgeUtils.chargeFee(ad, p, orderHash, adAmount);
        // The bond, then the recipient: both are outside calls, so both come after every write.
        // The objection stood and the package proved it: the bond goes back to the objector.
        if (disputed) disputeModuleOf[orderHash].settleBond(orderHash, address(0));
        _payNet(p.orderRecipient.toAddressChecked(), ad.token, net, protocolFee);
    }

    /// @dev The recipient's net, then the protocol's fee (never owed without a pool: `setFeeBps`).
    function _payNet(address recipient, address token, uint256 net, uint256 protocolFee) private {
        _payOrCredit(recipient, token, net);
        if (protocolFee != 0) _payOrCredit(feeConfig.pool, token, protocolFee);
    }

    /// @dev The order is disputed, a "yes" stands, and now is inside the extension it granted, which
    ///      a paused route stretches to the end of its hold.
    function _extended(bytes32 orderHash, uint256 chainId) private view returns (bool) {
        if (_statusOf(orderHash) != Status.Disputed) return false;
        (uint256 from, uint256 until) = disputeModuleOf[orderHash].extensionWindow(orderHash);
        return until > 0 && block.timestamp >= from && block.timestamp < _heldTo(chainId, until);
    }

    /// @dev The registry gate on every settlement-signer set and on every lock (2.3c D2): fails
    ///      closed with no registry, refuses the zero identity, an account with no live, unexpired key
    ///      on this chain, and a signer other than the maker that has not approved the maker. The body
    ///      lives in the linked `ProofBridgeUtils` for EIP-170 headroom.
    function _requireRegistered(bytes32 signer, address maker) private view {
        ProofBridgeUtils.requireSettlementSigner(keyRegistry, signer, maker.toBytes32());
    }

    /// @inheritdoc IAdManager
    function cancelFinalizesAt(OrderParams calldata params) external view returns (uint256) {
        return _finalizesAt(_orderHash(params), Status.Claimed, params.orderChainId);
    }

    /// @inheritdoc IAdManager
    function disputeFinalizesAt(OrderParams calldata params) external view returns (uint256) {
        return _finalizesAt(_orderHash(params), Status.Disputed, params.orderChainId);
    }

    /// @dev The clock each finalize door waits on, and its view reports: the request's end, for a
    ///      dispute the later of that and the module's end, and never before the route's hold ends.
    ///      0 off `status`.
    function _finalizesAt(bytes32 orderHash, Status status, uint256 chainId) private view returns (uint256 at) {
        if (_statusOf(orderHash) != status) return 0;
        at = claims[orderHash].finalizeAt;
        if (status == Status.Disputed) {
            uint256 end = disputeModuleOf[orderHash].effectiveChallengeDeadline(orderHash);
            if (end > at) at = end;
        }
        return _heldTo(chainId, at);
    }

    /// @dev Load an ad and assert `maker` owns it.
    function _getAdOwned(string calldata adId, address maker) private view returns (Ad storage ad) {
        ad = ads[adId];
        address m = ad.maker;
        if (m == address(0)) revert AdManager__AdNotFound();
        if (m != maker && ad.operator != maker) revert AdManager__NotMaker();
    }
}
