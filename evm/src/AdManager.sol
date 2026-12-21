// SPDX-License-Identifier: MIT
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
import {Dispute} from "./libraries/Dispute.sol";

/**
 * @title AdManager (Proofbridge)
 * @author Proofbridge
 * @custom:security-contact security@proofbridge.xyz
 * @notice The maker's leg. Makers post liquidity ads, lock ad funds against EIP-712 orders, and
 *         bridgers unlock the lock on this chain with the co-signed package and a proof of their
 *         deposit on the order chain. This chain ends its own leg on its own clock: after the
 *         deadline anyone may claim a cancel, which opens the window `[deadline, deadline + buffer)`;
 *         the co-signed `unlock` (accepted before `deadline + buffer − margin`) settles it; an
 *         unchallenged window releases the lock. Nothing here reads the order chain's outcome, and
 *         nothing a maker does after the lock makes a signed payout stop working.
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
            address(rootVerifier[params.orderChainId])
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
        // One limit for both sides: strictly before the deadline. After it only the extension a "completed"
        // ruling granted lets the objector (the bridger's side) unlock.
        if (block.timestamp >= params.deadline && !_extended(orderHash)) {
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

    /// @dev The request: from the deadline. The wait starts now, so a late request still gives the
    ///      bridger the whole buffer to object.
    function _request(bytes32 orderHash, OrderParams calldata params) private {
        _requireReached(params.deadline);
        _openClaim(orderHash, block.timestamp + _orderTiming(orderHash, params.orderChainId).buffer);
    }

    /// @inheritdoc IAdManager
    function finalizeCancel(OrderParams calldata params) external nonReentrant {
        bytes32 orderHash = _orderHash(params);
        // The claim's end on this chain's own clock; the co-signed unlock stopped `margin` before it.
        _requireFinalizable(orderHash);

        Ad storage ad = _adOf(params);
        uint256 adAmount = _adAmount(params);
        ad.locked -= adAmount;
        _cancel(orderHash, params.adSettlementSigner, false);

        emit LockCancelled(params.adId, orderHash, adAmount, params.adId);
    }

    /*//////////////////////////////////////////////////////////////
                              DISPUTES (2.3g)
    //////////////////////////////////////////////////////////////*/

    /// @inheritdoc IAdManager
    function dispute(OrderParams calldata params, bytes32 evidence) external payable nonReentrant {
        bytes32 orderHash = _orderHash(params);
        // Only the order's two parties may file. Without this any address could dispute any live
        // order and, one short challenge period later, cancel it out from under both of them.
        // A dispute is the bridger's objection to a cancel request ("the maker was already paid on the
        // order chain"), so only the bridger's side files it.
        address filer = params.orderRecipient.toAddressChecked();
        if (msg.sender != filer) revert Escrow__NotAParty(msg.sender);
        // One action for a left-behind bridger: with no request open yet, this opens it and objects to it.
        if (_statusOf(orderHash) == Status.Open) _request(orderHash, params);
        // The deadline is validated by the hash the caller had to reproduce, which is why filing
        // starts here and not on the module: only this contract can vouch for it.
        _openDispute(
            filer,
            orderHash,
            params.orderChainId,
            evidence,
            uint64(params.deadline),
            _orderTiming(orderHash, params.orderChainId),
            _adOf(params).token,
            _adAmount(params)
        );
    }

    /// @inheritdoc IAdManager
    function respondToDispute(OrderParams calldata params, bytes32 evidence) external nonReentrant {
        bytes32 orderHash = _orderHash(params);
        _requireStatus(orderHash, Status.Disputed);
        // Either party may call; the module refuses the filer, so only the other one gets through.
        address party = _party(_adOf(params), params.orderRecipient.toAddressChecked());
        disputeModuleOf[orderHash].recordResponse(orderHash, party, evidence);
    }

    /// @inheritdoc IAdManager
    function finalizeDispute(OrderParams calldata params) external nonReentrant {
        bytes32 orderHash = _orderHash(params);
        _requireStatus(orderHash, Status.Disputed);
        // D5: the module the order was filed under, whatever is wired now.
        (IDisputeManager m, Dispute.Outcome outcome, bool windowOver, address initiator) = _disputeOf(orderHash);
        if (!windowOver) revert Escrow__DisputeNotResolved(orderHash);
        // No ruling means the fallback: a mutual refund, the unified primitive's terminal (D4).
        Dispute.Outcome ruled = outcome;
        if (outcome == Dispute.Outcome.None) outcome = Dispute.Outcome.MutualRefund;
        // A "no" releases the cancel at once, but never before the request's own wait is over.
        _requireReached(claims[orderHash].finalizeAt);

        Ad storage ad = _adOf(params);
        uint256 adAmount = _adAmount(params);
        ad.locked -= adAmount;
        uint256 net;
        uint256 protocolFee;
        if (outcome == Dispute.Outcome.MakerForfeit) {
            // The maker forfeits its stake: the locked amount leaves the ad for the order's
            // recipient, less the fee, as a settlement would. Every other vacuum outcome just
            // releases the lock back to liquidity, which the decrement above already did.
            (net, protocolFee) = ProofBridgeUtils.chargeFee(ad, params, orderHash, adAmount, true);
        }

        _resolve(orderHash, params.adSettlementSigner);
        // The flag is absolute: was this filed by the bridger? Filing is restricted to the order's
        // two parties, so on the ad leg "not the maker" is exactly "the bridger".
        // The cancel goes ahead. Ruled "no", or "completed" with the extension unused: the objection only
        // delayed the maker, so the bond pays the maker. No ruling: back to the objector.
        if (Dispute.isForfeit(outcome)) m.settleBond(orderHash, outcome, initiator != ad.maker, false);
        else m.settleBondTo(orderHash, ruled == Dispute.Outcome.None ? address(0) : ad.maker);
        // Pay once the order and the dispute are closed, so the recipient's hook sees no mid-transition state.
        if (outcome == Dispute.Outcome.MakerForfeit) {
            _payNet(params.orderRecipient.toAddressChecked(), ad.token, net, protocolFee);
        }

        // Nothing is broadcast: the order chain refunds the bridger by its own clock.
        emit OrderCancelled(orderHash, false);
        emit DisputeFinalized(orderHash, outcome);
    }

    /*//////////////////////////////////////////////////////////////
                              DISPUTES (2.3g)
    //////////////////////////////////////////////////////////////*/

    /// @notice The dispute module (2.3g). This escrow reads it and applies its own half of the
    ///         outcome; the module never moves these funds. Unset means disputes are unavailable
    ///         here, which is a safe default rather than a broken one.
    /// @dev Lives on the primary, not on `EscrowBase`. The OrderPortal is the follower and has no
    ///      dispute of its own — giving it this field back is the first step of the mistake review
    ///      pass 1 found, so the type system is where that should be refused.
    IDisputeManager public disputeManager;

    /// @notice D5: the module each order's dispute was filed under. Every later read for the order
    ///         goes here, so `setDisputeManager` only affects new filings. Zero if never disputed.
    mapping(bytes32 orderHash => IDisputeManager) public disputeModuleOf;

    /// @inheritdoc IAdManager
    function setDisputeManager(IDisputeManager manager) external onlyAdmin {
        if (_timelock.active) revert Escrow__WiredAtDeploy();
        if (address(manager) == address(0)) revert Escrow__ZeroAddress();
        disputeManager = manager;
        emit DisputeManagerSet(address(manager));
    }

    /**
     * @dev `Open | Claimed → Disputed`, with the bond handed straight to the module.
     *
     *      Note the direction: the escrow calls the module and the module never calls back. An
     *      earlier draft gave the module a permissioned write so it could mark the status itself;
     *      it does not need one, because filing has to start here anyway — only this contract can
     *      hash an order and vouch for its deadline, which the leg does not store. So the trust edge runs one way and carries no callback.
     */
    function _openDispute(
        address filer,
        bytes32 orderHash,
        uint256 peerChainId,
        bytes32 evidence,
        uint64 deadline,
        RouteTiming.Timing storage t,
        address token,
        uint256 amount
    ) internal {
        Order storage o = _orders[orderHash];
        // Only while a request is open: there is nothing to object to before one.
        if (o.status != Status.Claimed) revert Escrow__NotDisputable(orderHash, o.status);
        // Until the request's wait is over: its end belongs to `finalizeCancel` alone.
        uint256 windowEnd = claims[orderHash].finalizeAt;
        if (block.timestamp >= windowEnd) revert Escrow__DisputeWindowClosed(orderHash, windowEnd);

        // Order matters, and it is the cheap half of keeping the two contracts in step. The module
        // call is the fallible step — an unset route, an underfunded bond — so it runs *before* this
        // contract commits anything. A caller that ever swallowed its revert would then leave the
        // order `Open` with no record, which is merely a failed filing; writing the status first
        // would instead leave it `Disputed` with no record, which is an order nobody can finalize.
        // The invariant "Disputed here implies a record there" is what `Dispute.t.sol` asserts over
        // arbitrary call sequences; this ordering is what makes the bad direction unreachable.
        IDisputeManager m = disputeManager;
        if (address(m) == address(0)) revert Escrow__NoDisputeManager();
        m.openDispute{value: msg.value}(orderHash, peerChainId, filer, evidence, deadline, t.buffer, token, amount);
        disputeModuleOf[orderHash] = m;
        o.status = Status.Disputed;
    }

    /// @dev The order's two parties, as this chain knows them: whoever it would pay. Filing and
    ///      responding are both restricted to them (D11), and that restriction is what makes
    ///      `filerIsBridger` provable rather than inferred — with only two possible filers, "not the
    ///      maker" and "is the bridger" are the same statement.
    ///
    ///      Note these are the *payout* addresses on this chain, not the cross-chain identities:
    ///      `adCreator` is who the maker is on the ad chain and need not be anything they control
    ///      here, so it cannot stand in for them on the order leg.
    ///      SANDBOX (operator): the ad's operator stands in for the maker, so the module records the maker
    ///      as the party and a returned bond goes to the maker.
    function _party(Ad storage ad, address bridger) internal view returns (address) {
        if (msg.sender == ad.maker || msg.sender == bridger) return msg.sender;
        if (msg.sender == ad.operator) return ad.maker; // msg.sender is never zero, so an unset operator never matches
        revert Escrow__NotAParty(msg.sender);
    }

    /**
     * @dev A co-signed unlock ended a disputed order, so the dispute is over whatever the arbiter
     *      thought. Without this the bond has no exit: once the status leaves `Disputed`,
     *      `finalizeDispute` can never run again. Called after the terminal status and the ad's debit
     *      are written: the bond's recipient may be a contract, and must see them done. The trade
     *      settled, so the bond routes on `TradeProceeds`. Reads the order's own module (D5).
     *      `filerIsBridger` is "not the maker": only the two parties can file (D11).
     */
    function _closeDisputeByUnlock(bytes32 orderHash) internal {
        IDisputeManager m = disputeModuleOf[orderHash];
        // The objector collected with the package: the objection stood, the bond goes back.
        m.settleBondTo(orderHash, address(0));
    }

    /// @dev `→ Resolved`: the dispute terminal. Only a `Disputed` leg resolves, and filing already
    ///      cleared its claim (`_openDispute`), so "terminal implies no open claim" holds here with
    ///      nothing to delete.
    function _resolve(bytes32 orderHash, bytes32 account) internal {
        _orders[orderHash].status = Status.Resolved;
        delete claims[orderHash];
        _countOut(account);
    }

    /// @inheritdoc IAdManager
    /// @dev No `nonReentrant`: its only outside calls are registry views (STATICCALL), and it moves no funds.
    function repinOrder(OrderParams calldata params) external {
        bytes32 orderHash = _orderHash(params);
        // Q2: before the order leg's last co-signed unlock time; after it no new maker payout lands.
        ProofBridgeUtils.repin(
            _orders[orderHash],
            registryAt,
            _orderTiming(orderHash, params.orderChainId),
            params.adSettlementSigner,
            orderHash,
            params.deadline
        );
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
        (uint256 net, uint256 protocolFee) = ProofBridgeUtils.chargeFee(ad, p, orderHash, adAmount, false);
        // The bond, then the recipient: both are outside calls, so both come after every write.
        if (disputed) _closeDisputeByUnlock(orderHash);
        _payNet(p.orderRecipient.toAddressChecked(), ad.token, net, protocolFee);
    }

    /// @dev The recipient's net, then the protocol's fee (never owed without a pool: `setFeeBps`).
    function _payNet(address recipient, address token, uint256 net, uint256 protocolFee) private {
        _payOrCredit(recipient, token, net);
        if (protocolFee != 0) _payOrCredit(feeConfig.pool, token, protocolFee);
    }

    /// @dev The order is disputed, a "completed" ruling stands, and now is inside the extension it granted.
    function _extended(bytes32 orderHash) private view returns (bool) {
        if (_statusOf(orderHash) != Status.Disputed) return false;
        (uint256 from, uint256 until) = disputeModuleOf[orderHash].extensionWindow(orderHash);
        return block.timestamp >= from && block.timestamp < until;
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
        return _finalizesAt(_orderHash(params), Status.Claimed);
    }

    /// @inheritdoc IAdManager
    function disputeFinalizesAt(OrderParams calldata params) external view returns (uint256) {
        return _finalizesAt(_orderHash(params), Status.Disputed);
    }

    /// @dev The clock each finalize door waits on, and its view reports: the request's end, and for a
    ///      dispute the later of that and the module's end. 0 off `status`.
    function _finalizesAt(bytes32 orderHash, Status status) private view returns (uint256 at) {
        if (_statusOf(orderHash) != status) return 0;
        at = claims[orderHash].finalizeAt;
        if (status == Status.Claimed) return at;
        uint256 end = disputeModuleOf[orderHash].effectiveChallengeDeadline(orderHash);
        if (end > at) at = end;
    }

    /// @dev The module the order was filed under (D5) and its verdict.
    function _disputeOf(bytes32 orderHash)
        private
        view
        returns (IDisputeManager m, Dispute.Outcome outcome, bool windowOver, address initiator)
    {
        m = disputeModuleOf[orderHash];
        (outcome, windowOver, initiator) = m.outcomeOf(orderHash);
    }

    /// @dev Load an ad and assert `maker` owns it.
    function _getAdOwned(string calldata adId, address maker) private view returns (Ad storage ad) {
        ad = ads[adId];
        address m = ad.maker;
        if (m == address(0)) revert AdManager__AdNotFound();
        if (m != maker && ad.operator != maker) revert AdManager__NotMaker();
    }
}
