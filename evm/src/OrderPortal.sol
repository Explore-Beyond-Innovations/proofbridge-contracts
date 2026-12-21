// SPDX-License-Identifier: MIT
pragma solidity ^0.8.34;

import {EscrowBase} from "./escrow/EscrowBase.sol";
import {IOrderPortal} from "./interfaces/IOrderPortal.sol";
import {IDisputeManager} from "./interfaces/IDisputeManager.sol";
import {Dispute} from "./libraries/Dispute.sol";
import {IVerifier} from "./interfaces/IVerifier.sol";
import {IMerkleManager} from "./interfaces/IMerkleManager.sol";
import {IwNativeToken} from "./wNativeToken.sol";
import {AddressCast} from "./libraries/AddressCast.sol";
import {LeafDomain} from "./libraries/LeafDomain.sol";
import {OrderHash} from "./libraries/OrderHash.sol";
import {ProofBridgeUtils} from "./libraries/ProofBridgeUtils.sol";
import {RequestAuth} from "./libraries/RequestAuth.sol";
import {RouteTiming} from "./libraries/RouteTiming.sol";

/**
 * @title OrderPortal (Proofbridge)
 * @author Proofbridge
 * @custom:security-contact security@proofbridge.xyz
 * @notice The bridger's leg. Bridgers deposit `orderChainToken` against a maker's ad; the maker
 *         unlocks the deposit on this chain with the co-signed package and a proof of their lock on
 *         the ad chain. That `unlock` stops `claimStagger` before the deadline. After
 *         `deadline + buffer`, on this chain's own clock, anyone may `refund` the bridger. Nothing
 *         here reads the ad chain's outcome: each chain ends its own leg. Everything not specific
 *         to deposits lives in {EscrowBase}.
 */
contract OrderPortal is EscrowBase, IOrderPortal {
    using AddressCast for address;
    using AddressCast for bytes32;

    /// @notice The deposit proof's chain flag on the order chain (not a leaf domain).
    uint256 private constant _PUBLIC_INPUT_SIDE_ORDER = 0;

    constructor(address admin, IVerifier verifier_, IMerkleManager merkleManager_, IwNativeToken wNativeToken_)
        EscrowBase(admin, verifier_, merkleManager_, wNativeToken_)
    {}

    /*//////////////////////////////////////////////////////////////
                       BRIDGER ACTION — CREATE ORDER
    //////////////////////////////////////////////////////////////*/

    /// @inheritdoc IOrderPortal
    function createOrder(OrderParams calldata params)
        external
        payable
        nonReentrant
        whenNotPaused
        returns (bytes32 orderHash)
    {
        orderHash = _validateOrder(params);
        _openOrder(orderHash, _requireMinWindow(params.adChainId, params.deadline));
        _pullFunds(params.orderChainToken.toAddressChecked(), params.amount);
        // The deposit is consumed on the ad side: its leaf carries the AD domain.
        _appendLeaf(orderHash, LeafDomain.AD);
        // 2.3c D1: count the party this escrow authenticated (the bridger, `msg.sender`); the maker
        // is counted by the AdManager that authenticated them.
        _countIn(params.bridger);

        emit OrderCreated(
            orderHash,
            msg.sender.toBytes32(),
            params.orderChainToken,
            params.amount,
            params.adChainId,
            params.adChainToken,
            params.adManager,
            params.adId,
            params.adCreator,
            params.adRecipient
        );
    }

    /*//////////////////////////////////////////////////////////////
                     MAKER ACTION — UNLOCK WITH PROOF
    //////////////////////////////////////////////////////////////*/

    /// @inheritdoc IOrderPortal
    function unlock(
        OrderParams calldata params,
        bytes32 nullifierHash,
        bytes32 targetRoot,
        bytes32 prevRoot,
        bytes calldata proof,
        bytes calldata cosigData
    ) external nonReentrant {
        bytes32 orderHash = _hashOrder(params, block.chainid, address(this));
        // `Open` only: a refunded or paid deposit is gone.
        if (nullifierUsed[nullifierHash]) revert Escrow__NullifierUsed(nullifierHash);
        bool disputed = _requireUnlockOpen(orderHash, params);
        // The older root the co-signed root must have grown out of: one this contract already accepted.
        _requireRootAccepted(params.adChainId, prevRoot);
        // Gate 2 — root authenticity (the co-signed root); mandatory, reverts NoRootVerifier when unwired.
        _requireRootValid(
            params.adChainId,
            targetRoot,
            RequestAuth.rootEnvelope(
                params.adSettlementSigner,
                params.bridger,
                orderHash,
                RequestAuth.UNPINNED, // the order leg names the key the auth binds, not a slot (plan 12 D11)
                RequestAuth.UNPINNED,
                _lockedAt(orderHash), // a key that was good at the deposit stays good for this order
                nullifierHash,
                uint8(_PUBLIC_INPUT_SIDE_ORDER),
                cosigData
            )
        );
        _requireDepositProof(orderHash, nullifierHash, targetRoot, prevRoot, proof, _PUBLIC_INPUT_SIDE_ORDER);
        // The trade pays under `targetRoot`: it joins the book.
        _acceptRoot(params.adChainId, targetRoot);

        _settle(orderHash, nullifierHash, params.bridger);
        // The maker's filing was right and the package proved it: the bond goes back.
        if (disputed) disputeModuleOf[orderHash].settleBondTo(orderHash, address(0));
        _payMaker(params);

        emit OrderUnlocked(orderHash, params.adRecipient, nullifierHash);
    }

    /*//////////////////////////////////////////////////////////////
                     TERMINATION — THIS CHAIN'S OWN CLOCK
    //////////////////////////////////////////////////////////////*/

    /// @inheritdoc IOrderPortal
    function claimRefund(OrderParams calldata params) external nonReentrant {
        bytes32 orderHash = _hashOrder(params, block.chainid, address(this));
        _requireStatus(orderHash, Status.Open);
        _request(orderHash, params);
    }

    /// @dev The request: from the deadline. The wait starts now, so a late request still gives the maker
    ///      the whole buffer to object.
    function _request(bytes32 orderHash, OrderParams calldata params) private {
        _requireReached(params.deadline);
        _openClaim(orderHash, block.timestamp + _orderTiming(orderHash, params.adChainId).buffer);
    }

    /// @inheritdoc IOrderPortal
    function finalizeRefund(OrderParams calldata params) external nonReentrant {
        bytes32 orderHash = _hashOrder(params, block.chainid, address(this));
        // `Claimed` only, and the claim's end reached: a disputed leg is not `Claimed`.
        _requireFinalizable(orderHash);
        _cancel(orderHash, params.bridger, false);
        _refundBridger(orderHash, params);
    }

    /// @inheritdoc IOrderPortal
    function refundOpensAt(OrderParams calldata params) external view returns (uint256) {
        bytes32 orderHash = _hashOrder(params, block.chainid, address(this));
        Status s = _statusOf(orderHash);
        // Requested: the request's own end. Disputed: the later of that and the dispute's end. Not
        // yet requested: the earliest any request could end.
        if (s == Status.Open) return _refundOpensAt(orderHash, params);
        if (s != Status.Claimed && s != Status.Disputed) return 0;
        uint256 at = claims[orderHash].finalizeAt;
        if (s == Status.Disputed) {
            uint256 end = disputeModuleOf[orderHash].effectiveChallengeDeadline(orderHash);
            if (end > at) at = end;
        }
        return at;
    }

    /*//////////////////////////////////////////////////////////////
                    DISPUTE — THE MAKER STOPS THE REFUND
    //////////////////////////////////////////////////////////////*/

    /// @inheritdoc IOrderPortal
    IDisputeManager public disputeManager;

    /// @inheritdoc IOrderPortal
    mapping(bytes32 orderHash => IDisputeManager) public disputeModuleOf;

    /// @inheritdoc IOrderPortal
    function setDisputeManager(IDisputeManager manager) external onlyAdmin {
        if (_timelock.active) revert Escrow__WiredAtDeploy();
        if (address(manager) == address(0)) revert Escrow__ZeroAddress();
        disputeManager = manager;
        emit DisputeManagerSet(address(manager));
    }

    /// @inheritdoc IOrderPortal
    function dispute(OrderParams calldata params, bytes32 evidence) external payable nonReentrant {
        bytes32 orderHash = _hashOrder(params, block.chainid, address(this));
        // The maker, as this chain can know it: who the deposit would pay here, or the ad's creator.
        bytes32 filer = msg.sender.toBytes32();
        if (filer != params.adRecipient && filer != params.adCreator) revert Escrow__NotAParty(msg.sender);
        // One action for a left-behind maker: with no request open yet, this opens it and objects to it.
        if (_statusOf(orderHash) == Status.Open) _request(orderHash, params);
        // Only an open refund request can be objected to, and only until its wait is over.
        Status s = _statusOf(orderHash);
        if (s != Status.Claimed) revert Escrow__NotDisputable(orderHash, s);
        uint256 closes = claims[orderHash].finalizeAt;
        if (block.timestamp >= closes) revert Escrow__DisputeWindowClosed(orderHash, closes);
        RouteTiming.Timing storage t = _orderTiming(orderHash, params.adChainId);

        // The module call first: a failed filing must leave the leg as it was.
        IDisputeManager m = disputeManager;
        if (address(m) == address(0)) revert Escrow__NoDisputeManager();
        m.openOrderLegDispute{value: msg.value}(
            orderHash,
            params.adChainId,
            msg.sender,
            evidence,
            uint64(params.deadline),
            t.buffer,
            params.orderChainToken.toAddressChecked(),
            params.amount
        );
        disputeModuleOf[orderHash] = m;
        _orders[orderHash].status = Status.Disputed;
    }

    /// @inheritdoc IOrderPortal
    function finalizeDispute(OrderParams calldata params) external nonReentrant {
        bytes32 orderHash = _hashOrder(params, block.chainid, address(this));
        _requireStatus(orderHash, Status.Disputed);
        IDisputeManager m = disputeModuleOf[orderHash];
        (Dispute.Outcome outcome, bool windowOver,) = m.outcomeOf(orderHash);
        if (!windowOver) revert Escrow__DisputeNotResolved(orderHash);
        // A "no" releases the refund at once, but never before the request's own wait is over.
        _requireReached(claims[orderHash].finalizeAt);

        _cancel(orderHash, params.bridger, false);
        // The refund goes ahead. Ruled "no", or "completed" with the extension unused: the objection only
        // delayed the bridger, so the bond pays the bridger. No ruling: back to the objector.
        m.settleBondTo(orderHash, outcome == Dispute.Outcome.None ? address(0) : params.bridger.toAddressChecked());
        _refundBridger(orderHash, params);
        emit DisputeFinalized(orderHash, outcome);
    }

    /// @dev The unlock's clock. `Open`: strictly before the deadline, the one limit both sides share.
    ///      `Disputed`: only inside the extension a standing "completed" ruling granted.
    function _requireUnlockOpen(bytes32 orderHash, OrderParams calldata params) private view returns (bool disputed) {
        Status s = _orders[orderHash].status;
        if (s == Status.Disputed) {
            (uint256 from, uint256 until) = disputeModuleOf[orderHash].extensionWindow(orderHash);
            if (block.timestamp < from || block.timestamp >= until) revert Escrow__OrderExpired(params.deadline);
            return true;
        }
        if (s != Status.Open) revert Escrow__OrderNotOpen(orderHash);
        if (block.timestamp >= params.deadline) revert Escrow__OrderExpired(params.deadline);
    }

    /*//////////////////////////////////////////////////////////////
                              INTERNAL LOGIC
    //////////////////////////////////////////////////////////////*/

    /// @dev The canonical 19-field order from this leg's params plus the order-chain context.
    function _hashOrder(OrderParams calldata p, uint256 orderChainId, address orderPortal)
        internal
        pure
        returns (bytes32)
    {
        OrderHash.Order memory o = OrderHash.Order({
            orderChainToken: p.orderChainToken,
            adChainToken: p.adChainToken,
            amount: p.amount,
            bridger: p.bridger,
            orderChainId: orderChainId,
            orderPortal: orderPortal.toBytes32(),
            orderRecipient: p.orderRecipient,
            adChainId: p.adChainId,
            adManager: p.adManager,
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
        });
        return ProofBridgeUtils.digest(o);
    }

    /// @dev When the clock refund opens: the signed deadline plus the buffer the order opened under.
    function _refundOpensAt(bytes32 orderHash, OrderParams calldata p) private view returns (uint256) {
        return RouteTiming.windowEnd(_orderTiming(orderHash, p.adChainId), p.deadline);
    }

    /// @dev The maker's payout: the deposit, to the ad's recipient.
    function _payMaker(OrderParams calldata p) private {
        _payOrCredit(p.adRecipient.toAddressChecked(), p.orderChainToken.toAddressChecked(), p.amount);
    }

    /// @dev The bridger's refund: the deposit, back to them.
    function _refundBridger(bytes32 orderHash, OrderParams calldata p) private {
        _payOrCredit(p.bridger.toAddressChecked(), p.orderChainToken.toAddressChecked(), p.amount);
        emit OrderRefunded(orderHash, p.bridger, p.amount);
    }

    /// @dev Every create-time rule, cheapest first.
    function _validateOrder(OrderParams calldata params) private view returns (bytes32 orderHash) {
        if (params.amount == 0) revert Escrow__ZeroAmount();
        if (params.bridger != msg.sender.toBytes32()) revert OrderPortal__BridgerMustBeSender();
        if (params.adRecipient == bytes32(0)) revert Escrow__ZeroAddress();
        params.adRecipient.assertEvmAddress();
        // 643-b1: the relayer's R1/R2 at the source, so a direct createOrder can't land a deposit no lock will take
        if (params.orderRecipient == bytes32(0)) revert OrderPortal__RecipientZero();
        if (params.orderRecipient == params.adCreator || params.orderRecipient == params.adSettlementSigner) {
            revert OrderPortal__RecipientIsMaker();
        }
        ProofBridgeUtils.checkWidths(params.amount, block.chainid, params.adChainId, params.deadline);
        // Both signed decimals and the conversion are checked here, so a bad order fails before its deposit.
        ProofBridgeUtils.assertLockable(params.amount, params.orderDecimals, params.adDecimals);
        // #586: the fee the bridger deposits against is fixed here, in the hash; the ad chain's lock
        // refuses it unless it is that chain's live fee. Out of range can never lock, so refused now.
        if (params.lpFeeBps > ProofBridgeUtils.MAX_FEE_BPS || params.protocolFeeBps > ProofBridgeUtils.MAX_FEE_BPS) {
            revert OrderPortal__InvalidFee();
        }

        // The peer AdManager named in the order must be the one wired for that chain.
        bytes32 peer = peerEscrow[params.adChainId];
        if (peer == bytes32(0)) revert Escrow__ChainNotSupported(params.adChainId);
        if (peer != params.adManager) revert OrderPortal__AdManagerMismatch(peer);

        // Routes key on the local ERC20 address; the order carries its 32-byte form.
        address orderTokenAddr = params.orderChainToken.toAddressChecked();
        bytes32 route = tokenRoute[orderTokenAddr][params.adChainId];
        if (route == bytes32(0)) revert Escrow__MissingRoute(params.adChainToken, params.adChainId);
        if (route != params.adChainToken) revert Escrow__PeerTokenMismatch(route, params.adChainToken);
        ProofBridgeUtils.assertMatchesOnChain(orderTokenAddr, params.orderDecimals);
        ProofBridgeUtils.requireBridgerKey(address(rootVerifier[params.adChainId]), params.bridger);

        orderHash = _hashOrder(params, block.chainid, address(this));
    }
}
