// SPDX-License-Identifier: MIT
pragma solidity ^0.8.34;

import {IEscrow} from "./IEscrow.sol";
import {IDisputeManager} from "./IDisputeManager.sol";
import {Dispute} from "../libraries/Dispute.sol";

/**
 * @title IOrderPortal — the bridger's leg: deposits against an ad, unlocked by the maker.
 */
interface IOrderPortal is IEscrow {
    /**
     * @notice The order as the order chain sees it. All address-like fields are 32 bytes for
     *         cross-chain parity; EVM-local values are left-padded (top 12 bytes zero).
     */
    struct OrderParams {
        bytes32 orderChainToken;
        bytes32 adChainToken;
        uint256 amount;
        bytes32 bridger;
        bytes32 orderRecipient;
        uint256 adChainId;
        bytes32 adManager;
        string adId;
        bytes32 adCreator;
        bytes32 adRecipient;
        uint256 salt;
        uint8 orderDecimals;
        uint8 adDecimals;
        uint256 deadline;
        bytes32 adSettlementSigner;
        /// #586: the bridge fee the bridger deposited against (in the order hash, so it is fixed at the
        /// deposit); the AdManager's lock requires it to equal the live fee and its payouts charge it.
        uint16 lpFeeBps;
        uint16 protocolFeeBps;
    }

    event OrderCreated(
        bytes32 indexed orderHash,
        bytes32 indexed bridger,
        bytes32 indexed orderChainToken,
        uint256 amount,
        uint256 adChainId,
        bytes32 adChainToken,
        bytes32 adManager,
        string adId,
        bytes32 adCreator,
        bytes32 adRecipient
    );

    /// @notice The bridger's deposit went back to them (`Cancelled`).
    event OrderRefunded(bytes32 indexed orderHash, bytes32 indexed bridger, uint256 amount);

    event DisputeManagerSet(address indexed disputeManager);
    /// @notice The order leg's dispute ended without the maker's unlock: the deposit went back to the bridger.
    event DisputeFinalized(bytes32 indexed orderHash, Dispute.Outcome outcome);

    error OrderPortal__AdManagerMismatch(bytes32 expected);
    error OrderPortal__BridgerMustBeSender();
    /// @notice #586: an order fee share above 1% (the ad chain could never lock it).
    error OrderPortal__InvalidFee();
    /// @notice 643-b1: the order pays nobody on the ad chain.
    error OrderPortal__RecipientZero();
    /// @notice 643-b1: the order pays the ad's maker or its settlement signer, which collapses the dispute roles.
    error OrderPortal__RecipientIsMaker();
    /// @notice The bridger has no usable settlement key in the registry the ad chain's verifier reads.
    error OrderPortal__BridgerNotRegistered(bytes32 bridger);

    function createOrder(OrderParams calldata params) external payable returns (bytes32 orderHash);
    /// @notice The maker's co-signed settlement: `Open` and strictly before the deadline; or `Disputed`
    ///         inside the extension a standing "completed" ruling granted.
    function unlock(
        OrderParams calldata params,
        bytes32 nullifierHash,
        bytes32 targetRoot,
        bytes32 prevRoot,
        bytes calldata proof,
        bytes calldata cosigData
    ) external;

    /*//////////////////////////////////////////////////////////////
                     TERMINATION — THIS CHAIN'S OWN CLOCK
    //////////////////////////////////////////////////////////////*/

    /// @notice Request the bridger's refund, from the deadline. Anyone may call. The leg becomes `Claimed`
    ///         and the wait starts now: it ends `buffer` after the request. While it runs the maker may object.
    function claimRefund(OrderParams calldata params) external;

    /// @notice Pay the bridger back once the request's wait is over. `Claimed` only, so it is refused
    ///         while a dispute is open. Anyone may call; the deposit goes to the bridger only.
    function finalizeRefund(OrderParams calldata params) external;

    /// @notice When the refund can finalize: the request's end once `Claimed`; while `Disputed`, the
    ///         later of that and the dispute's end ({finalizeDispute}); while `Open`, the earliest any
    ///         request could end (`deadline + buffer`); 0 otherwise.
    function refundOpensAt(OrderParams calldata params) external view returns (uint256);

    /// @notice The maker (the order's `adRecipient` or `adCreator`) objects to a refund request with a
    ///         bond: "the bridger was already paid on the ad chain". Before the request's wait is over.
    ///         On an `Open` order past its deadline it opens the request itself first, in the same call.
    function dispute(OrderParams calldata params, bytes32 evidence) external payable;

    /// @notice End a dispute: the refund goes ahead once the dispute is over (ruled "no": at once; ruled
    ///         "completed": after the extension, if unused) and the request's wait has passed. With no
    ///         ruling the bond returns to the maker; ruled either way it pays the bridger for the delay.
    function finalizeDispute(OrderParams calldata params) external;

    function disputeManager() external view returns (IDisputeManager);
    function disputeModuleOf(bytes32 orderHash) external view returns (IDisputeManager);
    function setDisputeManager(IDisputeManager manager) external;
}
