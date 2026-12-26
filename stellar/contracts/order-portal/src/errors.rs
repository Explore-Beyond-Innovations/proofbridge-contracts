//! Error types for the OrderPortal contract

use soroban_sdk::contracterror;

/// Errors that can occur in the OrderPortal contract
#[contracterror]
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
#[repr(u32)]
pub enum OrderPortalError {
    // ==========================================================================
    // Validation Errors (1-20)
    // ==========================================================================
    /// Token address is zero
    TokenZeroAddress = 1,
    /// Amount is zero
    ZeroAmount = 2,
    /// Bridger must be the transaction sender
    BridgerMustBeSender = 3,
    /// Ad recipient is zero address
    InvalidAdRecipient = 4,
    /// Route has zero address
    RoutesZeroAddress = 5,
    /// Insufficient liquidity/value provided
    InsufficientLiquidity = 6,

    // ==========================================================================
    // Chain/Route Errors (10-20)
    // ==========================================================================
    /// Destination chain is not supported
    AdChainNotSupported = 10,
    /// AdManager address doesn't match configuration
    AdManagerMismatch = 11,
    /// Token route is not configured
    MissingRoute = 12,
    /// Ad chain token doesn't match route
    AdTokenMismatch = 13,

    // ==========================================================================
    // Order Errors (20-30)
    // ==========================================================================
    /// Order already exists for this hash
    OrderExists = 20,
    /// Order is not open
    OrderNotOpen = 21,
    /// Nullifier hash has already been used
    NullifierUsed = 22,
    /// ZK proof verification failed
    InvalidProof = 23,

    // ==========================================================================
    // Auth Errors (30-40)
    // ==========================================================================
    /// Address is zero
    ZeroAddress = 30,

    // ==========================================================================
    // External Call Errors (40-50)
    // ==========================================================================
    /// MerkleManager append failed
    MerkleAppendFailed = 40,
    /// Verifier call failed
    VerifierCallFailed = 41,

    // ==========================================================================
    // Initialization Errors (50-60)
    // ==========================================================================
    // 50 was AlreadyInitialized: unused since the constructor, not reassigned.
    /// Contract is not initialized
    NotInitialized = 51,

    // ==========================================================================
    // Decimal Scaling Errors (60-70)
    // ==========================================================================
    /// Decimals value is outside the supported range
    DecimalsOutOfRange = 60,
    /// Downscaling would lose precision (amount not exactly divisible)
    NonExactDownscale = 61,
    /// Overflow while scaling amount between decimal precisions
    DecimalOverflow = 62,
    /// Signed orderDecimals does not match on-chain token decimals
    OrderDecimalsMismatch = 63,
    /// Signed adDecimals does not match on-chain token decimals
    AdDecimalsMismatch = 64,
    /// Gate 2: the root-verification module rejected the target root.
    RootNotValid = 65,
    /// Gate 2: no root-verification module configured for the route.
    RootVerifierNotSet = 66,
    ContractPaused = 71,
    NotPendingAdmin = 72,
    NothingToClaim = 73,

    // ==========================================================================
    // Address Decode Errors (70-80)
    // ==========================================================================
    /// Recipient bytes do not decode to a valid Stellar account address
    InvalidAccountAddress = 70,
    /// The co-signed unlock is at or past the deadline and no extension is running.
    OrderExpired = 74,

    // ==========================================================================
    // Termination (2.3e) — 75-82
    // ==========================================================================
    /// No route timing set for the peer chain; every timed path fails closed
    NoRouteTiming = 75,
    /// set_route_timing: the clocks violate the D6 rules
    InvalidTiming = 76,
    /// The order's deadline is closer than the route's min_window
    DeadlineTooSoon = 77,
    /// The order is not in a state this path accepts (Open / Claimed, as documented)
    NotClaimable = 78,
    /// The clock the caller relies on has not been reached
    TooEarly = 79,
    /// No presentation window is open on the order
    NotClaimed = 80,
    // 81 `NoRootAnchor`, 82 `RootNotAnchored`, 83 `SettledRecorded` and 84 `NotFilled` are retired with
    // the evidence doors: never reused.

    // 85-88, 91 and 93-105 are retired, never reused. The dispute codes are 122 onward.
    /// A public input at or above the field prime (2.3h, residual 9). Refused here as defence in
    /// depth — both shipped verifiers already reject one.
    NonCanonicalInput = 89,
    /// #453: the deadline is past `now + MAX_ORDER_WINDOW`.
    DeadlineTooFar = 90,
    /// The dispute module refused with a code this escrow does not relay, or trapped.
    DisputeModuleRejected = 92,
    /// A token pull credited the escrow anything other than the amount (a fee-on-transfer token,
    /// or one that pays a bonus on receipt).
    TransferShort = 106,
    // 107 was `PaidByForfeit`: retired, never reused.
    /// #586: the timelock is already active.
    TimelockAlreadyActive = 108,
    /// #586: this exact call is already proposed.
    TimelockAlreadyProposed = 109,
    /// #586: no pending proposal for this exact call.
    TimelockNotProposed = 110,
    /// #586: the proposal's 24 hours have not passed.
    TimelockTooEarly = 111,
    /// #586: a proposal's argument bytes are not the XDR of an argument list.
    TimelockBadArgs = 112,
    /// #586: an order fee share above 1% (the ad chain could never lock it).
    InvalidFee = 113,
    /// #586: the proposal's 14-day window to run has passed.
    TimelockExpired = 114,
    /// #586: a brake on what the proposal would re-enable was pulled after it was proposed.
    TimelockCancelledByBrake = 115,
    /// 643-b1: the order pays nobody on the ad chain.
    RecipientZero = 116,
    /// 643-b1: the order pays the ad's maker or its settlement signer, which collapses the dispute roles.
    RecipientIsMaker = 117,
    /// The bridger has no usable settlement key in the registry the ad chain's verifier reads.
    BridgerNotRegistered = 118,
    /// The token refused a call (a low balance, a frozen or missing account) or trapped.
    TokenCallFailed = 119,
    /// The ad id is longer than `MAX_AD_ID_BYTES`.
    AdIdTooLong = 120,
    /// The unlock's older root is not in the book of accepted roots for the ad chain.
    RootNotAccepted = 121,
    /// No dispute module is wired, so objections are unavailable on this escrow.
    NoDisputeManager = 122,
    /// Only an open refund request can be objected to.
    NotDisputable = 123,
    /// The dispute is not over yet, so there is nothing to finalize.
    DisputeNotResolved = 124,
    /// The request's wait is over, so an objection can no longer be filed.
    DisputeWindowClosed = 125,
    /// The dispute module's own refusals, relayed 1:1.
    DisputeNoParams = 126,
    DisputeNotEscrow = 127,
    DisputeExists = 128,
    DisputeWrongEscrow = 129,
    /// The dispute module could not move the bond (a token refusal, not a dispute rule).
    DisputeBondTransferFailed = 130,
    /// The dispute module is wired at deploy; fixed once the timelock is active.
    WiredAtDeploy = 131,
    /// The route's root verifier was removed and none is back: no new order or lock is taken and
    /// nothing on it finalizes meanwhile.
    RoutePaused = 132,
    /// The root verifier being put in does not accept the past package offered as its sample.
    SampleRefused = 133,
    /// The dispute module's bond pull moved a different amount than the bond.
    DisputeBondTransferShort = 134,
}

/// The shared escrow code reports an opaque reason; this is where it becomes this contract's own
/// `#[contracterror]` discriminant, which is ABI and stays this contract's.
impl From<proofbridge_core::escrow_ops::Fault> for OrderPortalError {
    fn from(f: proofbridge_core::escrow_ops::Fault) -> Self {
        use proofbridge_core::escrow_ops::Fault::*;
        match f {
            ContractPaused => OrderPortalError::ContractPaused,
            NoRouteTiming => OrderPortalError::NoRouteTiming,
            DeadlineTooSoon => OrderPortalError::DeadlineTooSoon,
            DeadlineTooFar => OrderPortalError::DeadlineTooFar,
            TooEarly => OrderPortalError::TooEarly,
            NotClaimable => OrderPortalError::NotClaimable,
            NotClaimed => OrderPortalError::NotClaimed,
            NothingToClaim => OrderPortalError::NothingToClaim,
            InvalidTiming => OrderPortalError::InvalidTiming,
            NotPendingAdmin => OrderPortalError::NotPendingAdmin,
            NonCanonicalInput => OrderPortalError::NonCanonicalInput,
            TokenZeroAddress => OrderPortalError::TokenZeroAddress,
            MerkleAppendFailed => OrderPortalError::MerkleAppendFailed,
            InvalidProof => OrderPortalError::InvalidProof,
            DecimalsOutOfRange => OrderPortalError::DecimalsOutOfRange,
            NonExactDownscale => OrderPortalError::NonExactDownscale,
            DecimalOverflow => OrderPortalError::DecimalOverflow,
            InvalidAccountAddress => OrderPortalError::InvalidAccountAddress,
            TransferShort => OrderPortalError::TransferShort,
            TokenCallFailed => OrderPortalError::TokenCallFailed,
            TimelockAlreadyActive => OrderPortalError::TimelockAlreadyActive,
            TimelockAlreadyProposed => OrderPortalError::TimelockAlreadyProposed,
            TimelockNotProposed => OrderPortalError::TimelockNotProposed,
            TimelockTooEarly => OrderPortalError::TimelockTooEarly,
            TimelockBadArgs => OrderPortalError::TimelockBadArgs,
            TimelockExpired => OrderPortalError::TimelockExpired,
            TimelockCancelledByBrake => OrderPortalError::TimelockCancelledByBrake,
            RootNotAccepted => OrderPortalError::RootNotAccepted,
            RoutePaused => OrderPortalError::RoutePaused,
            SampleRefused => OrderPortalError::SampleRefused,
            DisputeBondTransferShort => OrderPortalError::DisputeBondTransferShort,
            NoDisputeManager => OrderPortalError::NoDisputeManager,
            NotDisputable => OrderPortalError::NotDisputable,
            DisputeNotResolved => OrderPortalError::DisputeNotResolved,
            DisputeWindowClosed => OrderPortalError::DisputeWindowClosed,
            DisputeModuleRejected => OrderPortalError::DisputeModuleRejected,
            DisputeNoParams => OrderPortalError::DisputeNoParams,
            DisputeNotEscrow => OrderPortalError::DisputeNotEscrow,
            DisputeExists => OrderPortalError::DisputeExists,
            DisputeWrongEscrow => OrderPortalError::DisputeWrongEscrow,
            DisputeBondTransferFailed => OrderPortalError::DisputeBondTransferFailed,
        }
    }
}
