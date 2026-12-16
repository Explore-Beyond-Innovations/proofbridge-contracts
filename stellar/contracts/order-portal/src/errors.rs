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
    /// Contract is already initialized
    AlreadyInitialized = 50,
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
    /// The unlock is past the follower's cutoff, `deadline - claim_stagger` (the last second
    /// accepted, inclusive).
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
    /// No root anchor is set; the evidence paths fail closed
    NoRootAnchor = 81,
    /// The anchor has not notarized the root (or its delay has not passed)
    RootNotAnchored = 82,
    /// record_settled: the order's SETTLED leaf is already in the MMR
    SettledRecorded = 83,
    /// record_settled: the order is not `Filled`
    NotFilled = 84,

    // Disputes (2.3g). Disputes are filed and finalized on the ad chain only, so this escrow returns
    // none of the dispute codes; 85-88, 91 and 93-105 are retired, never reused.
    /// A public input at or above the field prime (2.3h, residual 9). Refused here as defence in
    /// depth — both shipped verifiers already reject one.
    NonCanonicalInput = 89,
    /// #453: the deadline is past `now + MAX_ORDER_WINDOW`.
    DeadlineTooFar = 90,
    /// Every dispute-module fault, collapsed: the follower never calls the module, so none can occur
    /// here; the one code keeps the `From<Fault>` table total without a wildcard.
    DisputeModuleRejected = 92,
    /// A token pull credited the escrow anything other than the amount (a fee-on-transfer token,
    /// or one that pays a bonus on receipt).
    TransferShort = 106,
    // 107 was `PaidByForfeit`: retired, never reused. A forfeit fill marks the order settled-recorded
    // instead, so `record_settled` answers `SettledRecorded` for it.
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
            NoRootAnchor => OrderPortalError::NoRootAnchor,
            RootNotAnchored => OrderPortalError::RootNotAnchored,
            NotFilled => OrderPortalError::NotFilled,
            SettledRecorded => OrderPortalError::SettledRecorded,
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
            // The leader relays module refusals 1:1; the follower collapses them. Named, not a
            // wildcard: a new `Fault` still fails to compile until someone places it.
            NoDisputeManager
            | NotDisputable
            | DisputeNotResolved
            | DisputeWindowClosed
            | DisputeModuleRejected
            | DisputeNoParams
            | DisputeNotEscrow
            | DisputeExists
            | DisputeWrongEscrow
            | DisputeNotResponder
            | DisputeBondTransferFailed
            | DisputeResponseWindowClosed
            | DisputeAlreadyResponded
            | DisputeZeroResponse
            | DisputeAlreadyRuled => OrderPortalError::DisputeModuleRejected,
        }
    }
}
