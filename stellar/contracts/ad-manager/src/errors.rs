//! Error types for the AdManager contract

use soroban_sdk::contracterror;

/// All possible errors that can occur in the AdManager contract
#[contracterror]
#[derive(Copy, Clone, Debug, Eq, PartialEq, PartialOrd, Ord)]
#[repr(u32)]
pub enum AdManagerError {
    // Validation errors (1-9)
    /// Token address is zero/invalid
    TokenZeroAddress = 1,
    /// Amount provided is zero
    ZeroAmount = 2,
    /// Ad with given ID not found
    AdNotFound = 3,
    /// Caller is not the ad maker/owner
    NotMaker = 4,
    /// Ad is closed and not accepting operations
    AdClosed = 5,
    /// Not enough available liquidity
    InsufficientLiquidity = 6,
    /// Bridger address is zero/invalid
    BridgerZero = 7,
    /// Recipient address is zero/invalid
    RecipientZero = 8,
    /// Ad has active locked funds
    ActiveLocks = 9,

    // Chain/route errors (10-16)
    /// Source chain is not supported
    ChainNotSupported = 10,
    /// OrderPortal address doesn't match configured
    OrderPortalMismatch = 11,
    /// Order chain ID doesn't match ad's chain
    OrderChainMismatch = 12,
    /// No token route exists for the pair
    MissingRoute = 13,
    /// Order token doesn't match route
    OrderTokenMismatch = 14,
    /// Ad token doesn't match expected
    AdTokenMismatch = 15,
    /// Ad recipient doesn't match expected
    AdRecipientMismatch = 16,

    // Order errors (17-20)
    /// Order already exists
    OrderExists = 17,
    /// Order is not in Open state
    OrderNotOpen = 18,
    /// Nullifier has already been used
    NullifierUsed = 19,
    /// ZK proof verification failed
    InvalidProof = 20,

    // Auth errors (21)
    /// Address is zero/invalid
    ZeroAddress = 21,

    // External call errors (28)
    /// MerkleManager append failed
    MerkleAppendFailed = 28,

    // Ad ID errors (29)
    /// Ad ID has already been used
    UsedAdId = 29,

    // Initialization errors (30-31)
    /// Contract already initialized
    AlreadyInitialized = 30,
    /// Contract not yet initialized
    NotInitialized = 31,

    // Decimal scaling errors (34-38)
    /// Decimals value is outside the supported range
    DecimalsOutOfRange = 34,
    /// Downscaling would lose precision (amount not exactly divisible)
    NonExactDownscale = 35,
    /// Overflow while scaling amount between decimal precisions
    DecimalOverflow = 36,
    /// Signed orderDecimals does not match on-chain token decimals
    OrderDecimalsMismatch = 37,
    /// Signed adDecimals does not match on-chain token decimals
    AdDecimalsMismatch = 38,
    /// Gate 2: the root-verification module rejected the target root.
    RootNotValid = 39,
    /// Gate 2: no root-verification module configured for the route.
    RootVerifierNotSet = 45,
    ContractPaused = 41,
    NotPendingAdmin = 42,
    NothingToClaim = 43,
    /// Order route does not match the route the ad committed to at creation.
    RouteMismatch = 44,

    // Address decode errors (40-41)
    /// Recipient bytes do not decode to a valid Stellar account address
    InvalidAccountAddress = 40,
    /// The co-signed unlock is at or past the presentation cutoff (the window's end minus the
    /// margin): the first second refused, strict, so it never shares a second with finalize_cancel.
    OrderExpired = 46,
    /// No key registry is set; createAd / set_settlement_signer fail closed (2.3c D2)
    NoKeyRegistry = 47,
    /// The settlement signer is the zero account
    SettlementSignerZero = 48,
    /// The settlement signer has no live, unexpired key in the registry
    SignerNotRegistered = 49,
    /// The order's ad_settlement_signer is not the one this ad declared
    SettlementSignerMismatch = 50,

    // Termination (2.3e) — 51-58
    /// No route timing set for the peer chain; every timed path fails closed
    NoRouteTiming = 51,
    /// set_route_timing: the clocks violate the D6 rules
    InvalidTiming = 52,
    /// The lock's deadline is closer than the route's min_window
    DeadlineTooSoon = 53,
    /// The order is not in a state this path accepts (Open / Claimed / None, as documented)
    NotClaimable = 54,
    /// The clock the caller relies on has not been reached
    TooEarly = 55,
    /// No presentation window is open on the order
    NotClaimed = 56,
    /// No root anchor is set; the evidence paths fail closed
    NoRootAnchor = 57,
    /// The anchor has not notarized the root (or its delay has not passed)
    RootNotAnchored = 58,
    /// record_settled: the order's SETTLED leaf is already in the MMR
    SettledRecorded = 59,
    /// record_settled: the order is not `Filled`
    NotFilled = 60,

    // Disputes (2.3g)
    /// No dispute module is wired, so disputes are unavailable on this escrow.
    NoDisputeManager = 61,
    /// The order is not in a state a dispute can be filed on.
    NotDisputable = 62,
    /// The module's window has not closed, so there is nothing to apply yet.
    DisputeNotResolved = 63,
    /// Only the order's two parties may file or respond to a dispute (D11).
    NotAParty = 64,
    /// A public input at or above the field prime (2.3h, residual 9). Refused here as defence in
    /// depth — both shipped verifiers already reject one.
    NonCanonicalInput = 65,
    /// The order's maker has halted settlement (#422); only evidence can pay this order now.
    Halted = 66,
    /// `resume_settlement` with no halt in force.
    NotHalted = 67,
    /// The wired anchor did not answer `anchor_delay`; a denied order's cancel waits until it does.
    AnchorDelayUnreadable = 68,
    /// #453: the deadline is past `now + MAX_ORDER_WINDOW`.
    DeadlineTooFar = 69,
    /// #464: the order chain's verifier checks co-signatures against a different key registry.
    RegistrySplit = 70,
    /// C-10: the primary's window has closed, so a dispute can no longer be filed.
    DisputeWindowClosed = 71,
    /// C-31: the dispute module refused or trapped the call.
    DisputeModuleRejected = 72,
    /// 49S-3: the dispute module's own refusals, relayed 1:1 (codes only ever appended). Retired,
    /// never reused: 73 (the module never raised `BondTooSmall`), 79 (`ChallengeOpen`, raised only by
    /// the deleted no-ruling claim) and 80 (`ChallengeClosed`, raised only by the arbiter's door, which
    /// no escrow path calls).
    DisputeNoParams = 74,
    DisputeNotEscrow = 75,
    DisputeExists = 76,
    DisputeWrongEscrow = 77,
    DisputeNotResponder = 78,
    /// 49S-3: the dispute module could not move the bond (a token refusal, not a dispute rule).
    DisputeBondTransferFailed = 81,
    /// D5: the module's answer rules, relayed.
    DisputeResponseWindowClosed = 82,
    DisputeAlreadyResponded = 83,
    DisputeZeroResponse = 84,
    /// D5 (R1): the ruling closed the answer window.
    DisputeAlreadyRuled = 85,
    /// The settlement signer is not the maker and has not approved the maker in the key registry.
    SignerNotApproved = 86,
    /// A token pull credited the escrow anything other than the amount (a fee-on-transfer token,
    /// or one that pays a bonus on receipt).
    TransferShort = 87,
    /// Plan 12 C: the slot to pin does not exist, is not usable now, or is not the signer's.
    SlotNotUsable = 88,
    /// Plan 12 C: no re-pin consent for this order from its current pin.
    NoRepin = 89,
    /// #586: a fee above 1%, or a protocol fee with no pool to pay it to.
    InvalidFee = 90,
    /// #586: the timelock is already active.
    TimelockAlreadyActive = 91,
    /// #586: this exact call is already proposed.
    TimelockAlreadyProposed = 92,
    /// #586: no pending proposal for this exact call.
    TimelockNotProposed = 93,
    /// #586: the proposal's 24 hours have not passed.
    TimelockTooEarly = 94,
    /// #586: a proposal's argument bytes are not the XDR of an argument list.
    TimelockBadArgs = 95,
    /// #586: the order's fee (fixed at the bridger's deposit) is not the ad-manager's live fee.
    FeeMismatch = 96,
    /// #586: the proposal's 14-day window to run has passed.
    TimelockExpired = 97,
    /// #586: a brake on what the proposal would re-enable was pulled after it was proposed.
    TimelockCancelledByBrake = 98,
    /// 643-b1: the order pays the ad's maker or its settlement signer (the dispute roles would collapse).
    RecipientIsMaker = 99,
    /// D13: the verifier version is unset or revoked.
    VerifierRevoked = 100,
    /// D13: the leg is already pinned to the current verifier version.
    VerifierPinned = 101,
}

/// The shared escrow code reports an opaque reason; this is where it becomes this contract's own
/// `#[contracterror]` discriminant, which is ABI and stays this contract's.
impl From<proofbridge_core::escrow_ops::Fault> for AdManagerError {
    fn from(f: proofbridge_core::escrow_ops::Fault) -> Self {
        use proofbridge_core::escrow_ops::Fault::*;
        match f {
            ContractPaused => AdManagerError::ContractPaused,
            NoRouteTiming => AdManagerError::NoRouteTiming,
            DeadlineTooSoon => AdManagerError::DeadlineTooSoon,
            DeadlineTooFar => AdManagerError::DeadlineTooFar,
            TooEarly => AdManagerError::TooEarly,
            NotClaimable => AdManagerError::NotClaimable,
            NotClaimed => AdManagerError::NotClaimed,
            NoRootAnchor => AdManagerError::NoRootAnchor,
            RootNotAnchored => AdManagerError::RootNotAnchored,
            NotFilled => AdManagerError::NotFilled,
            SettledRecorded => AdManagerError::SettledRecorded,
            NothingToClaim => AdManagerError::NothingToClaim,
            InvalidTiming => AdManagerError::InvalidTiming,
            NotPendingAdmin => AdManagerError::NotPendingAdmin,
            NoDisputeManager => AdManagerError::NoDisputeManager,
            NotDisputable => AdManagerError::NotDisputable,
            NonCanonicalInput => AdManagerError::NonCanonicalInput,
            DisputeNotResolved => AdManagerError::DisputeNotResolved,
            DisputeWindowClosed => AdManagerError::DisputeWindowClosed,
            DisputeModuleRejected => AdManagerError::DisputeModuleRejected,
            DisputeNoParams => AdManagerError::DisputeNoParams,
            DisputeNotEscrow => AdManagerError::DisputeNotEscrow,
            DisputeExists => AdManagerError::DisputeExists,
            DisputeWrongEscrow => AdManagerError::DisputeWrongEscrow,
            DisputeNotResponder => AdManagerError::DisputeNotResponder,
            DisputeBondTransferFailed => AdManagerError::DisputeBondTransferFailed,
            DisputeResponseWindowClosed => AdManagerError::DisputeResponseWindowClosed,
            DisputeAlreadyResponded => AdManagerError::DisputeAlreadyResponded,
            DisputeZeroResponse => AdManagerError::DisputeZeroResponse,
            DisputeAlreadyRuled => AdManagerError::DisputeAlreadyRuled,
            TokenZeroAddress => AdManagerError::TokenZeroAddress,
            MerkleAppendFailed => AdManagerError::MerkleAppendFailed,
            InvalidProof => AdManagerError::InvalidProof,
            DecimalsOutOfRange => AdManagerError::DecimalsOutOfRange,
            NonExactDownscale => AdManagerError::NonExactDownscale,
            DecimalOverflow => AdManagerError::DecimalOverflow,
            InvalidAccountAddress => AdManagerError::InvalidAccountAddress,
            TransferShort => AdManagerError::TransferShort,
            TimelockAlreadyActive => AdManagerError::TimelockAlreadyActive,
            TimelockAlreadyProposed => AdManagerError::TimelockAlreadyProposed,
            TimelockNotProposed => AdManagerError::TimelockNotProposed,
            TimelockTooEarly => AdManagerError::TimelockTooEarly,
            TimelockBadArgs => AdManagerError::TimelockBadArgs,
            TimelockExpired => AdManagerError::TimelockExpired,
            TimelockCancelledByBrake => AdManagerError::TimelockCancelledByBrake,
            VerifierRevoked => AdManagerError::VerifierRevoked,
            VerifierPinned => AdManagerError::VerifierPinned,
        }
    }
}
