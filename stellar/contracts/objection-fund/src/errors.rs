//! Errors for the ObjectionFund. Its own numbers, like every contract here: they are ABI.

use soroban_sdk::contracterror;

#[contracterror]
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
#[repr(u32)]
pub enum ObjectionFundError {
    /// No admin is stored: the contract was not created through its constructor.
    NotInitialized = 1,
    /// No operator is named, so nobody may object.
    NoOperator = 2,
    /// Objections are paused.
    Paused = 3,
    /// A bond of zero.
    ZeroBond = 4,
    /// The bond is over the token's per-objection cap (zero for a token with no cap).
    OverObjectionCap = 5,
    /// The bond would take the day's total over the token's daily cap.
    OverDailyCap = 6,
    /// The order params carry no peer chain id.
    BadParams = 7,
    /// The escrow has no dispute module.
    NoDisputeManager = 8,
    /// The escrow refused the objection (wrong state, wrong bond, wrong hints, no funds).
    EscrowRefused = 9,
    /// The fund's balance did not fall by exactly the stated bond.
    BondMismatch = 10,
    /// An amount that does not fit the token's i128.
    InvalidAmount = 11,
    /// The token refused the withdrawal.
    WithdrawFailed = 12,
    /// The admin named at creation is the fund itself, which nobody can sign for.
    SelfAdmin = 13,
    /// The same escrow was given for both slots at creation.
    SameEscrow = 14,
    /// The timelock is already active.
    TimelockAlreadyActive = 20,
    /// This exact call is already proposed.
    TimelockAlreadyProposed = 21,
    /// No pending proposal for this exact call.
    TimelockNotProposed = 22,
    /// The proposal's 24 hours have not passed.
    TimelockTooEarly = 23,
    /// A proposal's argument bytes are not the XDR of an argument list.
    TimelockBadArgs = 24,
    /// The proposal's 14-day window to run has passed.
    TimelockExpired = 25,
    /// The caps were cut after this raise was proposed.
    TimelockCancelledByBrake = 26,
}
