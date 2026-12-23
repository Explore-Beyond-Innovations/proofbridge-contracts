//! Errors for the DisputeManager.
//!
//! Its own `#[contracterror]` enum with its own discriminants, like every other contract here —
//! they are ABI. The codes the escrows relay are also defined in `proofbridge_core::dispute::error_code`;
//! a test pins each pair.

use soroban_sdk::contracterror;

#[contracterror]
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
#[repr(u32)]
pub enum DisputeManagerError {
    // 1 was AlreadyInitialized: unused since the constructor, not reassigned.
    /// Not initialized.
    NotInitialized = 2,
    /// The caller is not an escrow this module serves.
    NotEscrow = 3,
    // 4 (`NotArbiter`) and 5 (`ZeroAddress`) are retired: no path returned them (the arbiter is
    // checked by `require_auth`). Numbers are ABI and never reused.
    /// A dispute is already open on this order.
    DisputeExists = 10,
    /// The order has no open dispute.
    NotDisputed = 11,
    /// A ruling must be a "yes" or a "no".
    ArbiterCannotSettle = 12,
    // 13 (`BondTooSmall`) and 14 (`ChallengeOpen`) are retired: the bond is pulled at the exact
    // amount, and the no-ruling claim that raised 14 is gone (the fallback lives in finalize).
    /// The dispute period has ended; the arbiter can no longer rule.
    ChallengeClosed = 15,
    // 16 (`NotResponder`) is retired with the answer door.
    /// Dispute parameters are not set for this route: fail closed rather than dispute for free.
    NoDisputeParams = 17,
    /// `challenge_period` below the minimum.
    InvalidChallengePeriod = 18,
    /// `bond_floor` is zero.
    InvalidBondFloor = 19,
    // 20 (`InvalidBondBps`) is retired with the percentage term: the bond is the route's floor.
    /// The escrow finalizing is not the one that opened the dispute.
    WrongEscrow = 21,
    /// Nothing credited to claim.
    NothingToClaim = 22,
    /// The arbiter already ruled: one ruling per dispute.
    AlreadyRuled = 23,
    /// 49S-3: the bond token refused the transfer (no trustline, a shortfall, a frozen account).
    BondTransferFailed = 24,
    // 25 (`ResponseWindowClosed`), 26 (`AlreadyResponded`) and 27 (`ZeroResponse`) are retired with
    // the answer door.
    /// #586: a bond config with a ratio but no floor, or a ratio above `MAX_BOND_BPS`.
    InvalidBondConfig = 28,
    /// #586: a token bond's pull moved a different amount than the bond (a fee-on-transfer token).
    BondTransferShort = 29,
    /// #586: the timelock is already active.
    TimelockAlreadyActive = 30,
    /// #586: this exact call is already proposed.
    TimelockAlreadyProposed = 31,
    /// #586: no pending proposal for this exact call.
    TimelockNotProposed = 32,
    /// #586: the proposal's 24 hours have not passed.
    TimelockTooEarly = 33,
    /// #586: a proposal's argument bytes are not the XDR of an argument list.
    TimelockBadArgs = 34,
    /// #586: the proposal's 14-day window to run has passed.
    TimelockExpired = 35,
    /// #586: a brake on what the proposal would re-enable was pulled after it was proposed.
    TimelockCancelledByBrake = 36,
    /// Allowing an escrow is setup only; fixed once the timelock is active.
    WiredAtDeploy = 37,
    // 38 (`ForfeitsOff`) is retired with the forfeit rulings.
    /// No arbiter is named, or it was suspended.
    NoArbiter = 39,
    /// 123-1: a suspended key can never be named arbiter again.
    ArbiterSuspended = 40,
    /// `claim_token_to` named this module as the payee: the credit would be left here for good.
    ClaimToSelf = 41,
}
