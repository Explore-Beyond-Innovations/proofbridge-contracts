//! Error types for the MerkleManager contract.

use soroban_sdk::contracterror;

/// Errors that can occur in the MerkleManager contract.
#[contracterror]
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
#[repr(u32)]
pub enum MerkleError {
    // 1 was AlreadyInitialized: unused since the constructor, not reassigned.
    /// Contract has not been initialized
    NotInitialized = 2,
    /// Caller is not a registered manager
    NotManager = 3,
    /// Address cannot be zero
    ZeroAddress = 4,
    // 5–9 retired (four never-returned MMR errors and `ContractPaused` with the pause); the
    // numbers stay unused so no surviving code moves.
    NotPendingAdmin = 10,
    /// #586: the timelock is already active.
    TimelockAlreadyActive = 11,
    /// #586: this exact call is already proposed.
    TimelockAlreadyProposed = 12,
    /// #586: no pending proposal for this exact call.
    TimelockNotProposed = 13,
    /// #586: the proposal's 24 hours have not passed.
    TimelockTooEarly = 14,
    /// #586: a proposal's argument bytes are not the XDR of an argument list.
    TimelockBadArgs = 15,
    /// #586: the proposal's 14-day window to run has passed.
    TimelockExpired = 16,
    /// #586: a brake on what the proposal would re-enable was pulled after it was proposed.
    TimelockCancelledByBrake = 17,
    /// #586: an escrow appender changes only through `set_escrow_appender`.
    EscrowAppender = 18,
    /// An escrow appender is set during setup only; fixed once the timelock is active.
    WiredAtDeploy = 19,
}
