//! Error types for the BLSKeyRegistry contract

use soroban_sdk::contracterror;

#[contracterror]
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
#[repr(u32)]
pub enum RegistryError {
    AlreadyInitialized = 1,
    NotInitialized = 2,
    /// Submitted nonce != the account's stored nonce (replay, or stale PoP).
    BadNonce = 3,
    /// The G1 identity point can never be a key (it passes a naive PoP pairing).
    IdentityKey = 4,
    /// PoP pairing check failed (wrong key, wrong DST, or tampered message).
    InvalidPop = 5,
    /// Owner auth does not resolve to `account`.
    OwnerMismatch = 6,
    // 7 (`NotRegistered`) is retired: a zero-slot revoke bumps the nonce (2.6 review D2). Never reused.
    /// Revoke while the account has locked funds / open orders.
    AccountInFlight = 8,
    ContractPaused = 9,
    NotPendingAdmin = 10,
    /// MAX_ACTIVE_SLOTS stored and none past valid_until + GRACE_PERIOD.
    RegistryFull = 11,
    /// Slot id never assigned, pruned, or revoked.
    NoSuchSlot = 12,
    /// Slot exists but ledger timestamp >= valid_until.
    SlotExpired = 13,
    /// The commitment already occupied a slot for this account.
    KeyPreviouslyUsed = 14,
    /// set_valid_until is shorten-only and never 0.
    BadValidUntil = 15,
    /// 2.1b: proof-carried registration is not wired or not enabled
    ProofRegistrationDisabled = 16,
    /// The home-chain root the leaf proof cites is not anchored (or still inside its delay)
    RootNotAnchored = 17,
    /// The leaf inclusion proof did not verify for the rebuilt registration subject
    InvalidLeafProof = 18,
    /// The leaf's home chain is not one the registry accepts leaves from (or is this chain)
    SourceNotAllowed = 19,
    /// Enabling proof registration with no source chains
    ProofRegistrationRefsUnset = 20,
    /// A signed owner auth whose legs do not hold this registry's own leg exactly once (or a
    /// retirement that names legs at all).
    LegMismatch = 21,
    /// The ledger is past the RegisterKey's deadline (2.6 review D2).
    DeadlineExpired = 22,
    /// The RegisterKey's deadline is more than 7 days past ledger time (D2).
    DeadlineTooFar = 23,
    /// `initialize` was given an environment other than local, testnet or mainnet (D3).
    BadEnv = 24,
    /// `revoke` of an account with live slots while no position guard is wired: an open order
    /// cannot be ruled out, so it refuses.
    GuardsUnset = 25,
    /// #586: the timelock is already active.
    TimelockAlreadyActive = 26,
    /// #586: this exact call is already proposed.
    TimelockAlreadyProposed = 27,
    /// #586: no pending proposal for this exact call (or it was voided by a handover).
    TimelockNotProposed = 28,
    /// #586: the proposal's 24 hours have not passed.
    TimelockTooEarly = 29,
    /// #586: a proposal's argument bytes are not the XDR of an argument list.
    TimelockBadArgs = 30,
    /// #586: the proposal's 14-day window to run has passed.
    TimelockExpired = 31,
    /// #586: a brake on what the proposal would re-enable was pulled after it was proposed.
    TimelockCancelledByBrake = 32,
    /// The filed action is not the one the setup bundle signed at that place.
    BundleMismatch = 33,
}

// No `From<Fault>` here on purpose. The registry's only shared helper is the event public-input
// builder, which is infallible, so the conversion would exist solely to carry a catch-all arm — and
// a catch-all would map any fault added later to `InvalidLeafProof`, reporting the wrong cause. If a
// fallible helper is ever consumed here, add the arm for it explicitly.
