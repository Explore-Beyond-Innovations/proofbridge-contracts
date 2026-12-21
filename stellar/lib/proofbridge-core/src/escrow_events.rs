//! The events both escrows emit, defined once.
//!
//! Every event here is byte-identical on the two legs — same topics, same data format, same field
//! names and order — so it is the same wire record whichever escrow emitted it, and an indexer can
//! read one shape. What is genuinely per-leg (an ad's lifecycle, a lock, a chain record that names
//! the *other* leg's contract) stays in the contract's own `events` module.

use soroban_sdk::{contractevent, Address, BytesN};

use crate::types::RouteTiming;

// =============================================================================
// Settlement
// =============================================================================

#[contractevent(topics = ["ord_unlck"], data_format = "vec")]
pub struct OrderUnlocked {
    #[topic]
    pub order_hash: BytesN<32>,
    pub recipient: BytesN<32>,
    pub nullifier_hash: BytesN<32>,
}

// =============================================================================
// Admin / pause
// =============================================================================

#[contractevent(topics = ["rverif"], data_format = "single-value")]
pub struct RootVerifierSet {
    #[topic]
    pub chain_id: u128,
    pub module: Address,
}

/// #586: a chain's root verifier unwired by the instant brake; the route's unlocks fail closed.
#[contractevent(topics = ["rvunset"], data_format = "single-value")]
pub struct RootVerifierUnset {
    #[topic]
    pub chain_id: u128,
    pub at: u64,
}

#[contractevent(topics = ["paused"], data_format = "single-value")]
pub struct Paused {
    pub admin: Address,
}

#[contractevent(topics = ["unpaused"], data_format = "single-value")]
pub struct Unpaused {
    pub admin: Address,
}

#[contractevent(topics = ["adm_start"], data_format = "single-value")]
pub struct AdminTransferStarted {
    #[topic]
    pub from: Address,
    pub to: Address,
}

#[contractevent(topics = ["adm_done"], data_format = "single-value")]
pub struct AdminTransferred {
    #[topic]
    pub from: Address,
    pub to: Address,
}

// =============================================================================
// Pull payments
// =============================================================================

#[contractevent(topics = ["pay_cred"], data_format = "vec")]
pub struct PayoutCredited {
    #[topic]
    pub recipient: BytesN<32>,
    pub token: BytesN<32>,
    pub amount: u128,
}

#[contractevent(topics = ["pay_clm"], data_format = "vec")]
pub struct PayoutClaimed {
    #[topic]
    pub recipient: BytesN<32>,
    pub token: BytesN<32>,
    pub amount: u128,
}

// =============================================================================
// Termination (2.3e)
// =============================================================================

/// A trade paid under this root of `chain_id`'s tree: later unlocks may link to it.
#[contractevent(topics = ["root_acc"], data_format = "vec")]
pub struct RootAccepted {
    #[topic]
    pub chain_id: u128,
    pub root: BytesN<32>,
}

/// The termination clocks for a peer chain were set (D6).
#[contractevent(topics = ["timing"], data_format = "vec")]
pub struct RouteTimingSet {
    #[topic]
    pub chain_id: u128,
    pub version: u32,
    pub timing: RouteTiming,
}

/// A refund was requested on this leg; it may be finalized at `finalize_at` unless someone objects.
#[contractevent(topics = ["clm_open"], data_format = "vec")]
pub struct ClaimOpened {
    #[topic]
    pub order_hash: BytesN<32>,
    pub finalize_at: u64,
}

/// The leg reached `Filled` by the co-signed `unlock`.
#[contractevent(topics = ["ord_setl"], data_format = "vec")]
pub struct OrderSettled {
    #[topic]
    pub order_hash: BytesN<32>,
}

/// The leg reached `Cancelled` by its own clock: the refund went ahead.
#[contractevent(topics = ["ord_cncl"], data_format = "vec")]
pub struct OrderCancelled {
    #[topic]
    pub order_hash: BytesN<32>,
}

/// The dispute module this escrow files to was set.
#[contractevent(topics = ["dispmgr_set"], data_format = "vec")]
pub struct DisputeManagerSet {
    pub manager: Address,
}

/// An objection ended with the refund going ahead. `outcome`: 0 no ruling, 1 no, 2 yes with the
/// extension unused or cut short.
#[contractevent(topics = ["dsp_fin"], data_format = "single-value")]
pub struct DisputeFinalized {
    #[topic]
    pub order_hash: BytesN<32>,
    pub outcome: crate::types::DisputeOutcome,
}
