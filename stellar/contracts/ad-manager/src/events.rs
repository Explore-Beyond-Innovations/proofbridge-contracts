//! Event types for the AdManager contract.
//!
//! Uses the `#[contractevent]` macro (SDK v23+) instead of the deprecated
//! `env.events().publish()` API. Everything both escrows emit the same way — settlement, admin,
//! pause, pull payments, the whole termination set — is defined once in
//! `proofbridge_core::escrow_events` and re-exported here; what is left below is this leg's own.

use soroban_sdk::{contractevent, Address, BytesN, String};

pub use proofbridge_core::escrow_events::*;

// =============================================================================
// Admin Events
// =============================================================================

#[contractevent(topics = ["init"], data_format = "vec")]
pub struct Initialized {
    #[topic]
    pub admin: Address,
    pub verifier: Address,
    pub merkle_manager: Address,
    pub chain_id: u128,
}

// =============================================================================
// Chain / Route Events
// =============================================================================

#[contractevent(topics = ["chain_set"], data_format = "vec")]
pub struct ChainSet {
    #[topic]
    pub chain_id: u128,
    pub order_portal: BytesN<32>,
    pub supported: bool,
}

#[contractevent(topics = ["route_set"], data_format = "vec")]
pub struct TokenRouteSet {
    #[topic]
    pub ad_token: BytesN<32>,
    pub order_token: BytesN<32>,
    pub order_chain_id: u128,
}

#[contractevent(topics = ["route_rm"], data_format = "vec")]
pub struct TokenRouteRemoved {
    #[topic]
    pub ad_token: BytesN<32>,
    pub order_token: BytesN<32>,
    pub order_chain_id: u128,
}

// =============================================================================
// Ad Events
// =============================================================================

#[contractevent(topics = ["ad_create"], data_format = "vec")]
pub struct AdCreated {
    #[topic]
    pub ad_id: String,
    pub maker: Address,
    pub token: BytesN<32>,
    pub init_amount: u128,
    pub order_chain_id: u128,
    pub settlement_signer: BytesN<32>,
}

/// The dispute module this escrow reads was set.
#[contractevent(topics = ["dispmgr_set"], data_format = "vec")]
pub struct DisputeManagerSet {
    pub manager: Address,
}

/// The key registry the escrow consults was set (2.3c D2).
#[contractevent(topics = ["keyreg_set"], data_format = "vec")]
pub struct KeyRegistrySet {
    pub registry: Address,
}

/// #465: each `set_key_registry` opens a new epoch; an order records the one it locked under.
#[contractevent(topics = ["keyreg_epoch"], data_format = "vec")]
pub struct KeyRegistryEpoch {
    pub epoch: u32,
    pub registry: Address,
}

/// A maker re-pointed an ad's settlement signer — the third kill lever (2.3c D3).
#[contractevent(topics = ["signer_set"], data_format = "vec")]
pub struct SettlementSignerSet {
    #[topic]
    pub ad_id: String,
    pub previous: BytesN<32>,
    pub next: BytesN<32>,
}

/// SANDBOX (operator): the maker named (or cleared) the address that locks this ad.
#[contractevent(topics = ["ad_oper"], data_format = "vec")]
pub struct AdOperatorSet {
    #[topic]
    pub ad_id: String,
    pub operator: Option<Address>,
}

/// The maker halted the co-signed payout of every order against their ads (#422).
#[contractevent(topics = ["halt"], data_format = "single-value")]
pub struct SettlementHalted {
    #[topic]
    pub maker: Address,
}

/// The maker lifted their halt.
#[contractevent(topics = ["resume"], data_format = "single-value")]
pub struct SettlementResumed {
    #[topic]
    pub maker: Address,
}

#[contractevent(topics = ["ad_fund"], data_format = "vec")]
pub struct AdFunded {
    #[topic]
    pub ad_id: String,
    pub maker: Address,
    pub amount: u128,
    pub new_balance: u128,
}

#[contractevent(topics = ["ad_wdraw"], data_format = "vec")]
pub struct AdWithdrawn {
    #[topic]
    pub ad_id: String,
    pub maker: Address,
    pub amount: u128,
    pub new_balance: u128,
}

#[contractevent(topics = ["ad_close"], data_format = "single-value")]
pub struct AdClosed {
    #[topic]
    pub ad_id: String,
    pub maker: Address,
}

// =============================================================================
// Order Events
// =============================================================================

/// The order's co-signing pin moved (`repin_order`, plan 12 D12).
#[contractevent(topics = ["ord_repin"], data_format = "vec")]
pub struct OrderRepinned {
    #[topic]
    pub order_hash: BytesN<32>,
    pub from_slot: u32,
    pub to_slot: u32,
}

#[contractevent(topics = ["ord_lock"], data_format = "vec")]
pub struct OrderLocked {
    #[topic]
    pub order_hash: BytesN<32>,
    pub ad_id: String,
    pub maker: Address,
    pub token: BytesN<32>,
    pub amount: u128,
    pub bridger: BytesN<32>,
    pub recipient: BytesN<32>,
}

// =============================================================================
// Termination Events (2.3e)
// =============================================================================

/// A lock was released back to the ad's free balance by an unchallenged cancel.
#[contractevent(topics = ["lock_cncl"], data_format = "vec")]
pub struct LockCancelled {
    #[topic]
    pub order_hash: BytesN<32>,
    pub ad_id: String,
    pub amount: u128,
}

/// C-14: a dispute reached `Resolved` through `finalize_dispute`, with the outcome applied.
#[contractevent(topics = ["dsp_fin"], data_format = "single-value")]
pub struct DisputeFinalized {
    #[topic]
    pub order_hash: BytesN<32>,
    pub outcome: crate::types::DisputeOutcome,
}

// =============================================================================
// Fees (#586)
// =============================================================================

#[contractevent(topics = ["fee_pool"], data_format = "single-value")]
pub struct ProtocolFeePoolSet {
    pub pool: BytesN<32>,
}

#[contractevent(topics = ["fee_bps"], data_format = "vec")]
pub struct FeeBpsSet {
    pub lp_bps: u32,
    pub protocol_bps: u32,
}

/// A payout's fee, at the bps the order locked under: `lp_fee` stayed in the ad, `protocol_fee`
/// went to the pool.
#[contractevent(topics = ["fee_chrg"], data_format = "vec")]
pub struct FeeCharged {
    #[topic]
    pub order_hash: BytesN<32>,
    pub lp_fee: u128,
    pub protocol_fee: u128,
}
