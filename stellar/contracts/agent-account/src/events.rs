use soroban_sdk::{contractevent, Address, BytesN, String, Symbol, Vec};

use crate::policy::TokenLimit;

/// The installed policy, every field the canonical encoding covers. The account never hashes it: a
/// watcher computes the fingerprint (the value the EVM module stores) from these fields with
/// `@proofbridge/order-params`. Lists are as the owner passed them; the encoder sorts.
#[contractevent(topics = ["pol_set"], data_format = "vec")]
pub struct PolicySet {
    #[topic]
    pub agent_id: BytesN<32>,
    pub allowed_action: Symbol,
    pub ad_tokens: Vec<TokenLimit>,
    pub order_tokens: Vec<BytesN<32>>,
    pub ad_scope: Option<Vec<String>>,
    pub valid_until: u64,
    pub settlement_signer: BytesN<32>,
}

/// 2.1e wires the runtime to fire the owner's pre-signed registry
/// retirements off this event; the event itself lands here.
#[contractevent(topics = ["agent_rev"], data_format = "single-value")]
pub struct AgentRevoked {
    #[topic]
    pub agent_id: BytesN<32>,
}

/// The account-wide volume ceiling for one token changed (2.1d). The numbers ride on the event so
/// a watcher sees a raised ceiling without reading storage.
#[contractevent(topics = ["acct_lim"], data_format = "vec")]
pub struct AccountLimitSet {
    #[topic]
    pub token: BytesN<32>,
    pub capacity: u128,
    pub refill_per_second: u128,
}

/// The schema marker moved to what the running code expects.
#[contractevent(topics = ["migrated"], data_format = "vec")]
pub struct Migrated {
    pub from: u32,
    pub to: u32,
}

/// Emitted by the constructor and by `set_targets`, so an event-only indexer
/// sees the initial escrow set too.
#[contractevent(topics = ["tgt_set"], data_format = "single-value")]
pub struct TargetsSet {
    pub targets: Vec<Address>,
}

#[contractevent(topics = ["upgraded"], data_format = "single-value")]
pub struct Upgraded {
    pub new_wasm_hash: BytesN<32>,
}
