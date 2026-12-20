//! Event types for the BLSKeyRegistry contract

use soroban_sdk::{contractevent, Address, BytesN, String, Vec};

#[contractevent(topics = ["init"], data_format = "vec")]
pub struct Initialized {
    #[topic]
    pub admin: Address,
    pub chain_id: u128,
    pub deploy_env: String,
}

/// Carries the full key — storage holds only the keccak commitment.
#[contractevent(topics = ["key_reg"], data_format = "vec")]
pub struct KeyRegistered {
    #[topic]
    pub account: BytesN<32>,
    #[topic]
    pub slot_id: u32,
    pub bls_pub_key: BytesN<96>,
    pub nonce: u64,
}

#[contractevent(topics = ["slot_vu"], data_format = "single-value")]
pub struct SlotValidUntilSet {
    #[topic]
    pub account: BytesN<32>,
    #[topic]
    pub slot_id: u32,
    pub valid_until: u64,
}

#[contractevent(topics = ["slot_prn"], data_format = "single-value")]
pub struct SlotPruned {
    #[topic]
    pub account: BytesN<32>,
    pub slot_id: u32,
}

#[contractevent(topics = ["key_rev"], data_format = "single-value")]
pub struct KeyRevoked {
    #[topic]
    pub account: BytesN<32>,
    pub nonce: u64,
}

/// Review D2: the nonce moved and no slot changed; every signature naming `nonce` here is dead.
#[contractevent(topics = ["key_cncl"], data_format = "single-value")]
pub struct RegistrationCancelled {
    #[topic]
    pub account: BytesN<32>,
    pub nonce: u64,
}

/// The account consented to move `order_hash`'s co-signing pin from `from_slot` to `to_slot`.
#[contractevent(topics = ["repin_ok"], data_format = "vec")]
pub struct RepinApproved {
    #[topic]
    pub account: BytesN<32>,
    #[topic]
    pub order_hash: BytesN<32>,
    pub from_slot: u32,
    pub to_slot: u32,
    pub nonce: u64,
}

/// The account allowed (`approved`) or stopped `maker` naming it as settlement signer, at the pair's `nonce`.
#[contractevent(topics = ["mkr_appr"], data_format = "vec")]
pub struct MakerApprovalSet {
    #[topic]
    pub account: BytesN<32>,
    #[topic]
    pub maker: BytesN<32>,
    pub approved: bool,
    pub nonce: u64,
}

#[contractevent(topics = ["guard_set"], data_format = "single-value")]
pub struct PositionGuardsSet {
    pub guards: Vec<Address>,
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
