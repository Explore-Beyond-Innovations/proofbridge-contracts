//! Events for the ObjectionFund. Mirrors the EVM contract's events.

use soroban_sdk::{contractevent, Address, BytesN};

#[contractevent(topics = ["operator"], data_format = "single-value")]
pub struct OperatorSet {
    pub operator: Option<Address>,
}

#[contractevent(topics = ["caps"], data_format = "vec")]
pub struct CapsSet {
    #[topic]
    pub token: Address,
    pub per_objection: u128,
    pub per_day: u128,
}

#[contractevent(topics = ["objected"], data_format = "vec")]
pub struct Objected {
    #[topic]
    pub escrow: Address,
    #[topic]
    pub order_hash: BytesN<32>,
    pub bond_token: Address,
    pub bond: u128,
    pub evidence: BytesN<32>,
}

#[contractevent(topics = ["withdrawn"], data_format = "vec")]
pub struct Withdrawn {
    #[topic]
    pub token: Address,
    pub to: Address,
    pub amount: u128,
}

#[contractevent(topics = ["paused"], data_format = "single-value")]
pub struct PauseSet {
    pub paused: bool,
}

#[contractevent(topics = ["adm_start"], data_format = "vec")]
pub struct AdminTransferStarted {
    pub from: Address,
    pub to: Address,
}

#[contractevent(topics = ["adm_done"], data_format = "vec")]
pub struct AdminTransferred {
    pub from: Address,
    pub to: Address,
}
