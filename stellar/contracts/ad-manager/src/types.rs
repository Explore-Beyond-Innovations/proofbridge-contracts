//! Data structures for the AdManager contract

use soroban_sdk::{contracttype, Address, BytesN, String, U256};

pub use proofbridge_core::token::NATIVE_TOKEN_ADDRESS;
pub use proofbridge_core::types::{
    ClaimRecord, ContractConfig, DisputeOutcome, OrderRecord, RouteTiming, Status,
};

/// The bridge fee (#586), taken from the bridger's payout on this chain: `lp_bps` stays in the
/// maker's ad, `protocol_bps` goes to `pool` (an account id, paid like any payout recipient).
#[contracttype]
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct FeeConfig {
    pub pool: Option<BytesN<32>>,
    pub lp_bps: u32,
    pub protocol_bps: u32,
}

/// Source chain configuration (present = supported)
#[contracttype]
#[derive(Clone, Debug)]
pub struct ChainInfo {
    /// Address of the OrderPortal contract on the source chain. A stored entry is what makes the
    /// chain supported; `remove_chain` switches it off.
    pub order_portal: BytesN<32>,
}

/// Liquidity advertisement created by a maker
#[contracttype]
#[derive(Clone, Debug)]
pub struct Ad {
    /// Source chain ID this ad serves
    pub order_chain_id: u128,
    /// Maker's recipient address on the order chain
    pub ad_recipient: BytesN<32>,
    /// Ad owner address on this chain
    pub maker: Address,
    /// Token address (or native marker) on this chain
    pub token: BytesN<32>,
    /// Total token balance deposited
    pub balance: u128,
    /// Portion of balance reserved for open orders
    pub locked: u128,
    /// Whether the ad is accepting new orders
    pub open: bool,
    /// Order-chain token this ad committed to at creation
    pub order_chain_token: BytesN<32>,
    /// The account whose settlement key co-signs for the maker; every lock's
    /// `ad_settlement_signer` must equal it (2.3c). Re-pointable by the maker at any time.
    pub settlement_signer: BytesN<32>,
    /// SANDBOX (operator): the one address that locks this ad instead of the maker; None = the maker.
    pub operator: Option<Address>,
}

/// Parameters describing a cross-chain order (ad-manager variant)
#[contracttype]
#[derive(Clone, Debug)]
pub struct OrderParams {
    /// Token address on the source (order) chain
    pub order_chain_token: BytesN<32>,
    /// Token address on this (ad) chain
    pub ad_chain_token: BytesN<32>,
    /// Amount to reserve/release
    pub amount: u128,
    /// Bridger address on source chain
    pub bridger: BytesN<32>,
    /// Source chain ID
    pub order_chain_id: u128,
    /// OrderPortal address on source chain
    pub src_order_portal: BytesN<32>,
    /// Recipient address on this chain
    pub order_recipient: BytesN<32>,
    /// Target ad ID
    pub ad_id: String,
    /// Expected maker (ad owner)
    pub ad_creator: BytesN<32>,
    /// Expected maker recipient on order chain
    pub ad_recipient: BytesN<32>,
    /// Unique nonce to avoid hash collisions
    pub salt: U256,
    /// Decimals of `order_chain_token` on the source chain
    pub order_decimals: u32,
    /// Decimals of `ad_chain_token` on this chain
    pub ad_decimals: u32,
    /// Unix time (seconds) after which the order can no longer be unlocked; hashed
    pub deadline: u64,
    /// The account whose settlement key co-signs for the maker (envelope slot 0); hashed
    pub ad_settlement_signer: BytesN<32>,
    /// #586: the bridge fee the bridger deposited against (in the order hash, so fixed at the
    /// deposit); the ad-manager's lock requires it to equal the live fee and its payouts charge it.
    pub lp_fee_bps: u32,
    pub protocol_fee_bps: u32,
}

/// A maker's settlement halt (#422): `halted` refuses the co-signed unlock of every order against
/// the maker's ads; `last_resumed_at` lets a cancel tell whether the halt was in force at any point
/// since the order's lock (still in force, or resumed at or after it).
#[contracttype]
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Halt {
    pub halted: bool,
    pub last_resumed_at: u64,
}
