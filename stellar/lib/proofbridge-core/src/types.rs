//! Shared data types for ProofBridge contracts

use soroban_sdk::{contracttype, Address, BytesN};

// =============================================================================
// Order Lifecycle
// =============================================================================

/// Order lifecycle status. `Filled` and `Cancelled` are terminal; `Claimed` is an open refund
/// request; `Disputed` is an objection to it. 6 (`Resolved`) is retired: a finalized dispute is the
/// refund going ahead, so it ends `Cancelled`.
#[contracttype]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u32)]
pub enum Status {
    /// Not present in storage
    None = 0,
    /// Liquidity reserved / Created and funded
    Open = 1,
    /// Unlocked and paid
    Filled = 2,
    /// A refund was requested; it finalizes after the wait unless someone objects
    Claimed = 3,
    /// Refunded / released by the chain's own clock
    Cancelled = 4,
    /// An objection to the refund request is open on this leg
    Disputed = 5,
}

// =============================================================================
// Termination (2.3e)
// =============================================================================

/// The per-peer-chain clocks the termination primitive reads (2.3e D6), in seconds. Admin-set per
/// route, validated once at write time (`timing::validate`), fail-closed when unset. Versioned: each
/// set writes a new version and every order reads the version it opened under.
#[contracttype]
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RouteTiming {
    /// Shortest `deadline - now` a lock/create accepts.
    pub min_window: u64,
    /// The wait between a refund request and its finalize, in which anyone may object.
    pub buffer: u64,
}

/// The arbiter's answer to an objection: was the requester already paid on the other chain?
/// `MutualRefund` is no (the refund goes ahead), `TradeProceeds` is yes (the objector gets an
/// extension to unlock in). Neither moves funds. Discriminants mirror the EVM enum.
#[contracttype]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u32)]
pub enum DisputeOutcome {
    None = 0,
    MutualRefund = 1,
    TradeProceeds = 2,
}

/// Per-peer-chain dispute parameters, admin-set and validated at the write.
///
/// Deliberately not more fields on `RouteTiming`: that tuple is read by the deploy CLI, the
/// relayer and the manifest, and widening it would ripple through all three.
#[contracttype]
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DisputeParams {
    /// How long after filing the arbiter may still rule.
    pub challenge_period: u64,
    /// The route's flat bond, in the wrapped native token. The same for every order on the route.
    pub bond_floor: u128,
}

/// A route's bond in the order's own token (#586): `max(min_bond, amount × bond_bps / 10,000)`.
/// Unset means the route posts the flat `DisputeParams::bond_floor` in wrapped native.
#[contracttype]
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BondConfig {
    pub min_bond: u128,
    pub bond_bps: u32,
}

/// One dispute, keyed by order hash.
#[contracttype]
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DisputeRecord {
    pub initiator: Address,
    pub bond: u128,
    /// The dispute period's end: the filing time plus the route's challenge period. An answer sets
    /// it to the answer's time.
    pub challenge_deadline: u64,
    pub initiator_evidence: BytesN<32>,
    pub ruling: DisputeOutcome,
    /// The module's suspension count when it was ruled; suspending that arbiter ends a running
    /// extension.
    pub ruling_epoch: u32,
    /// Which escrow opened it — the only one allowed to settle its bond.
    pub escrow: Address,
    /// The bond's token (#586): the wrapped native token for the flat floor, else the order's token
    /// on a route with a `BondConfig`. Payouts and credits are in this token.
    pub bond_token: Address,
}

/// The order's leg on this chain.
#[contracttype]
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OrderRecord {
    pub status: Status,
    /// When the leg opened on this chain. The root verifier accepts a key that had not expired by
    /// then, so a later kill or expiry cannot cancel this order's co-signed payout.
    pub locked_at: u64,
    /// On the ad chain, the key-registry epoch the order was locked under (#465). 0 on the order
    /// portal.
    pub registry_epoch: u32,
    /// The route-timing version the leg opened under; every window reads it, so a retiming moves no
    /// live order.
    pub timing_version: u32,
    /// On the ad chain, the slot pinned at lock once a re-pin has moved the pin: it still settles
    /// this order. 0 until then, and on the order portal.
    pub prev_slot: u32,
    /// On the ad chain, the settlement signer's co-signing slot (2.7 plan 12 C): the slot pinned at
    /// lock, or the one a re-pin added. 0 on the order portal.
    pub pinned_slot: u32,
    /// On the ad chain: a re-pin added a slot (`repin_order`). One re-pin per order. False on the
    /// order portal.
    pub repinned: bool,
}

/// The open refund request on an order. Kept while `Disputed`: the finalize still waits on it.
#[contracttype]
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ClaimRecord {
    pub opened_at: u64,
    pub finalize_at: u64,
}

impl Default for Status {
    fn default() -> Self {
        Status::None
    }
}

// =============================================================================
// Contract Configuration
// =============================================================================

/// Immutable contract configuration set at initialization
#[contracttype]
#[derive(Clone, Debug)]
pub struct ContractConfig {
    /// Admin address
    pub admin: Address,
    /// Verifier contract address
    pub verifier: Address,
    /// MerkleManager contract address
    pub merkle_manager: Address,
    /// Wrapped native token (XLM) contract address
    pub w_native_token: Address,
    /// This chain's ID
    pub chain_id: u128,
}
