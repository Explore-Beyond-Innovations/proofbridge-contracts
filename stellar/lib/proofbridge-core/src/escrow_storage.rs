//! The storage both escrows share.
//!
//! The ad-manager and the order-portal keep the same ledger shape for everything that is not an ad or an order
//! record: the config, the pause flag, the two-step admin, orders, claims, route timing,
//! nullifiers, in-flight counts and the claimable ledger. This module owns that half once.
//!
//! **Every `symbol_short!` literal here is the one the escrows already wrote**, and every key keeps its tuple arity
//! and element order. A ledger key is the symbol string, not the Rust name, so this move is byte-for-byte
//! layout-preserving: no migration, no orphaned entry. Anything whose *value* type differs between the two escrows
//! (the chain record, ads) stays in the contract crate.

use soroban_sdk::{symbol_short, Address, BytesN, Env, Symbol, Vec};

use crate::ttl::{extend_persistent, extend_setting, read_setting};
use crate::types::{ClaimRecord, ContractConfig, OrderRecord, RouteTiming, Status};

// Instance
const KEY_CONFIG: Symbol = symbol_short!("config");
const KEY_PAUSED: Symbol = symbol_short!("paused");
const KEY_PENDADM: Symbol = symbol_short!("pendadm");
const KEY_INITIALIZED: Symbol = symbol_short!("init");
/// The dispute module the escrow reads (2.3g). Unset means disputes are unavailable here, which
/// is a safe default rather than a broken one.
const KEY_DSPMGR: Symbol = symbol_short!("dspmgr");
// Per route, in the instance: every finalize and unlock reads them, so they cost no ledger entry.
/// `(rpaused, chain_id) -> true`: the brake removed the route's verifier and none is back yet.
const KEY_RPAUSED: Symbol = symbol_short!("rpaused");
/// `(rback, chain_id) -> u64`: when a verifier last came back onto a paused route.
const KEY_RBACK: Symbol = symbol_short!("rback");
/// `(rpaid, chain_id) -> true`: some trade has paid under a root from this chain.
const KEY_RPAID: Symbol = symbol_short!("rpaid");

// Persistent
const KEY_ROUTES: Symbol = symbol_short!("routes");
const KEY_ORDERS: Symbol = symbol_short!("orders");
const KEY_NULLIFIERS: Symbol = symbol_short!("nulls");
const KEY_RVERIF: Symbol = symbol_short!("rverif");
/// `(roots, chain_id, root) -> true`: a root a trade paid under here. Never removed.
const KEY_ROOTS: Symbol = symbol_short!("roots");
const KEY_WIRED: Symbol = symbol_short!("wired");
const KEY_INFLT: Symbol = symbol_short!("inflt");
const KEY_CLAIM: Symbol = symbol_short!("claim");
/// `(timing, chain_id, version) -> RouteTiming`; versions are never edited in place.
const KEY_TIMING: Symbol = symbol_short!("timing");
/// `(timingv, chain_id) -> u32`: the route's current timing version (0 = unset).
const KEY_TIMINGV: Symbol = symbol_short!("timingv");
const KEY_CLAIMS: Symbol = symbol_short!("claims");
/// C-11: the dispute module an order was filed with: `(dspord, order_hash) -> Address`.
const KEY_DSPORD: Symbol = symbol_short!("dspord");

// ── initialization and config ────────────────────────────────────────────

pub fn is_initialized(env: &Env) -> bool {
    env.storage().instance().has(&KEY_INITIALIZED)
}

pub fn set_initialized(env: &Env) {
    env.storage().instance().set(&KEY_INITIALIZED, &true);
}

/// The config, or `None` before `initialize`. Each escrow maps the `None` to its own error.
pub fn get_config(env: &Env) -> Option<ContractConfig> {
    env.storage().instance().get(&KEY_CONFIG)
}

pub fn set_config(env: &Env, config: &ContractConfig) {
    env.storage().instance().set(&KEY_CONFIG, config);
}

// ── token routes: (token, peer_chain_id) -> peer token ───────────────────

pub fn get_token_route(env: &Env, token: &BytesN<32>, peer_chain_id: u128) -> Option<BytesN<32>> {
    read_setting(env, &(KEY_ROUTES, token.clone(), peer_chain_id))
}

pub fn set_token_route(
    env: &Env,
    token: &BytesN<32>,
    peer_chain_id: u128,
    peer_token: &BytesN<32>,
) {
    let key = (KEY_ROUTES, token.clone(), peer_chain_id);
    env.storage().persistent().set(&key, peer_token);
    // Not fund-bearing, but settlement-bearing: a route that ages out makes every order on that
    // pair unsettleable until someone restores it. Routes are set once and then only read.
    extend_setting(env, &key);
}

pub fn remove_token_route(env: &Env, token: &BytesN<32>, peer_chain_id: u128) {
    let key = (KEY_ROUTES, token.clone(), peer_chain_id);
    env.storage().persistent().remove(&key);
}

// ── orders ───────────────────────────────────────────────────────────────

pub fn get_order(env: &Env, order_hash: &BytesN<32>) -> OrderRecord {
    env.storage()
        .persistent()
        .get(&(KEY_ORDERS, order_hash.clone()))
        .unwrap_or(OrderRecord {
            status: Status::None,
            locked_at: 0,
            registry_epoch: 0,
            timing_version: 0,
            prev_slot: 0,
            pinned_slot: 0,
            repinned: false,
        })
}

pub fn get_order_status(env: &Env, order_hash: &BytesN<32>) -> Status {
    get_order(env, order_hash).status
}

/// `None → Open`, stamping the open time, the route-timing version every window reads and, on the
/// ad chain, the key-registry epoch (#465) and the pinned slot (the order portal passes 0 for both).
pub fn open_order(
    env: &Env,
    order_hash: &BytesN<32>,
    timing_version: u32,
    registry_epoch: u32,
    pinned_slot: u32,
) {
    set_order(
        env,
        order_hash,
        &OrderRecord {
            status: Status::Open,
            locked_at: env.ledger().timestamp(),
            registry_epoch,
            timing_version,
            prev_slot: 0,
            pinned_slot,
            repinned: false,
        },
    );
}

/// Flip the status, keeping the rest of the record; every flip re-extends the record (2.3h's TTL
/// runbook lists this write).
pub fn set_order_status(env: &Env, order_hash: &BytesN<32>, status: Status) {
    let mut rec = get_order(env, order_hash);
    rec.status = status;
    set_order(env, order_hash, &rec);
}

/// Add a co-signing slot to an open order (the ad-manager's `repin_order`, plan 12 D12): the new
/// slot becomes the pin and the slot pinned at lock is kept as `prev_slot`, so both still settle.
pub fn set_pinned_slot(env: &Env, order_hash: &BytesN<32>, slot: u32) {
    let mut rec = get_order(env, order_hash);
    rec.prev_slot = rec.pinned_slot;
    rec.pinned_slot = slot;
    rec.repinned = true;
    set_order(env, order_hash, &rec);
}

fn set_order(env: &Env, order_hash: &BytesN<32>, rec: &OrderRecord) {
    let key = (KEY_ORDERS, order_hash.clone());
    env.storage().persistent().set(&key, rec);
    extend_persistent(env, &key);
}

// ── termination (2.3e) ───────────────────────────────────────────────────

pub fn get_timing_version(env: &Env, chain_id: u128) -> u32 {
    read_setting(env, &(KEY_TIMINGV, chain_id)).unwrap_or(0)
}

pub fn get_route_timing_at(env: &Env, chain_id: u128, version: u32) -> Option<RouteTiming> {
    read_setting(env, &(KEY_TIMING, chain_id, version))
}

/// Write `timing` as the route's next version and return it; earlier versions stay readable.
pub fn push_route_timing(env: &Env, chain_id: u128, timing: &RouteTiming) -> u32 {
    let version = get_timing_version(env, chain_id) + 1;
    let key = (KEY_TIMING, chain_id, version);
    env.storage().persistent().set(&key, timing);
    extend_setting(env, &key);
    let vkey = (KEY_TIMINGV, chain_id);
    env.storage().persistent().set(&vkey, &version);
    extend_setting(env, &vkey);
    version
}

pub fn get_dispute_manager(env: &Env) -> Option<Address> {
    env.storage().instance().get(&KEY_DSPMGR)
}

pub fn set_dispute_manager(env: &Env, manager: &Address) {
    env.storage().instance().set(&KEY_DSPMGR, manager);
}

/// The module this order's dispute was filed with; `None` if it never was (C-11).
pub fn get_order_dispute_manager(env: &Env, order_hash: &BytesN<32>) -> Option<Address> {
    env.storage()
        .persistent()
        .get(&(KEY_DSPORD, order_hash.clone()))
}

/// Snapshotted at filing so a later module swap only affects new filings (D5).
pub fn set_order_dispute_manager(env: &Env, order_hash: &BytesN<32>, manager: &Address) {
    let key = (KEY_DSPORD, order_hash.clone());
    env.storage().persistent().set(&key, manager);
    extend_persistent(env, &key);
}

pub fn get_claim(env: &Env, order_hash: &BytesN<32>) -> Option<ClaimRecord> {
    env.storage()
        .persistent()
        .get(&(KEY_CLAIMS, order_hash.clone()))
}

pub fn set_claim(env: &Env, order_hash: &BytesN<32>, claim: &ClaimRecord) {
    let key = (KEY_CLAIMS, order_hash.clone());
    env.storage().persistent().set(&key, claim);
    extend_persistent(env, &key);
}

pub fn remove_claim(env: &Env, order_hash: &BytesN<32>) {
    env.storage()
        .persistent()
        .remove(&(KEY_CLAIMS, order_hash.clone()));
}

// ── nullifiers ───────────────────────────────────────────────────────────

pub fn is_nullifier_used(env: &Env, nullifier_hash: &BytesN<32>) -> bool {
    let key = (KEY_NULLIFIERS, nullifier_hash.clone());
    env.storage().persistent().get(&key).unwrap_or(false)
}

/// The replay guard. An archived entry never reads as unused: since protocol 23 the network restores
/// it or fails the call. Extended so that nobody has to pay for that restore.
pub fn set_nullifier_used(env: &Env, nullifier_hash: &BytesN<32>) {
    let key = (KEY_NULLIFIERS, nullifier_hash.clone());
    env.storage().persistent().set(&key, &true);
    extend_persistent(env, &key);
}

// ── accepted roots ───────────────────────────────────────────────────────

/// Bumped when read: an older root a later unlock links to stays alive while it is in use.
pub fn is_root_accepted(env: &Env, chain_id: u128, root: &BytesN<32>) -> bool {
    let key = (KEY_ROOTS, chain_id, root.clone());
    let stored: bool = env.storage().persistent().get(&key).unwrap_or(false);
    if stored {
        extend_persistent(env, &key);
    }
    stored
}

pub fn set_root_accepted(env: &Env, chain_id: u128, root: &BytesN<32>) {
    let key = (KEY_ROOTS, chain_id, root.clone());
    env.storage().persistent().set(&key, &true);
    extend_persistent(env, &key);
}

/// Whether the book holds more than the genesis root for `chain_id`.
pub fn has_paid_root(env: &Env, chain_id: u128) -> bool {
    env.storage().instance().has(&(KEY_RPAID, chain_id))
}

pub fn set_paid_root(env: &Env, chain_id: u128) {
    env.storage().instance().set(&(KEY_RPAID, chain_id), &true);
}

// ── the route pause ──────────────────────────────────────────────────────

pub fn is_route_paused(env: &Env, chain_id: u128) -> bool {
    env.storage().instance().has(&(KEY_RPAUSED, chain_id))
}

pub fn set_route_paused(env: &Env, chain_id: u128) {
    env.storage()
        .instance()
        .set(&(KEY_RPAUSED, chain_id), &true);
}

pub fn clear_route_paused(env: &Env, chain_id: u128) {
    env.storage().instance().remove(&(KEY_RPAUSED, chain_id));
}

pub fn get_verifier_back_at(env: &Env, chain_id: u128) -> Option<u64> {
    env.storage().instance().get(&(KEY_RBACK, chain_id))
}

pub fn set_verifier_back_at(env: &Env, chain_id: u128, at: u64) {
    env.storage().instance().set(&(KEY_RBACK, chain_id), &at);
}

// ── root verifiers ───────────────────────────────────────────────────────

/// Set once per peer chain and then only read, so nothing else would ever bump it — and an unlock
/// cannot be root-verified without it.
pub fn set_root_verifier(env: &Env, chain_id: u128, module: &Address) {
    let key = (KEY_RVERIF, chain_id);
    env.storage().persistent().set(&key, module);
    extend_setting(env, &key);
}

/// #586: unwire the route's verifier (the brake).
pub fn remove_root_verifier(env: &Env, chain_id: u128) {
    env.storage().persistent().remove(&(KEY_RVERIF, chain_id));
}

pub fn get_root_verifier(env: &Env, chain_id: u128) -> Option<Address> {
    read_setting(env, &(KEY_RVERIF, chain_id))
}

/// #466: every chain a root verifier was ever set for, once each, in first-wired order.
pub fn add_wired_chain(env: &Env, chain_id: u128) {
    let mut chains = get_wired_chains(env);
    if !chains.contains(chain_id) {
        chains.push_back(chain_id);
        env.storage().persistent().set(&KEY_WIRED, &chains);
    }
    if env.storage().persistent().has(&KEY_WIRED) {
        extend_persistent(env, &KEY_WIRED);
    }
}

pub fn get_wired_chains(env: &Env) -> Vec<u128> {
    env.storage()
        .persistent()
        .get(&KEY_WIRED)
        .unwrap_or_else(|| Vec::new(env))
}

// ── in-flight positions ──────────────────────────────────────────────────

pub fn get_in_flight(env: &Env, account: &BytesN<32>) -> u64 {
    env.storage()
        .persistent()
        .get(&(KEY_INFLT, account.clone()))
        .unwrap_or(0)
}

/// An account's open-position count. An archived row is restored or fails the call (protocol 23), so
/// it never reads as 0. A zero count is written as a removal: it reads the same and costs no rent.
pub fn set_in_flight(env: &Env, account: &BytesN<32>, count: u64) {
    let key = (KEY_INFLT, account.clone());
    if count == 0 {
        env.storage().persistent().remove(&key);
        return;
    }
    env.storage().persistent().set(&key, &count);
    extend_persistent(env, &key);
}

// ── pause flag and two-step admin ───────────────────────────────────────

pub fn is_paused(env: &Env) -> bool {
    env.storage().instance().get(&KEY_PAUSED).unwrap_or(false)
}

pub fn set_paused(env: &Env, paused: bool) {
    env.storage().instance().set(&KEY_PAUSED, &paused);
}

pub fn get_pending_admin(env: &Env) -> Option<Address> {
    env.storage().instance().get(&KEY_PENDADM)
}

pub fn set_pending_admin(env: &Env, admin: &Address) {
    env.storage().instance().set(&KEY_PENDADM, admin);
}

pub fn clear_pending_admin(env: &Env) {
    env.storage().instance().remove(&KEY_PENDADM);
}

// ── the claimable ledger ─────────────────────────────────────────────────

pub fn get_claimable(env: &Env, recipient: &BytesN<32>, token: &BytesN<32>) -> u128 {
    env.storage()
        .persistent()
        .get(&(KEY_CLAIM, recipient.clone(), token.clone()))
        .unwrap_or(0)
}

/// A credited balance owed to `recipient`. Fund-bearing, so its TTL is extended on every write
/// (2.3h D2): an archived credit is money the owner cannot reach until somebody pays to restore the
/// entry. The dispute module has done this since it was written; these older escrow writes did not.
pub fn set_claimable(env: &Env, recipient: &BytesN<32>, token: &BytesN<32>, amount: u128) {
    let key = (KEY_CLAIM, recipient.clone(), token.clone());
    if amount == 0 {
        // A drained credit owes nothing. Removing it refunds the rent and keeps the ledger from
        // accumulating zero rows that would each be paid to keep alive; `get_claimable` reads a
        // missing key as 0, so the two are the same value.
        env.storage().persistent().remove(&key);
        return;
    }
    env.storage().persistent().set(&key, &amount);
    extend_persistent(env, &key);
}
