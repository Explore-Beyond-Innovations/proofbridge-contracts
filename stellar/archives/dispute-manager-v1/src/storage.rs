//! Storage for the DisputeManager.
//!
//! Its own keys: this contract is not an escrow, so it shares nothing with `escrow_storage`. TTL is
//! extended on every fund-bearing write, because a bond whose entry archives is a bond nobody can
//! route.

use proofbridge_core::ttl;
use proofbridge_core::types::{BondConfig, DisputeParams, DisputeRecord};
use soroban_sdk::{symbol_short, Address, BytesN, Env, IntoVal, Symbol, Val};

const KEY_CONFIG: Symbol = symbol_short!("config");
const KEY_PENDADM: Symbol = symbol_short!("pendadm");
const KEY_ARBITER: Symbol = symbol_short!("arbiter");
const KEY_ARBEPOCH: Symbol = symbol_short!("arbepoch");
const KEY_FEEPOOL: Symbol = symbol_short!("feepool");
const KEY_WNATIVE: Symbol = symbol_short!("wnative");
/// Whether forfeit rulings are allowed. Written once, in `initialize`.
const KEY_FORFEITS: Symbol = symbol_short!("forfeits");
/// Escrows this module serves: `(escrows, address) -> bool`.
const KEY_ESCROWS: Symbol = symbol_short!("escrows");
/// Per-route parameters: `(dparams, chain_id) -> DisputeParams`.
const KEY_DPARAMS: Symbol = symbol_short!("dparams");
/// Disputes: `(disputes, order_hash) -> DisputeRecord`.
const KEY_DISPUTE: Symbol = symbol_short!("disputes");
/// Credited payouts: `(claims, recipient) -> u128`.
const KEY_CLAIMS: Symbol = symbol_short!("claims");
/// #586: per-route token bonds: `(bondcfg, token, chain_id) -> BondConfig`.
const KEY_BONDCFG: Symbol = symbol_short!("bondcfg");
/// #586: credited token-bond payouts: `(tclaims, recipient, token) -> u128`.
const KEY_TCLAIMS: Symbol = symbol_short!("tclaims");
/// 123-1: keys that have ever been suspended: `(susparb, address) -> bool`.
const KEY_SUSPENDED: Symbol = symbol_short!("susparb");

pub fn get_bond_config(env: &Env, token: &Address, chain_id: u128) -> Option<BondConfig> {
    ttl::read_setting(env, &(KEY_BONDCFG, token.clone(), chain_id))
}

/// `{0, 0}` removes the entry: the route is back on the flat floor.
pub fn set_bond_config(env: &Env, token: &Address, chain_id: u128, c: &BondConfig) {
    let key = (KEY_BONDCFG, token.clone(), chain_id);
    if c.min_bond == 0 {
        env.storage().persistent().remove(&key);
    } else {
        env.storage().persistent().set(&key, c);
        ttl::extend_setting(env, &key);
    }
}

pub fn get_token_claimable(env: &Env, who: &Address, token: &Address) -> u128 {
    let key = (KEY_TCLAIMS, who.clone(), token.clone());
    env.storage().persistent().get(&key).unwrap_or(0)
}

pub fn set_token_claimable(env: &Env, who: &Address, token: &Address, amount: u128) {
    set_credit(env, &(KEY_TCLAIMS, who.clone(), token.clone()), amount);
}

// ── admin ────────────────────────────────────────────────────────────────

pub fn get_admin(env: &Env) -> Option<Address> {
    env.storage().instance().get(&KEY_CONFIG)
}

pub fn set_admin(env: &Env, admin: &Address) {
    env.storage().instance().set(&KEY_CONFIG, admin);
}

pub fn get_pending_admin(env: &Env) -> Option<Address> {
    env.storage().instance().get(&KEY_PENDADM)
}

pub fn set_pending_admin(env: &Env, to: &Address) {
    env.storage().instance().set(&KEY_PENDADM, to);
}

pub fn clear_pending_admin(env: &Env) {
    env.storage().instance().remove(&KEY_PENDADM);
}

pub fn get_arbiter(env: &Env) -> Option<Address> {
    env.storage().instance().get(&KEY_ARBITER)
}

pub fn set_arbiter(env: &Env, a: &Address) {
    env.storage().instance().set(&KEY_ARBITER, a);
}

pub fn clear_arbiter(env: &Env) {
    env.storage().instance().remove(&KEY_ARBITER);
}

/// How many times the arbiter has been suspended. A forfeit ruled under an older count is void.
pub fn get_arbiter_epoch(env: &Env) -> u32 {
    env.storage().instance().get(&KEY_ARBEPOCH).unwrap_or(0)
}

pub fn set_arbiter_epoch(env: &Env, epoch: u32) {
    env.storage().instance().set(&KEY_ARBEPOCH, &epoch);
}

pub fn get_fee_pool(env: &Env) -> Option<Address> {
    env.storage().instance().get(&KEY_FEEPOOL)
}

pub fn set_fee_pool(env: &Env, a: &Address) {
    env.storage().instance().set(&KEY_FEEPOOL, a);
}

pub fn get_w_native(env: &Env) -> Option<Address> {
    env.storage().instance().get(&KEY_WNATIVE)
}

pub fn set_w_native(env: &Env, a: &Address) {
    env.storage().instance().set(&KEY_WNATIVE, a);
}

pub fn forfeits_enabled(env: &Env) -> bool {
    env.storage().instance().get(&KEY_FORFEITS).unwrap_or(false)
}

pub fn set_forfeits(env: &Env, on: bool) {
    env.storage().instance().set(&KEY_FORFEITS, &on);
}

// No pause clock here: a pause stops entries only, so every deadline is plain time.

// ── escrows ──────────────────────────────────────────────────────────────

pub fn is_escrow(env: &Env, who: &Address) -> bool {
    ttl::read_setting(env, &(KEY_ESCROWS, who.clone())).unwrap_or(false)
}

/// 123-1: has `who` ever been a suspended arbiter? Such a key can never be named again.
pub fn is_suspended_arbiter(env: &Env, who: &Address) -> bool {
    let key = (KEY_SUSPENDED, who.clone());
    env.storage().persistent().get(&key).unwrap_or(false)
}

pub fn mark_suspended_arbiter(env: &Env, who: &Address) {
    let key = (KEY_SUSPENDED, who.clone());
    env.storage().persistent().set(&key, &true);
    ttl::extend_persistent(env, &key);
}

pub fn set_escrow(env: &Env, who: &Address, allowed: bool) {
    let key = (KEY_ESCROWS, who.clone());
    env.storage().persistent().set(&key, &allowed);
    ttl::extend_setting(env, &key);
}

// ── parameters ───────────────────────────────────────────────────────────

pub fn get_params(env: &Env, chain_id: u128) -> Option<DisputeParams> {
    ttl::read_setting(env, &(KEY_DPARAMS, chain_id))
}

pub fn set_params(env: &Env, chain_id: u128, p: &DisputeParams) {
    let key = (KEY_DPARAMS, chain_id);
    env.storage().persistent().set(&key, p);
    ttl::extend_setting(env, &key);
}

// ── disputes ─────────────────────────────────────────────────────────────

pub fn get_dispute(env: &Env, order_hash: &BytesN<32>) -> Option<DisputeRecord> {
    let key = (KEY_DISPUTE, order_hash.clone());
    env.storage().persistent().get(&key)
}

pub fn set_dispute(env: &Env, order_hash: &BytesN<32>, d: &DisputeRecord) {
    let key = (KEY_DISPUTE, order_hash.clone());
    env.storage().persistent().set(&key, d);
    ttl::extend_persistent(env, &key);
}

pub fn remove_dispute(env: &Env, order_hash: &BytesN<32>) {
    let key = (KEY_DISPUTE, order_hash.clone());
    env.storage().persistent().remove(&key);
}

// ── credited payouts ─────────────────────────────────────────────────────

pub fn get_claimable(env: &Env, who: &Address) -> u128 {
    let key = (KEY_CLAIMS, who.clone());
    env.storage().persistent().get(&key).unwrap_or(0)
}

pub fn set_claimable(env: &Env, who: &Address, amount: u128) {
    set_credit(env, &(KEY_CLAIMS, who.clone()), amount);
}

/// A drained credit is removed: it owes nothing, and a missing row reads as zero.
fn set_credit<K: IntoVal<Env, Val>>(env: &Env, key: &K, amount: u128) {
    if amount == 0 {
        env.storage().persistent().remove(key);
    } else {
        env.storage().persistent().set(key, &amount);
        ttl::extend_persistent(env, key);
    }
}

pub fn extend_instance_ttl(env: &Env) {
    ttl::extend_instance(env);
}
