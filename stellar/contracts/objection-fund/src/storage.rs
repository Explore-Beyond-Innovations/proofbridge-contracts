//! Storage for the ObjectionFund.
//!
//! Who may act and the two escrows live in the instance. Caps and the day's total are persistent
//! rows per bond token: archived when idle, never deleted, so an idle spell cannot reset a total.

use proofbridge_core::ttl;
use soroban_sdk::{contracttype, symbol_short, Address, Env, Symbol};

const KEY_ADMIN: Symbol = symbol_short!("admin");
const KEY_PENDADM: Symbol = symbol_short!("pendadm");
const KEY_OPERATOR: Symbol = symbol_short!("operator");
const KEY_PAUSED: Symbol = symbol_short!("paused");
const KEY_ADMGR: Symbol = symbol_short!("admgr");
const KEY_PORTAL: Symbol = symbol_short!("portal");
/// `(caps, token) -> Caps`.
const KEY_CAPS: Symbol = symbol_short!("caps");
/// `(spent, token) -> (day, amount)`.
const KEY_SPENT: Symbol = symbol_short!("spent");

/// A bond token's limits, in its own units. Unset reads as zero: the token cannot be used.
#[contracttype]
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Caps {
    pub per_objection: u128,
    pub per_day: u128,
}

pub fn get_admin(env: &Env) -> Option<Address> {
    env.storage().instance().get(&KEY_ADMIN)
}

pub fn set_admin(env: &Env, admin: &Address) {
    env.storage().instance().set(&KEY_ADMIN, admin);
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

pub fn get_operator(env: &Env) -> Option<Address> {
    env.storage().instance().get(&KEY_OPERATOR)
}

pub fn set_operator(env: &Env, operator: &Option<Address>) {
    match operator {
        Some(o) => env.storage().instance().set(&KEY_OPERATOR, o),
        None => env.storage().instance().remove(&KEY_OPERATOR),
    }
}

pub fn is_paused(env: &Env) -> bool {
    env.storage().instance().get(&KEY_PAUSED).unwrap_or(false)
}

pub fn set_paused(env: &Env, paused: bool) {
    env.storage().instance().set(&KEY_PAUSED, &paused);
}

pub fn set_escrows(env: &Env, ad_manager: &Address, order_portal: &Address) {
    env.storage().instance().set(&KEY_ADMGR, ad_manager);
    env.storage().instance().set(&KEY_PORTAL, order_portal);
}

pub fn get_ad_manager(env: &Env) -> Option<Address> {
    env.storage().instance().get(&KEY_ADMGR)
}

pub fn get_order_portal(env: &Env) -> Option<Address> {
    env.storage().instance().get(&KEY_PORTAL)
}

pub fn get_caps(env: &Env, token: &Address) -> Caps {
    ttl::read_setting(env, &(KEY_CAPS, token.clone())).unwrap_or_default()
}

pub fn set_caps(env: &Env, token: &Address, caps: &Caps) {
    let key = (KEY_CAPS, token.clone());
    env.storage().persistent().set(&key, caps);
    ttl::extend_setting(env, &key);
}

/// The total posted in `token` on `day`; a row from another day counts for nothing.
pub fn spent_on(env: &Env, token: &Address, day: u64) -> u128 {
    let row: Option<(u64, u128)> = env.storage().persistent().get(&(KEY_SPENT, token.clone()));
    match row {
        Some((d, amount)) if d == day => amount,
        _ => 0,
    }
}

pub fn set_spent(env: &Env, token: &Address, day: u64, amount: u128) {
    let key = (KEY_SPENT, token.clone());
    env.storage().persistent().set(&key, &(day, amount));
    ttl::extend_persistent(env, &key);
}

pub fn extend_instance_ttl(env: &Env) {
    ttl::extend_instance(env);
}
