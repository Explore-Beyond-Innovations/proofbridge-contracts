//! Storage TTL policy shared by the contracts (the escrows' and the registry's numbers).

use soroban_sdk::{Env, IntoVal, TryFromVal, Val};

pub const INSTANCE_BUMP_AMOUNT: u32 = 518_400; // ~30 days
/// Extended once a day at most.
pub const INSTANCE_MIN_EXTENSION: u32 = 17_280; // ~1 day
/// The caller pays this rent, and a contract's code is dear (its size in memory): a single extend adds at
/// most a week. This caps one call, not one transaction — a transaction that extends the same instance
/// several times (a lock that reads the key registry more than once, say, where a separate settlement
/// signer adds a read) stacks a week per call, so a few weeks in all. Meant as a backstop; a scheduled
/// extension should keep contracts far above 30 days.
pub const INSTANCE_MAX_EXTENSION: u32 = 120_960; // ~7 days
/// Below this a call extends the contract.
pub const INSTANCE_LIFETIME_THRESHOLD: u32 = INSTANCE_BUMP_AMOUNT - INSTANCE_MIN_EXTENSION;
pub const PERSISTENT_LIFETIME_THRESHOLD: u32 = 518_400; // ~30 days
pub const PERSISTENT_BUMP_AMOUNT: u32 = 3_110_400; // ~180 days
/// Settings every trade reads. Above the ~120 days a fresh row starts with, so the first write
/// already reaches 180; they are few and shared, so one caller pays about once a month.
pub const SETTING_LIFETIME_THRESHOLD: u32 = 2_592_000; // ~150 days

/// Call on every entry point of a contract whose instance must outlive idle periods.
pub fn extend_instance(env: &Env) {
    env.storage().instance().extend_ttl_with_limits(
        INSTANCE_BUMP_AMOUNT,
        INSTANCE_MIN_EXTENSION,
        INSTANCE_MAX_EXTENSION,
    );
}

/// Re-extend a persistent record on write and at use time (no-op below the threshold).
pub fn extend_persistent<K: IntoVal<Env, Val>>(env: &Env, key: &K) {
    env.storage().persistent().extend_ttl(
        key,
        PERSISTENT_LIFETIME_THRESHOLD,
        PERSISTENT_BUMP_AMOUNT,
    );
}

/// Extend a setting that is written once and then only read.
pub fn extend_setting<K: IntoVal<Env, Val>>(env: &Env, key: &K) {
    env.storage()
        .persistent()
        .extend_ttl(key, SETTING_LIFETIME_THRESHOLD, PERSISTENT_BUMP_AMOUNT);
}

/// Read a setting and keep it alive: without this all of them expire together, counted from wiring.
pub fn read_setting<K, V>(env: &Env, key: &K) -> Option<V>
where
    K: IntoVal<Env, Val>,
    V: TryFromVal<Env, Val>,
{
    let v = env.storage().persistent().get(key);
    if v.is_some() {
        extend_setting(env, key);
    }
    v
}
