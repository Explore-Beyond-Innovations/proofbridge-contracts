//! The per-agent policy table and its storage.
//!
//! `Owner` / `Targets` / `SchemaVersion` live in instance storage (always in the
//! footprint; the instance is re-extended on every entry point). Policies are
//! persistent, keyed by agent id, re-extended on every write and at use time.
//! A revoked policy stays in place as the tombstone: `revoked: true` is sticky.

use soroban_sdk::{contracttype, Address, BytesN, Env, Executable, String, Symbol, Vec};

use proofbridge_core::rate_limit::{Bucket, Limit};

use crate::errors::AccountError;

/// Per list: at most 16 ad tokens and 16 order tokens.
pub const MAX_WHITELIST_TOKENS: u32 = 16;
pub const MAX_TARGETS: u32 = 2;
/// Ads a scoped agent may name. Sized like a token list: enough for a real book, small
/// enough that the linear scan in the auth path stays cheap.
pub const MAX_AD_SCOPE: u32 = 16;
/// Longest ad id a scope may name, in bytes: the bound the EVM codec and the off-chain encoder
/// share, so one policy means the same on both chains. 512 so the largest policy's `PolicySet`
/// (12,712 bytes) fits the network's 16,384-byte event limit; at 1,024 it did not.
pub const MAX_AD_ID_BYTES: u32 = 512;

/// The latest `valid_until` a policy may name: the EVM module's 48-bit bound, kept on both chains.
pub const MAX_VALID_UNTIL: u64 = 1 << 48;
/// Bumped by an `upgrade` whose wasm changes the storage shape; the new wasm's `migrate` writes it,
/// and migrates or refuses old state deliberately instead of misreading it.
/// 2 = 2.1d's `ad_scope` / `limits` / `buckets`. 3 = 2.7's single schedule shape: rows written under
/// the old keys (`Schedule(String, Symbol)`, `LockSchedule`, `AccountSchedule`) are never read by
/// this code and archive on their TTL; `migrate` cannot enumerate keys and does not try.
/// 4 = 2.7's policy encoding v3: one `allowed_action`, `ad_tokens` with limits, `order_tokens` as a
/// list. No read fallback for the old policy shape: no account exists before 2.4c.
/// 5 = the guard rail retired: its rows are never read again. The persistent ones (`GuardRail`,
/// `Schedule`) archive on their TTL; the `GuardedAds` roster sat in instance storage, which every
/// call extends, so `migrate` removes it.
pub const SCHEMA_VERSION: u32 = 5;

/// Agent id: ed25519 pubkey as-is; secp256k1 agents use their 20-byte EVM
/// address left-padded to 32 (`proofbridge_core::secp::evm_address_to_bytes32`).
pub type AgentId = BytesN<32>;

#[contracttype]
#[derive(Clone, Debug)]
pub struct AgentPolicy {
    /// The one selector the agent may invoke on a pinned target; today only `lock_for_order`.
    pub allowed_action: Symbol,
    /// Tokens a lock may spend (its `ad_chain_token`), each with its size and rate. The rows are the
    /// ad-token list: one number cannot be right for tokens that are not worth the same, which is
    /// why this is per token and not a scalar.
    pub ad_tokens: Vec<TokenLimit>,
    /// Tokens a lock may accept on the order chain (its `order_chain_token`). Membership only: the
    /// maker receives this token, so its amount is never spent from this account. A token may sit
    /// in both lists.
    pub order_tokens: Vec<BytesN<32>>,
    /// Ledger timestamp; 0 = no expiry; usable while `now < valid_until`.
    pub valid_until: u64,
    /// Sticky tombstone: set by `revoke_agent`, never cleared, blocks re-install.
    pub revoked: bool,
    /// Settlement identity every lock must name (D5).
    pub settlement_signer: BytesN<32>,
    /// Which ads this agent may serve. `None` = every ad this account owns, which is the 2.1c
    /// behaviour and stays the default; `Some(list)` = exactly those. Deliberately not "empty
    /// means all": `validate` already rejects an empty token list, so an empty list means
    /// *invalid* in this struct and must not mean the opposite one field down.
    pub ad_scope: Option<Vec<String>>,
    /// Live bucket state, one row per token spent from. Lives inside the policy rather than beside
    /// it so there is no second entry that can archive on its own and read back as a full bucket
    /// (2.3h).
    pub buckets: Vec<TokenBucket>,
}

/// What an agent may do with one token: how big a single lock may be, and how fast it may keep
/// making them.
///
/// The two belong together because the per-order cap is only meaningful *relative to* the bucket:
/// above `capacity` it can never bind, and below it, it is what forces a stolen key to make ten
/// locks instead of one — ten chances for the watchtower to notice before the allowance is gone.
#[contracttype]
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TokenLimit {
    /// Which token this row is for.
    pub token: BytesN<32>,
    /// Cap on one lock, in this token's own units (what the escrow actually locks).
    pub max_per_order: u128,
    /// The refill bucket for this token.
    pub rate: Limit,
}

/// Live bucket state for one token, carried the same way and for the same reason.
#[contracttype]
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TokenBucket {
    pub token: BytesN<32>,
    pub bucket: Bucket,
}

/// A `Vec` of rows carrying their own key, not a `Map<BytesN<32>, _>`.
///
/// The map is the obvious shape and it is unreadable off chain: `scValToNative` turns an `ScMap`
/// into a JS object, and a 32-byte key becomes `String(Buffer)` — decoded as UTF-8, so any byte
/// that is not valid UTF-8 lands on U+FFFD and the token id does not round-trip. Every off-chain
/// mirror reads `policy()` through that path, so a map here would hand all of them limits they
/// cannot attribute to a token. A vec of structs decodes losslessly: symbol keys for the fields,
/// the token as a byte value rather than a key.
///
/// The cost on chain is a linear scan bounded by `MAX_WHITELIST_TOKENS` (16), the same as
/// `order_tokens.contains()` beside it. `None` is "not an ad token".
pub fn limit_for(policy: &AgentPolicy, token: &BytesN<32>) -> Option<TokenLimit> {
    policy.ad_tokens.iter().find(|l| &l.token == token)
}

pub fn bucket_for(policy: &AgentPolicy, token: &BytesN<32>) -> Option<Bucket> {
    policy
        .buckets
        .iter()
        .find(|b| &b.token == token)
        .map(|b| b.bucket)
}

/// Replace this token's bucket, or append it the first time it is spent from.
pub fn put_bucket(policy: &mut AgentPolicy, token: &BytesN<32>, bucket: Bucket) {
    for (i, b) in policy.buckets.iter().enumerate() {
        if &b.token == token {
            policy.buckets.set(
                i as u32,
                TokenBucket {
                    token: token.clone(),
                    bucket,
                },
            );
            return;
        }
    }
    policy.buckets.push_back(TokenBucket {
        token: token.clone(),
        bucket,
    });
}

#[contracttype]
#[derive(Clone)]
pub enum DataKey {
    Owner,
    Targets,
    SchemaVersion,
    Policy(AgentId),
    /// The account-wide volume row for one token: the limit every agent shares (F7's N-agent
    /// half) and its live bucket, in **one** entry. Splitting them would let the limit archive
    /// while the bucket survives — and then a live bucket with no limit either refuses a
    /// configured token or, worse, refills to full. One entry cannot half-disappear.
    AccountVolume(BytesN<32>),
}

/// 80-3: a token's own functions, never reached as the account through `call`, so funds at rest
/// leave only through `sweep`.
pub fn is_token_function(env: &Env, fn_name: &Symbol) -> bool {
    ["transfer", "transfer_from", "approve", "burn", "burn_from"]
        .iter()
        .any(|n| *fn_name == Symbol::new(env, n))
}

/// The account-wide row. Absence means *unconfigured* and refuses the lock; it never means
/// unlimited (2.3h: absence must not read as permission).
#[contracttype]
#[derive(Clone, Debug)]
pub struct AccountVolume {
    pub limit: Limit,
    pub bucket: Bucket,
}

/// The only selector an agent may hold today. `register`, `revoke`,
/// `set_policy`, `withdraw_from_ad`, ... are rejected at install (T-03).
pub fn lock_for_order(env: &Env) -> Symbol {
    Symbol::new(env, "lock_for_order")
}

pub fn get_owner(env: &Env) -> Address {
    env.storage()
        .instance()
        .get(&DataKey::Owner)
        .expect("owner is set at construction")
}

pub fn set_owner(env: &Env, owner: &Address) {
    env.storage().instance().set(&DataKey::Owner, owner);
}

pub fn set_schema_version(env: &Env) {
    env.storage()
        .instance()
        .set(&DataKey::SchemaVersion, &SCHEMA_VERSION);
}

pub fn get_schema_version(env: &Env) -> u32 {
    env.storage()
        .instance()
        .get(&DataKey::SchemaVersion)
        .unwrap_or(0)
}

pub fn get_targets(env: &Env) -> Vec<Address> {
    env.storage()
        .instance()
        .get(&DataKey::Targets)
        .unwrap_or(Vec::new(env))
}

/// Targets are 1..=2 escrows and never the account itself (F1).
pub fn set_targets(env: &Env, targets: &Vec<Address>) -> Result<(), AccountError> {
    if targets.is_empty() || targets.len() > MAX_TARGETS {
        return Err(AccountError::BadTargets);
    }
    // Every entry is a deployed contract other than this account, so the list always matches something.
    let me = env.current_contract_address();
    for target in targets.try_iter() {
        let target = target.map_err(|_| AccountError::BadTargets)?;
        if target == me || !matches!(target.executable(), Some(Executable::Wasm(_))) {
            return Err(AccountError::BadTargets);
        }
    }
    env.storage().instance().set(&DataKey::Targets, targets);
    Ok(())
}

/// Read a policy. Current shape only: a `#[contracttype]` decode traps on any other field set, so
/// once real accounts exist a shape change must ship a read fallback (design 02, "Stored shapes").
pub fn get_policy(env: &Env, agent: &AgentId) -> Option<AgentPolicy> {
    env.storage()
        .persistent()
        .get(&DataKey::Policy(agent.clone()))
}

pub fn set_policy(env: &Env, agent: &AgentId, policy: &AgentPolicy) {
    let key = DataKey::Policy(agent.clone());
    env.storage().persistent().set(&key, policy);
    proofbridge_core::ttl::extend_persistent(env, &key);
}

/// Use-time re-extension: an active policy never archives between owner writes.
pub fn touch_policy(env: &Env, agent: &AgentId) {
    proofbridge_core::ttl::extend_persistent(env, &DataKey::Policy(agent.clone()));
}

pub fn get_account_volume(env: &Env, token: &BytesN<32>) -> Option<AccountVolume> {
    env.storage()
        .persistent()
        .get(&DataKey::AccountVolume(token.clone()))
}

pub fn set_account_volume(env: &Env, token: &BytesN<32>, v: &AccountVolume) {
    let key = DataKey::AccountVolume(token.clone());
    env.storage().persistent().set(&key, v);
    proofbridge_core::ttl::extend_persistent(env, &key);
}

/// A limit is well formed when it admits something and eventually refills. A zero `capacity`
/// blocks the agent outright and a zero `refill_per_second` makes the bucket one-shot; both are
/// almost certainly a mis-set field rather than an intent, and both are better refused at install
/// than discovered when locks stop.
pub fn validate_limit(limit: &Limit) -> Result<(), AccountError> {
    if limit.capacity == 0 || limit.refill_per_second == 0 {
        return Err(AccountError::BadPolicy);
    }
    Ok(())
}

/// ...and a per-token row adds the size cap. Above `capacity` the cap can never bind, so a larger
/// one is inert — refused rather than silently ignored, because an owner who wrote it meant
/// something by it.
pub fn validate_token_limit(tl: &TokenLimit) -> Result<(), AccountError> {
    validate_limit(&tl.rate)?;
    if tl.max_per_order == 0 || tl.max_per_order > tl.rate.capacity {
        return Err(AccountError::BadPolicy);
    }
    Ok(())
}

/// A token list entry: non-zero, and not repeated earlier in `seen`.
fn check_token(t: &BytesN<32>, i: usize, seen: &Vec<BytesN<32>>) -> Result<(), AccountError> {
    if proofbridge_core::auth::is_zero_bytes32(t) {
        return Err(AccountError::BadPolicy);
    }
    for j in 0..i {
        if seen.get(j as u32).as_ref() == Some(t) {
            return Err(AccountError::BadPolicy);
        }
    }
    Ok(())
}

/// Install-time validation; the auth path never re-checks these.
pub fn validate(env: &Env, policy: &AgentPolicy) -> Result<(), AccountError> {
    // One action, a fixed field; a second action later is a new value of it.
    if policy.allowed_action != lock_for_order(env) {
        return Err(AccountError::BadPolicy);
    }

    // Ad tokens: 1..=16 rows, no zero token, no repeat, each a well-formed limit, and the
    // account-wide ceiling configured first.
    let ad = &policy.ad_tokens;
    if ad.is_empty() || ad.len() > MAX_WHITELIST_TOKENS {
        return Err(AccountError::BadPolicy);
    }
    let mut seen: Vec<BytesN<32>> = Vec::new(env);
    for (i, l) in ad.iter().enumerate() {
        check_token(&l.token, i, &seen)?;
        seen.push_back(l.token.clone());
        validate_token_limit(&l)?;
        // Without the ceiling this policy installs cleanly and then fails on its first lock with
        // `NoVolumeLimit`. Fail-closed either way, but the owner deserves the answer at install,
        // and `set_account_limit` before `set_policy` is an ordering nothing else states.
        if get_account_volume(env, &l.token).is_none() {
            return Err(AccountError::NoVolumeLimit);
        }
    }

    // Order tokens: 1..=16, no zero token, no repeat. No limits and no ceiling: the maker receives
    // this token, so nothing is spent from it here.
    let ord = &policy.order_tokens;
    if ord.is_empty() || ord.len() > MAX_WHITELIST_TOKENS {
        return Err(AccountError::BadPolicy);
    }
    for (i, t) in ord.iter().enumerate() {
        check_token(&t, i, ord)?;
    }

    // The settlement signer is the owner's to name (2.6 D9): the agent's derived identity M, not
    // this account. `check_contract_call` still pins `ad_creator` to this account (or a wallet ad
    // naming it operator).
    if proofbridge_core::auth::is_zero_bytes32(&policy.settlement_signer) {
        return Err(AccountError::BadPolicy);
    }
    // Past, or beyond the 48 bits the EVM module can carry (plan 46 D11: one bound on both chains).
    if policy.valid_until != 0
        && (policy.valid_until <= env.ledger().timestamp() || policy.valid_until > MAX_VALID_UNTIL)
    {
        return Err(AccountError::BadPolicy);
    }

    if let Some(ads) = &policy.ad_scope {
        if ads.is_empty() || ads.len() > MAX_AD_SCOPE {
            return Err(AccountError::BadPolicy);
        }
        for (i, a) in ads.iter().enumerate() {
            if a.is_empty() || a.len() > MAX_AD_ID_BYTES {
                return Err(AccountError::BadPolicy);
            }
            for j in 0..i {
                if ads.get(j as u32) == Some(a.clone()) {
                    return Err(AccountError::BadPolicy);
                }
            }
        }
    }
    Ok(())
}

/// Does this policy let the agent serve `ad_id`? `None` scope is every ad this account owns.
pub fn ad_in_scope(policy: &AgentPolicy, ad_id: &String) -> bool {
    match &policy.ad_scope {
        None => true,
        Some(ads) => ads.contains(ad_id),
    }
}

/// The instance key the retired guard rail kept its roster under (v1's `DataKey::GuardedAds`).
pub fn retired_guarded_ads_key(env: &Env) -> (soroban_sdk::Symbol,) {
    (soroban_sdk::Symbol::new(env, "GuardedAds"),)
}
