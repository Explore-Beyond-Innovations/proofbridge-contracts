//! What the account knows about the escrow call it authorizes.
//!
//! The lock argument is read as a `Map<Symbol, Val>` and only the keys the
//! policy needs are decoded (F4a), so the account is width-agnostic: the 2.3b
//! 19-field order (#586) decodes the same way. A missing key or a wrong type is
//! `BadArgs` (fail closed).

use soroban_sdk::{
    auth::ContractContext, Address, BytesN, Env, Map, String, Symbol, TryFromVal, Val, Vec,
};

use proofbridge_core::rate_limit::{self, Bucket, Limit};

use crate::errors::AccountError;
use crate::policy::{self, AccountVolume, AgentPolicy};

/// The settlement identity a lock names: the order's `ad_settlement_signer` (2.3b). It must equal
/// the policy's, which the owner names (2.6 D9: the agent's identity M, not this account).
pub fn settlement_signer_of(
    env: &Env,
    lock: &Map<Symbol, Val>,
) -> Result<BytesN<32>, AccountError> {
    field(env, lock, "ad_settlement_signer")
}

fn field<T: TryFromVal<Env, Val>>(
    env: &Env,
    lock: &Map<Symbol, Val>,
    name: &str,
) -> Result<T, AccountError> {
    let v = lock
        .get(Symbol::new(env, name))
        .ok_or(AccountError::BadArgs)?;
    T::try_from_val(env, &v).map_err(|_| AccountError::BadArgs)
}

/// Target ∈ pinned escrows, selector = the policy's action, then the lock's args against the policy:
/// settlement signer, the token lists, ad scope (reach), scaling and the cap (size), the buckets
/// (rate).
/// Fails closed on anything it cannot decode.
///
/// **This writes.** Since 2.1d the last thing it does is debit two volume buckets, so the name
/// undersells it: a passing check has consumed allowance. That is deliberate — the auth frame is
/// the only place that sees every authorized lock.
///
/// Two consequences worth knowing. Simulation consumes nothing while apply does. And the buckets
/// are charged for locks that actually *happen*: any later failure — a rejected context, the
/// escrow itself reverting — discards the frame and the debit with it.
pub fn check_contract_call(
    env: &Env,
    targets: &Vec<Address>,
    policy: &mut AgentPolicy,
    c: &ContractContext,
) -> Result<(), AccountError> {
    if !targets.contains(&c.contract) {
        return Err(AccountError::TargetNotAllowed);
    }
    // `validate` pins the action to `lock_for_order`, so the args below are a lock's. A second
    // action later brings its own arg rule with it.
    if c.fn_name != policy.allowed_action {
        return Err(AccountError::ActionNotAllowed);
    }

    // Plan 12 D13 + SANDBOX: `lock_for_order(caller, params, signer_slot)`. The caller must be this
    // account: an agent never locks as anyone else. The slot is the maker's own key choice and is not
    // judged, only required to be a u32, so an older or padded shape is refused.
    if c.args.len() != 3 {
        return Err(AccountError::BadArgs);
    }
    let caller = c.args.get(0).ok_or(AccountError::BadArgs)?;
    let caller = Address::try_from_val(env, &caller).map_err(|_| AccountError::BadArgs)?;
    if caller != env.current_contract_address() {
        return Err(AccountError::BadArgs);
    }
    let slot = c.args.get(2).ok_or(AccountError::BadArgs)?;
    u32::try_from_val(env, &slot).map_err(|_| AccountError::BadArgs)?;
    let raw = c.args.get(1).ok_or(AccountError::BadArgs)?;
    let lock: Map<Symbol, Val> = Map::try_from_val(env, &raw).map_err(|_| AccountError::BadArgs)?;

    // One order, shared with the EVM module and the agent runtime's TypeScript check, and pinned by the
    // shared fixture's precedence cases (T-60): **reach, then size, then rate**. Who and what the
    // lock is for, before how much, before how much lately. A lock with two faults is refused for
    // the earlier one on every implementation, so the runtime's pre-flight reason is the chain's.
    //
    // Every field the checks read is decoded first, so a malformed lock is `BadArgs` before any
    // reach check, as the EVM module refuses an undecodable one first (plan 46 D11).
    let ad_creator: BytesN<32> = field(env, &lock, "ad_creator")?;
    let settlement_signer = settlement_signer_of(env, &lock)?;
    let ad_chain_token: BytesN<32> = field(env, &lock, "ad_chain_token")?;
    let order_chain_token: BytesN<32> = field(env, &lock, "order_chain_token")?;
    let ad_id: String = field(env, &lock, "ad_id")?;
    let amount: u128 = field(env, &lock, "amount")?;
    let order_decimals: u32 = field(env, &lock, "order_decimals")?;
    let ad_decimals: u32 = field(env, &lock, "ad_decimals")?;

    // ---- reach ----
    // `ad_creator` is the ad's maker: this account, or (SANDBOX operator) its owner's wallet. Whether
    // this account is that ad's operator is the escrow's check (`require_actor` on the lock): it
    // can't be read here, as `__check_auth` runs inside the escrow's call and may not re-enter it.
    if ad_creator != proofbridge_core::eip712::contract_address_to_bytes32(env)
        && ad_creator
            != proofbridge_core::eip712::address_to_bytes32(env, &crate::policy::get_owner(env))
    {
        return Err(AccountError::SettlementSignerMismatch);
    }
    if settlement_signer != policy.settlement_signer {
        return Err(AccountError::SettlementSignerMismatch);
    }

    // The ad-chain token must be an ad token (its row is the list, as on the EVM); the order-chain
    // token must be an order token. A token listed only in the other list is a miss.
    let token_limit =
        policy::limit_for(policy, &ad_chain_token).ok_or(AccountError::TokenNotAllowed)?;
    if !policy.order_tokens.contains(&order_chain_token) {
        return Err(AccountError::TokenNotAllowed);
    }

    if !policy::ad_in_scope(policy, &ad_id) {
        return Err(AccountError::AdNotAllowed);
    }

    // ---- size ----
    // The escrow locks `scale(amount, order_decimals, ad_decimals)` of the ad token; the cap is
    // denominated in the same units. Per token, because the ad-token list can hold sixteen and
    // one number cannot be right for two assets of different value — 1,000,000 units is a few
    // cents of XLM and a few hundred dollars of wETH. Decimal scaling cannot fix that: it converts
    // units, and what differs here is worth, which nothing on chain knows.
    let ad_amount = proofbridge_core::decimal_scaling::scale(amount, order_decimals, ad_decimals)
        .map_err(|_| AccountError::BadArgs)?;
    // A zero lock is refused here as it is by the EVM module and the relayer's check. The escrow
    // refuses one itself (`ZeroAmount`), so allowing it was harmless and still wrong: a policy
    // that says yes to what the chain is certain to refuse. `BadArgs` is this account's word for
    // an amount it will not scale, which is the word the shared fixture already maps.
    if ad_amount == 0 {
        return Err(AccountError::BadArgs);
    }
    if ad_amount > token_limit.max_per_order {
        return Err(AccountError::CapExceeded);
    }

    // ---- rate ----
    // Last, and the only step that writes. A rejected `__check_auth` takes the whole frame with
    // it, so a refused lock cannot spend allowance whichever way round these go; the order is for
    // cost, for legibility, and so that all three implementations name the same fault.
    spend_volume(env, policy, &ad_chain_token, &token_limit.rate, ad_amount)
}

/// Debit the agent's bucket and the account's, in ad-token units.
///
/// Both are refilled and checked **before either is written**, so a lock that clears the agent but
/// not the account leaves neither drained. Getting that order wrong would let a rejected lock still
/// cost the agent its allowance.
fn spend_volume(
    env: &Env,
    policy: &mut AgentPolicy,
    token: &BytesN<32>,
    agent_limit: &Limit,
    amount: u128,
) -> Result<(), AccountError> {
    let now = env.ledger().timestamp();
    // The agent's limit arrives from the caller, which looked it up at the token step (a token
    // with no row is not an ad token, and is refused there). Looking it up again here would be an
    // arm nothing can reach.
    // No stored bucket means never spent — the policy entry holds the buckets, so this cannot be
    // an entry that quietly archived and read back as full.
    let agent_bucket =
        policy::bucket_for(policy, token).unwrap_or_else(|| Bucket::full(agent_limit, now));

    // Absence here means *unconfigured*, and refuses. The limit and the bucket share one entry
    // precisely so this read cannot see a live bucket with a vanished ceiling.
    let account = policy::get_account_volume(env, token).ok_or(AccountError::NoVolumeLimit)?;

    let next_agent = rate_limit::try_spend(agent_limit, &agent_bucket, amount, now)
        .ok_or(AccountError::VolumeExceeded)?;
    let next_account = rate_limit::try_spend(&account.limit, &account.bucket, amount, now)
        .ok_or(AccountError::VolumeExceeded)?;

    // The agent's bucket is updated in the caller's copy and persisted once after every context
    // has run. Writing it here would be wrong as well as wasteful: an auth entry carrying two
    // locks hands each context the same policy, so a per-context write would have the second
    // overwrite the first's debit and make the second lock free.
    policy::put_bucket(policy, token, next_agent);
    policy::set_account_volume(
        env,
        token,
        &AccountVolume {
            limit: account.limit,
            bucket: next_account,
        },
    );
    Ok(())
}

/// The owner's escrow calls (`call`). No token is reached as the account, whatever the targets say
/// (80-3); every escrow function passes as an ordinary owner call (the v1 guard rail that timed the
/// extractive ones is retired to `stellar/archives/agent-account-v1`).
pub fn check_owner_call(env: &Env, fn_name: &Symbol, _args: &Vec<Val>) -> Result<(), AccountError> {
    if policy::is_token_function(env, fn_name) {
        return Err(AccountError::FunctionNotAllowed);
    }
    Ok(())
}
