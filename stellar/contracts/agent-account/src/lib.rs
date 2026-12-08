//! AgentAccount — a maker's Soroban custom account (2.1c, #325).
//!
//! The account is the ad's maker on the AdManager escrow and an authorization gateway: it never
//! holds what the owner pays in (plan 46). Funds can still come to rest in it, a withdrawal or close
//! paid to the account itself, a refunded dispute bond, a claimed credit, and leave only through
//! `sweep`. Two parties act through it:
//!   - the **owner** (any `Address`, G or C, never this account) calls the account's own
//!     functions with ordinary transactions: the configuration setters, and the ad actions
//!     `create_ad` / `fund_ad` / `call` / `sweep` (owner.rs). Money the owner pays in goes from the
//!     owner's wallet to the escrow in the same call. (The v1 guard rail is retired to
//!     `stellar/archives/agent-account-v1`: pod ads stay in the maker's wallet behind a per-ad operator.)
//!   - an **agent** signs the Soroban auth payload and may only make calls that
//!     pass `check_contract_call`: a pinned escrow, the policy's action, and
//!     lock args inside its policy (ad and order token lists, per-order cap,
//!     settlement identity). Never guarded by open orders; `revoke_agent` is instant.
//!
//! The owner no longer signs *as* the account (`AccountSig::Owner` is refused): that path let a
//! direct token transfer out of the account, and needs an auth entry some wallets can't sign.
//!
//! The account is owner-upgradeable (`upgrade`): the owner is already sovereign
//! over every fund movement, so code control adds no trust, and it is what lets
//! 2.1d/2.1e/2.1f/2.3b change shape without makers redeploying and re-creating
//! ads.
//!
//! Volume buckets are 2.1d (`min_rate` was withdrawn, see 2.1 design 06 §2); the
//! revoke → retirement runtime wiring and the extractive timelock are 2.1e; CAP-85
//! tolerance is 2.1f.

#![no_std]

mod auth;
mod errors;
mod escrow;
mod events;
mod owner;
mod policy;

use soroban_sdk::{
    auth::{Context, CustomAccountInterface, InvokerContractAuthEntry},
    contract, contractimpl, contracttype,
    crypto::Hash,
    vec, Address, BytesN, ContractExecutable, Env, IntoVal, String, Symbol, Val, Vec,
};

use policy::TokenLimit;
use proofbridge_core::rate_limit::{self, Bucket, Limit};

pub use auth::{AccountSig, Ed25519Sig, SecpSig};
pub use errors::AccountError;
pub use escrow::settlement_signer_of;
pub use policy::{
    lock_for_order, AccountVolume, AgentId, AgentPolicy, MAX_AD_ID_BYTES, MAX_AD_SCOPE,
    MAX_TARGETS, MAX_VALID_UNTIL, MAX_WHITELIST_TOKENS, SCHEMA_VERSION,
};

#[contract]
pub struct AgentAccount;

#[contractimpl]
impl AgentAccount {
    /// Pins the owner and the escrows an agent may call (AdManager today).
    /// Neither may be this account (F1): with `owner == self` the owner path
    /// would pass the host's direct-invoker rule with no signature at all.
    pub fn __constructor(
        env: Env,
        owner: Address,
        targets: Vec<Address>,
    ) -> Result<(), AccountError> {
        if owner == env.current_contract_address() {
            return Err(AccountError::BadOwner);
        }
        policy::set_owner(&env, &owner);
        policy::set_targets(&env, &targets)?;
        policy::set_schema_version(&env);
        proofbridge_core::ttl::extend_instance(&env);
        events::TargetsSet { targets }.publish(&env);
        Ok(())
    }

    /// Owner-only. Needed across an escrow redeploy.
    pub fn set_targets(env: Env, targets: Vec<Address>) -> Result<(), AccountError> {
        policy::get_owner(&env).require_auth();
        proofbridge_core::ttl::extend_instance(&env);
        policy::set_targets(&env, &targets)?;
        events::TargetsSet { targets }.publish(&env);
        Ok(())
    }

    /// Owner-only. Installs or replaces the agent's policy. A revoked agent id
    /// can never be re-installed (sticky); use a new key.
    ///
    /// `PolicySet` carries every installed field, so a watcher computes the policy's fingerprint
    /// off chain (`@proofbridge/order-params`) without a storage read.
    pub fn set_policy(
        env: Env,
        agent_id: BytesN<32>,
        allowed_action: Symbol,
        ad_tokens: Vec<TokenLimit>,
        order_tokens: Vec<BytesN<32>>,
        valid_until: u64,
        settlement_signer: BytesN<32>,
        ad_scope: Option<Vec<String>>,
    ) -> Result<(), AccountError> {
        policy::get_owner(&env).require_auth();
        proofbridge_core::ttl::extend_instance(&env);
        install_policy(
            &env,
            PolicyArgs {
                agent_id,
                allowed_action,
                ad_tokens,
                order_tokens,
                valid_until,
                settlement_signer,
                ad_scope,
            },
        )
    }

    /// Owner-only. The account-wide volume limit for one token — the ceiling every agent shares,
    /// so N agents drain one pool instead of getting N private ones (risk 01 F7).
    ///
    /// Re-configuring keeps the live bucket where it is rather than refilling it. An owner who
    /// could reset the aggregate by re-setting the limit would have a cap that resets on demand,
    /// which is the fixed window this replaced.
    ///
    pub fn set_account_limit(
        env: Env,
        token: BytesN<32>,
        limit: Limit,
    ) -> Result<(), AccountError> {
        policy::get_owner(&env).require_auth();
        proofbridge_core::ttl::extend_instance(&env);
        apply_account_limit(&env, token, limit)
    }

    /// Owner-only, instant, idempotent: the agent's next signed call fails.
    /// Orders already co-signed under the agent's BLS key still settle through
    /// the registry; retire the slot there (2.1e wires that off the event).
    pub fn revoke_agent(env: Env, agent_id: BytesN<32>) -> Result<(), AccountError> {
        policy::get_owner(&env).require_auth();
        proofbridge_core::ttl::extend_instance(&env);
        revoke(&env, agent_id)
    }

    /// Owner-only. Several of the owner's configuration writes in one call, all or nothing: one
    /// signature for, say, the account ceiling and a pod's policy. A Soroban transaction holds one
    /// contract call and the host refuses re-entry, so the account can't batch its own entry points
    /// by calling them; each action runs the same internal code its own setter does.
    pub fn batch(env: Env, actions: Vec<OwnerAction>) -> Result<(), AccountError> {
        policy::get_owner(&env).require_auth();
        proofbridge_core::ttl::extend_instance(&env);
        if actions.is_empty() || actions.len() > MAX_BATCH {
            return Err(AccountError::BadArgs);
        }
        for action in actions.iter() {
            match action {
                OwnerAction::SetAccountLimit(token, limit) => {
                    apply_account_limit(&env, token, limit)?
                }
                OwnerAction::SetPolicy(args) => install_policy(&env, args)?,
                OwnerAction::RevokeAgent(agent_id) => revoke(&env, agent_id)?,
            }
        }
        Ok(())
    }

    /// Owner-only. Replaces this account's code; storage (owner, targets, policies) stays.
    /// Call `migrate` next: the swap lands after this call returns, so a version
    /// written here would be the old code's (C-40).
    pub fn upgrade(env: Env, new_wasm_hash: BytesN<32>) -> Result<(), AccountError> {
        policy::get_owner(&env).require_auth();
        proofbridge_core::ttl::extend_instance(&env);
        env.deployer()
            .update_current_contract(ContractExecutable::Wasm(new_wasm_hash.clone()));
        events::Upgraded { new_wasm_hash }.publish(&env);
        Ok(())
    }

    /// Owner-only. Runs under the new code after `upgrade` and moves the schema marker to what
    /// this code expects. A marker newer than this code is a downgrade and is refused.
    pub fn migrate(env: Env) -> Result<u32, AccountError> {
        policy::get_owner(&env).require_auth();
        proofbridge_core::ttl::extend_instance(&env);
        let from = policy::get_schema_version(&env);
        if from > SCHEMA_VERSION {
            return Err(AccountError::SchemaTooNew);
        }
        policy::set_schema_version(&env);
        events::Migrated {
            from,
            to: SCHEMA_VERSION,
        }
        .publish(&env);
        Ok(SCHEMA_VERSION)
    }

    // ---- the owner's ad actions (plan 46) ----

    /// Owner-only. Opens an ad with this account as its maker, funded from the owner's wallet in
    /// this one call: the amount comes in from the owner and goes straight on to the escrow, so the
    /// account holds nothing before or after (plan 46 D2). `ad_manager` must be a pinned target.
    /// `token` is the contract the escrow pulls: the ad token's own, or the escrow's wrapped native
    /// token for XLM (`get_config`); any mismatch fails the escrow's pull and reverts everything.
    pub fn create_ad(
        env: Env,
        ad_manager: Address,
        token: Address,
        ad_id: String,
        ad_token: BytesN<32>,
        amount: u128,
        order_chain_id: u128,
        ad_recipient: BytesN<32>,
        settlement_signer: BytesN<32>,
    ) -> Result<(), AccountError> {
        let owner = policy::get_owner(&env);
        owner.require_auth();
        proofbridge_core::ttl::extend_instance(&env);
        owner::require_target(&env, &ad_manager)?;
        owner::require_ad_token(&env, &token, &ad_token)?;
        let me = env.current_contract_address();
        let args: Vec<Val> = vec![
            &env,
            me.to_val(),
            ad_id.to_val(),
            ad_token.to_val(),
            amount.into_val(&env),
            order_chain_id.into_val(&env),
            ad_recipient.to_val(),
            settlement_signer.to_val(),
        ];
        owner::pay_and_call(&env, &owner, &ad_manager, "create_ad", args, token, amount)
    }

    /// Owner-only. Adds liquidity to one of this account's ads, from the owner's wallet in this one
    /// call, as `create_ad`. `token` as there, checked against the ad the escrow holds (80-8).
    pub fn fund_ad(
        env: Env,
        ad_manager: Address,
        token: Address,
        ad_id: String,
        amount: u128,
    ) -> Result<(), AccountError> {
        let owner = policy::get_owner(&env);
        owner.require_auth();
        proofbridge_core::ttl::extend_instance(&env);
        owner::require_target(&env, &ad_manager)?;
        owner::require_ad_token(
            &env,
            &token,
            &owner::ad_token_of(&env, &ad_manager, &ad_id)?,
        )?;
        let me = env.current_contract_address();
        let args: Vec<Val> = vec![&env, me.to_val(), ad_id.to_val(), amount.into_val(&env)];
        owner::pay_and_call(&env, &owner, &ad_manager, "fund_ad", args, token, amount)
    }

    /// Owner-only. Any other call on a pinned escrow as this account: withdraw, close, a manual
    /// lock, a dispute and its response, the settlement signer, halt and resume.
    ///
    /// `pay` optionally brings `(token, amount)` in from the owner's wallet for the call (a dispute's
    /// bond). `approvals` are the nested calls the escrow will make as this account, as simulating
    /// the call reports them: a token `transfer` from this account, or an `open_dispute` whose
    /// nested calls are only such transfers. The account's balance of every token involved must be
    /// the same afterwards, so an approval only ever forwards what this call paid in.
    pub fn call(
        env: Env,
        target: Address,
        fn_name: Symbol,
        args: Vec<Val>,
        pay: Option<(Address, u128)>,
        approvals: Vec<InvokerContractAuthEntry>,
    ) -> Result<Val, AccountError> {
        let owner = policy::get_owner(&env);
        owner.require_auth();
        proofbridge_core::ttl::extend_instance(&env);
        owner::require_target(&env, &target)?;
        escrow::check_owner_call(&env, &fn_name, &args)?;
        owner::call_with(&env, &owner, &target, &fn_name, args, pay, approvals)
    }

    /// Owner-only. The one way out for funds at rest in the account (a refunded dispute bond, a
    /// claimed credit).
    pub fn sweep(env: Env, token: Address, to: Address, amount: u128) -> Result<(), AccountError> {
        policy::get_owner(&env).require_auth();
        proofbridge_core::ttl::extend_instance(&env);
        soroban_sdk::token::TokenClient::new(&env, &token).transfer(
            &env.current_contract_address(),
            &to,
            &owner::to_i128(amount)?,
        );
        Ok(())
    }

    // ---- views ----

    pub fn owner(env: Env) -> Address {
        policy::get_owner(&env)
    }

    pub fn targets(env: Env) -> Vec<Address> {
        policy::get_targets(&env)
    }

    pub fn policy(env: Env, agent_id: BytesN<32>) -> Option<AgentPolicy> {
        policy::get_policy(&env, &agent_id)
    }

    /// True iff a policy exists and is revoked (the sticky tombstone).
    pub fn is_revoked(env: Env, agent_id: BytesN<32>) -> bool {
        policy::get_policy(&env, &agent_id).is_some_and(|p| p.revoked)
    }

    /// The account-wide volume limit and its live bucket for one token (plan 46 D11, as the EVM
    /// module's `accountLimit` / `accountBucket`).
    pub fn account_volume(env: Env, token: BytesN<32>) -> Option<AccountVolume> {
        policy::get_account_volume(&env, &token)
    }

    pub fn schema_version(env: Env) -> u32 {
        policy::get_schema_version(&env)
    }
}

#[contractimpl(contracttrait)]
impl CustomAccountInterface for AgentAccount {
    type Signature = AccountSig;
    type Error = AccountError;

    fn __check_auth(
        env: Env,
        signature_payload: Hash<32>,
        signature: AccountSig,
        auth_contexts: Vec<Context>,
    ) -> Result<(), AccountError> {
        proofbridge_core::ttl::extend_instance(&env);
        let agent_id = match signature {
            // Plan 46: the owner acts through `create_ad` / `fund_ad` / `call` / `sweep`, never by
            // signing as the account. Accepting it here would let a direct token transfer out of the
            // account, and needs an auth entry xBull and LOBSTR can't sign.
            AccountSig::Owner => return Err(AccountError::OwnerPathRetired),
            AccountSig::Agent(s) => auth::verify_ed25519(&env, &signature_payload, &s),
            AccountSig::AgentSecp(s) => auth::verify_secp(&env, &signature_payload, &s)?,
        };

        let mut p = policy::get_policy(&env, &agent_id).ok_or(AccountError::NoPolicyForAgent)?;
        if p.revoked {
            return Err(AccountError::AgentRevoked);
        }
        if p.valid_until != 0 && env.ledger().timestamp() >= p.valid_until {
            return Err(AccountError::PolicyExpired);
        }
        policy::touch_policy(&env, &agent_id);

        if auth_contexts.is_empty() {
            return Err(AccountError::UnsupportedContext);
        }
        let targets = policy::get_targets(&env);
        for ctx in auth_contexts.iter() {
            match ctx {
                Context::Contract(c) => escrow::check_contract_call(&env, &targets, &mut p, &c)?,
                // An agent never creates contracts or moves funds directly.
                // 2.1f revisits CAP-85 variants; today anything else fails closed.
                _ => return Err(AccountError::UnsupportedContext),
            }
        }
        // Once, after every context: `p` carries the volume debited by all of them. A failure
        // anywhere above returns Err and the host discards the whole frame, so there is no
        // half-applied state to undo here.
        policy::set_policy(&env, &agent_id, &p);
        Ok(())
    }
}

#[cfg(test)]
mod test;

#[cfg(test)]
mod parity_test;

/// The most actions one `batch` takes.
pub const MAX_BATCH: u32 = 8;

/// `set_policy`'s arguments, as one `batch` action.
#[contracttype]
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PolicyArgs {
    pub agent_id: BytesN<32>,
    pub allowed_action: Symbol,
    pub ad_tokens: Vec<TokenLimit>,
    pub order_tokens: Vec<BytesN<32>>,
    pub valid_until: u64,
    pub settlement_signer: BytesN<32>,
    pub ad_scope: Option<Vec<String>>,
}

/// One of the owner's configuration writes, as `batch` takes them.
#[contracttype]
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum OwnerAction {
    SetAccountLimit(BytesN<32>, Limit),
    SetPolicy(PolicyArgs),
    RevokeAgent(BytesN<32>),
}

/// `set_policy` after the owner check.
fn install_policy(env: &Env, a: PolicyArgs) -> Result<(), AccountError> {
    let PolicyArgs {
        agent_id,
        allowed_action,
        ad_tokens,
        order_tokens,
        valid_until,
        settlement_signer,
        ad_scope,
    } = a;
    // An all-zero id is no key at all; the EVM module refuses it too (plan 46 D11).
    if proofbridge_core::auth::is_zero_bytes32(&agent_id) {
        return Err(AccountError::BadPolicy);
    }
    if policy::get_policy(env, &agent_id).is_some_and(|p| p.revoked) {
        return Err(AccountError::AgentRevoked);
    }
    // Re-installing resets the agent's spend; the account-wide bucket binds either way.
    let p = AgentPolicy {
        allowed_action,
        ad_tokens,
        order_tokens,
        valid_until,
        revoked: false,
        settlement_signer,
        ad_scope,
        buckets: Vec::new(env),
    };
    policy::validate(env, &p)?;
    policy::set_policy(env, &agent_id, &p);
    events::PolicySet {
        agent_id,
        allowed_action: p.allowed_action,
        ad_tokens: p.ad_tokens,
        order_tokens: p.order_tokens,
        ad_scope: p.ad_scope,
        valid_until: p.valid_until,
        settlement_signer: p.settlement_signer,
    }
    .publish(env);
    Ok(())
}

/// `set_account_limit` after the owner check.
fn apply_account_limit(env: &Env, token: BytesN<32>, limit: Limit) -> Result<(), AccountError> {
    policy::validate_limit(&limit)?;
    let now = env.ledger().timestamp();
    let current = policy::get_account_volume(env, &token);
    let bucket = match current {
        Some(v) => {
            // Settle at the OLD rate first, then re-stamp. Carrying the old `last_ts` into a
            // new limit would re-price the whole idle interval at the new `refill_per_second`:
            // drain the bucket, wait, raise the rate, and the next lock sees a full bucket —
            // the cap-that-resets-on-demand this method exists to prevent, reached through the
            // rate instead of the level. Then clamp, so a lowered capacity applies at once and
            // never tops up.
            let settled = rate_limit::available(&v.limit, &v.bucket, now);
            let level = if settled > limit.capacity {
                limit.capacity
            } else {
                settled
            };
            Bucket {
                level,
                last_ts: now,
            }
        }
        None => Bucket::full(&limit, now),
    };
    policy::set_account_volume(env, &token, &policy::AccountVolume { limit, bucket });
    events::AccountLimitSet {
        token,
        capacity: limit.capacity,
        refill_per_second: limit.refill_per_second,
    }
    .publish(env);
    Ok(())
}

/// `revoke_agent` after the owner check.
fn revoke(env: &Env, agent_id: BytesN<32>) -> Result<(), AccountError> {
    let mut p = policy::get_policy(env, &agent_id).ok_or(AccountError::NoPolicyForAgent)?;
    if p.revoked {
        return Ok(());
    }
    p.revoked = true;
    policy::set_policy(env, &agent_id, &p);
    events::AgentRevoked { agent_id }.publish(env);
    Ok(())
}
