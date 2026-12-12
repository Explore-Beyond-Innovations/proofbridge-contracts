//! AdManager Contract for Stellar/Soroban
//!
//! This contract manages liquidity advertisements for the Proofbridge cross-chain bridge.
//! Makers (LPs) post liquidity ads, lock funds against orders, and bridgers unlock
//! funds by presenting ZK proofs of deposits on the source chain.
//!
//! ## Cross-Chain Compatibility
//!
//! Order hashes are computed using EIP-712 encoding to ensure cross-chain
//! compatibility.
//!
//! ## Termination (2.3e)
//!
//! This leg is the primary: the only place a clock runs. After the deadline anyone may
//! `claim_cancel`, which opens the window `[deadline, deadline + buffer)`; the co-signed `unlock`
//! (accepted before `deadline + buffer - margin`) or a `present_settled` proof settles it; an
//! unchallenged window releases the lock and records the CANCEL leaf the order leg refunds
//! against. Every `Filled` gets a SETTLED leaf, appended by `record_settled` in its own
//! transaction (so the relayer batches one shape across both chains — not, as this once said, because
//! Soroban's per-tx budget forces it: that was the SDK harness default of 100M, not the network's
//! 400M). The same state machine
//! as EVM:
//!
//! ```text
//!   None ──lock──▶ Open ──claim_cancel──▶ Claimed ──finalize_cancel──▶ Cancelled (+ CANCEL leaf)
//!     │             │                       │
//!     │             └──unlock / present_settled──┘──▶ Filled ──record_settled──▶ (+ SETTLED leaf)
//!     └──cancel_never_locked──▶ Cancelled (+ CANCEL leaf)
//! ```

#![no_std]

extern crate alloc;

mod auth;
mod cross_contract;
mod eip712;
mod errors;
mod events;
mod storage;
mod token;
mod types;
mod validation;

use proofbridge_core::cross_contract::{
    LEAF_DOMAIN_CANCEL, LEAF_DOMAIN_FORFEIT, LEAF_DOMAIN_ORDER, LEAF_DOMAIN_SETTLED,
};
use proofbridge_core::escrow_ops as ops;
use soroban_sdk::{contract, contractimpl, Address, Bytes, BytesN, Env, IntoVal, String, Symbol};

pub use errors::AdManagerError;
pub use types::{
    Ad, ChainInfo, ClaimRecord, ContractConfig, DisputeOutcome, FeeConfig, Halt, OrderParams,
    OrderRecord, RouteTiming, Status, NATIVE_TOKEN_ADDRESS,
};

// =============================================================================
// Contract Definition
// =============================================================================

/// The AdManager contract
#[contract]
pub struct AdManagerContract;

#[contractimpl]
impl AdManagerContract {
    // =========================================================================
    // Initialization
    // =========================================================================

    /// Initialize the contract with admin and external contract addresses.
    ///
    /// Can only be called once. Sets up admin, verifier, merkle manager,
    /// wrapped native token, and chain ID.
    pub fn initialize(
        env: Env,
        admin: Address,
        verifier: Address,
        merkle_manager: Address,
        w_native_token: Address,
        chain_id: u128,
    ) -> Result<(), AdManagerError> {
        if storage::is_initialized(&env) {
            return Err(AdManagerError::AlreadyInitialized);
        }

        admin.require_auth();

        let config = ContractConfig {
            admin: admin.clone(),
            merkle_manager,
            w_native_token,
            chain_id,
        };
        storage::set_config(&env, &config);
        storage::set_initialized(&env);
        proofbridge_core::escrow_ops::init_verifier(&env, &verifier);

        events::Initialized {
            admin: admin.clone(),
            verifier,
            merkle_manager: config.merkle_manager.clone(),
            chain_id,
        }
        .publish(&env);

        storage::extend_instance_ttl(&env);
        Ok(())
    }

    // =========================================================================
    // Admin Functions
    // =========================================================================

    pub fn pause(env: Env) -> Result<(), AdManagerError> {
        let config = storage::get_config(&env)?;
        config.admin.require_auth();
        ops::pause(&env, &config);
        Ok(())
    }

    pub fn unpause(env: Env) -> Result<(), AdManagerError> {
        let config = storage::get_config(&env)?;
        config.admin.require_auth();
        ops::unpause(&env, &config);
        Ok(())
    }

    pub fn transfer_admin(env: Env, to: Address) -> Result<(), AdManagerError> {
        let config = storage::get_config(&env)?;
        config.admin.require_auth();
        ops::transfer_admin(&env, &config, to);
        Ok(())
    }

    pub fn accept_admin(env: Env) -> Result<(), AdManagerError> {
        let pending = ops::pending_admin(&env)?;
        pending.require_auth();
        let mut config = storage::get_config(&env)?;
        ops::accept_admin(&env, &mut config, pending);
        Ok(())
    }

    // ── the 24-hour delay (#586) ─────────────────────────────────────────

    /// Close the setup bypass for good. Admin only; not itself delayed.
    pub fn activate_timelock(env: Env) -> Result<(), AdManagerError> {
        let config = storage::get_config(&env)?;
        config.admin.require_auth();
        proofbridge_core::timelock::activate(&env)?;
        storage::extend_instance_ttl(&env);
        Ok(())
    }

    /// Queue a timelocked call: its function name and its exact argument list. Admin only; closes
    /// the bypass if still open. Executable by anyone 24 hours later by calling the function itself.
    pub fn propose_action(
        env: Env,
        fn_name: Symbol,
        args: Bytes,
    ) -> Result<BytesN<32>, AdManagerError> {
        let config = storage::get_config(&env)?;
        config.admin.require_auth();
        let id = proofbridge_core::timelock::propose(&env, fn_name, args)?;
        storage::extend_instance_ttl(&env);
        Ok(id)
    }

    /// Drop a pending proposal. Admin only.
    pub fn cancel_action(env: Env, id: BytesN<32>) -> Result<(), AdManagerError> {
        let config = storage::get_config(&env)?;
        config.admin.require_auth();
        Ok(proofbridge_core::timelock::cancel(&env, id)?)
    }

    pub fn timelock_active(env: Env) -> bool {
        proofbridge_core::timelock::is_active(&env)
    }

    /// The earliest execution time of a pending proposal; 0 = none.
    pub fn timelock_eta(env: Env, id: BytesN<32>) -> u64 {
        proofbridge_core::timelock::eta(&env, &id)
    }

    // ── the bridge fee (#586) ────────────────────────────────────────────

    /// Where the protocol fee is paid (an account id). Timelocked; never zero once set.
    pub fn set_protocol_fee_pool(env: Env, pool: BytesN<32>) -> Result<(), AdManagerError> {
        let config = storage::get_config(&env)?;
        proofbridge_core::timelock::gate(
            &env,
            &config.admin,
            "set_protocol_fee_pool",
            (pool.clone(),).into_val(&env),
        )?;
        if auth::is_zero_bytes32(&pool) {
            return Err(AdManagerError::ZeroAddress);
        }
        let mut fees = storage::get_fees(&env);
        fees.pool = Some(pool.clone());
        storage::set_fees(&env, &fees);
        events::ProtocolFeePoolSet { pool }.publish(&env);
        storage::extend_instance_ttl(&env);
        Ok(())
    }

    /// The fee split, each at most 1%; a protocol fee needs the pool set. Timelocked. Applies to
    /// orders locked after it; a live order keeps the bps it locked under.
    pub fn set_fee_bps(env: Env, lp_bps: u32, protocol_bps: u32) -> Result<(), AdManagerError> {
        let config = storage::get_config(&env)?;
        proofbridge_core::timelock::gate(
            &env,
            &config.admin,
            "set_fee_bps",
            (lp_bps, protocol_bps).into_val(&env),
        )?;
        let mut fees = storage::get_fees(&env);
        if !proofbridge_core::fees::fees_valid(lp_bps, protocol_bps, fees.pool.is_some()) {
            return Err(AdManagerError::InvalidFee);
        }
        fees.lp_bps = lp_bps;
        fees.protocol_bps = protocol_bps;
        storage::set_fees(&env, &fees);
        events::FeeBpsSet {
            lp_bps,
            protocol_bps,
        }
        .publish(&env);
        storage::extend_instance_ttl(&env);
        Ok(())
    }

    /// The live fee config.
    pub fn fee_config(env: Env) -> FeeConfig {
        storage::get_fees(&env)
    }

    /// Add or update a source chain configuration.
    pub fn set_chain(
        env: Env,
        order_chain_id: u128,
        order_portal: BytesN<32>,
    ) -> Result<(), AdManagerError> {
        let config = storage::get_config(&env)?;
        proofbridge_core::timelock::gate(
            &env,
            &config.admin,
            "set_chain",
            (order_chain_id, order_portal.clone()).into_val(&env),
        )?;

        // A stored entry is what makes the chain supported, so it must name a counterpart.
        if auth::is_zero_bytes32(&order_portal) {
            return Err(AdManagerError::ZeroAddress);
        }

        let chain_info = ChainInfo {
            order_portal: order_portal.clone(),
        };
        storage::set_chain(&env, order_chain_id, &chain_info);

        events::ChainSet {
            chain_id: order_chain_id,
            order_portal: order_portal.clone(),
            supported: true,
        }
        .publish(&env);

        storage::extend_instance_ttl(&env);
        Ok(())
    }

    pub fn set_root_verifier(
        env: Env,
        chain_id: u128,
        module: Address,
    ) -> Result<(), AdManagerError> {
        let config = storage::get_config(&env)?;
        ops::set_root_verifier_gated(&env, &config.admin, chain_id, module)?;
        Ok(())
    }

    /// #586: unwire `chain_id`'s root verifier, instantly (the brake): its unlocks fail closed, and
    /// any pending proposal to wire one for it is void. Re-wiring goes through the delay.
    pub fn unset_root_verifier(env: Env, chain_id: u128) -> Result<(), AdManagerError> {
        let config = storage::get_config(&env)?;
        ops::unset_root_verifier(&env, &config.admin, chain_id)?;
        Ok(())
    }

    /// The root verifier wired for `chain_id`, if any (#465: the deploy CLIs read it to refuse a
    /// registry split).
    pub fn root_verifier(env: Env, chain_id: u128) -> Option<Address> {
        storage::get_root_verifier(&env, chain_id)
    }

    /// #466: every chain a root verifier was ever set for, once each, in first-wired order.
    pub fn wired_chains(env: Env) -> soroban_sdk::Vec<u128> {
        storage::get_wired_chains(&env)
    }

    /// Set the key registry consulted when an ad's settlement signer is set (2.3c D2).
    pub fn set_key_registry(env: Env, registry: Address) -> Result<(), AdManagerError> {
        let config = storage::get_config(&env)?;
        proofbridge_core::timelock::gate(
            &env,
            &config.admin,
            "set_key_registry",
            (registry.clone(),).into_val(&env),
        )?;
        let epoch = storage::set_key_registry(&env, &registry);
        events::KeyRegistrySet {
            registry: registry.clone(),
        }
        .publish(&env);
        events::KeyRegistryEpoch { epoch, registry }.publish(&env);
        Ok(())
    }

    /// Set the termination clocks for a peer chain (2.3e D6). Validated; unset fails closed.
    pub fn set_route_timing(
        env: Env,
        chain_id: u128,
        timing: RouteTiming,
    ) -> Result<(), AdManagerError> {
        let config = storage::get_config(&env)?;
        proofbridge_core::timelock::gate(
            &env,
            &config.admin,
            "set_route_timing",
            (chain_id, timing.clone()).into_val(&env),
        )?;
        Ok(ops::set_route_timing(&env, chain_id, timing)?)
    }

    /// Set the dispute module this escrow reads (2.3g). Unset means disputes are unavailable here,
    /// which is a safe default rather than a broken one.
    pub fn set_dispute_manager(env: Env, manager: Address) -> Result<(), AdManagerError> {
        let config = storage::get_config(&env)?;
        proofbridge_core::timelock::gate(
            &env,
            &config.admin,
            "set_dispute_manager",
            (manager.clone(),).into_val(&env),
        )?;
        storage::set_dispute_manager(&env, &manager);
        storage::extend_instance_ttl(&env);
        Ok(())
    }

    /// The order hash this leg computes for these params — what the dispute module is keyed by.
    pub fn hash_order(env: Env, params: OrderParams) -> Result<BytesN<32>, AdManagerError> {
        let config = storage::get_config(&env)?;
        Ok(Self::order_hash(&env, &config, &params))
    }

    /// Set the notary the evidence paths read (2.3e D7). Settlement never touches it.
    /// D13: add a verifier as the next version (timelocked). Live legs keep the version they locked under.
    pub fn set_verifier(env: Env, verifier: Address) -> Result<u32, AdManagerError> {
        let config = storage::get_config(&env)?;
        Ok(proofbridge_core::escrow_ops::set_verifier(
            &env,
            &config.admin,
            verifier,
        )?)
    }

    /// D13: switch a verifier version off at once (the brake); voids queued `set_verifier` proposals.
    pub fn revoke_verifier(env: Env, version: u32) -> Result<(), AdManagerError> {
        let config = storage::get_config(&env)?;
        proofbridge_core::escrow_ops::revoke_verifier(&env, &config.admin, version)?;
        Ok(())
    }

    /// D13: the current verifier version; new legs pin it.
    pub fn verifier_version(env: Env) -> u32 {
        storage::get_verifier_version(&env)
    }

    /// D13: the verifier of a version (none = unset or revoked).
    pub fn verifier_at(env: Env, version: u32) -> Option<Address> {
        storage::get_verifier_at(&env, version)
    }

    /// D13: the ad's maker (the leg's depositor) moves a live leg to the current verifier version.
    pub fn repin_verifier(env: Env, params: OrderParams) -> Result<(), AdManagerError> {
        let config = storage::get_config(&env)?;
        let order_hash = Self::order_hash(&env, &config, &params);
        storage::get_ad(&env, &params.ad_id)
            .ok_or(AdManagerError::AdNotFound)?
            .maker
            .require_auth();
        proofbridge_core::escrow_ops::repin_verifier(&env, &order_hash)?;
        Ok(())
    }

    pub fn set_root_anchor(env: Env, anchor: Address) -> Result<(), AdManagerError> {
        let config = storage::get_config(&env)?;
        proofbridge_core::timelock::gate(
            &env,
            &config.admin,
            "set_root_anchor",
            (anchor.clone(),).into_val(&env),
        )?;
        ops::set_root_anchor(&env, anchor);
        Ok(())
    }

    pub fn remove_chain(env: Env, order_chain_id: u128) -> Result<(), AdManagerError> {
        let config = storage::get_config(&env)?;
        proofbridge_core::timelock::gate(
            &env,
            &config.admin,
            "remove_chain",
            (order_chain_id,).into_val(&env),
        )?;

        storage::remove_chain(&env, order_chain_id);

        events::ChainSet {
            chain_id: order_chain_id,
            order_portal: BytesN::from_array(&env, &[0u8; 32]),
            supported: false,
        }
        .publish(&env);

        storage::extend_instance_ttl(&env);
        Ok(())
    }

    /// Set a token route mapping.
    pub fn set_token_route(
        env: Env,
        ad_token: BytesN<32>,
        order_token: BytesN<32>,
        order_chain_id: u128,
    ) -> Result<(), AdManagerError> {
        let config = storage::get_config(&env)?;
        proofbridge_core::timelock::gate(
            &env,
            &config.admin,
            "set_token_route",
            (ad_token.clone(), order_token.clone(), order_chain_id).into_val(&env),
        )?;

        if auth::is_zero_bytes32(&ad_token) || auth::is_zero_bytes32(&order_token) {
            return Err(AdManagerError::TokenZeroAddress);
        }

        storage::get_chain(&env, order_chain_id).ok_or(AdManagerError::ChainNotSupported)?;

        storage::set_token_route(&env, &ad_token, order_chain_id, &order_token);

        events::TokenRouteSet {
            ad_token: ad_token.clone(),
            order_token: order_token.clone(),
            order_chain_id,
        }
        .publish(&env);

        storage::extend_instance_ttl(&env);
        Ok(())
    }

    /// Remove a token route mapping.
    pub fn remove_token_route(
        env: Env,
        ad_token: BytesN<32>,
        order_chain_id: u128,
    ) -> Result<(), AdManagerError> {
        let config = storage::get_config(&env)?;
        proofbridge_core::timelock::gate(
            &env,
            &config.admin,
            "remove_token_route",
            (ad_token.clone(), order_chain_id).into_val(&env),
        )?;

        let order_token = storage::get_token_route(&env, &ad_token, order_chain_id)
            .unwrap_or_else(|| BytesN::from_array(&env, &[0u8; 32]));

        storage::remove_token_route(&env, &ad_token, order_chain_id);

        events::TokenRouteRemoved {
            ad_token: ad_token.clone(),
            order_token: order_token.clone(),
            order_chain_id,
        }
        .publish(&env);

        storage::extend_instance_ttl(&env);
        Ok(())
    }

    // =========================================================================
    // Maker Functions - Ads
    // =========================================================================

    /// Create a new liquidity ad.
    pub fn create_ad(
        env: Env,
        creator: Address,
        ad_id: String,
        ad_token: BytesN<32>,
        initial_amount: u128,
        order_chain_id: u128,
        ad_recipient: BytesN<32>,
        settlement_signer: BytesN<32>,
    ) -> Result<(), AdManagerError> {
        if storage::is_paused(&env) {
            return Err(AdManagerError::ContractPaused);
        }
        let config = storage::get_config(&env)?;

        if auth::is_zero_bytes32(&ad_token) {
            return Err(AdManagerError::TokenZeroAddress);
        }
        if auth::is_zero_bytes32(&ad_recipient) {
            return Err(AdManagerError::RecipientZero);
        }
        if initial_amount == 0 {
            return Err(AdManagerError::ZeroAmount);
        }
        let routed_order_token = storage::get_token_route(&env, &ad_token, order_chain_id);
        if routed_order_token.is_none() {
            return Err(AdManagerError::ChainNotSupported);
        }
        // Ads are never deleted (`close_ad` keeps the row), so the row is the id's "taken" mark.
        if storage::get_ad(&env, &ad_id).is_some() {
            return Err(AdManagerError::UsedAdId);
        }

        // Creator authorizes the call (and the downstream SAC transfer).
        creator.require_auth();
        validation::require_registered(&env, &settlement_signer, &creator)?;

        token::transfer_from_user_bytes32(
            &env,
            &ad_token,
            &config.w_native_token,
            &creator,
            initial_amount,
        )?;

        let ad = Ad {
            order_chain_id,
            ad_recipient: ad_recipient.clone(),
            maker: creator.clone(),
            token: ad_token.clone(),
            balance: initial_amount,
            locked: 0,
            open: true,
            order_chain_token: routed_order_token.unwrap(),
            settlement_signer: settlement_signer.clone(),
            operator: None,
        };
        storage::set_ad(&env, &ad_id, &ad);

        events::AdCreated {
            ad_id: ad_id.clone(),
            maker: creator.clone(),
            token: ad_token.clone(),
            init_amount: initial_amount,
            order_chain_id,
            settlement_signer,
        }
        .publish(&env);

        storage::extend_instance_ttl(&env);
        Ok(())
    }

    /// Stop the co-signed payout of every open order against every ad `maker` owns (#422, the
    /// custody key's brake on what its agent already co-signed). Instant, never pause-gated,
    /// idempotent. Evidence paths are untouched: an order the counterparty can prove settled on the
    /// order chain is still paid here, and a halted order's cancel waits an evidence grace so that
    /// proof always has time.
    pub fn halt_settlement(env: Env, maker: Address) -> Result<(), AdManagerError> {
        maker.require_auth();
        let last_resumed_at = storage::get_halt(&env, &maker).map_or(0, |h| h.last_resumed_at);
        storage::set_halt(
            &env,
            &maker,
            &Halt {
                halted: true,
                last_resumed_at,
            },
        );
        events::SettlementHalted {
            maker: maker.clone(),
        }
        .publish(&env);
        storage::extend_instance_ttl(&env);
        Ok(())
    }

    /// Lift the maker's halt; co-signed payouts resume in the same ledger.
    pub fn resume_settlement(env: Env, maker: Address) -> Result<(), AdManagerError> {
        maker.require_auth();
        let mut halt = storage::get_halt(&env, &maker).ok_or(AdManagerError::NotHalted)?;
        if !halt.halted {
            return Err(AdManagerError::NotHalted);
        }
        halt.halted = false;
        halt.last_resumed_at = env.ledger().timestamp();
        storage::set_halt(&env, &maker, &halt);
        events::SettlementResumed {
            maker: maker.clone(),
        }
        .publish(&env);
        storage::extend_instance_ttl(&env);
        Ok(())
    }

    /// The maker's halt record, `None` if they never halted.
    pub fn halt_of(env: Env, maker: Address) -> Option<Halt> {
        storage::get_halt(&env, &maker)
    }

    /// D4: when `finalize_dispute` can run — the effective challenge deadline, plus the evidence
    /// grace when the co-signed payout was denied and the ruling is not MakerForfeit. 0 when the
    /// order is not `Disputed`. `cancel_finalizes_at`'s dispute twin, built from the door's own clock.
    pub fn dispute_finalizes_at(env: Env, params: OrderParams) -> Result<u64, AdManagerError> {
        let config = storage::get_config(&env)?;
        let order_hash = Self::order_hash(&env, &config, &params);
        if storage::get_order_status(&env, &order_hash) != Status::Disputed {
            return Ok(0);
        }
        let ad = storage::get_ad(&env, &params.ad_id).ok_or(AdManagerError::AdNotFound)?;
        let outcome = ops::dispute_ruling(&env, &order_hash)?;
        Self::dispute_end(&env, &ad.maker, &params, &order_hash, outcome)
    }

    /// When a claimed cancel really finalizes: the claim window's end plus the evidence grace when
    /// the co-signed payout was denied (#422). 0 when the order is not `Claimed`. The relayer's
    /// janitor asks this instead of computing the clock itself.
    pub fn cancel_finalizes_at(env: Env, params: OrderParams) -> Result<u64, AdManagerError> {
        let config = storage::get_config(&env)?;
        let order_hash = Self::order_hash(&env, &config, &params);
        if storage::get_order_status(&env, &order_hash) != Status::Claimed {
            return Ok(0);
        }
        let t = Self::order_timing(&env, &order_hash, params.order_chain_id)?;
        let ad = storage::get_ad(&env, &params.ad_id).ok_or(AdManagerError::AdNotFound)?;
        Self::cancel_end(&env, &ad.maker, &params, &order_hash, &t)
    }

    /// Re-point an ad's settlement signer. Custody-authorized, callable at any time — including
    /// with locks in flight: an open order settles against the signer frozen in its own hash,
    /// never against this field (design 01 §1.5, the third kill lever).
    pub fn set_settlement_signer(
        env: Env,
        ad_id: String,
        identity: BytesN<32>,
    ) -> Result<(), AdManagerError> {
        // Not pause-gated: like the registry's retirement lever, an incident lever must not be
        // freezable, and unpause re-enables locks in the same instant it would re-enable this.
        let mut ad = storage::get_ad(&env, &ad_id).ok_or(AdManagerError::AdNotFound)?;
        ad.maker.require_auth();
        validation::require_registered(&env, &identity, &ad.maker)?;

        let previous = ad.settlement_signer.clone();
        ad.settlement_signer = identity.clone();
        storage::set_ad(&env, &ad_id, &ad);

        events::SettlementSignerSet {
            ad_id,
            previous,
            next: identity,
        }
        .publish(&env);

        storage::extend_instance_ttl(&env);
        Ok(())
    }

    /// SANDBOX (operator): the maker names (or clears) the one address that may also fund, withdraw,
    /// close, lock and dispute this ad; its policy, not this contract, limits what it does. Payouts
    /// it triggers go to the maker. The operator, the signer and halt/resume stay the maker's.
    pub fn set_ad_operator(
        env: Env,
        ad_id: String,
        operator: Option<Address>,
    ) -> Result<(), AdManagerError> {
        let mut ad = storage::get_ad(&env, &ad_id).ok_or(AdManagerError::AdNotFound)?;
        ad.maker.require_auth();
        ad.operator = operator.clone();
        storage::set_ad(&env, &ad_id, &ad);
        events::AdOperatorSet { ad_id, operator }.publish(&env);
        storage::extend_instance_ttl(&env);
        Ok(())
    }

    /// Fund an existing ad with additional liquidity.
    /// Add liquidity, pulled from `caller`: the ad's maker or (SANDBOX) its operator.
    pub fn fund_ad(
        env: Env,
        caller: Address,
        ad_id: String,
        amount: u128,
    ) -> Result<(), AdManagerError> {
        if storage::is_paused(&env) {
            return Err(AdManagerError::ContractPaused);
        }
        let config = storage::get_config(&env)?;

        let mut ad = storage::get_ad(&env, &ad_id).ok_or(AdManagerError::AdNotFound)?;
        if !ad.open {
            return Err(AdManagerError::AdClosed);
        }
        if amount == 0 {
            return Err(AdManagerError::ZeroAmount);
        }

        // The caller authorizes the call (and the downstream SAC transfer it pays).
        Self::require_actor(&ad, &caller)?;

        token::transfer_from_user_bytes32(
            &env,
            &ad.token,
            &config.w_native_token,
            &caller,
            amount,
        )?;

        ad.balance += amount;
        storage::set_ad(&env, &ad_id, &ad);

        events::AdFunded {
            ad_id: ad_id.clone(),
            maker: ad.maker.clone(),
            amount,
            new_balance: ad.balance,
        }
        .publish(&env);

        storage::extend_instance_ttl(&env);
        Ok(())
    }

    /// Withdraw available (unlocked) liquidity from an ad.
    /// SANDBOX: `caller` is the maker or the ad's operator; an operator's withdrawal pays the maker.
    pub fn withdraw_from_ad(
        env: Env,
        caller: Address,
        ad_id: String,
        amount: u128,
        to: Address,
    ) -> Result<(), AdManagerError> {
        // An exit: free liquidity no trade holds, so a pause never freezes it.
        let config = storage::get_config(&env)?;

        let mut ad = storage::get_ad(&env, &ad_id).ok_or(AdManagerError::AdNotFound)?;
        if amount == 0 {
            return Err(AdManagerError::ZeroAmount);
        }

        let available = ad.balance - ad.locked;
        if amount > available {
            return Err(AdManagerError::InsufficientLiquidity);
        }

        Self::require_actor(&ad, &caller)?;
        let to = if caller == ad.maker {
            to
        } else {
            ad.maker.clone()
        };

        ad.balance -= amount;
        storage::set_ad(&env, &ad_id, &ad);

        token::transfer_to_user_bytes32(&env, &ad.token, &config.w_native_token, &to, amount)?;

        events::AdWithdrawn {
            ad_id: ad_id.clone(),
            maker: ad.maker.clone(),
            amount,
            new_balance: ad.balance,
        }
        .publish(&env);

        storage::extend_instance_ttl(&env);
        Ok(())
    }

    /// Close an ad and withdraw all remaining funds.
    /// SANDBOX: `caller` is the maker or the ad's operator; an operator's close pays the maker.
    pub fn close_ad(
        env: Env,
        caller: Address,
        ad_id: String,
        to: Address,
    ) -> Result<(), AdManagerError> {
        // An exit, like `withdraw_from_ad`: never paused.
        let config = storage::get_config(&env)?;

        let mut ad = storage::get_ad(&env, &ad_id).ok_or(AdManagerError::AdNotFound)?;
        if ad.locked != 0 {
            return Err(AdManagerError::ActiveLocks);
        }

        Self::require_actor(&ad, &caller)?;
        let to = if caller == ad.maker {
            to
        } else {
            ad.maker.clone()
        };

        let remaining = ad.balance;
        let ad_token = ad.token.clone();
        let maker = ad.maker.clone();

        ad.balance = 0;
        ad.open = false;
        storage::set_ad(&env, &ad_id, &ad);

        if remaining > 0 {
            token::transfer_to_user_bytes32(
                &env,
                &ad_token,
                &config.w_native_token,
                &to,
                remaining,
            )?;
        }

        events::AdClosed {
            ad_id: ad_id.clone(),
            maker,
        }
        .publish(&env);

        storage::extend_instance_ttl(&env);
        Ok(())
    }

    // =========================================================================
    // Maker Functions - Orders
    // =========================================================================

    /// Lock liquidity for an order.
    /// Lock the ad's liquidity for an order, pinning `signer_slot`: the settlement signer's co-signing
    /// slot in the registry the order records (plan 12 D7). The slot must exist and be usable now;
    /// the ad chain's co-signed unlock then accepts only that slot's key.
    /// SANDBOX: `caller` is the maker or the ad's operator (the maker can still lock by hand).
    pub fn lock_for_order(
        env: Env,
        caller: Address,
        params: OrderParams,
        signer_slot: u32,
    ) -> Result<BytesN<32>, AdManagerError> {
        if storage::is_paused(&env) {
            return Err(AdManagerError::ContractPaused);
        }
        let config = storage::get_config(&env)?;

        let mut ad = storage::get_ad(&env, &params.ad_id).ok_or(AdManagerError::AdNotFound)?;

        validation::validate_order(&env, &ad, &params)?;
        // #586: the fee the bridger deposited against (in the order hash) is the one live now; a
        // change since the deposit refuses the lock rather than charging a rate nobody agreed to.
        let fees = storage::get_fees(&env);
        if params.lp_fee_bps != fees.lp_bps || params.protocol_fee_bps != fees.protocol_bps {
            return Err(AdManagerError::FeeMismatch);
        }
        // A key retired after the ad was pointed at it (set_valid_until, a watchtower retirement)
        // must not take new locks: the bridger's deposit could never be unlocked (2.3c D2).
        validation::require_registered(&env, &ad.settlement_signer, &ad.maker)?;
        // Plan 12 C: the slot the lock pins is the signer's and usable now, in the registry the
        // order records (the current one; require_registered refused none being wired).
        if let Some(registry) = storage::get_key_registry(&env) {
            if !proofbridge_core::cross_contract::slot_usable(
                &env,
                &registry,
                &ad.settlement_signer,
                signer_slot,
            ) {
                return Err(AdManagerError::SlotNotUsable);
            }
        }
        Self::assert_ad_decimals(&env, &params, &config.w_native_token)?;
        // 2.3e D5: the window bound that makes cancel_never_locked's "no lock can follow the
        // deadline" hold.
        let timing_version =
            Self::require_min_window(&env, params.order_chain_id, params.deadline)?;
        // #464: no new order while the order chain's verifier reads another key registry.
        if Self::registry_split(
            &env,
            params.order_chain_id,
            storage::get_key_registry(&env).as_ref(),
        ) {
            return Err(AdManagerError::RegistrySplit);
        }

        // Scale the signed order-chain amount into ad-chain precision for
        // pool accounting and transfers on this chain.
        let ad_amount = Self::ad_amount(&params)?;

        let available = ad.balance - ad.locked;
        if ad_amount > available {
            return Err(AdManagerError::InsufficientLiquidity);
        }

        Self::require_actor(&ad, &caller)?;

        let contract_bytes = eip712::contract_address_to_bytes32(&env);
        let order_hash = eip712::hash_order(&env, &params, config.chain_id, &contract_bytes);

        if storage::get_order_status(&env, &order_hash) != Status::None {
            return Err(AdManagerError::OrderExists);
        }

        // D10: the order chain's anchor delay now; the grace reads max(this, current) later.
        let anchor_delay = Self::anchor_delay_now(&env, params.order_chain_id)?;
        let maker = ad.maker.clone();
        let ad_token = ad.token.clone();
        ad.locked += ad_amount;
        storage::set_ad(&env, &params.ad_id, &ad);
        // The timing version every window of this order reads, and (#465) the registry it is
        // judged against, whatever is wired later.
        storage::open_order(
            &env,
            &order_hash,
            timing_version,
            storage::get_registry_epoch(&env),
            u32::try_from(anchor_delay).unwrap_or(u32::MAX),
            signer_slot,
            proofbridge_core::escrow_ops::pin_verifier(&env)?, // D13: none is born unprovable
        );
        // 2.3c D1: count the settlement identity this escrow's unlock will verify — the ad's
        // signer, asserted equal to `params.ad_settlement_signer` in validate_order (and owned by
        // the maker we authenticated). The custody address needs no counter: no unlock resolves
        // its key. The bridger is counted by the order-portal that authenticated them; a lock
        // naming a stranger must not move the stranger's counter.
        storage::set_in_flight(
            &env,
            &params.ad_settlement_signer,
            storage::get_in_flight(&env, &params.ad_settlement_signer) + 1,
        );

        // The lock is consumed on the order side: its leaf carries the ORDER domain.
        cross_contract::append_to_merkle(
            &env,
            &config.merkle_manager,
            &order_hash,
            LEAF_DOMAIN_ORDER,
        )?;

        events::OrderLocked {
            order_hash: order_hash.clone(),
            ad_id: params.ad_id.clone(),
            maker,
            token: ad_token,
            amount: ad_amount,
            bridger: params.bridger.clone(),
            recipient: params.order_recipient.clone(),
        }
        .publish(&env);

        storage::extend_instance_ttl(&env);
        Ok(order_hash)
    }

    // =========================================================================
    // Bridger Functions
    // =========================================================================

    /// Unlock funds with a ZK proof.
    pub fn unlock(
        env: Env,
        params: OrderParams,
        nullifier_hash: BytesN<32>,
        target_root: BytesN<32>,
        proof: Bytes,
        cosig_data: Bytes,
    ) -> Result<(), AdManagerError> {
        let config = storage::get_config(&env)?;

        // Permissionless (EVM parity): the recipient is hash-bound, so anyone may submit. Decimals
        // were checked at the lock; the payout scales by the signed, hash-bound values.

        let contract_bytes = eip712::contract_address_to_bytes32(&env);
        let order_hash = eip712::hash_order(&env, &params, config.chain_id, &contract_bytes);

        Self::require_settleable(&env, &order_hash)?;
        if storage::is_nullifier_used(&env, &nullifier_hash) {
            return Err(AdManagerError::NullifierUsed);
        }
        // 2.3e D2: the co-signed unlock is the presentation — valid before the window's end minus
        // the margin, on the order's own timing version, so a retiming cannot move it. Strict, so
        // it never shares a second with finalize_cancel (which needs the end reached).
        let t = Self::order_timing(&env, &order_hash, params.order_chain_id)?;
        let cutoff = Self::presentation_cutoff(&env, &order_hash, &params, &t);
        if env.ledger().timestamp() >= cutoff {
            return Err(AdManagerError::OrderExpired);
        }
        // #422: the maker's halt refuses the co-signed payout; evidence (`present_settled`) still
        // pays. After the cutoff, as on EVM, so the two chains refuse in the same order. The ad is
        // the entry `pay_from_ad` loads again below; the host reads it once.
        let ad = storage::get_ad(&env, &params.ad_id).ok_or(AdManagerError::AdNotFound)?;
        if Self::is_halted(&env, &ad.maker) {
            return Err(AdManagerError::Halted);
        }

        // Gate 2 - root authenticity (BLS co-signature). Mandatory: unlock is
        // impossible until the route's verifier module is configured.
        let module = storage::get_root_verifier(&env, params.order_chain_id)
            .ok_or(AdManagerError::RootVerifierNotSet)?;
        if !proofbridge_core::cross_contract::is_root_valid(
            &env,
            &module,
            params.order_chain_id,
            &target_root,
            &params.ad_settlement_signer,
            &params.bridger,
            &order_hash,
            storage::get_order(&env, &order_hash).pinned_slot, // plan 12 C: the one slot accepted
            &nullifier_hash,
            proofbridge_core::cross_contract::ENVELOPE_SIDE_AD,
            &cosig_data,
        ) {
            return Err(AdManagerError::RootNotValid);
        }

        let public_inputs =
            cross_contract::build_public_inputs(&env, &nullifier_hash, &target_root, &order_hash)?;
        cross_contract::verify_proof(
            &env,
            &proofbridge_core::escrow_ops::order_verifier(&env, &order_hash)?,
            &public_inputs,
            &proof,
        )?;

        storage::set_nullifier_used(&env, &nullifier_hash);
        // Evidence beats arbitration: if this order was disputed, that dispute ends here and the
        // bond settles on what the proof shows, not on whatever the arbiter had ruled.
        Self::close_dispute(&env, &order_hash, DisputeOutcome::TradeProceeds, &params)?;
        Self::fill(&env, &order_hash, &params.ad_settlement_signer, false);
        Self::pay_from_ad(&env, &config, &params, &order_hash)?;

        events::OrderUnlocked {
            order_hash: order_hash.clone(),
            recipient: params.order_recipient.clone(),
            nullifier_hash: nullifier_hash.clone(),
        }
        .publish(&env);

        storage::extend_instance_ttl(&env);
        Ok(())
    }

    // =========================================================================
    // Termination — the primary (2.3e)
    // =========================================================================

    /// Open the cancel window on an `Open` lock at `now >= deadline`. Permissionless, no fee.
    /// Deadline-anchored (D1): finalizable at `deadline + buffer` whenever the claim lands, so a
    /// late claim cannot shorten the window the fast unlock relies on.
    pub fn claim_cancel(env: Env, params: OrderParams) -> Result<(), AdManagerError> {
        let config = storage::get_config(&env)?;
        let order_hash = Self::order_hash(&env, &config, &params);
        Self::require_status(&env, &order_hash, Status::Open)?;
        Self::require_reached(&env, params.deadline)?;
        // Deadline-anchored (D1), on the order's timing version.
        let t = Self::order_timing(&env, &order_hash, params.order_chain_id)?;
        let finalize_at = Self::window_end(&env, &order_hash, params.deadline, t.buffer);
        Self::open_claim(&env, &order_hash, finalize_at);
        storage::extend_instance_ttl(&env);
        Ok(())
    }

    /// After an unchallenged window: release the lock, mark `Cancelled`, append the CANCEL leaf
    /// the order leg refunds against.
    // =========================================================================
    // Disputes (2.3g)
    // =========================================================================

    /// File a dispute on an open or claimed leg, posting the route's bond.
    ///
    /// The bond goes straight to the module; this escrow never holds it, which is what keeps
    /// "the escrow's balance is its order escrow" a single-contract invariant for 2.3h.
    pub fn dispute(
        env: Env,
        params: OrderParams,
        filer: Address,
        evidence: BytesN<32>,
    ) -> Result<u128, AdManagerError> {
        let config = storage::get_config(&env)?;
        let order_hash = Self::order_hash(&env, &config, &params);
        // Only the order's two parties may file. Without this any address could dispute any live
        // order and, one short challenge period later, cancel it out from under both of them.
        // The bridger side is the same address this chain would pay, resolved the same way, so
        // "who may file" and "who gets paid" cannot drift apart.
        // SANDBOX: `filer` is the signing caller; an operator files as its ad's maker and pays the bond.
        let ad = storage::get_ad(&env, &params.ad_id).ok_or(AdManagerError::AdNotFound)?;
        let party = Self::party_of(&env, &filer, &ad, &params.order_recipient)?;
        // p117: the filer signs here, at the root, so a wallet's simulation can record the module's
        // nested auth and the bond's transfer under it.
        filer.require_auth();
        // The deadline is vouched for by the hash the caller had to reproduce; the module cannot do
        // that itself, which is why filing starts here.
        // #586: the order's token and ad-chain amount, which a route's token bond is priced in.
        let bond_token = if proofbridge_core::token::is_native_token(&ad.token) {
            config.w_native_token.clone()
        } else {
            proofbridge_core::token::bytes32_to_token_address(&env, &ad.token)
                .ok_or(AdManagerError::TokenZeroAddress)?
        };
        let bond = ops::open_dispute(
            &env,
            &env.current_contract_address(),
            &order_hash,
            params.order_chain_id,
            &party,
            &evidence,
            params.deadline,
            &bond_token,
            Self::ad_amount(&params)?,
            &filer,
        )?;
        storage::extend_instance_ttl(&env);
        Ok(bond)
    }

    /// Record the counterparty's evidence hash on an open dispute.
    ///
    /// Only the order's other party may call it: the responder slot is single rather than an
    /// append, so anyone able to write it could overwrite the genuine response one ledger before
    /// the arbiter reads it.
    pub fn respond_to_dispute(
        env: Env,
        params: OrderParams,
        responder: Address,
        evidence: BytesN<32>,
    ) -> Result<(), AdManagerError> {
        let config = storage::get_config(&env)?;
        let order_hash = Self::order_hash(&env, &config, &params);
        Self::require_status(&env, &order_hash, Status::Disputed)?;
        // SANDBOX: `responder` is the signing caller; an operator answers as its ad's maker, so it
        // can't answer a dispute the maker filed.
        let ad = storage::get_ad(&env, &params.ad_id).ok_or(AdManagerError::AdNotFound)?;
        let party = Self::party_of(&env, &responder, &ad, &params.order_recipient)?;
        // p117: signed at the root, as `dispute`'s filer is.
        responder.require_auth();
        ops::record_response(
            &env,
            &env.current_contract_address(),
            &order_hash,
            &party,
            &evidence,
            &responder,
        )?;
        storage::extend_instance_ttl(&env);
        Ok(())
    }

    /// Apply the module's outcome once its window is over, and settle the bond.
    pub fn finalize_dispute(env: Env, params: OrderParams) -> Result<(), AdManagerError> {
        let config = storage::get_config(&env)?;
        let order_hash = Self::order_hash(&env, &config, &params);
        Self::require_status(&env, &order_hash, Status::Disputed)?;

        let (outcome, initiator) = ops::dispute_outcome(&env, &order_hash)?;

        let ad_amount = Self::ad_amount(&params)?;
        let mut ad = storage::get_ad(&env, &params.ad_id).ok_or(AdManagerError::AdNotFound)?;
        // #422 rule 3, this door too: every outcome but MakerForfeit hands the lock back to the
        // maker, so a denied payout waits the evidence grace past the challenge deadline (F1).
        Self::require_reached(
            &env,
            Self::dispute_end(&env, &ad.maker, &params, &order_hash, outcome)?,
        )?;
        ad.locked -= ad_amount;
        let mut payout = (0, 0);
        if outcome == DisputeOutcome::MakerForfeit {
            // The maker forfeits its stake: the locked amount leaves the ad for the order's
            // recipient, less the fee, as a settlement would (#586). Every other vacuum outcome
            // releases the lock back to liquidity, which the decrement above already did.
            payout = Self::charge_fee(&env, &mut ad, &params, &order_hash, ad_amount, true);
        }
        storage::set_ad(&env, &params.ad_id, &ad);
        if outcome == DisputeOutcome::MakerForfeit {
            Self::pay_net(
                &env,
                &config,
                &params.order_recipient,
                &params.ad_chain_token,
                payout.0,
                payout.1,
            );
        }

        ops::resolve(&env, &order_hash, &params.ad_settlement_signer);
        // The flag is absolute: was this filed by the bridger? Filing is restricted to the order's
        // two parties, so on the ad leg "not the maker" is exactly "the bridger".
        let filer_is_bridger = match initiator {
            Some(ref who) => *who != ad.maker,
            None => true,
        };
        ops::settle_bond(
            &env,
            &env.current_contract_address(),
            &order_hash,
            outcome,
            filer_is_bridger,
        )?;
        // Broadcast the outcome to the follower, which has no dispute of its own and acts only on
        // this leaf. CANCEL means "refund the bridger" and already did before 2.3g; FORFEIT is the
        // one outcome that asks the follower for something else, so it is the one that needs a
        // domain of its own. Appending CANCEL for a forfeit — which is what the first build did —
        // hands the follower a proof of the opposite ruling.
        let domain = if outcome == DisputeOutcome::BridgerForfeit {
            LEAF_DOMAIN_FORFEIT
        } else {
            LEAF_DOMAIN_CANCEL
        };
        cross_contract::append_to_merkle(&env, &config.merkle_manager, &order_hash, domain)?;
        events::DisputeFinalized {
            order_hash,
            outcome,
        }
        .publish(&env);
        storage::extend_instance_ttl(&env);
        Ok(())
    }

    pub fn finalize_cancel(env: Env, params: OrderParams) -> Result<(), AdManagerError> {
        let config = storage::get_config(&env)?;
        let order_hash = Self::order_hash(&env, &config, &params);
        let t = Self::order_timing(&env, &order_hash, params.order_chain_id)?;
        let buffer = t.buffer;
        Self::require_finalizable(&env, &order_hash, buffer)?;

        let ad_amount = Self::ad_amount(&params)?;
        let mut ad = storage::get_ad(&env, &params.ad_id).ok_or(AdManagerError::AdNotFound)?;
        // #422 rule 3: when the co-signed payout was denied, the cancel waits for the order chain's
        // SETTLED evidence to be anchorable and presented, so a maker paid on the other chain cannot
        // also take the lock back. The door's clock is the view's clock (R2): one `cancel_end`.
        Self::require_reached(
            &env,
            Self::cancel_end(&env, &ad.maker, &params, &order_hash, &t)?,
        )?;
        ad.locked -= ad_amount;
        storage::set_ad(&env, &params.ad_id, &ad);

        Self::cancel(&env, &order_hash, &params.ad_settlement_signer, false);
        cross_contract::append_to_merkle(
            &env,
            &config.merkle_manager,
            &order_hash,
            LEAF_DOMAIN_CANCEL,
        )?;

        events::LockCancelled {
            order_hash,
            ad_id: params.ad_id,
            amount: ad_amount,
        }
        .publish(&env);
        storage::extend_instance_ttl(&env);
        Ok(())
    }

    /// Attest that an order the bridger deposited for was never locked here: `None` and
    /// `now >= deadline` → `Cancelled` + CANCEL leaf. No funds move; nothing was counted. The order
    /// must be real: `proof` shows its AD leaf (the one the order portal's `create_order` appended)
    /// in `target_root`, an order-chain root the anchor notarized. Any secret proves the leaf, so
    /// `nullifier_hash` is neither checked against nor added to the used set.
    pub fn cancel_never_locked(
        env: Env,
        params: OrderParams,
        target_root: BytesN<32>,
        nullifier_hash: BytesN<32>,
        proof: Bytes,
    ) -> Result<(), AdManagerError> {
        let config = storage::get_config(&env)?;
        let order_hash = Self::order_hash(&env, &config, &params);
        Self::require_status(&env, &order_hash, Status::None)?;
        Self::require_reached(&env, params.deadline)?;
        // D5: a lock needs `deadline >= now + min_window`, so past the deadline none can follow.
        storage::get_chain(&env, params.order_chain_id).ok_or(AdManagerError::ChainNotSupported)?;
        ops::current_timing(&env, params.order_chain_id)?;
        // The order is real: its AD leaf is in a notarized order-chain root. Nothing settles, so
        // the nullifier is not consumed.
        Self::require_anchored(&env, params.order_chain_id, &target_root)?;
        let public_inputs =
            cross_contract::build_public_inputs(&env, &nullifier_hash, &target_root, &order_hash)?;
        cross_contract::verify_proof(
            &env,
            &proofbridge_core::escrow_ops::order_verifier(&env, &order_hash)?,
            &public_inputs,
            &proof,
        )?;

        storage::set_order_status(&env, &order_hash, Status::Cancelled);
        cross_contract::append_to_merkle(
            &env,
            &config.merkle_manager,
            &order_hash,
            LEAF_DOMAIN_CANCEL,
        )?;
        events::OrderCancelled {
            order_hash,
            by_evidence: false,
        }
        .publish(&env);
        storage::extend_instance_ttl(&env);
        Ok(())
    }

    /// Apply the settlement signer's re-pin consent (`approve_repin` on the order's registry): move
    /// an `Open` order's pin to another usable slot of the same signer, not past
    /// `deadline - claim_stagger` of this escrow's own route timing (the ad chain cannot read the
    /// order portal's; the two are linked from one manifest), (plan 12 D12, Q2). Permissionless; the
    /// consent names the order and both slots. The pin being left may have expired (the answer to a
    /// leaked key is kill, then re-pin); the order is stamped re-pinned either way, which the denial
    /// rule counts from then on: a re-pin refuses every pair signed under the old pin.
    pub fn repin_order(env: Env, params: OrderParams) -> Result<(), AdManagerError> {
        let config = storage::get_config(&env)?;
        let order_hash = Self::order_hash(&env, &config, &params);
        let order = storage::get_order(&env, &order_hash);
        if order.status != Status::Open {
            return Err(AdManagerError::OrderNotOpen);
        }
        let t = Self::order_timing(&env, &order_hash, params.order_chain_id)?;
        if env.ledger().timestamp() > params.deadline.saturating_sub(t.claim_stagger) {
            return Err(AdManagerError::OrderExpired);
        }
        let registry = storage::get_registry_at(&env, order.registry_epoch)
            .ok_or(AdManagerError::NoKeyRegistry)?;
        let signer = &params.ad_settlement_signer;
        let (from, to, nonce) =
            proofbridge_core::cross_contract::repin_approval(&env, &registry, signer, &order_hash);
        if nonce == 0 || from != order.pinned_slot {
            return Err(AdManagerError::NoRepin);
        }
        if !proofbridge_core::cross_contract::slot_usable(&env, &registry, signer, to) {
            return Err(AdManagerError::SlotNotUsable);
        }
        storage::set_pinned_slot(&env, &order_hash, to);
        events::OrderRepinned {
            order_hash,
            from_slot: from,
            to_slot: to,
        }
        .publish(&env);
        storage::extend_instance_ttl(&env);
        Ok(())
    }

    /// Settle the lock on a secret-free proof that the order leg already paid the maker (its
    /// SETTLED leaf under a root the anchor notarized). `Open` or `Claimed`; not window-gated
    /// (D3); consumes no nullifier — the terminal status is the replay guard.
    pub fn present_settled(
        env: Env,
        params: OrderParams,
        target_root: BytesN<32>,
        proof: Bytes,
    ) -> Result<(), AdManagerError> {
        let config = storage::get_config(&env)?;
        let order_hash = Self::order_hash(&env, &config, &params);
        Self::require_presentable(&env, &order_hash)?;
        Self::require_anchored(&env, params.order_chain_id, &target_root)?;

        let inputs = proofbridge_core::cross_contract::build_event_public_inputs(
            &env,
            &target_root,
            &order_hash,
            LEAF_DOMAIN_SETTLED,
        );
        cross_contract::verify_proof(
            &env,
            &proofbridge_core::escrow_ops::order_verifier(&env, &order_hash)?,
            &inputs,
            &proof,
        )?;

        // Evidence beats arbitration: if this order was disputed, that dispute ends here and the
        // bond settles on what the proof shows, not on whatever the arbiter had ruled.
        Self::close_dispute(&env, &order_hash, DisputeOutcome::TradeProceeds, &params)?;
        Self::fill(&env, &order_hash, &params.ad_settlement_signer, true);
        Self::pay_from_ad(&env, &config, &params, &order_hash)?;
        storage::extend_instance_ttl(&env);
        Ok(())
    }

    pub fn record_settled(env: Env, params: OrderParams) -> Result<(), AdManagerError> {
        let config = storage::get_config(&env)?;
        let order_hash = Self::order_hash(&env, &config, &params);
        ops::record_settled(&env, &config.merkle_manager, &order_hash).map_err(Into::into)
    }

    // =========================================================================
    // View Functions
    // =========================================================================

    /// BLSKeyRegistry revoke guard: true while the account has an order
    /// locked but not yet unlocked.

    fn pay_or_credit(
        env: &Env,
        w_native: &Address,
        recipient: &BytesN<32>,
        token: &BytesN<32>,
        amount: u128,
    ) {
        ops::pay_or_credit(env, w_native, recipient, token, amount)
    }

    /// Withdraw a credited balance. Permissionless: funds can only go to the credited recipient.
    ///
    /// Not pause-gated: a pause stops entries only, and this hands an already-credited balance to
    /// the account that owns it.
    pub fn claim(env: Env, recipient: BytesN<32>, token: BytesN<32>) -> Result<(), AdManagerError> {
        let config = storage::get_config(&env)?;
        ops::claim(&env, &config, recipient, token).map_err(Into::into)
    }

    pub fn has_open_positions(env: Env, account: BytesN<32>) -> bool {
        storage::get_in_flight(&env, &account) > 0
    }

    /// C-15: what `claim` would pay `recipient` in `token` right now.
    pub fn claimable(env: Env, recipient: BytesN<32>, token: BytesN<32>) -> u128 {
        storage::get_claimable(&env, &recipient, &token)
    }

    /// C-35: whether a proof's nullifier has been spent here.
    pub fn nullifier_used(env: Env, nullifier_hash: BytesN<32>) -> bool {
        storage::is_nullifier_used(&env, &nullifier_hash)
    }

    /// C-35: the account's open-position count (the EVM `inFlightOf`).
    pub fn in_flight_of(env: Env, account: BytesN<32>) -> u64 {
        storage::get_in_flight(&env, &account)
    }

    /// C-35: the peer token routed from `token` for `peer_chain_id`, if any.
    pub fn token_route(env: Env, token: BytesN<32>, peer_chain_id: u128) -> Option<BytesN<32>> {
        storage::get_token_route(&env, &token, peer_chain_id)
    }

    /// C-35: the key-registry epoch new locks are stamped with (#465).
    pub fn registry_epoch(env: Env) -> u32 {
        storage::get_registry_epoch(&env)
    }

    /// C-35: the key registry a given epoch pointed at.
    pub fn registry_at(env: Env, epoch: u32) -> Option<Address> {
        storage::get_registry_at(&env, epoch)
    }

    /// C-11: the dispute module this order was filed with, `None` if it never was.
    pub fn dispute_module_of(env: Env, order_hash: BytesN<32>) -> Option<Address> {
        storage::get_order_dispute_manager(&env, &order_hash)
    }

    /// Get available (unlocked) liquidity for an ad.
    pub fn available_liquidity(env: Env, ad_id: String) -> u128 {
        if let Some(ad) = storage::get_ad(&env, &ad_id) {
            ad.balance - ad.locked
        } else {
            0
        }
    }

    /// Get the latest merkle root.
    pub fn get_latest_merkle_root(env: Env) -> Result<BytesN<32>, AdManagerError> {
        let config = storage::get_config(&env)?;
        Ok(cross_contract::get_merkle_root(
            &env,
            &config.merkle_manager,
        ))
    }

    /// Get historical root at index.
    pub fn get_historical_root(env: Env, index: u128) -> Result<BytesN<32>, AdManagerError> {
        let config = storage::get_config(&env)?;
        Ok(cross_contract::get_merkle_root_at_index(
            &env,
            &config.merkle_manager,
            index,
        ))
    }

    /// Get merkle leaf count.
    pub fn get_merkle_leaf_count(env: Env) -> Result<u128, AdManagerError> {
        let config = storage::get_config(&env)?;
        Ok(cross_contract::get_merkle_width(
            &env,
            &config.merkle_manager,
        ))
    }

    /// Get ad details.
    pub fn get_ad(env: Env, ad_id: String) -> Option<Ad> {
        storage::get_ad(&env, &ad_id)
    }

    /// Get chain configuration.
    pub fn get_chain(env: Env, chain_id: u128) -> Option<ChainInfo> {
        storage::get_chain(&env, chain_id)
    }

    /// Get order status.
    pub fn get_order_status(env: Env, order_hash: BytesN<32>) -> Status {
        storage::get_order_status(&env, &order_hash)
    }

    /// The termination clocks for a peer chain, if set.
    pub fn timing_version(env: Env, chain_id: u128) -> u32 {
        storage::get_timing_version(&env, chain_id)
    }

    /// Any version's clocks; an order's own is `route_timing_at(chain, get_order(h).timing_version)`.
    pub fn route_timing_at(env: Env, chain_id: u128, version: u32) -> Option<RouteTiming> {
        storage::get_route_timing_at(&env, chain_id, version)
    }

    /// The notary the evidence paths read, if set.
    pub fn get_root_anchor(env: Env) -> Option<Address> {
        storage::get_root_anchor(&env)
    }

    /// The dispute module this escrow files to (2.3g). `None` = disputes unavailable here.
    pub fn get_dispute_manager(env: Env) -> Option<Address> {
        storage::get_dispute_manager(&env)
    }

    /// The open presentation window on an order, if any.
    pub fn get_claim(env: Env, order_hash: BytesN<32>) -> Option<ClaimRecord> {
        storage::get_claim(&env, &order_hash)
    }

    /// The order's leg: status plus the pause-counter snapshot its window is measured from.
    pub fn get_order(env: Env, order_hash: BytesN<32>) -> OrderRecord {
        storage::get_order(&env, &order_hash)
    }

    pub fn is_settled_recorded(env: Env, order_hash: BytesN<32>) -> bool {
        storage::is_settled_recorded(&env, &order_hash)
    }

    /// Get chain ID.
    pub fn get_chain_id(env: Env) -> Result<u128, AdManagerError> {
        let config = storage::get_config(&env)?;
        Ok(config.chain_id)
    }

    /// Get contract configuration.
    pub fn get_config(env: Env) -> Result<ContractConfig, AdManagerError> {
        storage::get_config(&env)
    }

    /// The BLS key registry `set_key_registry` installed, `None` before it. The deploy CLI reads
    /// this so a redeploy sends `set_key_registry` only when it would change something (#424).
    pub fn key_registry(env: Env) -> Option<Address> {
        storage::get_key_registry(&env)
    }

    // =========================================================================
    // Internal Helpers
    // =========================================================================

    /// The canonical 19-field order hash from this leg's params plus the ad-chain context.
    fn order_hash(env: &Env, config: &ContractConfig, params: &OrderParams) -> BytesN<32> {
        let contract_bytes = eip712::contract_address_to_bytes32(env);
        eip712::hash_order(env, params, config.chain_id, &contract_bytes)
    }

    /// The signed amount in ad-chain units — what the lock reserved and the payout releases.
    fn ad_amount(params: &OrderParams) -> Result<u128, AdManagerError> {
        proofbridge_core::decimal_scaling::scale(
            params.amount,
            params.order_decimals,
            params.ad_decimals,
        )
        .map_err(|e| AdManagerError::from(ops::Fault::from(e)))
    }

    /// Pay the bridger's recipient from the ad, in the units the lock reserved.
    fn pay_from_ad(
        env: &Env,
        config: &ContractConfig,
        params: &OrderParams,
        order_hash: &BytesN<32>,
    ) -> Result<(), AdManagerError> {
        let ad_amount = Self::ad_amount(params)?;
        let mut ad = storage::get_ad(env, &params.ad_id).ok_or(AdManagerError::AdNotFound)?;
        let ad_token = ad.token.clone();
        ad.locked -= ad_amount;
        let (net, protocol_fee) =
            Self::charge_fee(env, &mut ad, params, order_hash, ad_amount, false);
        storage::set_ad(env, &params.ad_id, &ad);
        Self::pay_net(
            env,
            config,
            &params.order_recipient,
            &ad_token,
            net,
            protocol_fee,
        );
        Ok(())
    }

    /// #586: take the order's fee (the bps the bridger deposited against, in the order) out of a
    /// released lock: the LP fee stays in the ad's balance, the rest leaves it. On a maker forfeit the
    /// LP share goes to the bridger instead (the maker found at fault keeps nothing). Returns the
    /// recipient's net and the protocol's fee.
    fn charge_fee(
        env: &Env,
        ad: &mut Ad,
        params: &OrderParams,
        order_hash: &BytesN<32>,
        ad_amount: u128,
        forfeit: bool,
    ) -> (u128, u128) {
        let lp_bps = if forfeit { 0 } else { params.lp_fee_bps };
        let (lp_fee, protocol_fee) =
            proofbridge_core::fees::split_fee(ad_amount, lp_bps, params.protocol_fee_bps);
        ad.balance -= ad_amount - lp_fee;
        events::FeeCharged {
            order_hash: order_hash.clone(),
            lp_fee,
            protocol_fee,
        }
        .publish(env);
        (ad_amount - lp_fee - protocol_fee, protocol_fee)
    }

    /// The recipient's net, then the protocol's fee (never owed without a pool: `set_fee_bps`).
    fn pay_net(
        env: &Env,
        config: &ContractConfig,
        recipient: &BytesN<32>,
        token: &BytesN<32>,
        net: u128,
        protocol_fee: u128,
    ) {
        Self::pay_or_credit(env, &config.w_native_token, recipient, token, net);
        if protocol_fee != 0 {
            if let Some(pool) = storage::get_fees(env).pool {
                Self::pay_or_credit(env, &config.w_native_token, &pool, token, protocol_fee);
            }
        }
    }

    // ---- termination core (2.3e), mirrored by the order-portal ----

    /// Close any dispute this evidence path has just overridden. A no-op when nothing was
    /// disputed — but every path that admits `Disputed` must call it, or the status leaves
    /// `Disputed`, `finalize_dispute` can never run again, and the bond is stranded for good.
    /// A bridger who filed while the maker denied the co-signed payout (the denial rule at the
    /// presentation cutoff) gets its bond back.
    fn close_dispute(
        env: &Env,
        order_hash: &BytesN<32>,
        outcome: DisputeOutcome,
        params: &OrderParams,
    ) -> Result<(), AdManagerError> {
        ops::close_dispute_by_evidence(
            env,
            &env.current_contract_address(),
            order_hash,
            outcome,
            || storage::get_ad(env, &params.ad_id).map(|ad| ad.maker),
            |maker| {
                let t = ops::order_timing(env, order_hash, params.order_chain_id)?;
                let cutoff = Self::presentation_cutoff(env, order_hash, params, &t);
                Ok(Self::co_sign_denied(env, maker, params, order_hash, cutoff))
            },
        )?;
        Ok(())
    }

    /// The order's two parties, as this chain knows them: whoever it would pay (returned, so an
    /// operator's call is recorded as its maker's). Filing and
    /// responding are both restricted to them (D11), and that restriction is what makes
    /// `filer_is_bridger` provable rather than inferred — with only two possible filers, "not the
    /// maker" and "is the bridger" are the same statement.
    ///
    /// The bridger side is resolved through the same conversion the payout uses, so the set of
    /// addresses that may file and the set that can be paid cannot drift apart.
    fn party_of(
        env: &Env,
        caller: &Address,
        ad: &Ad,
        bridger_side: &BytesN<32>,
    ) -> Result<Address, AdManagerError> {
        if *caller == ad.maker {
            return Ok(ad.maker.clone());
        }
        let bridger = proofbridge_core::token::bytes32_to_account_address(env, bridger_side)?;
        if *caller == bridger {
            return Ok(bridger);
        }
        // SANDBOX (operator): the ad's operator stands in for the maker.
        if ad.operator.as_ref() == Some(caller) {
            return Ok(ad.maker.clone());
        }
        Err(AdManagerError::NotAParty)
    }

    /// SANDBOX (operator): the ad's maker or its operator, authorized; anyone else is `NotMaker`.
    fn require_actor(ad: &Ad, caller: &Address) -> Result<(), AdManagerError> {
        if *caller != ad.maker && ad.operator.as_ref() != Some(caller) {
            return Err(AdManagerError::NotMaker);
        }
        caller.require_auth();
        Ok(())
    }

    /// The clocks of the version the order was locked under.
    fn order_timing(
        env: &Env,
        order_hash: &BytesN<32>,
        chain_id: u128,
    ) -> Result<RouteTiming, AdManagerError> {
        Ok(ops::order_timing(env, order_hash, chain_id)?)
    }

    fn require_min_window(env: &Env, chain_id: u128, deadline: u64) -> Result<u32, AdManagerError> {
        Ok(ops::require_min_window(env, chain_id, deadline)?)
    }

    fn require_reached(env: &Env, at: u64) -> Result<(), AdManagerError> {
        Ok(ops::require_reached(env, at)?)
    }

    fn require_status(
        env: &Env,
        order_hash: &BytesN<32>,
        expected: Status,
    ) -> Result<(), AdManagerError> {
        Ok(ops::require_status(env, order_hash, expected)?)
    }

    fn require_presentable(env: &Env, order_hash: &BytesN<32>) -> Result<(), AdManagerError> {
        Ok(ops::require_presentable(env, order_hash)?)
    }

    /// The co-signed unlock's status gate: `Open`, `Claimed` (the unlock is the presentation), or
    /// `Disputed` — a co-signed unlock is evidence, and evidence beats arbitration (2.3g D5).
    fn require_settleable(env: &Env, order_hash: &BytesN<32>) -> Result<(), AdManagerError> {
        match storage::get_order_status(env, order_hash) {
            Status::Open | Status::Claimed | Status::Disputed => Ok(()),
            _ => Err(AdManagerError::OrderNotOpen),
        }
    }

    fn window_end(env: &Env, order_hash: &BytesN<32>, deadline: u64, buffer: u64) -> u64 {
        ops::window_end(env, order_hash, deadline, buffer)
    }

    /// The first second the co-signed unlock is refused (2.3e D2): the window's end minus the
    /// margin, both from the order's own timing version `t`. The one formula behind the unlock's
    /// cutoff, the evidence close's bond rule and the cancel clock's denial read, so the three
    /// cannot drift. Once the order is `Claimed` the window's end is the claim's, and the deadline
    /// is not consulted.
    fn presentation_cutoff(
        env: &Env,
        order_hash: &BytesN<32>,
        params: &OrderParams,
        t: &RouteTiming,
    ) -> u64 {
        Self::window_end(env, order_hash, params.deadline, t.buffer).saturating_sub(t.margin)
    }

    /// Is the maker's halt in force.
    fn is_halted(env: &Env, maker: &Address) -> bool {
        storage::get_halt(env, maker).map_or(false, |h| h.halted)
    }

    /// #464: does the order chain's root verifier read a key registry other than this escrow's?
    /// A verifier that does not answer `registry()` is not a BLS co-signature verifier: no split.
    fn registry_split(env: &Env, order_chain_id: u128, expected: Option<&Address>) -> bool {
        let Some(verifier) = storage::get_root_verifier(env, order_chain_id) else {
            return false;
        };
        match proofbridge_core::cross_contract::verifier_registry(env, &verifier) {
            Some(theirs) => expected != Some(&theirs),
            None => false,
        }
    }

    /// Was this order's co-signed payout denied by a maker-side lever: the maker's halt in force now
    /// or at any point since the lock (a resume stamp at or after `locked_at`), the order chain's root
    /// verifier unset (`unlock` refuses `RootVerifierNotSet`), a registry split, the order's pinned
    /// slot expiring at or before `until`, the payout's own cutoff, inclusive (`expired_at`, plan 12 C:
    /// a kill or a shorten of that slot counts, a rotation of any other slot does not, since no other
    /// slot can co-sign the ad leg; for the cancel path the cutoff is the presentation cutoff, the
    /// first second the unlock is refused, so a slot expiring exactly there still counts: one second
    /// conservative, which only lengthens the maker's own refund, never moves a payout), or the pin
    /// moved by a re-pin (`repin_order` refuses every pair signed under the old pin, and the slot
    /// left behind may be dead, so the stamp denies on its own). The lock refused a dead slot and a
    /// re-pin lands on a usable one, so any expiry the rule sees is after the lock. Every reference
    /// is one the chain stamped (the lock)
    /// or the caller derives from the signed deadline, never one the maker can choose later. No
    /// registry wired means no lever 2 to read.
    fn co_sign_denied(
        env: &Env,
        maker: &Address,
        params: &OrderParams,
        order_hash: &BytesN<32>,
        until: u64,
    ) -> bool {
        let order = storage::get_order(env, order_hash);
        // A re-pin is the maker side's lever: it refused every pair under the old pin, and the slot
        // it left may have died since. Denied for the rest of the order's life.
        if order.repinned {
            return true;
        }
        // A halt in force at any point since the lock: still on, or resumed at or after it (a halt
        // from before the lock counts too: the lock never reads it).
        if let Some(h) = storage::get_halt(env, maker) {
            if h.halted || h.last_resumed_at >= order.locked_at {
                return true;
            }
        }
        // An unset verifier refuses every co-signed unlock: deny. So does a verifier changed after
        // the lock's second (set or repointed): the gap it opened in the co-signed path counts for
        // the rest of the order's life, however it ended.
        if storage::get_root_verifier(env, params.order_chain_id).is_none()
            || storage::get_root_verifier_changed_at(env, params.order_chain_id) > order.locked_at
        {
            return true;
        }
        // #465: the registry the order was locked under, not the live one: a migration mid-order
        // would otherwise read a registry that never saw the kill.
        let Some(registry) = storage::get_registry_at(env, order.registry_epoch) else {
            return false;
        };
        // #464: a verifier on another registry co-signs against keys this one never sees: deny.
        if Self::registry_split(env, params.order_chain_id, Some(&registry)) {
            return true;
        }
        // D16: the order's life as a payout ends at the payout's own cutoff — the presentation
        // cutoff for a cancel, the challenge deadline for a dispute — which the caller passes in;
        // the bound is plain time. Plan 12 C: only the pinned slot can co-sign the ad leg, and the
        // lock refused a dead one (a re-pin refuses to leave one), so its own expiry is the one that
        // counts; a rotation of any other slot denies nothing.
        let e = proofbridge_core::cross_contract::expired_at(
            env,
            &registry,
            &params.ad_settlement_signer,
            order.pinned_slot,
        );
        e != 0 && e <= until
    }

    /// The one cancel clock `finalize_cancel` waits on and `cancel_finalizes_at` reports: the claim
    /// window's end, plus the evidence grace when the co-signed payout was denied (#422).
    fn cancel_end(
        env: &Env,
        maker: &Address,
        params: &OrderParams,
        order_hash: &BytesN<32>,
        t: &RouteTiming,
    ) -> Result<u64, AdManagerError> {
        // Only reached while `Claimed`, so the window's end is the claim's own `finalize_at`.
        let end = Self::window_end(env, order_hash, params.deadline, t.buffer);
        let cutoff = Self::presentation_cutoff(env, order_hash, params, t);
        if !Self::co_sign_denied(env, maker, params, order_hash, cutoff) {
            return Ok(end);
        }
        let grace = Self::evidence_grace(env, order_hash, params.order_chain_id, t.buffer)?;
        Ok(end.saturating_add(grace))
    }

    /// The one dispute clock `finalize_dispute` waits on and `dispute_finalizes_at` reports.
    fn dispute_end(
        env: &Env,
        maker: &Address,
        params: &OrderParams,
        order_hash: &BytesN<32>,
        outcome: DisputeOutcome,
    ) -> Result<u64, AdManagerError> {
        let until = ops::dispute_challenge_deadline(env, order_hash)?;
        if outcome == DisputeOutcome::MakerForfeit
            || !Self::co_sign_denied(env, maker, params, order_hash, until)
        {
            return Ok(until);
        }
        let buffer = Self::order_timing(env, order_hash, params.order_chain_id)?.buffer;
        let grace = Self::evidence_grace(env, order_hash, params.order_chain_id, buffer)?;
        Ok(until.saturating_add(grace))
    }

    /// How long a denied order's cancel waits past its window: the order chain's anchor delay (the
    /// floor before a SETTLED root from there is usable here) plus the route's buffer (the allowance
    /// the route already gives a presenter for anchor cadence and submission). With no anchor wired
    /// there is no evidence path either; the buffer alone then bounds the wait. The delay is
    /// `max(at lock, current)`: raising it lengthens every pending grace, lowering it shortens none.
    fn evidence_grace(
        env: &Env,
        order_hash: &BytesN<32>,
        order_chain_id: u128,
        buffer: u64,
    ) -> Result<u64, AdManagerError> {
        let snapshot = u64::from(storage::get_order(env, order_hash).anchor_delay);
        let delay = Self::anchor_delay_now(env, order_chain_id)?.max(snapshot);
        Ok(delay.saturating_add(buffer))
    }

    /// The order chain's anchor delay as wired now (0 with no anchor). An anchor that does not
    /// answer is a refusal, as on EVM, never a shorter wait.
    fn anchor_delay_now(env: &Env, order_chain_id: u128) -> Result<u64, AdManagerError> {
        match storage::get_root_anchor(env) {
            None => Ok(0),
            Some(a) => proofbridge_core::cross_contract::anchor_delay(env, &a, order_chain_id)
                .ok_or(AdManagerError::AnchorDelayUnreadable),
        }
    }

    fn require_finalizable(
        env: &Env,
        order_hash: &BytesN<32>,
        buffer: u64,
    ) -> Result<(), AdManagerError> {
        Ok(ops::require_finalizable(env, order_hash, buffer)?)
    }

    fn require_anchored(
        env: &Env,
        chain_id: u128,
        root: &BytesN<32>,
    ) -> Result<(), AdManagerError> {
        Ok(ops::require_anchored(env, chain_id, root)?)
    }

    fn open_claim(env: &Env, order_hash: &BytesN<32>, finalize_at: u64) {
        ops::open_claim(env, order_hash, finalize_at)
    }

    fn fill(env: &Env, order_hash: &BytesN<32>, account: &BytesN<32>, by_evidence: bool) {
        ops::fill(env, order_hash, account, by_evidence)
    }

    fn cancel(env: &Env, order_hash: &BytesN<32>, account: &BytesN<32>, by_evidence: bool) {
        ops::cancel(env, order_hash, account, by_evidence)
    }

    /// Verify the signed `ad_decimals` matches the ad-chain token's on-chain
    /// decimals. Guards against decimal spoofing that would otherwise let a
    /// malicious relayer forge a scale factor.
    fn assert_ad_decimals(
        env: &Env,
        params: &OrderParams,
        w_native_addr: &Address,
    ) -> Result<(), AdManagerError> {
        let on_chain = proofbridge_core::token::token_decimals_bytes32(
            env,
            &params.ad_chain_token,
            w_native_addr,
        )?;
        if on_chain != params.ad_decimals {
            return Err(AdManagerError::AdDecimalsMismatch);
        }
        Ok(())
    }
}

#[cfg(test)]
mod test;
