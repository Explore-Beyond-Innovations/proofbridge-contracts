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
//! ## Termination
//!
//! This leg runs on its own clock and reads no other chain. The co-signed `unlock` is accepted
//! strictly before the deadline. From the deadline anyone may `claim_cancel` (the refund request);
//! the wait starts at the request and lasts the route's `buffer`; `finalize_cancel` then returns
//! the lock to the ad. During the wait anyone may `dispute` with a bond. The arbiter can only grant
//! an extension in which `unlock` is accepted again; it never moves funds.
//!
//! ```text
//!   None ──lock──▶ Open ──claim_cancel──▶ Claimed ──finalize_cancel──▶ Cancelled
//!                   │                       │ dispute                     ▲
//!                   └──unlock──▶ Filled ◀── Disputed ──finalize_dispute───┘
//!                                 (unlock inside a granted extension)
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

use proofbridge_core::cross_contract::LEAF_DOMAIN_ORDER;
use proofbridge_core::escrow_ops as ops;
use soroban_sdk::{contract, contractimpl, Address, Bytes, BytesN, Env, IntoVal, String, Symbol};

pub use errors::AdManagerError;
pub use types::{
    Ad, ChainInfo, ClaimRecord, ContractConfig, DisputeOutcome, FeeConfig, Halt, OrderParams,
    OrderRecord, RouteTiming, Status, NATIVE_TOKEN_ADDRESS,
};

soroban_sdk::contractmeta!(
    key = "Description",
    val = "ProofBridge AdManager: maker ads and the ad side's escrow"
);
soroban_sdk::contractmeta!(
    key = "source_repo",
    val = "github:Explore-Beyond-Innovations/proofbridge-contracts"
);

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
            verifier,
            merkle_manager,
            w_native_token,
            chain_id,
        };
        storage::set_config(&env, &config);
        storage::set_initialized(&env);

        events::Initialized {
            admin: admin.clone(),
            verifier: config.verifier.clone(),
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
        Ok(ops::accept_admin(&env, &mut config, pending)?)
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
    /// the bypass if still open. Executable by anyone after its delay
    /// (`timelock::delay_of`) by calling the function itself.
    pub fn propose_action(
        env: Env,
        fn_name: Symbol,
        args: Bytes,
    ) -> Result<BytesN<32>, AdManagerError> {
        let config = storage::get_config(&env)?;
        config.admin.require_auth();
        let id = ops::propose_action(&env, fn_name, args)?;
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

    /// Wire `chain_id`'s root verifier. Onto a paused route it waits 24 hours, otherwise the long
    /// delay. Once the timelock is active the module must accept `sample_root` (a root a trade
    /// already paid under here) with `sample_envelope`; ignored while no trade has paid on the route.
    pub fn set_root_verifier(
        env: Env,
        chain_id: u128,
        module: Address,
        sample_root: BytesN<32>,
        sample_envelope: Bytes,
    ) -> Result<(), AdManagerError> {
        let config = storage::get_config(&env)?;
        ops::set_root_verifier_gated(
            &env,
            &config.admin,
            chain_id,
            module,
            sample_root,
            sample_envelope,
        )?;
        Ok(())
    }

    /// Unwire `chain_id`'s root verifier, instantly (the brake). The route is paused: its unlocks
    /// fail closed, nothing on it finalizes, and any pending proposal to wire one is void. Nothing
    /// finalizes for one more extension period after a verifier is back.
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

    /// Whether the brake removed `chain_id`'s verifier and none is back yet.
    pub fn route_paused(env: Env, chain_id: u128) -> bool {
        storage::is_route_paused(&env, chain_id)
    }

    /// Until when nothing on the route finalizes: `u64::MAX` while paused, then one extension
    /// period after a verifier is back. 0 for a route never paused.
    pub fn route_held_until(env: Env, chain_id: u128) -> u64 {
        ops::route_held_until(&env, chain_id)
    }

    /// When a verifier last came back onto the route after a pause; 0 if it never did.
    pub fn root_verifier_back_at(env: Env, chain_id: u128) -> u64 {
        storage::get_verifier_back_at(&env, chain_id).unwrap_or(0)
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
        if proofbridge_core::timelock::is_active(&env) {
            return Err(AdManagerError::WiredAtDeploy);
        }
        config.admin.require_auth();
        storage::set_dispute_manager(&env, &manager);
        storage::extend_instance_ttl(&env);
        events::DisputeManagerSet { manager }.publish(&env);
        Ok(())
    }

    /// The order hash this leg computes for these params — what the dispute module is keyed by.
    pub fn hash_order(env: Env, params: OrderParams) -> Result<BytesN<32>, AdManagerError> {
        let config = storage::get_config(&env)?;
        Ok(Self::order_hash(&env, &config, &params))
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

    /// Create a new liquidity ad and return its id, worked out from `creator` and `salt`.
    pub fn create_ad(
        env: Env,
        creator: Address,
        salt: BytesN<32>,
        ad_token: BytesN<32>,
        initial_amount: u128,
        order_chain_id: u128,
        ad_recipient: BytesN<32>,
        settlement_signer: BytesN<32>,
    ) -> Result<String, AdManagerError> {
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
        let ad_id = proofbridge_core::ad_id::derive(
            &env,
            &proofbridge_core::eip712::address_to_bytes32(&env, &creator),
            &salt,
        );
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
        Ok(ad_id)
    }

    /// Stop new locks against every ad `maker` owns (the custody key's brake on its agent).
    /// Instant, never pause-gated, idempotent. An order already locked stays payable: the bridger's
    /// deposit is committed on the order chain, so the co-signed unlock cannot be switched off here.
    pub fn halt_settlement(env: Env, maker: Address) -> Result<(), AdManagerError> {
        maker.require_auth();
        storage::set_halt(&env, &maker, &Halt { halted: true });
        events::SettlementHalted {
            maker: maker.clone(),
        }
        .publish(&env);
        storage::extend_instance_ttl(&env);
        Ok(())
    }

    /// Lift the maker's halt; locks resume in the same ledger.
    pub fn resume_settlement(env: Env, maker: Address) -> Result<(), AdManagerError> {
        maker.require_auth();
        if !Self::is_halted(&env, &maker) {
            return Err(AdManagerError::NotHalted);
        }
        storage::set_halt(&env, &maker, &Halt { halted: false });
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

    /// When `finalize_dispute` can run: the later of the request's end and the dispute's end. 0
    /// when the order is not `Disputed`.
    pub fn dispute_finalizes_at(env: Env, params: OrderParams) -> Result<u64, AdManagerError> {
        let config = storage::get_config(&env)?;
        let order_hash = Self::order_hash(&env, &config, &params);
        if storage::get_order_status(&env, &order_hash) != Status::Disputed {
            return Ok(0);
        }
        Ok(ops::dispute_finalizes_at(
            &env,
            &order_hash,
            params.order_chain_id,
        )?)
    }

    /// When a requested cancel finalizes: the request's end. 0 when the order is not `Claimed`.
    pub fn cancel_finalizes_at(env: Env, params: OrderParams) -> Result<u64, AdManagerError> {
        let config = storage::get_config(&env)?;
        let order_hash = Self::order_hash(&env, &config, &params);
        if storage::get_order_status(&env, &order_hash) != Status::Claimed {
            return Ok(0);
        }
        Ok(ops::claim_end(&env, &order_hash)
            .max(ops::route_held_until(&env, params.order_chain_id)))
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
        // The maker's halt refuses new locks; orders already locked stay payable.
        if Self::is_halted(&env, &ad.maker) {
            return Err(AdManagerError::Halted);
        }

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
        // 2.3e D5: the window bound; no lock can follow the deadline.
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
            signer_slot,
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
        prev_root: BytesN<32>,
        proof: Bytes,
        cosig_data: Bytes,
    ) -> Result<(), AdManagerError> {
        let config = storage::get_config(&env)?;

        // Permissionless (EVM parity): the recipient is hash-bound, so anyone may submit. Decimals
        // were checked at the lock; the payout scales by the signed, hash-bound values.

        let contract_bytes = eip712::contract_address_to_bytes32(&env);
        let order_hash = eip712::hash_order(&env, &params, config.chain_id, &contract_bytes);

        // A spent nullifier is named first, as on EVM: a second unlock says so on any leg.
        if storage::is_nullifier_used(&env, &nullifier_hash) {
            return Err(AdManagerError::NullifierUsed);
        }
        // One limit for both sides: strictly before the deadline. After it only the extension a
        // "yes" ruling granted lets the package unlock.
        let gate = ops::unlock_gate(&env, &order_hash, params.deadline, params.order_chain_id)?;
        if gate == ops::UnlockGate::NotOpen {
            return Err(AdManagerError::OrderNotOpen);
        }
        if gate == ops::UnlockGate::Expired {
            return Err(AdManagerError::OrderExpired);
        }
        let disputed = gate == ops::UnlockGate::Extended;
        let order = storage::get_order(&env, &order_hash);

        // The linked root: the proof ties `target_root` to an older root of the order chain's tree,
        // and that older root must be one this escrow already accepted (or the genesis root).
        ops::require_root_accepted(&env, params.order_chain_id, &prev_root)?;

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
            order.pinned_slot,
            // A re-pin adds a slot, it never removes one: the slot pinned at lock still settles.
            if order.repinned {
                order.prev_slot
            } else {
                order.pinned_slot
            },
            // A key that was good at the lock stays good for this order.
            order.locked_at,
            &nullifier_hash,
            proofbridge_core::cross_contract::ENVELOPE_SIDE_AD,
            &prev_root,
            &cosig_data,
        ) {
            return Err(AdManagerError::RootNotValid);
        }

        let public_inputs = cross_contract::build_public_inputs(
            &env,
            &nullifier_hash,
            &target_root,
            &order_hash,
            &prev_root,
        )?;
        cross_contract::verify_proof(&env, &config.verifier, &public_inputs, &proof)?;

        storage::set_nullifier_used(&env, &nullifier_hash);
        // A trade paid under this root: it joins the book.
        ops::accept_root(&env, params.order_chain_id, &target_root);
        ops::fill(&env, &order_hash, &params.ad_settlement_signer);
        // The package collected inside the extension: the dispute ends here, the bond goes back.
        if disputed {
            ops::settle_bond(&env, &env.current_contract_address(), &order_hash, None)?;
        }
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
    // Termination — this chain's own clock
    // =========================================================================

    /// Request the lock back, from the deadline. Permissionless. The wait starts now and lasts the
    /// order's buffer, so a late request still leaves the whole wait to object in.
    pub fn claim_cancel(env: Env, params: OrderParams) -> Result<(), AdManagerError> {
        let config = storage::get_config(&env)?;
        let order_hash = Self::order_hash(&env, &config, &params);
        ops::request_refund(&env, &order_hash, params.order_chain_id, params.deadline)?;
        storage::extend_instance_ttl(&env);
        Ok(())
    }

    // =========================================================================
    // Disputes: an objection to a cancel request
    // =========================================================================

    /// Object to an open cancel request ("the maker was already paid on the order chain"), posting
    /// the route's bond. Anyone may file. With no request open yet, this opens it and objects in
    /// the one call. The bond goes straight to the module; this escrow never holds it.
    pub fn dispute(
        env: Env,
        params: OrderParams,
        filer: Address,
        evidence: BytesN<32>,
    ) -> Result<u128, AdManagerError> {
        let config = storage::get_config(&env)?;
        let order_hash = Self::order_hash(&env, &config, &params);
        // p117: the filer signs here, at the root, so a wallet's simulation can record the module's
        // nested auth and the bond's transfer under it.
        filer.require_auth();
        if storage::get_order_status(&env, &order_hash) == Status::Open {
            ops::request_refund(&env, &order_hash, params.order_chain_id, params.deadline)?;
        }
        let ad = storage::get_ad(&env, &params.ad_id).ok_or(AdManagerError::AdNotFound)?;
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
            &filer,
            &evidence,
            &bond_token,
            Self::ad_amount(&params)?,
        )?;
        storage::extend_instance_ttl(&env);
        Ok(bond)
    }

    /// The dispute is over and the cancel goes ahead: release the lock and route the bond.
    pub fn finalize_dispute(env: Env, params: OrderParams) -> Result<(), AdManagerError> {
        let config = storage::get_config(&env)?;
        let order_hash = Self::order_hash(&env, &config, &params);
        let outcome = ops::require_dispute_finalizable(&env, &order_hash, params.order_chain_id)?;

        let ad_amount = Self::ad_amount(&params)?;
        let mut ad = storage::get_ad(&env, &params.ad_id).ok_or(AdManagerError::AdNotFound)?;
        ad.locked -= ad_amount;
        storage::set_ad(&env, &params.ad_id, &ad);

        ops::cancel(&env, &order_hash, &params.ad_settlement_signer);
        // The bond follows the answer. "No": the objection only delayed the maker, so the bond pays
        // the maker. "Yes" or no answer: back to the objector.
        let to = (outcome == DisputeOutcome::MutualRefund).then(|| ad.maker.clone());
        ops::settle_bond(&env, &env.current_contract_address(), &order_hash, to)?;
        events::LockCancelled {
            order_hash: order_hash.clone(),
            ad_id: params.ad_id,
            amount: ad_amount,
        }
        .publish(&env);
        events::DisputeFinalized {
            order_hash,
            outcome,
        }
        .publish(&env);
        storage::extend_instance_ttl(&env);
        Ok(())
    }

    /// After a wait nobody objected in: release the lock and mark `Cancelled`. Nothing is broadcast.
    pub fn finalize_cancel(env: Env, params: OrderParams) -> Result<(), AdManagerError> {
        let config = storage::get_config(&env)?;
        let order_hash = Self::order_hash(&env, &config, &params);
        // `Claimed`, and the request's wait over: a disputed leg is not `Claimed`.
        ops::require_finalizable(&env, &order_hash, params.order_chain_id)?;

        let ad_amount = Self::ad_amount(&params)?;
        let mut ad = storage::get_ad(&env, &params.ad_id).ok_or(AdManagerError::AdNotFound)?;
        ad.locked -= ad_amount;
        storage::set_ad(&env, &params.ad_id, &ad);

        ops::cancel(&env, &order_hash, &params.ad_settlement_signer);

        events::LockCancelled {
            order_hash,
            ad_id: params.ad_id,
            amount: ad_amount,
        }
        .publish(&env);
        storage::extend_instance_ttl(&env);
        Ok(())
    }

    /// Apply the settlement signer's re-pin consent (`approve_repin` on the order's registry): add
    /// another usable slot of the same signer to an `Open` order, before its deadline (the one
    /// collection limit).
    /// Permissionless; the consent names the order and both slots. The slot pinned at lock still
    /// settles the order, so a re-pin cancels nothing the bridger already holds. One per order.
    pub fn repin_order(env: Env, params: OrderParams) -> Result<(), AdManagerError> {
        let config = storage::get_config(&env)?;
        let order_hash = Self::order_hash(&env, &config, &params);
        let order = storage::get_order(&env, &order_hash);
        if order.status != Status::Open {
            return Err(AdManagerError::OrderNotOpen);
        }
        if env.ledger().timestamp() >= params.deadline {
            return Err(AdManagerError::OrderExpired);
        }
        let registry = storage::get_registry_at(&env, order.registry_epoch)
            .ok_or(AdManagerError::NoKeyRegistry)?;
        let signer = &params.ad_settlement_signer;
        let (from, to, nonce) =
            proofbridge_core::cross_contract::repin_approval(&env, &registry, signer, &order_hash);
        if order.repinned || nonce == 0 || from != order.pinned_slot {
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

    /// Whether `root` may be an unlock's older root for `chain_id`: the genesis root, or a root a
    /// trade already paid under here.
    pub fn is_root_accepted(env: Env, chain_id: u128, root: BytesN<32>) -> bool {
        ops::root_accepted(&env, chain_id, &root)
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
        let (net, protocol_fee) = Self::charge_fee(env, &mut ad, params, order_hash, ad_amount);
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
    /// released lock: the LP fee stays in the ad's balance, the rest leaves it. Returns the
    /// recipient's net and the protocol's fee.
    fn charge_fee(
        env: &Env,
        ad: &mut Ad,
        params: &OrderParams,
        order_hash: &BytesN<32>,
        ad_amount: u128,
    ) -> (u128, u128) {
        let (lp_fee, protocol_fee) = proofbridge_core::fees::split_fee(
            ad_amount,
            params.lp_fee_bps,
            params.protocol_fee_bps,
        );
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

    /// SANDBOX (operator): the ad's maker or its operator, authorized; anyone else is `NotMaker`.
    fn require_actor(ad: &Ad, caller: &Address) -> Result<(), AdManagerError> {
        if *caller != ad.maker && ad.operator.as_ref() != Some(caller) {
            return Err(AdManagerError::NotMaker);
        }
        caller.require_auth();
        Ok(())
    }

    fn require_min_window(env: &Env, chain_id: u128, deadline: u64) -> Result<u32, AdManagerError> {
        Ok(ops::require_min_window(env, chain_id, deadline)?)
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
