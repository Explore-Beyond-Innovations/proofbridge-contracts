//! OrderPortal Contract for Stellar/Soroban
//!
//! This contract allows bridgers to open cross-chain orders by depositing tokens.
//! Makers (ad creators) later unlock those funds with proofs on this chain.
//!
//! ## Cross-Chain Compatibility
//!
//! Order hashes are computed using EIP-712 encoding to ensure cross-chain
//! compatibility.
//!
//! ## Termination
//!
//! This leg runs on its own clock and reads no other chain. The maker's co-signed `unlock` is
//! accepted strictly before the deadline. From the deadline anyone may `claim_refund` (the refund
//! request); the wait starts at the request and lasts the route's `buffer`; `finalize_refund` then
//! returns the deposit to the bridger. During the wait anyone may `dispute` with a bond. The
//! arbiter can only grant an extension in which `unlock` is accepted again; it never moves funds.
//!
//! ```text
//!   None ──create──▶ Open ──claim_refund──▶ Claimed ──finalize_refund──▶ Cancelled (refund)
//!                     │                       │ dispute                     ▲
//!                     └──unlock──▶ Filled ◀── Disputed ──finalize_dispute───┘
//!                                   (unlock inside a granted extension)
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

use proofbridge_core::cross_contract::LEAF_DOMAIN_AD;
use proofbridge_core::escrow_ops as ops;
use proofbridge_core::timing;
use proofbridge_core::types::DisputeOutcome;
use soroban_sdk::{contract, contractimpl, Address, Bytes, BytesN, Env, IntoVal, Symbol};

pub use errors::OrderPortalError;
pub use types::{
    ChainInfo, ClaimRecord, ContractConfig, OrderParams, OrderRecord, RouteTiming, Status,
    NATIVE_TOKEN_ADDRESS,
};

soroban_sdk::contractmeta!(
    key = "Description",
    val = "ProofBridge OrderPortal: the order side's escrow"
);
soroban_sdk::contractmeta!(
    key = "source_repo",
    val = "github:Explore-Beyond-Innovations/proofbridge-contracts"
);

// =============================================================================
// Contract Definition
// =============================================================================

#[contract]
pub struct OrderPortalContract;

#[contractimpl]
impl OrderPortalContract {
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
    ) -> Result<(), OrderPortalError> {
        if storage::is_initialized(&env) {
            return Err(OrderPortalError::AlreadyInitialized);
        }

        if admin == env.current_contract_address() {
            return Err(OrderPortalError::ZeroAddress);
        }

        let config = ContractConfig {
            admin: admin.clone(),
            verifier,
            merkle_manager,
            w_native_token,
            chain_id,
        };
        storage::set_config(&env, &config);
        storage::set_initialized(&env);

        storage::extend_instance_ttl(&env);
        Ok(())
    }

    // =========================================================================
    // Admin Functions
    // =========================================================================

    pub fn pause(env: Env) -> Result<(), OrderPortalError> {
        let config = storage::get_config(&env)?;
        config.admin.require_auth();
        ops::pause(&env, &config);
        Ok(())
    }

    pub fn unpause(env: Env) -> Result<(), OrderPortalError> {
        let config = storage::get_config(&env)?;
        config.admin.require_auth();
        ops::unpause(&env, &config);
        Ok(())
    }

    pub fn transfer_admin(env: Env, to: Address) -> Result<(), OrderPortalError> {
        let config = storage::get_config(&env)?;
        config.admin.require_auth();
        ops::transfer_admin(&env, &config, to);
        Ok(())
    }

    pub fn accept_admin(env: Env) -> Result<(), OrderPortalError> {
        let pending = ops::pending_admin(&env)?;
        pending.require_auth();
        let mut config = storage::get_config(&env)?;
        Ok(ops::accept_admin(&env, &mut config, pending)?)
    }

    // =========================================================================
    // Admin Functions - Chains
    // =========================================================================

    // ── the 24-hour delay (#586) ─────────────────────────────────────────

    /// Close the setup bypass for good. Admin only; not itself delayed.
    pub fn activate_timelock(env: Env) -> Result<(), OrderPortalError> {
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
    ) -> Result<BytesN<32>, OrderPortalError> {
        let config = storage::get_config(&env)?;
        config.admin.require_auth();
        let id = ops::propose_action(&env, fn_name, args)?;
        storage::extend_instance_ttl(&env);
        Ok(id)
    }

    /// Drop a pending proposal. Admin only.
    pub fn cancel_action(env: Env, id: BytesN<32>) -> Result<(), OrderPortalError> {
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

    /// Configure a destination (ad) chain.
    pub fn set_chain(
        env: Env,
        ad_chain_id: u128,
        ad_manager: BytesN<32>,
    ) -> Result<(), OrderPortalError> {
        let config = storage::get_config(&env)?;
        proofbridge_core::timelock::gate(
            &env,
            &config.admin,
            "set_chain",
            (ad_chain_id, ad_manager.clone()).into_val(&env),
        )?;

        // A stored entry is what makes the chain supported, so it must name a counterpart.
        if auth::is_zero_bytes32(&ad_manager) {
            return Err(OrderPortalError::ZeroAddress);
        }

        let chain_info = ChainInfo {
            ad_manager: ad_manager.clone(),
        };
        storage::set_chain(&env, ad_chain_id, &chain_info);

        events::ChainSet {
            chain_id: ad_chain_id,
            ad_manager: ad_manager.clone(),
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
    ) -> Result<(), OrderPortalError> {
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
    pub fn unset_root_verifier(env: Env, chain_id: u128) -> Result<(), OrderPortalError> {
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

    /// Set the termination clocks for a peer chain (2.3e D6). Validated; unset fails closed.
    pub fn set_route_timing(
        env: Env,
        chain_id: u128,
        timing: RouteTiming,
    ) -> Result<(), OrderPortalError> {
        let config = storage::get_config(&env)?;
        proofbridge_core::timelock::gate(
            &env,
            &config.admin,
            "set_route_timing",
            (chain_id, timing.clone()).into_val(&env),
        )?;
        Ok(ops::set_route_timing(&env, chain_id, timing)?)
    }

    /// The order hash this leg computes for these params — what the dispute module is keyed by.
    /// Set the dispute module this escrow files to. Setup only: fixed once the timelock is active.
    /// Unset means objections are unavailable here.
    pub fn set_dispute_manager(env: Env, manager: Address) -> Result<(), OrderPortalError> {
        let config = storage::get_config(&env)?;
        if proofbridge_core::timelock::is_active(&env) {
            return Err(OrderPortalError::WiredAtDeploy);
        }
        config.admin.require_auth();
        storage::set_dispute_manager(&env, &manager);
        storage::extend_instance_ttl(&env);
        events::DisputeManagerSet { manager }.publish(&env);
        Ok(())
    }

    pub fn hash_order(env: Env, params: OrderParams) -> Result<BytesN<32>, OrderPortalError> {
        let config = storage::get_config(&env)?;
        Ok(Self::order_hash(&env, &config, &params))
    }

    pub fn remove_chain(env: Env, ad_chain_id: u128) -> Result<(), OrderPortalError> {
        let config = storage::get_config(&env)?;
        proofbridge_core::timelock::gate(
            &env,
            &config.admin,
            "remove_chain",
            (ad_chain_id,).into_val(&env),
        )?;

        storage::remove_chain(&env, ad_chain_id);

        events::ChainSet {
            chain_id: ad_chain_id,
            ad_manager: BytesN::from_array(&env, &[0u8; 32]),
            supported: false,
        }
        .publish(&env);

        storage::extend_instance_ttl(&env);
        Ok(())
    }

    // =========================================================================
    // Admin Functions - Token Routes
    // =========================================================================

    /// Set a token route for a destination chain.
    pub fn set_token_route(
        env: Env,
        order_token: BytesN<32>,
        ad_chain_id: u128,
        ad_token: BytesN<32>,
    ) -> Result<(), OrderPortalError> {
        let config = storage::get_config(&env)?;
        proofbridge_core::timelock::gate(
            &env,
            &config.admin,
            "set_token_route",
            (order_token.clone(), ad_chain_id, ad_token.clone()).into_val(&env),
        )?;

        if auth::is_zero_bytes32(&order_token) || auth::is_zero_bytes32(&ad_token) {
            return Err(OrderPortalError::RoutesZeroAddress);
        }

        storage::get_chain(&env, ad_chain_id).ok_or(OrderPortalError::AdChainNotSupported)?;

        storage::set_token_route(&env, &order_token, ad_chain_id, &ad_token);

        events::TokenRouteSet {
            order_token: order_token.clone(),
            ad_token: ad_token.clone(),
            ad_chain_id,
        }
        .publish(&env);

        storage::extend_instance_ttl(&env);
        Ok(())
    }

    /// Remove a token route.
    pub fn remove_token_route(
        env: Env,
        order_token: BytesN<32>,
        ad_chain_id: u128,
    ) -> Result<(), OrderPortalError> {
        let config = storage::get_config(&env)?;
        proofbridge_core::timelock::gate(
            &env,
            &config.admin,
            "remove_token_route",
            (order_token.clone(), ad_chain_id).into_val(&env),
        )?;

        storage::remove_token_route(&env, &order_token, ad_chain_id);

        events::TokenRouteRemoved {
            order_token: order_token.clone(),
            ad_chain_id,
        }
        .publish(&env);

        storage::extend_instance_ttl(&env);
        Ok(())
    }

    // =========================================================================
    // Bridger Functions - Create Order
    // =========================================================================

    /// Create and fund an order.
    ///
    /// Bridger deposits tokens and creates an order that can be unlocked
    /// by a maker with a ZK proof on this chain.
    pub fn create_order(env: Env, params: OrderParams) -> Result<BytesN<32>, OrderPortalError> {
        // The one entry here: a pause stops new orders, never exits.
        if storage::is_paused(&env) {
            return Err(OrderPortalError::ContractPaused);
        }
        let config = storage::get_config(&env)?;

        // Validate order parameters (incl. decimal range ≤ MAX).
        validation::validate_order(&env, &params)?;
        // Verify signed orderDecimals matches on-chain token decimals.
        Self::assert_order_decimals(&env, &params, &config.w_native_token)?;
        // 2.3e D5: the window bound.
        let timing_version = Self::require_min_window(&env, params.ad_chain_id, params.deadline)?;

        let order_hash = Self::order_hash(&env, &config, &params);

        if storage::get_order_status(&env, &order_hash) != Status::None {
            return Err(OrderPortalError::OrderExists);
        }

        let bridger_addr = token::bytes32_to_account_address(&env, &params.bridger)?;

        // Root-level auth for the SAC transfer sub-invocation that will call
        // `from.require_auth()` internally. When the bridger is also the tx
        // source account this is auto-satisfied; otherwise the bridger must
        // supply an explicit auth entry for this invocation.
        bridger_addr.require_auth();

        token::transfer_from_user_bytes32(
            &env,
            &params.order_chain_token,
            &config.w_native_token,
            &bridger_addr,
            params.amount,
        )?;

        // The deposit is consumed on the ad side: its leaf carries the AD domain.
        cross_contract::append_to_merkle(
            &env,
            &config.merkle_manager,
            &order_hash,
            LEAF_DOMAIN_AD,
        )?;

        storage::open_order(&env, &order_hash, timing_version, 0, 0);
        // 2.3c D1: count only the party this escrow authenticated (the bridger). The maker is
        // counted by the ad-manager that authenticated them.
        storage::set_in_flight(
            &env,
            &params.bridger,
            storage::get_in_flight(&env, &params.bridger) + 1,
        );

        events::OrderCreated {
            order_hash: order_hash.clone(),
            bridger: params.bridger.clone(),
            order_chain_token: params.order_chain_token.clone(),
            amount: params.amount,
            ad_chain_id: params.ad_chain_id,
            ad_chain_token: params.ad_chain_token.clone(),
            ad_manager: params.ad_manager.clone(),
            ad_id: params.ad_id.clone(),
            ad_creator: params.ad_creator.clone(),
            ad_recipient: params.ad_recipient.clone(),
        }
        .publish(&env);

        storage::extend_instance_ttl(&env);
        Ok(order_hash)
    }

    // =========================================================================
    // Maker Functions - Unlock with Proof
    // =========================================================================

    /// Unlock an order with a ZK proof.
    ///
    /// Maker provides proof of deposit on the ad chain and receives
    /// the deposited tokens on this chain.
    pub fn unlock(
        env: Env,
        params: OrderParams,
        nullifier_hash: BytesN<32>,
        target_root: BytesN<32>,
        prev_root: BytesN<32>,
        proof: Bytes,
        cosig_data: Bytes,
    ) -> Result<(), OrderPortalError> {
        let config = storage::get_config(&env)?;

        // Permissionless (EVM parity): the recipient is hash-bound, so anyone may submit. Decimals
        // were checked at create; the payout is the deposited amount.

        let order_hash = Self::order_hash(&env, &config, &params);

        let record = storage::get_order(&env, &order_hash);
        // A spent nullifier is named first, as on EVM: a second unlock says so on any leg.
        if storage::is_nullifier_used(&env, &nullifier_hash) {
            return Err(OrderPortalError::NullifierUsed);
        }
        // One limit for both sides: strictly before the deadline. After it only the extension a
        // "yes" ruling granted lets the package unlock.
        let gate = ops::unlock_gate(&env, &order_hash, params.deadline, params.ad_chain_id)?;
        if gate == ops::UnlockGate::NotOpen {
            return Err(OrderPortalError::OrderNotOpen);
        }
        if gate == ops::UnlockGate::Expired {
            return Err(OrderPortalError::OrderExpired);
        }
        let disputed = gate == ops::UnlockGate::Extended;

        // The linked root: the proof ties `target_root` to an older root of the ad chain's tree, and
        // that older root must be one this escrow already accepted (or the genesis root).
        ops::require_root_accepted(&env, params.ad_chain_id, &prev_root)?;

        let public_inputs = cross_contract::build_public_inputs(
            &env,
            &nullifier_hash,
            &target_root,
            &order_hash,
            &prev_root,
        )?;
        // Gate 2 - root authenticity (BLS co-signature). Mandatory: unlock is
        // impossible until the route's verifier module is configured.
        let module = storage::get_root_verifier(&env, params.ad_chain_id)
            .ok_or(OrderPortalError::RootVerifierNotSet)?;
        if !proofbridge_core::cross_contract::is_root_valid(
            &env,
            &module,
            params.ad_chain_id,
            &target_root,
            &params.ad_settlement_signer,
            &params.bridger,
            &order_hash,
            proofbridge_core::cross_contract::UNPINNED,
            proofbridge_core::cross_contract::UNPINNED,
            record.locked_at,
            &nullifier_hash,
            proofbridge_core::cross_contract::ENVELOPE_SIDE_ORDER,
            &prev_root,
            &cosig_data,
        ) {
            return Err(OrderPortalError::RootNotValid);
        }

        cross_contract::verify_proof(&env, &config.verifier, &public_inputs, &proof)?;

        storage::set_nullifier_used(&env, &nullifier_hash);
        // A trade paid under this root: it joins the book.
        ops::accept_root(&env, params.ad_chain_id, &target_root);
        ops::fill(&env, &order_hash, &params.bridger);
        // The package collected inside the extension: the dispute ends here, the bond goes back.
        if disputed {
            ops::settle_bond(&env, &env.current_contract_address(), &order_hash, None)?;
        }
        Self::pay_maker(&env, &config, &params);

        events::OrderUnlocked {
            order_hash: order_hash.clone(),
            recipient: params.ad_recipient.clone(),
            nullifier_hash: nullifier_hash.clone(),
        }
        .publish(&env);

        storage::extend_instance_ttl(&env);
        Ok(())
    }

    // =========================================================================
    // Termination — this chain's own clock
    // =========================================================================

    /// Request the deposit back, from the deadline. Permissionless; the deposit only ever goes to
    /// the bridger. The wait starts now and lasts the order's buffer.
    pub fn claim_refund(env: Env, params: OrderParams) -> Result<(), OrderPortalError> {
        let config = storage::get_config(&env)?;
        let order_hash = Self::order_hash(&env, &config, &params);
        ops::request_refund(&env, &order_hash, params.ad_chain_id, params.deadline)?;
        storage::extend_instance_ttl(&env);
        Ok(())
    }

    /// After a wait nobody objected in: refund the bridger. Permissionless.
    pub fn finalize_refund(env: Env, params: OrderParams) -> Result<(), OrderPortalError> {
        let config = storage::get_config(&env)?;
        let order_hash = Self::order_hash(&env, &config, &params);
        // `Claimed`, and the request's wait over: a disputed leg is not `Claimed`.
        ops::require_finalizable(&env, &order_hash, params.ad_chain_id)?;
        ops::cancel(&env, &order_hash, &params.bridger);
        Self::refund_bridger(&env, &config, &order_hash, &params);
        storage::extend_instance_ttl(&env);
        Ok(())
    }

    /// When the refund can finalize. `Open`: the earliest any request could end
    /// (`deadline + buffer`). `Claimed`: the request's end. `Disputed`: the later of that and the
    /// dispute's end. 0 otherwise.
    pub fn refund_opens_at(env: Env, params: OrderParams) -> Result<u64, OrderPortalError> {
        let config = storage::get_config(&env)?;
        let order_hash = Self::order_hash(&env, &config, &params);
        Ok(match storage::get_order_status(&env, &order_hash) {
            Status::Open => {
                let t = ops::order_timing(&env, &order_hash, params.ad_chain_id)?;
                timing::window_end(&t, params.deadline)
                    .max(ops::route_held_until(&env, params.ad_chain_id))
            }
            Status::Claimed => ops::claim_end(&env, &order_hash)
                .max(ops::route_held_until(&env, params.ad_chain_id)),
            Status::Disputed => ops::dispute_finalizes_at(&env, &order_hash, params.ad_chain_id)?,
            _ => 0,
        })
    }

    // =========================================================================
    // Disputes: an objection to a refund request
    // =========================================================================

    /// Object to an open refund request ("the bridger was already paid on the ad chain"), posting
    /// the route's bond. Anyone may file. With no request open yet, this opens it and objects in
    /// the one call. The bond goes straight to the module; this escrow never holds it.
    pub fn dispute(
        env: Env,
        params: OrderParams,
        filer: Address,
        evidence: BytesN<32>,
    ) -> Result<u128, OrderPortalError> {
        let config = storage::get_config(&env)?;
        let order_hash = Self::order_hash(&env, &config, &params);
        filer.require_auth();
        if storage::get_order_status(&env, &order_hash) == Status::Open {
            ops::request_refund(&env, &order_hash, params.ad_chain_id, params.deadline)?;
        }
        // The order's token and amount, which a route's token bond is priced in.
        let bond_token = if proofbridge_core::token::is_native_token(&params.order_chain_token) {
            config.w_native_token.clone()
        } else {
            proofbridge_core::token::bytes32_to_token_address(&env, &params.order_chain_token)
                .ok_or(OrderPortalError::TokenZeroAddress)?
        };
        let bond = ops::open_dispute(
            &env,
            &env.current_contract_address(),
            &order_hash,
            params.ad_chain_id,
            &filer,
            &evidence,
            &bond_token,
            params.amount,
        )?;
        storage::extend_instance_ttl(&env);
        Ok(bond)
    }

    /// The dispute is over and the refund goes ahead: refund the bridger and route the bond.
    pub fn finalize_dispute(env: Env, params: OrderParams) -> Result<(), OrderPortalError> {
        let config = storage::get_config(&env)?;
        let order_hash = Self::order_hash(&env, &config, &params);
        let outcome = ops::require_dispute_finalizable(&env, &order_hash, params.ad_chain_id)?;

        ops::cancel(&env, &order_hash, &params.bridger);
        // The bond follows the answer. "No": the objection only delayed the bridger, so the bond
        // pays the bridger. "Yes" or no answer: back to the objector.
        let to = if outcome == DisputeOutcome::MutualRefund {
            Some(token::bytes32_to_account_address(&env, &params.bridger)?)
        } else {
            None
        };
        ops::settle_bond(&env, &env.current_contract_address(), &order_hash, to)?;
        Self::refund_bridger(&env, &config, &order_hash, &params);
        events::DisputeFinalized {
            order_hash,
            outcome,
        }
        .publish(&env);
        storage::extend_instance_ttl(&env);
        Ok(())
    }

    // =========================================================================
    // View Functions
    // =========================================================================

    /// Get destination token for a route.
    /// BLSKeyRegistry revoke guard: true while the account has an order
    /// created but not yet unlocked.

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
    pub fn claim(
        env: Env,
        recipient: BytesN<32>,
        token: BytesN<32>,
    ) -> Result<(), OrderPortalError> {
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

    pub fn get_dest_token(env: Env, order_token: BytesN<32>, ad_chain_id: u128) -> BytesN<32> {
        storage::get_token_route(&env, &order_token, ad_chain_id)
            .unwrap_or(BytesN::from_array(&env, &[0u8; 32]))
    }

    /// Get the latest merkle root.
    pub fn get_latest_merkle_root(env: Env) -> Result<BytesN<32>, OrderPortalError> {
        let config = storage::get_config(&env)?;
        Ok(cross_contract::get_merkle_root(
            &env,
            &config.merkle_manager,
        ))
    }

    /// Get historical root at index.
    pub fn get_historical_root(env: Env, index: u128) -> Result<BytesN<32>, OrderPortalError> {
        let config = storage::get_config(&env)?;
        Ok(cross_contract::get_merkle_root_at_index(
            &env,
            &config.merkle_manager,
            index,
        ))
    }

    /// Get merkle leaf count.
    pub fn get_merkle_leaf_count(env: Env) -> Result<u128, OrderPortalError> {
        let config = storage::get_config(&env)?;
        Ok(cross_contract::get_merkle_width(
            &env,
            &config.merkle_manager,
        ))
    }

    /// Get order status.
    pub fn get_order_status(env: Env, order_hash: BytesN<32>) -> Status {
        storage::get_order_status(&env, &order_hash)
    }

    /// The route's current timing version (0 = unset).
    pub fn timing_version(env: Env, chain_id: u128) -> u32 {
        storage::get_timing_version(&env, chain_id)
    }

    /// Any version's clocks; an order's own is `route_timing_at(chain, get_order(h).timing_version)`.
    pub fn route_timing_at(env: Env, chain_id: u128, version: u32) -> Option<RouteTiming> {
        storage::get_route_timing_at(&env, chain_id, version)
    }

    /// The open presentation window on an order, if any (none on this leg since it has no clock).
    /// The dispute module this escrow files to. `None` = objections unavailable here.
    pub fn get_dispute_manager(env: Env) -> Option<Address> {
        storage::get_dispute_manager(&env)
    }

    /// The dispute module this order was filed with, `None` if it never was.
    pub fn dispute_module_of(env: Env, order_hash: BytesN<32>) -> Option<Address> {
        storage::get_order_dispute_manager(&env, &order_hash)
    }

    /// When `finalize_dispute` can run: the later of the request's end and the dispute's end. 0
    /// when the order is not `Disputed`.
    pub fn dispute_finalizes_at(env: Env, params: OrderParams) -> Result<u64, OrderPortalError> {
        let config = storage::get_config(&env)?;
        let order_hash = Self::order_hash(&env, &config, &params);
        if storage::get_order_status(&env, &order_hash) != Status::Disputed {
            return Ok(0);
        }
        Ok(ops::dispute_finalizes_at(
            &env,
            &order_hash,
            params.ad_chain_id,
        )?)
    }

    pub fn get_claim(env: Env, order_hash: BytesN<32>) -> Option<ClaimRecord> {
        storage::get_claim(&env, &order_hash)
    }

    /// The order's leg: status, open time and the timing version its windows read.
    pub fn get_order(env: Env, order_hash: BytesN<32>) -> OrderRecord {
        storage::get_order(&env, &order_hash)
    }

    /// Get chain info.
    pub fn get_chain(env: Env, chain_id: u128) -> Option<ChainInfo> {
        storage::get_chain(&env, chain_id)
    }

    /// Get chain ID.
    pub fn get_chain_id(env: Env) -> Result<u128, OrderPortalError> {
        let config = storage::get_config(&env)?;
        Ok(config.chain_id)
    }

    /// Get contract configuration.
    pub fn get_config(env: Env) -> Result<ContractConfig, OrderPortalError> {
        storage::get_config(&env)
    }

    /// Check if initialized.
    pub fn is_initialized(env: Env) -> bool {
        storage::is_initialized(&env)
    }

    // =========================================================================
    // Internal Helpers
    // =========================================================================

    /// The canonical 19-field order hash from this leg's params plus the order-chain context.
    fn order_hash(env: &Env, config: &ContractConfig, params: &OrderParams) -> BytesN<32> {
        let contract_bytes = eip712::contract_address_to_bytes32(env);
        eip712::hash_order(env, params, config.chain_id, &contract_bytes)
    }

    /// The maker's payout: the deposit, to the ad's recipient.
    fn pay_maker(env: &Env, config: &ContractConfig, params: &OrderParams) {
        Self::pay_or_credit(
            env,
            &config.w_native_token,
            &params.ad_recipient,
            &params.order_chain_token,
            params.amount,
        );
    }

    /// The bridger's refund: the deposit, back to them.
    fn refund_bridger(
        env: &Env,
        config: &ContractConfig,
        order_hash: &BytesN<32>,
        params: &OrderParams,
    ) {
        Self::pay_or_credit(
            env,
            &config.w_native_token,
            &params.bridger,
            &params.order_chain_token,
            params.amount,
        );
        events::OrderRefunded {
            order_hash: order_hash.clone(),
            bridger: params.bridger.clone(),
            amount: params.amount,
        }
        .publish(env);
    }

    // ---- termination core (2.3e), mirrored by the ad-manager ----

    fn require_min_window(
        env: &Env,
        chain_id: u128,
        deadline: u64,
    ) -> Result<u32, OrderPortalError> {
        Ok(ops::require_min_window(env, chain_id, deadline)?)
    }

    /// Verify the signed `order_decimals` matches the order-chain token's
    /// on-chain decimals. Guards against decimal spoofing that would otherwise
    /// let a malicious relayer forge a scale factor.
    fn assert_order_decimals(
        env: &Env,
        params: &OrderParams,
        w_native_addr: &Address,
    ) -> Result<(), OrderPortalError> {
        let on_chain = proofbridge_core::token::token_decimals_bytes32(
            env,
            &params.order_chain_token,
            w_native_addr,
        )?;
        if on_chain != params.order_decimals {
            return Err(OrderPortalError::OrderDecimalsMismatch);
        }
        Ok(())
    }
}

#[cfg(test)]
mod test;
