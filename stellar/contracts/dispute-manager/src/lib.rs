//! DisputeManager — the dispute lifecycle for both escrows on this chain (2.3g).
//!
//! A module contract, the same shape as `RootAnchor`: the escrows *read* it and apply their own
//! half of the outcome; it never moves their funds and never writes their state. The escrows call
//! in; nothing here calls back.
//!
//! Three rules carry the design, each enforced somewhere below:
//!
//! 1. **Evidence beats arbitration.** A proof that the trade settled terminates a dispute
//!    immediately. The escrow's evidence paths accept `Disputed` and close the record through
//!    `settle_bond`; nothing here can stop them, and no ruling survives one.
//! 2. **The arbiter rules only the vacuum.** `resolve_dispute` refuses `TradeProceeds` under any
//!    input — that outcome is reachable by evidence alone.
//! 3. **A ruling opens a window; it does not pay.** Evidence inside that window overrides it.
//!
//! Why one module for both escrows: the inline draft duplicated all five entry points across
//! `ad-manager` and `order-portal`. One implementation means one outcome table to audit, one
//! arbiter key, and one bond pot — and on the EVM side it is what returned AdManager's size margin.

#![no_std]

mod errors;
mod events;
mod storage;

#[cfg(test)]
mod test;

use proofbridge_core::dispute;
use proofbridge_core::timelock;
use proofbridge_core::types::{BondConfig, DisputeOutcome, DisputeParams, DisputeRecord};
use soroban_sdk::{
    contract, contractimpl, token, Address, Bytes, BytesN, Env, IntoVal, Symbol, Val, Vec,
};

soroban_sdk::contractmeta!(
    key = "Description",
    val = "ProofBridge DisputeManager: disputes, rulings and their bonds"
);
soroban_sdk::contractmeta!(
    key = "source_repo",
    val = "github:Explore-Beyond-Innovations/proofbridge-contracts"
);

pub use errors::DisputeManagerError as Error;

/// A bond as the i128 the token moves; one that does not fit can't be transferred.
fn to_i128(amount: u128) -> Result<i128, Error> {
    i128::try_from(amount).map_err(|_| Error::BondTransferFailed)
}

#[contract]
pub struct DisputeManagerContract;

#[contractimpl]
impl DisputeManagerContract {
    /// Wire the module. `w_native` is the token bonds are held in — the same one the escrows wrap
    /// native value into, so a bond needs no new transfer path.
    /// `forfeits` fixes whether the arbiter may rule a forfeit; there is no setter.
    pub fn initialize(
        env: Env,
        admin: Address,
        w_native: Address,
        forfeits: bool,
    ) -> Result<(), Error> {
        if storage::get_admin(&env).is_some() {
            return Err(Error::AlreadyInitialized);
        }
        storage::set_admin(&env, &admin);
        storage::set_w_native(&env, &w_native);
        storage::set_forfeits(&env, forfeits);
        storage::extend_instance_ttl(&env);
        Ok(())
    }

    // ── admin ────────────────────────────────────────────────────────────

    /// Allowing is setup only (fixed once the timelock is active); disallowing (stops new filings) is a
    /// brake and stays instant.
    pub fn set_escrow(env: Env, escrow: Address, allowed: bool) -> Result<(), Error> {
        let admin = storage::get_admin(&env).ok_or(Error::NotInitialized)?;
        if allowed && timelock::is_active(&env) {
            return Err(Error::WiredAtDeploy);
        }
        timelock::gate_unless(
            &env,
            &admin,
            !allowed,
            "set_escrow",
            (escrow.clone(), allowed).into_val(&env),
            timelock::brake_key(&env, "set_escrow", escrow.clone().into_val(&env)),
        )
        .map_err(timelock_error)?;
        storage::set_escrow(&env, &escrow, allowed);
        events::EscrowSet { escrow, allowed }.publish(&env);
        storage::extend_instance_ttl(&env);
        Ok(())
    }

    /// Per-route parameters, validated at the write. Fail-closed: an unset route cannot be disputed
    /// rather than being disputed for free.
    pub fn set_dispute_params(
        env: Env,
        chain_id: u128,
        params: DisputeParams,
    ) -> Result<(), Error> {
        Self::gate(
            &env,
            "set_dispute_params",
            (chain_id, params.clone()).into_val(&env),
        )?;
        // One arm per field `validate` names. A field added there without an arm here traps instead
        // of being reported as the bond floor's error.
        dispute::validate(&params).map_err(|f| match f {
            1 => Error::InvalidChallengePeriod,
            2 => Error::InvalidBondFloor,
            other => panic!("dispute::validate named field {other}, which has no error"),
        })?;
        storage::set_params(&env, chain_id, &params);
        events::DisputeParamsSet { chain_id, params }.publish(&env);
        storage::extend_instance_ttl(&env);
        Ok(())
    }

    /// The only account that may rule. Never an agent key, and never the admin: an arbiter must not
    /// be able to pause an escrow, re-route tokens or re-point the anchor, and keeping it here is
    /// what bounds its blast radius. 123-3: to replace a *compromised* arbiter, call `suspend_arbiter`
    /// first — only suspension bumps `arbiter_epoch`, which voids the old key's un-paid forfeits.
    pub fn set_arbiter(env: Env, arbiter: Address) -> Result<(), Error> {
        let admin = storage::get_admin(&env).ok_or(Error::NotInitialized)?;
        timelock::gate_unless(
            &env,
            &admin,
            false,
            "set_arbiter",
            (arbiter.clone(),).into_val(&env),
            timelock::brake_key(&env, "set_arbiter", ().into_val(&env)),
        )
        .map_err(timelock_error)?;
        if storage::is_suspended_arbiter(&env, &arbiter) {
            return Err(Error::ArbiterSuspended);
        }
        storage::set_arbiter(&env, &arbiter);
        events::ArbiterSet { arbiter }.publish(&env);
        storage::extend_instance_ttl(&env);
        Ok(())
    }

    /// Stop the arbiter at once: no more rulings, and every forfeit not yet paid ends as a refund.
    /// A brake: instant for the admin, and it voids any waiting `set_arbiter` proposal. 123-2: propose the
    /// replacement in a *later* ledger — a `set_arbiter` proposed in the same ledger is voided by this
    /// brake and must be cleared with `cancel_action` before it can be proposed again.
    pub fn suspend_arbiter(env: Env) -> Result<(), Error> {
        let admin = storage::get_admin(&env).ok_or(Error::NotInitialized)?;
        timelock::gate_unless(
            &env,
            &admin,
            true,
            "suspend_arbiter",
            Vec::new(&env),
            timelock::brake_key(&env, "set_arbiter", ().into_val(&env)),
        )
        .map_err(timelock_error)?;
        let arbiter = storage::get_arbiter(&env);
        let epoch = storage::get_arbiter_epoch(&env) + 1;
        storage::set_arbiter_epoch(&env, epoch);
        if let Some(a) = &arbiter {
            storage::mark_suspended_arbiter(&env, a);
        }
        storage::clear_arbiter(&env);
        events::ArbiterSuspended { arbiter, epoch }.publish(&env);
        storage::extend_instance_ttl(&env);
        Ok(())
    }

    pub fn set_protocol_fee_pool(env: Env, pool: Address) -> Result<(), Error> {
        Self::gate(
            &env,
            "set_protocol_fee_pool",
            (pool.clone(),).into_val(&env),
        )?;
        storage::set_fee_pool(&env, &pool);
        events::ProtocolFeePoolSet { pool }.publish(&env);
        storage::extend_instance_ttl(&env);
        Ok(())
    }

    /// #586: a route's bond in the order's own token; `{0, 0}` clears it (back to the flat floor).
    /// Timelocked.
    pub fn set_bond_config(
        env: Env,
        token: Address,
        peer_chain_id: u128,
        config: BondConfig,
    ) -> Result<(), Error> {
        Self::gate(
            &env,
            "set_bond_config",
            (token.clone(), peer_chain_id, config.clone()).into_val(&env),
        )?;
        if !dispute::validate_bond(&config) {
            return Err(Error::InvalidBondConfig);
        }
        storage::set_bond_config(&env, &token, peer_chain_id, &config);
        events::BondConfigSet {
            token,
            peer_chain_id,
            config,
        }
        .publish(&env);
        storage::extend_instance_ttl(&env);
        Ok(())
    }

    // ── the 24-hour delay (#586) ─────────────────────────────────────────

    /// Close the setup bypass for good. Admin only; not itself delayed.
    pub fn activate_timelock(env: Env) -> Result<(), Error> {
        Self::require_admin(&env)?;
        proofbridge_core::timelock::activate(&env).map_err(timelock_error)?;
        storage::extend_instance_ttl(&env);
        Ok(())
    }

    /// Queue a timelocked call: its function name and its exact argument list. Admin only; closes
    /// the bypass if still open. Executable by anyone 24 hours later by calling the function itself.
    pub fn propose_action(env: Env, fn_name: Symbol, args: Bytes) -> Result<BytesN<32>, Error> {
        Self::require_admin(&env)?;
        let id =
            proofbridge_core::timelock::propose(&env, fn_name, args).map_err(timelock_error)?;
        storage::extend_instance_ttl(&env);
        Ok(id)
    }

    /// Drop a pending proposal. Admin only.
    pub fn cancel_action(env: Env, id: BytesN<32>) -> Result<(), Error> {
        Self::require_admin(&env)?;
        proofbridge_core::timelock::cancel(&env, id).map_err(timelock_error)
    }

    pub fn timelock_active(env: Env) -> bool {
        proofbridge_core::timelock::is_active(&env)
    }

    /// The earliest execution time of a pending proposal; 0 = none.
    pub fn timelock_eta(env: Env, id: BytesN<32>) -> u64 {
        proofbridge_core::timelock::eta(&env, &id)
    }

    pub fn transfer_admin(env: Env, to: Address) -> Result<(), Error> {
        let admin = Self::require_admin(&env)?;
        match timelock::nominate(&env, &admin, storage::get_pending_admin(&env), to.clone()) {
            Some(p) => storage::set_pending_admin(&env, &p),
            None => storage::clear_pending_admin(&env),
        }
        events::AdminTransferStarted { from: admin, to }.publish(&env);
        Ok(())
    }

    pub fn accept_admin(env: Env) -> Result<(), Error> {
        let pending = storage::get_pending_admin(&env).ok_or(Error::NotInitialized)?;
        pending.require_auth();
        let old = storage::get_admin(&env).ok_or(Error::NotInitialized)?;
        storage::set_admin(&env, &pending);
        storage::clear_pending_admin(&env);
        timelock::accept_handover(&env).map_err(timelock_error)?;
        events::AdminTransferred {
            from: old,
            to: pending,
        }
        .publish(&env);
        Ok(())
    }

    // ── the escrow-facing edge ───────────────────────────────────────────

    /// Open a dispute on an order the escrow has already hashed and checked, taking the bond.
    ///
    /// Escrow-only: the escrow hashed the order, so it is the only party that can vouch for the
    /// deadline it passes, which is why filing starts there and this contract is never the entry
    /// point. The bond is the route's token bond on the order amount when configured (required: the
    /// native floor is not accepted instead), else the flat floor (`bond_for`) in wrapped native.
    #[allow(clippy::too_many_arguments)]
    pub fn open_dispute(
        env: Env,
        escrow: Address,
        order_hash: BytesN<32>,
        peer_chain_id: u128,
        filer: Address,
        evidence: BytesN<32>,
        deadline: u64,
        buffer: u64,
        token: Address,
        amount: u128,
        payer: Address,
    ) -> Result<u128, Error> {
        Self::require_escrow(&env, &escrow)?;
        if storage::get_dispute(&env, &order_hash).is_some() {
            return Err(Error::DisputeExists);
        }
        let p = storage::get_params(&env, peer_chain_id).ok_or(Error::NoDisputeParams)?;
        // #586: the route's token bond when configured, else the flat floor in wrapped native.
        let (bond_token, bond) = Self::bond_of(&env, &p, &token, peer_chain_id, amount)?;

        // The payer funds the bond directly into this contract: it never rests in the escrow, which
        // keeps "the escrow's balance is its order escrow" a single-contract invariant for 2.3h.
        // SANDBOX (operator): the payer is the filer, or the ad's operator filing for its maker; the
        // escrow vouches for which, and the filer (the party) is what the record keeps.
        payer.require_auth();
        let bond_i128 = to_i128(bond)?;
        let client = token::Client::new(&env, &bond_token);
        let here = env.current_contract_address();
        let before = client.balance(&here);
        // 49S-3: a token refusal is ours to name; raw, its number would read as a dispute error.
        client
            .try_transfer(&payer, &here, &bond_i128)
            .map_err(|_| Error::BondTransferFailed)?
            .map_err(|_| Error::BondTransferFailed)?;
        // #586: an exact pull, as the escrows require: a fee-on-transfer token is refused.
        if client.balance(&here) - before != bond_i128 {
            return Err(Error::BondTransferShort);
        }

        // The challenge period is a floor on how long the arbiter has, never a licence to finish
        // early: no dispute path may complete before the order's own `deadline + buffer` (D3,
        // T-50). Without this a 1-hour challenge period would cancel an order with a week to run.
        let challenge_deadline =
            (env.ledger().timestamp() + p.challenge_period).max(deadline + buffer);
        storage::set_dispute(
            &env,
            &order_hash,
            &DisputeRecord {
                initiator: filer.clone(),
                bond,
                challenge_deadline,
                initiator_evidence: evidence.clone(),
                responder_evidence: BytesN::from_array(&env, &[0u8; 32]),
                ruling: DisputeOutcome::None,
                ruling_epoch: 0,
                escrow,
                order_deadline: deadline,
                buffer,
                bond_token,
            },
        );
        events::DisputeFiled {
            order_hash,
            initiator: filer,
            bond,
            challenge_deadline,
            evidence,
        }
        .publish(&env);
        storage::extend_instance_ttl(&env);
        Ok(bond)
    }

    /// Settle the bond for a dispute the escrow has just finalized, and close the record.
    ///
    /// Escrow-only, and the one direction funds move: out of this module, never out of the escrow.
    /// `filer_is_bridger` is the escrow's answer, because only it knows which party it
    /// authenticates. `return_to_filer` is the escrow's finding on an evidence close that the
    /// bridger filed against a payout the maker denied; the bond then goes back to the filer and
    /// the outcome is unchanged.
    ///
    /// Authenticated against `d.escrow` rather than the allow-list, deliberately: an escrow
    /// de-authorised during a rotation or an incident must still be able to close the disputes it
    /// opened, or their bonds have no exit and no admin override to give them one.
    pub fn settle_bond(
        env: Env,
        escrow: Address,
        order_hash: BytesN<32>,
        outcome: DisputeOutcome,
        filer_is_bridger: bool,
        return_to_filer: bool,
    ) -> Result<(), Error> {
        escrow.require_auth();
        let d = storage::get_dispute(&env, &order_hash).ok_or(Error::NotDisputed)?;
        if d.escrow != escrow {
            return Err(Error::WrongEscrow);
        }
        storage::remove_dispute(&env, &order_hash);

        if d.bond != 0 {
            let to_filer =
                dispute::bond_returns_to_filer(outcome, filer_is_bridger, return_to_filer);
            // An unset fee pool must not strand the bond; the filer keeps it rather than this
            // contract holding it forever.
            let to = if to_filer {
                d.initiator.clone()
            } else {
                storage::get_fee_pool(&env).unwrap_or(d.initiator.clone())
            };
            Self::pay_or_credit(&env, &to, &d.bond_token, d.bond)?;
            events::BondRouted {
                order_hash,
                to,
                amount: d.bond,
                returned_to_filer: to_filer,
            }
            .publish(&env);
        }
        storage::extend_instance_ttl(&env);
        Ok(())
    }

    // ── the dispute itself ───────────────────────────────────────────────

    /// Record the counterparty's evidence hash. Moves no funds, posts no bond. One non-zero answer,
    /// strictly before the challenge deadline (D5).
    ///
    /// Escrow-only. `require_auth` on the responder proves *an* address consented, not that it is
    /// *the* counterparty — and the responder slot is single rather than an append, so anyone able
    /// to write it could overwrite the genuine response one ledger before the arbiter reads it. Only
    /// the escrow knows the order's two parties, so the identity has to come from there.
    pub fn record_response(
        env: Env,
        escrow: Address,
        order_hash: BytesN<32>,
        responder: Address,
        evidence: BytesN<32>,
        caller: Address,
    ) -> Result<(), Error> {
        escrow.require_auth();
        // The escrow proves `caller` is the party `responder` or (SANDBOX operator) its ad's
        // operator; this proves the caller signed. The slot is single-write, so an unsigned
        // bystander could otherwise burn the real defence.
        caller.require_auth();
        let mut d = storage::get_dispute(&env, &order_hash).ok_or(Error::NotDisputed)?;
        if d.escrow != escrow {
            return Err(Error::WrongEscrow);
        }
        if d.initiator == responder {
            return Err(Error::NotResponder);
        }
        if evidence == BytesN::from_array(&env, &[0u8; 32]) {
            return Err(Error::ZeroResponse);
        }
        if d.responder_evidence != BytesN::from_array(&env, &[0u8; 32]) {
            return Err(Error::AlreadyResponded);
        }
        // The ruling closes the answer window: the record's deadline is then the ruling's finalize
        // time, and an answer until then is one nobody can rule on.
        if d.ruling != DisputeOutcome::None {
            return Err(Error::AlreadyRuled);
        }
        if env.ledger().timestamp() >= d.challenge_deadline {
            return Err(Error::ResponseWindowClosed);
        }
        d.responder_evidence = evidence.clone();
        storage::set_dispute(&env, &order_hash, &d);
        events::DisputeResponded {
            order_hash,
            responder,
            evidence,
        }
        .publish(&env);
        Ok(())
    }

    /// Rule the vacuum. Opens a presentation window; it does not pay.
    pub fn resolve_dispute(
        env: Env,
        order_hash: BytesN<32>,
        outcome: DisputeOutcome,
    ) -> Result<(), Error> {
        let arbiter = storage::get_arbiter(&env).ok_or(Error::NoArbiter)?;
        arbiter.require_auth();
        if outcome == DisputeOutcome::TradeProceeds || outcome == DisputeOutcome::None {
            return Err(Error::ArbiterCannotSettle);
        }
        if outcome != DisputeOutcome::MutualRefund && !storage::forfeits_enabled(&env) {
            return Err(Error::ForfeitsOff);
        }
        let mut d = storage::get_dispute(&env, &order_hash).ok_or(Error::NotDisputed)?;
        // #454: one ruling per dispute, or each new one would push the end out again.
        if d.ruling != DisputeOutcome::None {
            return Err(Error::AlreadyRuled);
        }
        if env.ledger().timestamp() >= d.challenge_deadline {
            return Err(Error::ChallengeClosed);
        }
        // D3: a ruling opens a window, it does not pay. `max(now, deadline) + buffer` is the room
        // the forfeited party presents in — a ruling issued a ledger before the deadline must not
        // become payable a ledger after it.
        d.ruling = outcome;
        d.ruling_epoch = storage::get_arbiter_epoch(&env);
        let now = env.ledger().timestamp();
        let mut finalize_at = now.max(d.order_deadline) + d.buffer;
        if dispute::is_forfeit(outcome) {
            finalize_at = finalize_at.max(now + dispute::FORFEIT_REVIEW);
        }
        d.challenge_deadline = finalize_at;
        storage::set_dispute(&env, &order_hash, &d);
        events::DisputeRuled {
            order_hash,
            outcome,
            finalize_at,
        }
        .publish(&env);
        Ok(())
    }

    // ── views ────────────────────────────────────────────────────────────

    /// Whether the arbiter may rule a forfeit. Fixed at `initialize`.
    pub fn forfeits_enabled(env: Env) -> bool {
        storage::forfeits_enabled(&env)
    }

    /// How a dispute has ended, if it has: the ruling, whether its deadline has passed (the same
    /// comparison the finalize makes), and who filed. The escrow's whole dependency on this module.
    pub fn outcome_of(env: Env, order_hash: BytesN<32>) -> (DisputeOutcome, bool, Option<Address>) {
        match storage::get_dispute(&env, &order_hash) {
            None => (DisputeOutcome::None, false, None),
            Some(d) => {
                let over = env.ledger().timestamp() >= d.challenge_deadline;
                // Void once the arbiter is suspended: no ruling, which the escrows settle as a refund.
                let void = dispute::is_forfeit(d.ruling)
                    && d.ruling_epoch != storage::get_arbiter_epoch(&env);
                let ruling = if void { DisputeOutcome::None } else { d.ruling };
                (ruling, over, Some(d.initiator))
            }
        }
    }

    /// Who filed, if anyone. Reads no clock, so the escrow can call it mid-transaction — the
    /// evidence paths need the filer's identity and nothing else.
    pub fn initiator_of(env: Env, order_hash: BytesN<32>) -> Option<Address> {
        storage::get_dispute(&env, &order_hash).map(|d| d.initiator)
    }

    pub fn is_disputed(env: Env, order_hash: BytesN<32>) -> bool {
        storage::get_dispute(&env, &order_hash).is_some()
    }

    /// The challenge deadline, for the escrow mid-call (#422). Same value as
    /// `effective_challenge_deadline`; 0 when nothing is disputed.
    pub fn challenge_deadline_of(env: Env, order_hash: BytesN<32>) -> u64 {
        Self::effective_challenge_deadline(env, order_hash)
    }

    /// The one stored deadline, in real time: the filing's, or the ruling's once ruled.
    pub fn effective_challenge_deadline(env: Env, order_hash: BytesN<32>) -> u64 {
        storage::get_dispute(&env, &order_hash).map_or(0, |d| d.challenge_deadline)
    }

    pub fn get_dispute(env: Env, order_hash: BytesN<32>) -> Option<DisputeRecord> {
        storage::get_dispute(&env, &order_hash)
    }

    /// Whether this escrow may file here. The EVM twin exposes the same thing as a public mapping;
    /// the deploy CLI reads it to make the escrow ↔ module wiring idempotent.
    pub fn is_escrow(env: Env, escrow: Address) -> bool {
        storage::is_escrow(&env, &escrow)
    }

    /// Who holds the admin role, or `None` before `initialize`. The deploy CLI's `handover --verify`
    /// reads this to record acceptance (#424); every other admin-bearing contract already had one.
    pub fn get_admin(env: Env) -> Option<Address> {
        storage::get_admin(&env)
    }

    /// The arbiter `set_arbiter` installed, `None` before it (#424: read by the deploy CLI).
    pub fn get_arbiter(env: Env) -> Option<Address> {
        storage::get_arbiter(&env)
    }

    /// The fee pool `set_protocol_fee_pool` installed, `None` before it (#424: same reader).
    pub fn get_protocol_fee_pool(env: Env) -> Option<Address> {
        storage::get_fee_pool(&env)
    }

    /// The dispute parameters for a peer route. `None` = disputes are not configured for it, which
    /// the filing path treats as fail-closed.
    pub fn dispute_params(env: Env, chain_id: u128) -> Option<DisputeParams> {
        storage::get_params(&env, chain_id)
    }

    /// The exact bond a filing on `peer_chain_id`'s route pulls. Clients quote it here rather than
    /// reading `dispute_params`, so the rule stays the contract's. Fails as the filing would when
    /// the route has no params.
    pub fn bond_for(env: Env, peer_chain_id: u128) -> Result<u128, Error> {
        let p = storage::get_params(&env, peer_chain_id).ok_or(Error::NoDisputeParams)?;
        Ok(dispute::bond_for(&p))
    }

    /// #586: the exact bond a filing on an order of `amount` of `token` against `peer_chain_id`
    /// pulls, and its token (the wrapped native token for the flat floor). What `open_dispute`
    /// charges; fails as it would.
    pub fn route_bond(
        env: Env,
        peer_chain_id: u128,
        token: Address,
        amount: u128,
    ) -> Result<(Address, u128), Error> {
        let p = storage::get_params(&env, peer_chain_id).ok_or(Error::NoDisputeParams)?;
        Self::bond_of(&env, &p, &token, peer_chain_id, amount)
    }

    /// #586: the route's token-bond config, if any.
    pub fn bond_config(env: Env, token: Address, peer_chain_id: u128) -> Option<BondConfig> {
        storage::get_bond_config(&env, &token, peer_chain_id)
    }

    pub fn claimable(env: Env, who: Address) -> u128 {
        storage::get_claimable(&env, &who)
    }

    /// #586: a credited bond payout in `token` (the wrapped native token's is `claimable`).
    pub fn claimable_token(env: Env, who: Address, token: Address) -> u128 {
        match storage::get_w_native(&env) {
            Some(w) if w == token => storage::get_claimable(&env, &who),
            _ => storage::get_token_claimable(&env, &who, &token),
        }
    }

    /// #586: withdraw a credited token-bond payout. Permissionless: it pays only the recipient.
    pub fn claim_token(env: Env, recipient: Address, token: Address) -> Result<(), Error> {
        if storage::get_w_native(&env).as_ref() == Some(&token) {
            return Self::claim(env, recipient);
        }
        let amount = storage::get_token_claimable(&env, &recipient, &token);
        if amount == 0 {
            return Err(Error::NothingToClaim);
        }
        storage::set_token_claimable(&env, &recipient, &token, 0);
        token::Client::new(&env, &token)
            .try_transfer(
                &env.current_contract_address(),
                &recipient,
                &to_i128(amount)?,
            )
            .map_err(|_| Error::BondTransferFailed)?
            .map_err(|_| Error::BondTransferFailed)?;
        events::TokenBondClaimed {
            recipient,
            token,
            amount,
        }
        .publish(&env);
        Ok(())
    }

    /// Withdraw a credited bond payout.
    pub fn claim(env: Env, recipient: Address) -> Result<(), Error> {
        let amount = storage::get_claimable(&env, &recipient);
        if amount == 0 {
            return Err(Error::NothingToClaim);
        }
        storage::set_claimable(&env, &recipient, 0);
        let w = storage::get_w_native(&env).ok_or(Error::NotInitialized)?;
        // The error reverts the zeroing above, so the credit stays claimable.
        token::Client::new(&env, &w)
            .try_transfer(
                &env.current_contract_address(),
                &recipient,
                &to_i128(amount)?,
            )
            .map_err(|_| Error::BondTransferFailed)?
            .map_err(|_| Error::BondTransferFailed)?;
        events::BondClaimed { recipient, amount }.publish(&env);
        Ok(())
    }

    // ── internal ─────────────────────────────────────────────────────────

    /// #586: the timelock gate for this module's admin setters.
    fn gate(env: &Env, fn_name: &str, args: Vec<Val>) -> Result<(), Error> {
        let admin = storage::get_admin(env).ok_or(Error::NotInitialized)?;
        timelock::gate(env, &admin, fn_name, args).map_err(timelock_error)
    }

    /// #586: the route's bond — its `BondConfig` in the order's token when set, else the flat floor
    /// in the wrapped native token.
    fn bond_of(
        env: &Env,
        p: &DisputeParams,
        token: &Address,
        peer_chain_id: u128,
        amount: u128,
    ) -> Result<(Address, u128), Error> {
        match storage::get_bond_config(env, token, peer_chain_id) {
            Some(c) => Ok((token.clone(), dispute::route_bond(&c, amount))),
            None => Ok((
                storage::get_w_native(env).ok_or(Error::NotInitialized)?,
                dispute::bond_for(p),
            )),
        }
    }

    fn require_admin(env: &Env) -> Result<Address, Error> {
        let admin = storage::get_admin(env).ok_or(Error::NotInitialized)?;
        admin.require_auth();
        Ok(admin)
    }

    /// The caller must be an escrow this module serves.
    ///
    /// The escrow names itself and the host proves it: `require_auth` on a contract address succeeds
    /// only when that contract actually made the call, because a contract invoking another is
    /// treated as authorizing it. That is stronger than the EVM side's `msg.sender == escrow`
    /// check rather than merely equivalent — there is no address to spoof, only a call to actually
    /// make.
    fn require_escrow(env: &Env, escrow: &Address) -> Result<(), Error> {
        escrow.require_auth();
        if !storage::is_escrow(env, escrow) {
            return Err(Error::NotEscrow);
        }
        Ok(())
    }

    /// Best effort, then credit — a recipient that cannot be paid must not brick a resolution.
    /// In the bond's own token; the wrapped native token's credits keep their `claimable` ledger.
    fn pay_or_credit(env: &Env, to: &Address, token: &Address, amount: u128) -> Result<(), Error> {
        let client = token::Client::new(env, token);
        let here = env.current_contract_address();
        if to_i128(amount).is_ok_and(|a| client.try_transfer(&here, to, &a).is_ok()) {
            return Ok(());
        }
        let w = storage::get_w_native(env).ok_or(Error::NotInitialized)?;
        if *token == w {
            let owed = storage::get_claimable(env, to);
            storage::set_claimable(env, to, owed + amount);
            events::BondCredited {
                recipient: to.clone(),
                amount,
            }
            .publish(env);
        } else {
            let owed = storage::get_token_claimable(env, to, token);
            storage::set_token_claimable(env, to, token, owed + amount);
            events::TokenBondCredited {
                recipient: to.clone(),
                token: token.clone(),
                amount,
            }
            .publish(env);
        }
        Ok(())
    }
}

/// #586: the shared timelock's refusals as this contract's errors.
fn timelock_error(f: proofbridge_core::escrow_ops::Fault) -> Error {
    use proofbridge_core::escrow_ops::Fault::*;
    match f {
        TimelockAlreadyActive => Error::TimelockAlreadyActive,
        TimelockAlreadyProposed => Error::TimelockAlreadyProposed,
        TimelockTooEarly => Error::TimelockTooEarly,
        TimelockBadArgs => Error::TimelockBadArgs,
        TimelockExpired => Error::TimelockExpired,
        TimelockCancelledByBrake => Error::TimelockCancelledByBrake,
        _ => Error::TimelockNotProposed,
    }
}
