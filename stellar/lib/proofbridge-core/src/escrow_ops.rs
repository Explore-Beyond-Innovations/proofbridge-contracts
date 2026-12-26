//! What the two escrows do the same way: the admin surface, the pull-payment escrow, and the whole
//! termination core (2.3e).
//!
//! These were two copies before. A copy that drifts is the failure mode that matters here — the
//! window arithmetic and the terminal transitions have to agree across the legs or a window closes on
//! one chain and not the other — so they live once and each escrow calls in.
//!
//! **The error seam.** Each contract's `#[contracterror]` enum is its own ABI: the discriminants
//! differ and must keep differing. So nothing in this crate returns a contract error. A check that can fail
//! returns [`Fault`], an opaque reason, and each contract converts it once through `From` — one
//! small `match` per crate rather than a trait that grows a constructor per check.

use soroban_sdk::{Address, Bytes, BytesN, Env, IntoVal, Symbol, TryFromVal};

use crate::cross_contract;
use crate::escrow_events;
use crate::escrow_storage as storage;
use crate::types::{ClaimRecord, ContractConfig, DisputeOutcome, RouteTiming, Status};

/// Declares `Fault` and `Fault::ALL` from one list, so `ALL` names every variant by construction.
/// The escrows' code-table tests iterate `ALL` against an exhaustive `match`: a variant added here
/// fails to compile there until it is given a number.
macro_rules! faults {
    ($($(#[$meta:meta])* $variant:ident,)*) => {
        /// Why a shared check refused. Each escrow maps this onto its own error enum.
        #[derive(Copy, Clone, Debug, Eq, PartialEq)]
        pub enum Fault {
            $($(#[$meta])* $variant,)*
        }

        impl Fault {
            /// Every variant, in declaration order.
            pub const ALL: &'static [Fault] = &[$(Fault::$variant,)*];
        }
    };
}

faults! {
    ContractPaused,
    NoRouteTiming,
    DeadlineTooSoon,
    /// #453: the deadline is past `now + MAX_ORDER_WINDOW`.
    DeadlineTooFar,
    TooEarly,
    NotClaimable,
    NotClaimed,
    NothingToClaim,
    InvalidTiming,
    NotPendingAdmin,
    /// No dispute module is wired, so disputes are unavailable on this escrow.
    NoDisputeManager,
    /// The order is not in a state a dispute can be filed on.
    NotDisputable,
    /// The module's window has not closed, so there is nothing to apply yet.
    DisputeNotResolved,
    /// The request's wait is over, so an objection can no longer be filed.
    DisputeWindowClosed,
    /// C-31: the dispute module trapped or failed in the host; no contract error to relay.
    DisputeModuleRejected,
    /// 49S-3: the module's own refusals, relayed so the frontend and relayer can tell them apart.
    DisputeNoParams,
    DisputeNotEscrow,
    DisputeExists,
    DisputeWrongEscrow,
    /// 49S-3: the module could not move the bond (a token refusal, e.g. no trustline or a shortfall).
    DisputeBondTransferFailed,
    /// A public input at or above the field prime (2.3h, residual 9). A named early refusal: both
    /// shipped verifiers reject one too, and since metadata v4 the unlock's nullifier must equal the
    /// co-signed value byte for byte, so an alias of it already fails the root check.
    NonCanonicalInput,
    /// A token address that names no contract (the zero / native marker where a contract is due).
    TokenZeroAddress,
    /// The MerkleManager refused or trapped the append.
    MerkleAppendFailed,
    /// The verifier refused the proof (or trapped).
    InvalidProof,
    /// Decimal scaling: a decimals value above `decimal_scaling::MAX_DECIMALS`.
    DecimalsOutOfRange,
    /// Decimal scaling: scaling down would lose precision.
    NonExactDownscale,
    /// An amount too large: scaling it overflows, or it does not fit the i128 a token moves.
    DecimalOverflow,
    /// 32 bytes that cannot be an account address (all zero).
    InvalidAccountAddress,
    /// A token pull credited this escrow anything other than the amount: less (a fee-on-transfer
    /// token) leaves it short of what it owes; more is a balance it did not record. Refused either
    /// way, exactly `amount` or nothing.
    TransferShort,
    /// A token refused a call (a low balance, a frozen or missing account) or trapped.
    TokenCallFailed,
    /// #586: `activate_timelock` on an already active timelock.
    TimelockAlreadyActive,
    /// #586: the call is already proposed (its clock stands).
    TimelockAlreadyProposed,
    /// #586: no pending proposal for this exact call.
    TimelockNotProposed,
    /// #586: the proposal's 24 hours have not passed.
    TimelockTooEarly,
    /// #586: a proposal's argument bytes are not the XDR of an argument list.
    TimelockBadArgs,
    /// #586: the proposal's 14-day window to run has passed.
    TimelockExpired,
    /// #586: a brake on what the proposal would re-enable was pulled after it was proposed.
    TimelockCancelledByBrake,
    /// The unlock's older root is not in this escrow's book of accepted roots for that chain.
    RootNotAccepted,
    /// The route's verifier was removed and none is back: no new order or lock is taken and nothing
    /// on it finalizes meanwhile.
    RoutePaused,
    /// The verifier being put in does not accept the past package offered as its sample.
    SampleRefused,
    /// The module's bond pull moved a different amount than the bond (a fee-on-transfer token).
    DisputeBondTransferShort,
}

impl From<crate::decimal_scaling::DecimalScalingError> for Fault {
    fn from(e: crate::decimal_scaling::DecimalScalingError) -> Self {
        use crate::decimal_scaling::DecimalScalingError::*;
        match e {
            DecimalsOutOfRange => Fault::DecimalsOutOfRange,
            NonExactDownscale => Fault::NonExactDownscale,
            Overflow => Fault::DecimalOverflow,
        }
    }
}

// =============================================================================
// Pause
// =============================================================================

/// Entries only (create/fund/lock, create order): a pause stops new trades, never exits.
pub fn require_not_paused(env: &Env) -> Result<(), Fault> {
    if storage::is_paused(env) {
        return Err(Fault::ContractPaused);
    }
    Ok(())
}

pub fn pause(env: &Env, config: &ContractConfig) {
    storage::set_paused(env, true);
    escrow_events::Paused {
        admin: config.admin.clone(),
    }
    .publish(env);
}

pub fn unpause(env: &Env, config: &ContractConfig) {
    storage::set_paused(env, false);
    escrow_events::Unpaused {
        admin: config.admin.clone(),
    }
    .publish(env);
}

// =============================================================================
// Admin handover
// =============================================================================

/// `to == admin` withdraws the pending nomination (see [`crate::timelock::nominate`]).
pub fn transfer_admin(env: &Env, config: &ContractConfig, to: Address) {
    match crate::timelock::nominate(
        env,
        &config.admin,
        storage::get_pending_admin(env),
        to.clone(),
    ) {
        Some(p) => storage::set_pending_admin(env, &p),
        None => storage::clear_pending_admin(env),
    }
    escrow_events::AdminTransferStarted {
        from: config.admin.clone(),
        to,
    }
    .publish(env);
}

/// The standing nomination, or `NotPendingAdmin`. Paired with [`accept_admin`]: the caller reads the
/// nominee here, authorises it, then commits — so the lookup can never be skipped, and
/// `require_auth` stays in the contract where an auditor reads the entry point.
pub fn pending_admin(env: &Env) -> Result<Address, Fault> {
    storage::get_pending_admin(env).ok_or(Fault::NotPendingAdmin)
}

/// Commit the handover. `pending` must be the address [`pending_admin`] returned and the caller must
/// have authorised it.
pub fn accept_admin(env: &Env, config: &mut ContractConfig, pending: Address) -> Result<(), Fault> {
    crate::timelock::accept_handover(env)?;
    let old = core::mem::replace(&mut config.admin, pending.clone());
    storage::set_config(env, config);
    storage::clear_pending_admin(env);
    escrow_events::AdminTransferred {
        from: old,
        to: pending,
    }
    .publish(env);
    Ok(())
}

// =============================================================================
// Admin setters
// =============================================================================

pub fn set_root_verifier(env: &Env, chain_id: u128, module: Address) {
    // A verifier back on a paused route starts the fresh period in which nothing finalizes.
    if storage::is_route_paused(env, chain_id) {
        storage::clear_route_paused(env, chain_id);
        storage::set_verifier_back_at(env, chain_id, env.ledger().timestamp());
    }
    storage::set_root_verifier(env, chain_id, &module);
    storage::add_wired_chain(env, chain_id);
    escrow_events::RootVerifierSet { chain_id, module }.publish(env);
}

/// #586: the brake key naming a chain's root verifier: an unwire voids every earlier proposal to
/// wire one for that chain.
fn root_verifier_key(env: &Env, chain_id: u128) -> BytesN<32> {
    crate::timelock::brake_key(env, "set_root_verifier", chain_id.into_val(env))
}

/// Queue a timelocked call. A verifier put back on a paused route with a sample waits the ordinary
/// delay; everything else waits what `timelock::delay_of` says.
pub fn propose_action(env: &Env, fn_name: Symbol, args: Bytes) -> Result<BytesN<32>, Fault> {
    crate::timelock::propose_with(env, fn_name, args, |name, args| {
        if name == &Symbol::new(env, "set_root_verifier") {
            let chain = args.get(0).and_then(|v| u128::try_from_val(env, &v).ok());
            let root = args
                .get(2)
                .and_then(|v| BytesN::<32>::try_from_val(env, &v).ok());
            let sampled = matches!(root, Some(r) if has_sample(env, &r));
            if sampled && matches!(chain, Some(c) if storage::is_route_paused(env, c)) {
                return crate::timelock::DELAY;
            }
        }
        crate::timelock::delay_of(env, name)
    })
}

/// A zero sample root means no sample was given.
fn has_sample(env: &Env, root: &BytesN<32>) -> bool {
    root != &BytesN::from_array(env, &[0u8; 32])
}

/// A sample offered with a verifier must be one real past package it accepts: a root a trade paid
/// under here (never the genesis root) and its envelope.
fn require_sample(
    env: &Env,
    chain_id: u128,
    module: &Address,
    root: &BytesN<32>,
    envelope: &Bytes,
) -> Result<(), Fault> {
    if !storage::is_root_accepted(env, chain_id, root) {
        return Err(Fault::RootNotAccepted);
    }
    let answer = cross_contract::RootVerifierClient::new(env, module)
        .try_is_root_valid(&chain_id, root, envelope);
    if !matches!(answer, Ok(Ok(true))) {
        return Err(Fault::SampleRefused);
    }
    Ok(())
}

/// Wiring a chain's root verifier once the timelock is active: the long delay, or 24 hours onto a
/// paused route with a sample. A sample given must pass; a failing one is refused, never treated as
/// none. Refused when an unwire came at or after the proposal.
pub fn set_root_verifier_gated(
    env: &Env,
    admin: &Address,
    chain_id: u128,
    module: Address,
    sample_root: BytesN<32>,
    sample_envelope: Bytes,
) -> Result<(), Fault> {
    let active = crate::timelock::is_active(env);
    let sampled = has_sample(env, &sample_root);
    // Only a sampled re-wire of a paused route takes the short wait. Any other waits the long delay,
    // whatever delay its proposal was given.
    let min_age = if sampled && storage::is_route_paused(env, chain_id) {
        0
    } else {
        crate::timelock::TRUST_DELAY
    };
    crate::timelock::gate_aged(
        env,
        admin,
        "set_root_verifier",
        (
            chain_id,
            module.clone(),
            sample_root.clone(),
            sample_envelope.clone(),
        )
            .into_val(env),
        Some(root_verifier_key(env, chain_id)),
        min_age,
    )?;
    if active && sampled {
        require_sample(env, chain_id, &module, &sample_root, &sample_envelope)?;
    }
    set_root_verifier(env, chain_id, module);
    Ok(())
}

/// The instant brake, the admin's at any time (EVM `setRootVerifier(chain, 0)`): the route is
/// paused. Its unlocks fail closed and nothing on it finalizes until a verifier is back.
pub fn unset_root_verifier(env: &Env, admin: &Address, chain_id: u128) -> Result<(), Fault> {
    crate::timelock::gate_unless(
        env,
        admin,
        true,
        "set_root_verifier",
        soroban_sdk::Vec::new(env),
        root_verifier_key(env, chain_id),
    )?;
    storage::remove_root_verifier(env, chain_id);
    storage::set_route_paused(env, chain_id);
    escrow_events::RootVerifierUnset {
        chain_id,
        at: env.ledger().timestamp(),
    }
    .publish(env);
    Ok(())
}

/// Until when nothing on the route finalizes: forever while paused, then for one extension period
/// after a verifier is back. 0 for a route never paused.
pub fn route_held_until(env: &Env, chain_id: u128) -> u64 {
    if storage::is_route_paused(env, chain_id) {
        return u64::MAX;
    }
    storage::get_verifier_back_at(env, chain_id)
        .map_or(0, |at| at.saturating_add(crate::dispute::EXTENSION_PERIOD))
}

/// Nothing finalizes on a route while it has no verifier, nor in the fresh period after one is back.
pub fn require_route_open(env: &Env, chain_id: u128) -> Result<(), Fault> {
    let held = route_held_until(env, chain_id);
    if held == u64::MAX {
        return Err(Fault::RoutePaused);
    }
    require_reached(env, held)
}

/// Set the termination clocks for a peer chain (2.3e D6) as a new version: validated, never edited in
/// place, so live orders keep the version they opened under. Unset (version 0) fails closed.
pub fn set_route_timing(env: &Env, chain_id: u128, timing: RouteTiming) -> Result<(), Fault> {
    crate::timing::validate(&timing).map_err(|_| Fault::InvalidTiming)?;
    let version = storage::push_route_timing(env, chain_id, &timing);
    escrow_events::RouteTimingSet {
        chain_id,
        version,
        timing,
    }
    .publish(env);
    crate::ttl::extend_instance(env);
    Ok(())
}

// =============================================================================
// Pull payments
// =============================================================================

/// Best-effort push; a recipient that cannot be paid is credited instead, so it can never block
/// settlement.
pub fn pay_or_credit(
    env: &Env,
    w_native: &Address,
    recipient: &BytesN<32>,
    token: &BytesN<32>,
    amount: u128,
) {
    if crate::token::try_transfer_to_recipient_bytes32(env, token, w_native, recipient, amount) {
        return;
    }
    let owed = storage::get_claimable(env, recipient, token);
    storage::set_claimable(env, recipient, token, owed + amount);
    escrow_events::PayoutCredited {
        recipient: recipient.clone(),
        token: token.clone(),
        amount,
    }
    .publish(env);
}

/// Pay out a credited amount. Permissionless: funds can only go to the credited recipient.
pub fn claim(
    env: &Env,
    config: &ContractConfig,
    recipient: BytesN<32>,
    token: BytesN<32>,
) -> Result<(), Fault> {
    let amount = storage::get_claimable(env, &recipient, &token);
    if amount == 0 {
        return Err(Fault::NothingToClaim);
    }
    storage::set_claimable(env, &recipient, &token, 0);
    crate::token::transfer_to_recipient_bytes32(
        env,
        &token,
        &config.w_native_token,
        &recipient,
        amount,
    )?;
    escrow_events::PayoutClaimed {
        recipient,
        token,
        amount,
    }
    .publish(env);
    Ok(())
}

// =============================================================================
// Termination core (2.3e)
// =============================================================================

/// The route's current version and clocks, or `NoRouteTiming` (the `RootVerifierNotSet` posture).
pub fn current_timing(env: &Env, chain_id: u128) -> Result<(u32, RouteTiming), Fault> {
    let version = storage::get_timing_version(env, chain_id);
    let t = storage::get_route_timing_at(env, chain_id, version).ok_or(Fault::NoRouteTiming)?;
    Ok((version, t))
}

/// The clocks of the version `order_hash` opened under: every window reads these, never the live
/// tuple, so a retiming applies to new orders only.
pub fn order_timing(
    env: &Env,
    order_hash: &BytesN<32>,
    chain_id: u128,
) -> Result<RouteTiming, Fault> {
    let version = storage::get_order(env, order_hash).timing_version;
    storage::get_route_timing_at(env, chain_id, version).ok_or(Fault::NoRouteTiming)
}

/// `now + min_window <= deadline <= now + MAX_ORDER_WINDOW` at every lock/create, against the
/// current version, which the leg then records. The floor (2.3e D5) means no lock can follow the
/// deadline; the ceiling (#453) bounds an order's life. The one entry check both escrows share, so
/// it also refuses a paused route.
pub fn require_min_window(env: &Env, chain_id: u128, deadline: u64) -> Result<u32, Fault> {
    // No new order or lock on a paused route: its money could not be paid or refunded until the pause lifts.
    if storage::is_route_paused(env, chain_id) {
        return Err(Fault::RoutePaused);
    }
    let (version, t) = current_timing(env, chain_id)?;
    let now = env.ledger().timestamp();
    if deadline < now + t.min_window {
        return Err(Fault::DeadlineTooSoon);
    }
    if deadline > now + crate::timing::MAX_ORDER_WINDOW {
        return Err(Fault::DeadlineTooFar);
    }
    Ok(version)
}

// =============================================================================
// The book of accepted roots (the linked root)
// =============================================================================

/// Whether `root` may stand as the older root of an unlock's proof for `chain_id`: the genesis
/// root, or a root a trade already paid under here. Nothing else is, the zero root included: the
/// book holds only roots that were written to it.
pub fn root_accepted(env: &Env, chain_id: u128, root: &BytesN<32>) -> bool {
    root.to_array() == crate::genesis::GENESIS_ROOT
        || storage::is_root_accepted(env, chain_id, root)
}

pub fn require_root_accepted(env: &Env, chain_id: u128, root: &BytesN<32>) -> Result<(), Fault> {
    if !root_accepted(env, chain_id, root) {
        return Err(Fault::RootNotAccepted);
    }
    Ok(())
}

/// A trade paid under `root`: it joins the book, so later unlocks may link to it. Never removed.
pub fn accept_root(env: &Env, chain_id: u128, root: &BytesN<32>) {
    if root_accepted(env, chain_id, root) {
        return;
    }
    storage::set_root_accepted(env, chain_id, root);
    escrow_events::RootAccepted {
        chain_id,
        root: root.clone(),
    }
    .publish(env);
}

pub fn require_reached(env: &Env, at: u64) -> Result<(), Fault> {
    if env.ledger().timestamp() < at {
        return Err(Fault::TooEarly);
    }
    Ok(())
}

/// The leg must be exactly `expected` (`Open` before a claim or a clock refund).
pub fn require_status(env: &Env, order_hash: &BytesN<32>, expected: Status) -> Result<(), Fault> {
    if storage::get_order_status(env, order_hash) != expected {
        return Err(Fault::NotClaimable);
    }
    Ok(())
}

/// `Claimed`, the request's wait is over and the route is not held. A disputed leg is not `Claimed`.
pub fn require_finalizable(
    env: &Env,
    order_hash: &BytesN<32>,
    peer_chain_id: u128,
) -> Result<(), Fault> {
    if storage::get_order_status(env, order_hash) != Status::Claimed {
        return Err(Fault::NotClaimed);
    }
    require_reached(env, claim_end(env, order_hash))?;
    require_route_open(env, peer_chain_id)
}

/// The open request's end. `u64::MAX` with no record, so a missing one can never finalize early.
pub fn claim_end(env: &Env, order_hash: &BytesN<32>) -> u64 {
    storage::get_claim(env, order_hash).map_or(u64::MAX, |c| c.finalize_at)
}

/// The refund request: from the deadline, on an `Open` leg. The wait starts now and lasts the
/// order's own buffer, so a late request still leaves the whole wait to object in.
pub fn request_refund(
    env: &Env,
    order_hash: &BytesN<32>,
    peer_chain_id: u128,
    deadline: u64,
) -> Result<(), Fault> {
    require_status(env, order_hash, Status::Open)?;
    require_reached(env, deadline)?;
    let t = order_timing(env, order_hash, peer_chain_id)?;
    open_claim(
        env,
        order_hash,
        env.ledger().timestamp().saturating_add(t.buffer),
    );
    Ok(())
}

/// Open a refund request on an `Open` leg; a finalize or an unlock inside an extension closes it.
pub fn open_claim(env: &Env, order_hash: &BytesN<32>, finalize_at: u64) {
    storage::set_claim(
        env,
        order_hash,
        &ClaimRecord {
            opened_at: env.ledger().timestamp(),
            finalize_at,
        },
    );
    storage::set_order_status(env, order_hash, Status::Claimed);
    escrow_events::ClaimOpened {
        order_hash: order_hash.clone(),
        finalize_at,
    }
    .publish(env);
}

/// What the unlock's clock says for this leg.
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub enum UnlockGate {
    /// `Open` and strictly before the deadline: the one limit both sides share.
    Open,
    /// `Disputed` and inside the extension a standing "yes" granted.
    Extended,
    /// Past the deadline with no extension running.
    Expired,
    /// Terminal, or never opened.
    NotOpen,
}

/// The unlock's clock: before the deadline on an `Open` leg, or inside a granted extension, which a
/// paused route stretches to the end of its hold.
pub fn unlock_gate(
    env: &Env,
    order_hash: &BytesN<32>,
    deadline: u64,
    peer_chain_id: u128,
) -> Result<UnlockGate, Fault> {
    let now = env.ledger().timestamp();
    Ok(match storage::get_order_status(env, order_hash) {
        Status::Open if now < deadline => UnlockGate::Open,
        Status::Open | Status::Claimed => UnlockGate::Expired,
        Status::Disputed => {
            let (from, until) = extension_window(env, order_hash)?;
            // Only a standing "yes" (`until != 0`) is stretched; no answer or a "no" gives nothing.
            if until != 0 && now >= from && now < until.max(route_held_until(env, peer_chain_id)) {
                UnlockGate::Extended
            } else {
                UnlockGate::Expired
            }
        }
        _ => UnlockGate::NotOpen,
    })
}

// =============================================================================
// Disputes: an objection to a refund request
// =============================================================================

/// The module new filings go to, or `NoDisputeManager`.
pub fn dispute_manager(env: &Env) -> Result<Address, Fault> {
    storage::get_dispute_manager(env).ok_or(Fault::NoDisputeManager)
}

/// The module this order was filed with (C-11), or `NoDisputeManager` if it never was. Every call
/// after filing reads this one, so swapping the escrow's module only affects new filings (D5).
pub fn order_dispute_manager(env: &Env, order_hash: &BytesN<32>) -> Result<Address, Fault> {
    storage::get_order_dispute_manager(env, order_hash).ok_or(Fault::NoDisputeManager)
}

/// `Claimed → Disputed`: anyone objects to an open request, before its wait ends, with the bond
/// handed straight to the module. The request stays on record: the finalize still waits on it.
///
/// The escrow calls the module and the module never calls back. The module call runs before the
/// status is written, and a refusal fails the whole call, so no half-filed objection can exist.
#[allow(clippy::too_many_arguments)]
pub fn open_dispute(
    env: &Env,
    escrow: &Address,
    order_hash: &BytesN<32>,
    peer_chain_id: u128,
    filer: &Address,
    evidence: &BytesN<32>,
    token: &Address,
    amount: u128,
) -> Result<u128, Fault> {
    if storage::get_order_status(env, order_hash) != Status::Claimed {
        return Err(Fault::NotDisputable);
    }
    // A held route keeps the request open to objection, as it keeps it from finalizing.
    let closes = claim_end(env, order_hash).max(route_held_until(env, peer_chain_id));
    if env.ledger().timestamp() >= closes {
        return Err(Fault::DisputeWindowClosed);
    }
    let manager = dispute_manager(env)?;
    let bond = cross_contract::DisputeManagerClient::new(env, &manager)
        .try_open_dispute(
            escrow,
            order_hash,
            &peer_chain_id,
            filer,
            evidence,
            token,
            &amount,
        )
        .map_err(dispute_module_fault)?
        .map_err(|_| Fault::DisputeModuleRejected)?;
    storage::set_order_dispute_manager(env, order_hash, &manager);
    storage::set_order_status(env, order_hash, Status::Disputed);
    Ok(bond)
}

/// 49S-3: a `try_*` call into the dispute module fails either with the module's own contract error
/// (relayed by its discriminant — the DisputeManager's `#[contracterror]` codes) or with a host
/// failure (a trap, a missing contract), which stays `DisputeModuleRejected`.
pub fn dispute_module_fault(e: Result<soroban_sdk::Error, soroban_sdk::InvokeError>) -> Fault {
    use crate::dispute::error_code as code;
    use soroban_sdk::xdr::ScErrorType;
    match e {
        Ok(err) if err.is_type(ScErrorType::Contract) => match err.get_code() {
            code::NOT_ESCROW => Fault::DisputeNotEscrow,
            code::DISPUTE_EXISTS => Fault::DisputeExists,
            code::NO_DISPUTE_PARAMS => Fault::DisputeNoParams,
            code::WRONG_ESCROW => Fault::DisputeWrongEscrow,
            code::BOND_TRANSFER_FAILED => Fault::DisputeBondTransferFailed,
            code::BOND_TRANSFER_SHORT => Fault::DisputeBondTransferShort,
            _ => Fault::DisputeModuleRejected,
        },
        _ => Fault::DisputeModuleRejected,
    }
}

/// The module's answer once the dispute is over (its period, plus any extension): `None` is no
/// answer.
pub fn dispute_outcome(env: &Env, order_hash: &BytesN<32>) -> Result<DisputeOutcome, Fault> {
    let manager = order_dispute_manager(env, order_hash)?;
    let (outcome, window_over, _) = cross_contract::DisputeManagerClient::new(env, &manager)
        .try_outcome_of(order_hash)
        .map_err(dispute_module_fault)?
        .map_err(|_| Fault::DisputeModuleRejected)?;
    if !window_over {
        return Err(Fault::DisputeNotResolved);
    }
    Ok(outcome)
}

/// When the dispute is over, from the order's own module (#422, C-11).
pub fn dispute_challenge_deadline(env: &Env, order_hash: &BytesN<32>) -> Result<u64, Fault> {
    let manager = order_dispute_manager(env, order_hash)?;
    cross_contract::DisputeManagerClient::new(env, &manager)
        .try_challenge_deadline_of(order_hash)
        .map_err(dispute_module_fault)?
        .map_err(|_| Fault::DisputeModuleRejected)
}

/// The extension a standing "yes" granted, `[from, until)`; `(0, 0)` when there is none.
pub fn extension_window(env: &Env, order_hash: &BytesN<32>) -> Result<(u64, u64), Fault> {
    let manager = order_dispute_manager(env, order_hash)?;
    cross_contract::DisputeManagerClient::new(env, &manager)
        .try_extension_window(order_hash)
        .map_err(dispute_module_fault)?
        .map_err(|_| Fault::DisputeModuleRejected)
}

/// When a disputed leg's finalize opens: the later of the request's end and the dispute's end, and
/// never before the route's hold ends.
pub fn dispute_finalizes_at(
    env: &Env,
    order_hash: &BytesN<32>,
    peer_chain_id: u128,
) -> Result<u64, Fault> {
    Ok(claim_end(env, order_hash)
        .max(dispute_challenge_deadline(env, order_hash)?)
        .max(route_held_until(env, peer_chain_id)))
}

/// The dispute is over: the module routes the bond and closes its record. `to` is who the delay
/// cost (the refund's beneficiary); `None` returns the bond to the objector.
pub fn settle_bond(
    env: &Env,
    escrow: &Address,
    order_hash: &BytesN<32>,
    to: Option<Address>,
) -> Result<(), Fault> {
    let manager = order_dispute_manager(env, order_hash)?;
    cross_contract::DisputeManagerClient::new(env, &manager)
        .try_settle_bond(escrow, order_hash, &to)
        .map_err(dispute_module_fault)?
        .map_err(|_| Fault::DisputeModuleRejected)
}

/// The finalize of a disputed leg: the dispute is over, the request's own wait too, and the route is
/// not held. Returns the ruling for the caller to route the bond by.
pub fn require_dispute_finalizable(
    env: &Env,
    order_hash: &BytesN<32>,
    peer_chain_id: u128,
) -> Result<DisputeOutcome, Fault> {
    require_status(env, order_hash, Status::Disputed)?;
    let outcome = dispute_outcome(env, order_hash)?;
    // A "no" ends the dispute at once, but never before the request's own wait is over.
    require_reached(env, claim_end(env, order_hash))?;
    require_route_open(env, peer_chain_id)?;
    Ok(outcome)
}

/// `Open | Disputed → Filled`: close the request, count out. Counting out mirrors the leg's open
/// (2.3c D1).
pub fn fill(env: &Env, order_hash: &BytesN<32>, account: &BytesN<32>) {
    storage::set_order_status(env, order_hash, Status::Filled);
    storage::remove_claim(env, order_hash);
    storage::set_in_flight(env, account, storage::get_in_flight(env, account) - 1);
    escrow_events::OrderSettled {
        order_hash: order_hash.clone(),
    }
    .publish(env);
}

/// `→ Cancelled`: close the request, count out. The funds are the caller's.
pub fn cancel(env: &Env, order_hash: &BytesN<32>, account: &BytesN<32>) {
    storage::set_order_status(env, order_hash, Status::Cancelled);
    storage::remove_claim(env, order_hash);
    storage::set_in_flight(env, account, storage::get_in_flight(env, account) - 1);
    escrow_events::OrderCancelled {
        order_hash: order_hash.clone(),
    }
    .publish(env);
}
