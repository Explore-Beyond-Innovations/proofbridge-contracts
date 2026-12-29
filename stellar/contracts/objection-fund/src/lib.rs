//! ObjectionFund — the money used to object to a refund request for a party who is offline.
//!
//! Its only job is to call `dispute` on this chain's two escrows, naming itself as the filer. So
//! each bond leaves the fund and comes back to it.
//!
//! Three parties. The operator (the relayer's key) can only tell the fund to object. The admin can
//! pause, unpause, name or remove the operator and lower caps at once; raising a cap and withdrawing
//! wait the timelock. Anyone may fund it with a token transfer.
//!
//! The admin is expected to be the multisig. Naming an operator and unpausing are instant, so a
//! stolen admin key can spend up to the caps at once. And nothing waits until the timelock is
//! activated: activate it before funding.
//!
//! A stolen operator key cannot withdraw. It can object wrongly, and each wrong objection loses its
//! bond to the refund's requester. The caps bound that: per objection, and per UTC day per bond
//! token. Around midnight UTC two days' caps can be posted back to back. That worst case is per bond
//! token and per chain.
//!
//! The daily cap counts every bond posted, also the ones that come back. So tiny self-trades can use
//! up a day for gas only, and the fund then cannot object until midnight UTC. Operations size the cap
//! for a bad day and keep a second objector.

#![no_std]

mod errors;
mod events;
mod storage;

#[cfg(test)]
mod test;

#[cfg(test)]
mod scout_test;

use proofbridge_core::timelock;
use soroban_sdk::{
    auth::{ContractContext, InvokerContractAuthEntry, SubContractInvocation},
    contract, contractclient, contractimpl, token, vec, Address, Bytes, BytesN, Env, IntoVal, Map,
    Symbol, TryFromVal, Val,
};

soroban_sdk::contractmeta!(
    key = "Description",
    val = "ProofBridge ObjectionFund: posts the bond for objections filed for an offline party"
);
soroban_sdk::contractmeta!(
    key = "source_repo",
    val = "github:Explore-Beyond-Innovations/proofbridge-contracts"
);

pub use errors::ObjectionFundError as Error;
pub use storage::Caps;

/// The cap's day: a fixed UTC day.
const DAY: u64 = 24 * 60 * 60;
/// The fields of an order on either escrow. The integration tests file real orders through the
/// fund, so a field added to an order without updating this fails there.
pub const ORDER_FIELDS: u32 = 17;

/// What the fund needs from an escrow. The order params pass through as the map they are on the
/// wire, so the fund keeps no second copy of either escrow's order type.
#[allow(dead_code)]
#[contractclient(name = "EscrowClient")]
pub trait EscrowInterface {
    fn dispute(env: Env, params: Map<Symbol, Val>, filer: Address, evidence: BytesN<32>) -> u128;
    fn get_dispute_manager(env: Env) -> Option<Address>;
}

fn to_i128(amount: u128) -> Result<i128, Error> {
    i128::try_from(amount).map_err(|_| Error::InvalidAmount)
}

#[contract]
pub struct ObjectionFundContract;

#[contractimpl]
impl ObjectionFundContract {
    /// Runs inside the creating transaction, so the fund never exists without its admin. The two
    /// escrows are fixed here for good.
    pub fn __constructor(
        env: Env,
        admin: Address,
        operator: Option<Address>,
        ad_manager: Address,
        order_portal: Address,
    ) -> Result<(), Error> {
        // Nobody can sign for the fund itself, and one escrow in both slots is a wiring slip.
        if admin == env.current_contract_address() {
            return Err(Error::SelfAdmin);
        }
        if ad_manager == order_portal {
            return Err(Error::SameEscrow);
        }
        storage::set_admin(&env, &admin);
        storage::set_operator(&env, &operator);
        storage::set_escrows(&env, &ad_manager, &order_portal);
        events::OperatorSet { operator }.publish(&env);
        storage::extend_instance_ttl(&env);
        Ok(())
    }

    // ── operator ─────────────────────────────────────────────────────────

    /// Object to a cancel request on the ad escrow, posting `bond` of `bond_token`.
    ///
    /// `bond` is the exact bond the route asks for. `order_hash`, `token` and `amount` are what the
    /// escrow will hand its dispute module for this order: the fund approves that one call and the
    /// one transfer under it, so wrong values approve nothing and the call fails.
    #[allow(clippy::too_many_arguments)]
    pub fn object_ad(
        env: Env,
        params: Map<Symbol, Val>,
        evidence: BytesN<32>,
        bond_token: Address,
        bond: u128,
        order_hash: BytesN<32>,
        token: Address,
        amount: u128,
    ) -> Result<(), Error> {
        let escrow = storage::get_ad_manager(&env).ok_or(Error::NotInitialized)?;
        let quote = (bond_token, bond, order_hash, token, amount);
        Self::object(&env, escrow, "order_chain_id", params, evidence, quote)
    }

    /// Object to a refund request on the order portal. As `object_ad`.
    #[allow(clippy::too_many_arguments)]
    pub fn object_order(
        env: Env,
        params: Map<Symbol, Val>,
        evidence: BytesN<32>,
        bond_token: Address,
        bond: u128,
        order_hash: BytesN<32>,
        token: Address,
        amount: u128,
    ) -> Result<(), Error> {
        let escrow = storage::get_order_portal(&env).ok_or(Error::NotInitialized)?;
        let quote = (bond_token, bond, order_hash, token, amount);
        Self::object(&env, escrow, "ad_chain_id", params, evidence, quote)
    }

    // ── admin ────────────────────────────────────────────────────────────

    /// Stops objections only. Withdrawals, funding and returning bonds are not affected.
    pub fn pause(env: Env) -> Result<(), Error> {
        Self::require_admin(&env)?;
        storage::set_paused(&env, true);
        events::PauseSet { paused: true }.publish(&env);
        storage::extend_instance_ttl(&env);
        Ok(())
    }

    pub fn unpause(env: Env) -> Result<(), Error> {
        Self::require_admin(&env)?;
        storage::set_paused(&env, false);
        events::PauseSet { paused: false }.publish(&env);
        storage::extend_instance_ttl(&env);
        Ok(())
    }

    /// Replace or remove (`None`) the operator, at once.
    pub fn set_operator(env: Env, operator: Option<Address>) -> Result<(), Error> {
        Self::require_admin(&env)?;
        storage::set_operator(&env, &operator);
        events::OperatorSet { operator }.publish(&env);
        storage::extend_instance_ttl(&env);
        Ok(())
    }

    /// Set a bond token's caps. Lowering (neither number higher) is a brake: instant, and it voids a
    /// waiting raise for that token. Anything else waits the timelock.
    pub fn set_caps(
        env: Env,
        token: Address,
        per_objection: u128,
        per_day: u128,
    ) -> Result<(), Error> {
        let admin = storage::get_admin(&env).ok_or(Error::NotInitialized)?;
        let now = storage::get_caps(&env, &token);
        timelock::gate_unless(
            &env,
            &admin,
            per_objection <= now.per_objection && per_day <= now.per_day,
            "set_caps",
            (token.clone(), per_objection, per_day).into_val(&env),
            timelock::brake_key(&env, "set_caps", token.clone().into_val(&env)),
        )
        .map_err(timelock_error)?;
        let caps = Caps {
            per_objection,
            per_day,
        };
        storage::set_caps(&env, &token, &caps);
        events::CapsSet {
            token,
            per_objection,
            per_day,
        }
        .publish(&env);
        storage::extend_instance_ttl(&env);
        Ok(())
    }

    /// Take `amount` of `token` out to `to`. The only way funds leave for good. Timelocked.
    pub fn withdraw(env: Env, token: Address, to: Address, amount: u128) -> Result<(), Error> {
        let admin = storage::get_admin(&env).ok_or(Error::NotInitialized)?;
        timelock::gate(
            &env,
            &admin,
            "withdraw",
            (token.clone(), to.clone(), amount).into_val(&env),
        )
        .map_err(timelock_error)?;
        token::Client::new(&env, &token)
            .try_transfer(&env.current_contract_address(), &to, &to_i128(amount)?)
            .map_err(|_| Error::WithdrawFailed)?
            .map_err(|_| Error::WithdrawFailed)?;
        events::Withdrawn { token, to, amount }.publish(&env);
        storage::extend_instance_ttl(&env);
        Ok(())
    }

    // ── the 24-hour delay ────────────────────────────────────────────────

    /// Close the setup bypass for good. Admin only; not itself delayed.
    pub fn activate_timelock(env: Env) -> Result<(), Error> {
        Self::require_admin(&env)?;
        timelock::activate(&env).map_err(timelock_error)?;
        storage::extend_instance_ttl(&env);
        Ok(())
    }

    /// Queue a timelocked call: its function name and its exact argument list. Admin only.
    pub fn propose_action(env: Env, fn_name: Symbol, args: Bytes) -> Result<BytesN<32>, Error> {
        Self::require_admin(&env)?;
        let id = timelock::propose(&env, fn_name, args).map_err(timelock_error)?;
        storage::extend_instance_ttl(&env);
        Ok(id)
    }

    /// Drop a pending proposal. Admin only.
    pub fn cancel_action(env: Env, id: BytesN<32>) -> Result<(), Error> {
        Self::require_admin(&env)?;
        timelock::cancel(&env, id).map_err(timelock_error)?;
        storage::extend_instance_ttl(&env);
        Ok(())
    }

    pub fn timelock_active(env: Env) -> bool {
        timelock::is_active(&env)
    }

    /// The earliest execution time of a pending proposal; 0 = none.
    pub fn timelock_eta(env: Env, id: BytesN<32>) -> u64 {
        timelock::eta(&env, &id)
    }

    pub fn transfer_admin(env: Env, to: Address) -> Result<(), Error> {
        let admin = Self::require_admin(&env)?;
        match timelock::nominate(&env, &admin, storage::get_pending_admin(&env), to.clone()) {
            Some(p) => storage::set_pending_admin(&env, &p),
            None => storage::clear_pending_admin(&env),
        }
        events::AdminTransferStarted { from: admin, to }.publish(&env);
        storage::extend_instance_ttl(&env);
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
        storage::extend_instance_ttl(&env);
        Ok(())
    }

    // ── views ────────────────────────────────────────────────────────────

    pub fn get_admin(env: Env) -> Option<Address> {
        storage::get_admin(&env)
    }

    pub fn get_operator(env: Env) -> Option<Address> {
        storage::get_operator(&env)
    }

    pub fn is_paused(env: Env) -> bool {
        storage::is_paused(&env)
    }

    pub fn ad_manager(env: Env) -> Option<Address> {
        storage::get_ad_manager(&env)
    }

    pub fn order_portal(env: Env) -> Option<Address> {
        storage::get_order_portal(&env)
    }

    pub fn caps(env: Env, token: Address) -> Caps {
        storage::get_caps(&env, &token)
    }

    /// Bonds posted in `token` so far this UTC day.
    pub fn spent_today(env: Env, token: Address) -> u128 {
        storage::spent_on(&env, &token, env.ledger().timestamp() / DAY)
    }

    /// What the fund holds of `token`.
    pub fn balance(env: Env, token: Address) -> i128 {
        token::Client::new(&env, &token).balance(&env.current_contract_address())
    }

    // ── internal ─────────────────────────────────────────────────────────

    fn require_admin(env: &Env) -> Result<Address, Error> {
        let admin = storage::get_admin(env).ok_or(Error::NotInitialized)?;
        admin.require_auth();
        Ok(admin)
    }

    /// The gates, the day's total, then the one call to `escrow`. `peer_key` names the params
    /// field holding the other chain's id on this escrow.
    fn object(
        env: &Env,
        escrow: Address,
        peer_key: &str,
        params: Map<Symbol, Val>,
        evidence: BytesN<32>,
        quote: (Address, u128, BytesN<32>, Address, u128),
    ) -> Result<(), Error> {
        let (bond_token, bond, order_hash, token, amount) = quote;
        let operator = storage::get_operator(env).ok_or(Error::NoOperator)?;
        operator.require_auth();
        if storage::is_paused(env) {
            return Err(Error::Paused);
        }
        // An order is exactly its own fields; the escrow would ignore anything extra, so refuse it here.
        if params.len() != ORDER_FIELDS {
            return Err(Error::BadParams);
        }
        if bond == 0 {
            return Err(Error::ZeroBond);
        }
        let caps = storage::get_caps(env, &bond_token);
        if bond > caps.per_objection {
            return Err(Error::OverObjectionCap);
        }
        let today = env.ledger().timestamp() / DAY;
        let spent = storage::spent_on(env, &bond_token, today);
        let total = spent.checked_add(bond).ok_or(Error::OverDailyCap)?;
        if total > caps.per_day {
            return Err(Error::OverDailyCap);
        }
        storage::set_spent(env, &bond_token, today, total);

        let peer_chain_id = params
            .get(Symbol::new(env, peer_key))
            .and_then(|v| u128::try_from_val(env, &v).ok())
            .ok_or(Error::BadParams)?;
        let client = EscrowClient::new(env, &escrow);
        let module = client
            .get_dispute_manager()
            .ok_or(Error::NoDisputeManager)?;
        let me = env.current_contract_address();
        let bond_i128 = to_i128(bond)?;
        let bond_client = token::Client::new(env, &bond_token);
        let before = bond_client.balance(&me);

        // The module asks the filer to sign one level below the escrow, and the bond's transfer
        // one below that. Approve exactly those two calls, with exactly these arguments.
        let open_args = (
            escrow.clone(),
            order_hash.clone(),
            peer_chain_id,
            me.clone(),
            evidence.clone(),
            token,
            amount,
        );
        env.authorize_as_current_contract(vec![
            env,
            InvokerContractAuthEntry::Contract(SubContractInvocation {
                context: ContractContext {
                    contract: module.clone(),
                    fn_name: Symbol::new(env, "open_dispute"),
                    args: open_args.into_val(env),
                },
                sub_invocations: vec![
                    env,
                    InvokerContractAuthEntry::Contract(SubContractInvocation {
                        context: ContractContext {
                            contract: bond_token.clone(),
                            fn_name: Symbol::new(env, "transfer"),
                            args: (me.clone(), module, bond_i128).into_val(env),
                        },
                        sub_invocations: vec![env],
                    }),
                ],
            }),
        ]);
        if !matches!(client.try_dispute(&params, &me, &evidence), Ok(Ok(_))) {
            return Err(Error::EscrowRefused);
        }
        // The fund paid exactly what the operator stated.
        if before - bond_client.balance(&me) != bond_i128 {
            return Err(Error::BondMismatch);
        }
        events::Objected {
            escrow,
            order_hash,
            bond_token,
            bond,
            evidence,
        }
        .publish(env);
        storage::extend_instance_ttl(env);
        Ok(())
    }
}

/// The shared timelock's refusals as this contract's errors.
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
