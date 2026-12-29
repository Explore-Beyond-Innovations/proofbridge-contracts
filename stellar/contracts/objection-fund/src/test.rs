//! The fund's own rules, against the real dispute module behind two stand-in escrows. Every objection
//! here runs with enforced auth (only the operator's signature is mocked), so the fund's own approval
//! of the module's nested calls is what lets the bond move. The flows through the real escrows are in
//! the integration suite.

#![cfg(test)]

extern crate std;

use super::*;
use dispute_manager::{DisputeManagerContract, DisputeManagerContractClient};
use proofbridge_core::types::{BondConfig, DisputeParams};
use soroban_sdk::{
    contract, contractimpl, symbol_short,
    testutils::{Address as _, Ledger as _, MockAuth, MockAuthInvoke},
    xdr::ToXdr,
    Address, Bytes, BytesN, Env, IntoVal, Map, String, Symbol, Val, Vec,
};
use test_token::{TokenContract, TokenContractClient};

/// Midday UTC, so a test crosses midnight only when it means to.
const NOON: u64 = 20_000 * DAY + DAY / 2;
const MIDNIGHT: u64 = 20_001 * DAY;
const PEER: u128 = 1_000_001;
const CHALLENGE: u64 = 2 * 60 * 60;
const BOND: u128 = 10_0000000;
const TOKEN_BOND: u128 = 50_000000;
const FUNDED: i128 = 1_000_0000000;

// ── a stand-in escrow ────────────────────────────────────────────────────

/// An escrow reduced to its bond door. `dispute` files with the real module in the filer's name, as
/// the real escrows do: it asks the filer to sign, then the module does again one level down.
#[contract]
pub struct StubEscrow;

#[contractimpl]
impl StubEscrow {
    pub fn __constructor(env: Env, module: Address) {
        env.storage()
            .instance()
            .set(&symbol_short!("module"), &module);
    }

    pub fn get_dispute_manager(env: Env) -> Option<Address> {
        env.storage().instance().get(&symbol_short!("module"))
    }

    pub fn drop_module(env: Env) {
        env.storage().instance().remove(&symbol_short!("module"));
    }

    /// Say yes and take nothing: what the fund's balance check is for.
    pub fn set_idle(env: Env, idle: bool) {
        env.storage().instance().set(&symbol_short!("idle"), &idle);
    }

    pub fn dispute(
        env: Env,
        params: Map<Symbol, Val>,
        filer: Address,
        evidence: BytesN<32>,
    ) -> u128 {
        filer.require_auth();
        if env
            .storage()
            .instance()
            .get(&symbol_short!("idle"))
            .unwrap_or(false)
        {
            return 0;
        }
        let get = |k: &str| params.get(Symbol::new(&env, k)).unwrap();
        let peer = params
            .get(Symbol::new(&env, "order_chain_id"))
            .or(params.get(Symbol::new(&env, "ad_chain_id")))
            .unwrap();
        let module: Address = env
            .storage()
            .instance()
            .get(&symbol_short!("module"))
            .unwrap();
        DisputeManagerContractClient::new(&env, &module).open_dispute(
            &env.current_contract_address(),
            &BytesN::try_from_val(&env, &get("hash")).unwrap(),
            &u128::try_from_val(&env, &peer).unwrap(),
            &filer,
            &evidence,
            &Address::try_from_val(&env, &get("token")).unwrap(),
            &u128::try_from_val(&env, &get("amount")).unwrap(),
        )
    }

    /// `None`: back to the objector (a yes, or no answer). Else the requester (a no).
    pub fn settle(env: Env, order_hash: BytesN<32>, to: Option<Address>) {
        let module: Address = env
            .storage()
            .instance()
            .get(&symbol_short!("module"))
            .unwrap();
        DisputeManagerContractClient::new(&env, &module).settle_bond(
            &env.current_contract_address(),
            &order_hash,
            &to,
        );
    }
}

// ── the world ────────────────────────────────────────────────────────────

struct F {
    env: Env,
    fund: ObjectionFundContractClient<'static>,
    dm: DisputeManagerContractClient<'static>,
    ad: StubEscrowClient<'static>,
    portal: StubEscrowClient<'static>,
    admin: Address,
    operator: Address,
    stranger: Address,
    requester: Address,
    /// The wrapped native token (the flat bond), and a route token with its own bond.
    native: Address,
    token: Address,
    next: core::cell::Cell<u32>,
}

/// One order as the operator sees it: the params, and what it states about the bond.
#[derive(Clone)]
struct Order {
    ad_leg: bool,
    params: Map<Symbol, Val>,
    hash: BytesN<32>,
    bond_token: Address,
    bond: u128,
    token: Address,
    amount: u128,
}

fn new_token(env: &Env, admin: &Address, name: &str) -> Address {
    env.register(
        TokenContract,
        (
            admin.clone(),
            0i128,
            7u32,
            String::from_str(env, name),
            String::from_str(env, name),
        ),
    )
}

fn fixture() -> F {
    let env = Env::default();
    env.mock_all_auths();
    env.ledger().set_timestamp(NOON);

    let admin = Address::generate(&env);
    let operator = Address::generate(&env);
    let native = new_token(&env, &admin, "W");
    let token = new_token(&env, &admin, "USD");

    let dm_id = env.register(DisputeManagerContract, (admin.clone(), native.clone()));
    let dm = DisputeManagerContractClient::new(&env, &dm_id);
    let ad = StubEscrowClient::new(&env, &env.register(StubEscrow, (dm_id.clone(),)));
    let portal = StubEscrowClient::new(&env, &env.register(StubEscrow, (dm_id.clone(),)));
    dm.set_escrow(&ad.address, &true);
    dm.set_escrow(&portal.address, &true);
    dm.set_arbiter(&Address::generate(&env));
    dm.set_dispute_params(
        &PEER,
        &DisputeParams {
            challenge_period: CHALLENGE,
            bond_floor: BOND,
        },
    );
    dm.set_bond_config(
        &token,
        &PEER,
        &BondConfig {
            min_bond: TOKEN_BOND,
            bond_bps: 0,
        },
    );

    let fund_id = env.register(
        ObjectionFundContract,
        (
            admin.clone(),
            Some(operator.clone()),
            ad.address.clone(),
            portal.address.clone(),
        ),
    );
    let fund = ObjectionFundContractClient::new(&env, &fund_id);
    fund.set_caps(&native, &BOND, &(3 * BOND));
    fund.set_caps(&token, &TOKEN_BOND, &(3 * TOKEN_BOND));
    TokenContractClient::new(&env, &native).mint(&fund_id, &FUNDED);
    TokenContractClient::new(&env, &token).mint(&fund_id, &FUNDED);

    F {
        stranger: Address::generate(&env),
        requester: Address::generate(&env),
        env,
        fund,
        dm,
        ad,
        portal,
        admin,
        operator,
        native,
        token,
        next: core::cell::Cell::new(1),
    }
}

fn bal(f: &F, token: &Address, who: &Address) -> i128 {
    token::Client::new(&f.env, token).balance(who)
}

fn fund_bal(f: &F, token: &Address) -> i128 {
    bal(f, token, &f.fund.address)
}

/// A fresh order whose route asks for the flat native bond (`token_bond == false`) or the token's own.
fn order(f: &F, ad_leg: bool, token_bond: bool) -> Order {
    let e = &f.env;
    let n = f.next.get();
    f.next.set(n + 1);
    let mut h = [0u8; 32];
    h[28..].copy_from_slice(&n.to_be_bytes());
    let hash = BytesN::from_array(e, &h);
    // The route token; a native-bond route may carry any token, so it carries a fresh one.
    let token = if token_bond {
        f.token.clone()
    } else {
        Address::generate(e)
    };
    let amount = 100_0000000u128;
    let mut params: Map<Symbol, Val> = Map::new(e);
    let peer_key = if ad_leg {
        "order_chain_id"
    } else {
        "ad_chain_id"
    };
    params.set(Symbol::new(e, peer_key), PEER.into_val(e));
    params.set(Symbol::new(e, "hash"), hash.clone().into_val(e));
    params.set(Symbol::new(e, "token"), token.clone().into_val(e));
    params.set(Symbol::new(e, "amount"), amount.into_val(e));
    // Stand-in escrows read four fields; the rest fill the order out to its real size.
    for i in params.len()..crate::ORDER_FIELDS {
        params.set(Symbol::new(e, &std::format!("pad_{i}")), i.into_val(e));
    }
    Order {
        ad_leg,
        params,
        hash,
        bond_token: if token_bond {
            f.token.clone()
        } else {
            f.native.clone()
        },
        bond: if token_bond { TOKEN_BOND } else { BOND },
        token,
        amount,
    }
}

fn evidence(f: &F) -> BytesN<32> {
    BytesN::from_array(&f.env, &[0xEE; 32])
}

/// A refusal by the fund, or `None` for a host failure (a missing signature, a trap).
type Refusal = Option<Error>;

fn flat<T>(
    r: Result<Result<T, soroban_sdk::ConversionError>, Result<Error, soroban_sdk::InvokeError>>,
) -> Result<T, Refusal> {
    match r {
        Ok(v) => Ok(v.unwrap()),
        Err(Ok(e)) => Err(Some(e)),
        Err(Err(_)) => Err(None),
    }
}

/// From here on only `who`'s signature exists, and only for this one call on the fund.
fn sign_only(f: &F, who: &Address, fn_name: &str, args: Vec<Val>) {
    f.env.mock_auths(&[MockAuth {
        address: who,
        invoke: &MockAuthInvoke {
            contract: &f.fund.address,
            fn_name,
            args,
            sub_invokes: &[],
        },
    }]);
}

/// `who` signs the fund call and nothing else. Auth is enforced, so the bond moves only if the fund
/// itself approved the module's nested calls.
fn object_as(f: &F, who: &Address, o: &Order) -> Result<(), Refusal> {
    let ev = evidence(f);
    let args = (
        o.params.clone(),
        ev.clone(),
        o.bond_token.clone(),
        o.bond,
        o.hash.clone(),
        o.token.clone(),
        o.amount,
    );
    let name = if o.ad_leg {
        "object_ad"
    } else {
        "object_order"
    };
    sign_only(f, who, name, args.into_val(&f.env));
    let r = if o.ad_leg {
        f.fund.try_object_ad(
            &o.params,
            &ev,
            &o.bond_token,
            &o.bond,
            &o.hash,
            &o.token,
            &o.amount,
        )
    } else {
        f.fund.try_object_order(
            &o.params,
            &ev,
            &o.bond_token,
            &o.bond,
            &o.hash,
            &o.token,
            &o.amount,
        )
    };
    f.env.mock_all_auths();
    flat(r)
}

fn object(f: &F, o: &Order) -> Result<(), Refusal> {
    object_as(f, &f.operator, o)
}

/// A fresh native-bond objection on the ad escrow that must go through.
fn posted(f: &F) -> Order {
    let o = order(f, true, false);
    assert_eq!(object(f, &o), Ok(()));
    o
}

fn at(f: &F, t: u64) {
    f.env.ledger().set_timestamp(t);
}

fn xdr(f: &F, args: Vec<Val>) -> Bytes {
    args.to_xdr(&f.env)
}

fn sym(f: &F, s: &str) -> Symbol {
    Symbol::new(&f.env, s)
}

// ── creation ─────────────────────────────────────────────────────────────

#[test]
fn creation_sets_the_admin_the_operator_and_the_two_escrows() {
    let f = fixture();
    assert_eq!(f.fund.get_admin(), Some(f.admin.clone()));
    assert_eq!(f.fund.get_operator(), Some(f.operator.clone()));
    assert_eq!(f.fund.ad_manager(), Some(f.ad.address.clone()));
    assert_eq!(f.fund.order_portal(), Some(f.portal.address.clone()));
    assert!(!f.fund.is_paused());
    assert!(!f.fund.timelock_active());

    let bare = f.env.register(
        ObjectionFundContract,
        (
            f.admin.clone(),
            None::<Address>,
            f.ad.address.clone(),
            f.portal.address.clone(),
        ),
    );
    let bare = ObjectionFundContractClient::new(&f.env, &bare);
    assert_eq!(bare.get_operator(), None);
}

/// The fund's own address cannot be its admin: nobody could sign for it.
#[test]
#[should_panic(expected = "Error(Contract, #13)")]
fn creation_refuses_the_funds_own_address_as_admin() {
    let f = fixture();
    let at = Address::generate(&f.env);
    f.env.register_at(
        &at,
        ObjectionFundContract,
        (
            at.clone(),
            None::<Address>,
            f.ad.address.clone(),
            f.portal.address.clone(),
        ),
    );
}

/// One escrow in both slots is a wiring slip, and the slots are fixed for good.
#[test]
#[should_panic(expected = "Error(Contract, #14)")]
fn creation_refuses_the_same_escrow_in_both_slots() {
    let f = fixture();
    f.env.register(
        ObjectionFundContract,
        (
            f.admin.clone(),
            None::<Address>,
            f.ad.address.clone(),
            f.ad.address.clone(),
        ),
    );
}

// ── objecting: who may, and the auth tree ────────────────────────────────

/// The fund names itself as the filer. With auth enforced and only the operator's signature on the
/// outer call, the module's own `require_auth` on the filer and the bond's transfer both pass:
/// the fund approved exactly those two calls.
#[test]
fn object_native_on_both_escrows_the_fund_is_the_filer_under_enforced_auth() {
    let f = fixture();
    let a = order(&f, true, false);
    let o = order(&f, false, false);
    assert_eq!(object(&f, &a), Ok(()));
    assert_eq!(object(&f, &o), Ok(()));
    assert_eq!(f.dm.initiator_of(&a.hash), Some(f.fund.address.clone()));
    assert_eq!(f.dm.initiator_of(&o.hash), Some(f.fund.address.clone()));
    assert_eq!(f.dm.get_dispute(&a.hash).unwrap().escrow, f.ad.address);
    assert_eq!(f.dm.get_dispute(&o.hash).unwrap().escrow, f.portal.address);
    assert_eq!(
        f.dm.get_dispute(&o.hash).unwrap().initiator_evidence,
        evidence(&f)
    );
    assert_eq!(fund_bal(&f, &f.native), FUNDED - 2 * BOND as i128);
    assert_eq!(f.fund.balance(&f.native), FUNDED - 2 * BOND as i128);
    assert_eq!(bal(&f, &f.native, &f.dm.address), 2 * BOND as i128);
    assert_eq!(f.fund.spent_today(&f.native), 2 * BOND);
}

#[test]
fn object_token_bond_each_token_has_its_own_day() {
    let f = fixture();
    let o = order(&f, false, true);
    assert_eq!(object(&f, &o), Ok(()));
    assert_eq!(fund_bal(&f, &f.token), FUNDED - TOKEN_BOND as i128);
    assert_eq!(bal(&f, &f.token, &f.dm.address), TOKEN_BOND as i128);
    assert_eq!(f.fund.spent_today(&f.token), TOKEN_BOND);
    assert_eq!(f.fund.spent_today(&f.native), 0);
    assert_eq!(fund_bal(&f, &f.native), FUNDED);
}

#[test]
fn object_only_the_operator_not_the_admin_not_a_stranger() {
    let f = fixture();
    for ad_leg in [true, false] {
        let o = order(&f, ad_leg, false);
        assert_eq!(object_as(&f, &f.admin, &o), Err(None));
        assert_eq!(object_as(&f, &f.stranger, &o), Err(None));
        assert_eq!(f.dm.initiator_of(&o.hash), None);
    }
    assert_eq!(fund_bal(&f, &f.native), FUNDED, "nothing left the fund");
    assert_eq!(f.fund.spent_today(&f.native), 0);
}

/// The operator's signature covers one exact call. The same signature does not carry other params.
#[test]
fn object_the_operators_signature_is_for_the_exact_call() {
    let f = fixture();
    let signed = order(&f, true, false);
    let other = order(&f, true, false);
    let ev = evidence(&f);
    let args = (
        signed.params.clone(),
        ev.clone(),
        signed.bond_token.clone(),
        signed.bond,
        signed.hash.clone(),
        signed.token.clone(),
        signed.amount,
    );
    sign_only(&f, &f.operator, "object_ad", args.into_val(&f.env));
    let r = f.fund.try_object_ad(
        &other.params,
        &ev,
        &other.bond_token,
        &other.bond,
        &other.hash,
        &other.token,
        &other.amount,
    );
    assert!(r.is_err());
    assert_eq!(fund_bal(&f, &f.native), FUNDED);
}

/// The fund approves one exact nested call. A wrong hash, token, amount, bond or bond token
/// approves nothing the module asks for, so nothing moves and nothing counts against the day.
#[test]
fn object_wrong_hints_approve_nothing() {
    let f = fixture();
    let good = order(&f, true, true);
    let mut wrong: std::vec::Vec<Order> = std::vec![];
    let mut o = good.clone();
    o.hash = BytesN::from_array(&f.env, &[9; 32]);
    wrong.push(o);
    let mut o = good.clone();
    o.token = f.native.clone();
    wrong.push(o);
    let mut o = good.clone();
    o.amount += 1;
    wrong.push(o);
    let mut o = good.clone();
    o.bond -= 1;
    wrong.push(o);
    let mut o = good.clone();
    o.bond_token = f.native.clone();
    o.bond = BOND;
    wrong.push(o);

    for o in wrong.iter() {
        assert_eq!(object(&f, o), Err(Some(Error::EscrowRefused)));
        assert_eq!(f.dm.initiator_of(&good.hash), None);
        assert_eq!(fund_bal(&f, &f.token), FUNDED);
        assert_eq!(fund_bal(&f, &f.native), FUNDED);
        assert_eq!(f.fund.spent_today(&f.token), 0);
        assert_eq!(f.fund.spent_today(&f.native), 0);
    }
    assert_eq!(object(&f, &good), Ok(()));
}

/// A bond stated higher than the route's is refused as well (the cap allows it here).
#[test]
fn object_a_bond_stated_too_high_is_refused() {
    let f = fixture();
    f.fund
        .set_caps(&f.token, &(2 * TOKEN_BOND), &(6 * TOKEN_BOND));
    let mut o = order(&f, false, true);
    o.bond += 1;
    assert_eq!(object(&f, &o), Err(Some(Error::EscrowRefused)));
    assert_eq!(fund_bal(&f, &f.token), FUNDED);
    assert_eq!(f.fund.spent_today(&f.token), 0);
}

#[test]
fn object_twice_on_one_order_is_refused() {
    let f = fixture();
    let o = posted(&f);
    assert_eq!(object(&f, &o), Err(Some(Error::EscrowRefused)));
    assert_eq!(f.fund.spent_today(&f.native), BOND);
}

/// An escrow that says yes and takes nothing: the fund's own balance check refuses it.
#[test]
fn object_the_balance_must_fall_by_exactly_the_bond() {
    let f = fixture();
    f.ad.set_idle(&true);
    let o = order(&f, true, false);
    assert_eq!(object(&f, &o), Err(Some(Error::BondMismatch)));
    assert_eq!(f.fund.spent_today(&f.native), 0);
}

// ── the caps ─────────────────────────────────────────────────────────────

#[test]
fn caps_a_zero_bond_is_refused() {
    let f = fixture();
    let mut o = order(&f, true, false);
    o.bond = 0;
    assert_eq!(object(&f, &o), Err(Some(Error::ZeroBond)));
}

/// A token the admin gave no cap cannot be used, whatever the operator says.
#[test]
fn caps_a_token_with_no_cap_is_refused() {
    let f = fixture();
    let uncapped = new_token(&f.env, &f.admin, "X");
    TokenContractClient::new(&f.env, &uncapped).mint(&f.fund.address, &FUNDED);
    f.dm.set_bond_config(
        &uncapped,
        &PEER,
        &BondConfig {
            min_bond: 1,
            bond_bps: 0,
        },
    );
    let mut o = order(&f, true, true);
    o.token = uncapped.clone();
    o.params
        .set(sym(&f, "token"), uncapped.clone().into_val(&f.env));
    o.bond_token = uncapped.clone();
    o.bond = 1;
    assert_eq!(object(&f, &o), Err(Some(Error::OverObjectionCap)));
    assert_eq!(fund_bal(&f, &uncapped), FUNDED);

    f.fund.set_caps(&uncapped, &1, &1);
    assert_eq!(object(&f, &o), Ok(()));
}

#[test]
fn caps_per_objection_at_the_cap_passes_one_under_the_bond_is_refused() {
    let f = fixture();
    f.fund.set_caps(&f.native, &(BOND - 1), &(3 * BOND));
    let o = order(&f, true, false);
    assert_eq!(object(&f, &o), Err(Some(Error::OverObjectionCap)));
    f.fund.set_caps(&f.native, &BOND, &(3 * BOND));
    assert_eq!(object(&f, &o), Ok(()));
}

#[test]
fn caps_per_day_exactly_the_cap_passes_one_more_is_refused() {
    let f = fixture();
    for _ in 0..3 {
        posted(&f);
    }
    assert_eq!(f.fund.spent_today(&f.native), 3 * BOND);
    let o = order(&f, true, false);
    assert_eq!(object(&f, &o), Err(Some(Error::OverDailyCap)));
    assert_eq!(fund_bal(&f, &f.native), FUNDED - 3 * BOND as i128);
    // The other token's day is untouched.
    assert_eq!(object(&f, &order(&f, true, true)), Ok(()));
}

#[test]
fn caps_per_day_one_unit_short_of_the_next_bond_is_refused() {
    let f = fixture();
    f.fund.set_caps(&f.native, &BOND, &(2 * BOND - 1));
    posted(&f);
    assert_eq!(
        object(&f, &order(&f, true, false)),
        Err(Some(Error::OverDailyCap))
    );
}

/// The day is the UTC day. In its last second the cap still binds; at midnight it starts again.
#[test]
fn caps_per_day_binds_until_the_last_second_and_resets_at_midnight_utc() {
    let f = fixture();
    for _ in 0..3 {
        posted(&f);
    }
    at(&f, MIDNIGHT - 1);
    assert_eq!(f.fund.spent_today(&f.native), 3 * BOND);
    let o = order(&f, true, false);
    assert_eq!(object(&f, &o), Err(Some(Error::OverDailyCap)));
    at(&f, MIDNIGHT);
    assert_eq!(
        f.fund.spent_today(&f.native),
        0,
        "a new day starts from zero"
    );
    assert_eq!(object(&f, &o), Ok(()));
    assert_eq!(f.fund.spent_today(&f.native), BOND);
}

/// The worst case, pinned: two days' caps either side of midnight, and not one bond more.
#[test]
fn caps_worst_case_two_daily_caps_around_midnight_never_three() {
    let f = fixture();
    at(&f, MIDNIGHT - 1);
    for _ in 0..3 {
        posted(&f);
    }
    at(&f, MIDNIGHT);
    for _ in 0..3 {
        posted(&f);
    }
    assert_eq!(fund_bal(&f, &f.native), FUNDED - 6 * BOND as i128);
    at(&f, MIDNIGHT + DAY - 1);
    assert_eq!(
        object(&f, &order(&f, true, false)),
        Err(Some(Error::OverDailyCap))
    );
}

/// The cap counts bonds posted. One that came back does not free room.
#[test]
fn caps_a_returned_bond_gives_no_cap_back() {
    let f = fixture();
    let first = posted(&f);
    posted(&f);
    posted(&f);
    f.ad.settle(&first.hash, &None);
    assert_eq!(fund_bal(&f, &f.native), FUNDED - 2 * BOND as i128);
    assert_eq!(f.fund.spent_today(&f.native), 3 * BOND);
    assert_eq!(
        object(&f, &order(&f, true, false)),
        Err(Some(Error::OverDailyCap))
    );
}

// ── failing closed ───────────────────────────────────────────────────────

#[test]
fn drained_the_objection_is_refused() {
    let f = fixture();
    f.fund
        .withdraw(&f.native, &f.admin, &((FUNDED as u128) - BOND + 1));
    let o = order(&f, true, false);
    assert_eq!(object(&f, &o), Err(Some(Error::EscrowRefused)));
    assert_eq!(fund_bal(&f, &f.native), BOND as i128 - 1);
    assert_eq!(f.fund.spent_today(&f.native), 0);
}

#[test]
fn no_module_on_the_escrow_or_no_peer_in_the_params_is_refused() {
    let f = fixture();
    let mut o = order(&f, true, false);
    o.ad_leg = false; // the portal reads `ad_chain_id`, which these params lack
    assert_eq!(object(&f, &o), Err(Some(Error::BadParams)));

    f.ad.drop_module();
    let o = order(&f, true, false);
    assert_eq!(object(&f, &o), Err(Some(Error::NoDisputeManager)));
    assert_eq!(fund_bal(&f, &f.native), FUNDED);
}

#[test]
fn no_operator_nobody_can_object() {
    let f = fixture();
    f.fund.set_operator(&None);
    assert_eq!(f.fund.get_operator(), None);
    let o = order(&f, true, false);
    assert_eq!(object(&f, &o), Err(Some(Error::NoOperator)));
    assert_eq!(object_as(&f, &f.stranger, &o), Err(Some(Error::NoOperator)));
}

// ── pause ────────────────────────────────────────────────────────────────

#[test]
fn pause_stops_objections_at_once_and_unpause_brings_them_back() {
    let f = fixture();
    f.fund.pause();
    assert!(f.fund.is_paused());
    for ad_leg in [true, false] {
        assert_eq!(
            object(&f, &order(&f, ad_leg, false)),
            Err(Some(Error::Paused))
        );
    }
    assert_eq!(fund_bal(&f, &f.native), FUNDED);
    f.fund.unpause();
    assert_eq!(object(&f, &order(&f, true, false)), Ok(()));
}

/// A pause is a brake on the operator only: money still comes in, comes back, and the admin can
/// take it out.
#[test]
fn pause_leaves_funding_returns_and_withdrawals_open() {
    let f = fixture();
    let o = posted(&f);
    f.fund.pause();
    f.ad.settle(&o.hash, &None);
    assert_eq!(fund_bal(&f, &f.native), FUNDED);
    TokenContractClient::new(&f.env, &f.native).mint(&f.fund.address, &5);
    f.fund.withdraw(&f.native, &f.admin, &(FUNDED as u128 + 5));
    assert_eq!(bal(&f, &f.native, &f.admin), FUNDED + 5);
}

/// Every admin door, tried with only the operator's or a stranger's signature.
#[test]
fn admin_doors_refuse_the_operator_and_a_stranger() {
    let f = fixture();
    let e = &f.env;
    for who in [f.operator.clone(), f.stranger.clone()] {
        sign_only(&f, &who, "pause", ().into_val(e));
        assert!(f.fund.try_pause().is_err());
        sign_only(&f, &who, "unpause", ().into_val(e));
        assert!(f.fund.try_unpause().is_err());
        sign_only(&f, &who, "set_operator", (Some(who.clone()),).into_val(e));
        assert!(f.fund.try_set_operator(&Some(who.clone())).is_err());
        let raise = (f.native.clone(), u128::MAX, u128::MAX);
        sign_only(&f, &who, "set_caps", raise.into_val(e));
        assert!(f
            .fund
            .try_set_caps(&f.native, &u128::MAX, &u128::MAX)
            .is_err());
        sign_only(
            &f,
            &who,
            "set_caps",
            (f.native.clone(), 0u128, 0u128).into_val(e),
        );
        assert!(f.fund.try_set_caps(&f.native, &0, &0).is_err());
        let take = (f.native.clone(), who.clone(), 1u128);
        sign_only(&f, &who, "withdraw", take.into_val(e));
        assert!(f.fund.try_withdraw(&f.native, &who, &1).is_err());
        sign_only(&f, &who, "transfer_admin", (who.clone(),).into_val(e));
        assert!(f.fund.try_transfer_admin(&who).is_err());
        sign_only(&f, &who, "activate_timelock", ().into_val(e));
        assert!(f.fund.try_activate_timelock().is_err());
        let args = xdr(&f, take.into_val(e));
        sign_only(
            &f,
            &who,
            "propose_action",
            (sym(&f, "withdraw"), args.clone()).into_val(e),
        );
        assert!(f
            .fund
            .try_propose_action(&sym(&f, "withdraw"), &args)
            .is_err());
    }
    e.mock_all_auths();
    assert!(!f.fund.is_paused());
    assert_eq!(f.fund.get_operator(), Some(f.operator.clone()));
    assert_eq!(f.fund.caps(&f.native).per_day, 3 * BOND);
    assert_eq!(fund_bal(&f, &f.native), FUNDED);
    assert_eq!(f.fund.get_admin(), Some(f.admin.clone()));
    assert!(!f.fund.timelock_active());
}

// ── the operator ─────────────────────────────────────────────────────────

/// Replaced while an objection is open: at once, even under the timelock. The old key is refused,
/// the new one works, and the open objection's bond still comes back to the fund.
#[test]
fn operator_replaced_at_once_mid_flight() {
    let f = fixture();
    f.fund.activate_timelock();
    let first = posted(&f);
    let next = Address::generate(&f.env);
    f.fund.set_operator(&Some(next.clone()));

    let o = order(&f, true, false);
    assert_eq!(object(&f, &o), Err(None), "the old key no longer signs");
    assert_eq!(object_as(&f, &next, &o), Ok(()));
    f.ad.settle(&first.hash, &None);
    f.ad.settle(&o.hash, &None);
    assert_eq!(fund_bal(&f, &f.native), FUNDED);
    assert_eq!(bal(&f, &f.native, &f.operator), 0);
    assert_eq!(bal(&f, &f.native, &next), 0);
    assert_eq!(f.fund.spent_today(&f.native), 2 * BOND);
}

// ── setting the caps ─────────────────────────────────────────────────────

#[test]
fn set_caps_lowering_is_instant_even_under_the_timelock() {
    let f = fixture();
    f.fund.activate_timelock();
    f.fund.set_caps(&f.native, &BOND, &BOND);
    posted(&f);
    assert_eq!(
        object(&f, &order(&f, true, false)),
        Err(Some(Error::OverDailyCap))
    );
    f.fund.set_caps(&f.native, &0, &0);
    assert_eq!(
        object(&f, &order(&f, true, false)),
        Err(Some(Error::OverObjectionCap))
    );
}

/// Raising either number waits 24 hours: per objection, per day, or one up and one down.
#[test]
fn set_caps_raising_waits_the_timelock() {
    let f = fixture();
    f.fund.activate_timelock();
    for (a, b) in [
        (BOND + 1, 3 * BOND),
        (BOND, 3 * BOND + 1),
        (BOND - 1, 3 * BOND + 1),
    ] {
        assert_eq!(
            flat(f.fund.try_set_caps(&f.native, &a, &b)),
            Err(Some(Error::TimelockNotProposed))
        );
    }
    let raise = (f.native.clone(), 2 * BOND, 6 * BOND);
    let id = f
        .fund
        .propose_action(&sym(&f, "set_caps"), &xdr(&f, raise.into_val(&f.env)));
    assert_eq!(f.fund.timelock_eta(&id), NOON + DAY);
    at(&f, NOON + DAY - 1);
    assert_eq!(
        flat(f.fund.try_set_caps(&f.native, &(2 * BOND), &(6 * BOND))),
        Err(Some(Error::TimelockTooEarly))
    );
    assert_eq!(f.fund.caps(&f.native).per_objection, BOND);

    at(&f, NOON + DAY);
    // A ripe proposal runs for anyone: no signature at all.
    f.env.mock_auths(&[]);
    f.fund.set_caps(&f.native, &(2 * BOND), &(6 * BOND));
    assert_eq!(
        f.fund.caps(&f.native),
        Caps {
            per_objection: 2 * BOND,
            per_day: 6 * BOND
        }
    );
}

/// A raise proposed before the caps were cut can never run: the cut is a brake on that token.
#[test]
fn set_caps_a_cut_voids_a_waiting_raise_for_that_token_only() {
    let f = fixture();
    f.fund.activate_timelock();
    let raise = (f.native.clone(), 2 * BOND, 6 * BOND);
    let raise_token = (f.token.clone(), 2 * TOKEN_BOND, 6 * TOKEN_BOND);
    f.fund
        .propose_action(&sym(&f, "set_caps"), &xdr(&f, raise.into_val(&f.env)));
    f.fund
        .propose_action(&sym(&f, "set_caps"), &xdr(&f, raise_token.into_val(&f.env)));
    at(&f, NOON + 3600);
    f.fund.set_caps(&f.native, &0, &0);

    at(&f, NOON + 3600 + DAY);
    assert_eq!(
        flat(f.fund.try_set_caps(&f.native, &(2 * BOND), &(6 * BOND))),
        Err(Some(Error::TimelockCancelledByBrake))
    );
    f.fund
        .set_caps(&f.token, &(2 * TOKEN_BOND), &(6 * TOKEN_BOND));
    assert_eq!(f.fund.caps(&f.token).per_objection, 2 * TOKEN_BOND);
}

// ── withdrawing ──────────────────────────────────────────────────────────

#[test]
fn withdraw_before_the_timelock_is_the_admins() {
    let f = fixture();
    let to = Address::generate(&f.env);
    let take = (f.token.clone(), to.clone(), 400u128);
    sign_only(&f, &f.admin, "withdraw", take.into_val(&f.env));
    f.fund.withdraw(&f.token, &to, &400);
    assert_eq!(bal(&f, &f.token, &to), 400);
    assert_eq!(fund_bal(&f, &f.token), FUNDED - 400);
}

/// Under the timelock nobody withdraws without a 24-hour-old proposal: not even the admin.
#[test]
fn withdraw_under_the_timelock_waits_24_hours() {
    let f = fixture();
    f.fund.activate_timelock();
    let to = Address::generate(&f.env);
    assert_eq!(
        flat(f.fund.try_withdraw(&f.native, &to, &400)),
        Err(Some(Error::TimelockNotProposed))
    );
    let take = (f.native.clone(), to.clone(), 400u128);
    f.fund
        .propose_action(&sym(&f, "withdraw"), &xdr(&f, take.into_val(&f.env)));
    at(&f, NOON + DAY - 1);
    assert_eq!(
        flat(f.fund.try_withdraw(&f.native, &to, &400)),
        Err(Some(Error::TimelockTooEarly))
    );
    at(&f, NOON + DAY);
    // Only the proposed call runs: another recipient or amount has no proposal.
    assert_eq!(
        flat(f.fund.try_withdraw(&f.native, &f.stranger, &400)),
        Err(Some(Error::TimelockNotProposed))
    );
    assert_eq!(
        flat(f.fund.try_withdraw(&f.native, &to, &401)),
        Err(Some(Error::TimelockNotProposed))
    );
    f.env.mock_auths(&[]);
    f.fund.withdraw(&f.native, &to, &400);
    assert_eq!(bal(&f, &f.native, &to), 400);
    assert_eq!(
        flat(f.fund.try_withdraw(&f.native, &to, &400)),
        Err(Some(Error::TimelockNotProposed))
    );
}

#[test]
fn withdraw_more_than_the_fund_holds_or_than_a_token_can_carry_is_refused() {
    let f = fixture();
    assert_eq!(
        flat(
            f.fund
                .try_withdraw(&f.native, &f.admin, &(FUNDED as u128 + 1))
        ),
        Err(Some(Error::WithdrawFailed))
    );
    assert_eq!(
        flat(f.fund.try_withdraw(&f.native, &f.admin, &u128::MAX)),
        Err(Some(Error::InvalidAmount))
    );
    assert_eq!(fund_bal(&f, &f.native), FUNDED);
}

// ── bonds coming back ────────────────────────────────────────────────────

#[test]
fn bond_back_native_and_token_on_a_yes_or_no_answer() {
    let f = fixture();
    let n = posted(&f);
    let t = order(&f, false, true);
    assert_eq!(object(&f, &t), Ok(()));
    f.ad.settle(&n.hash, &None);
    f.portal.settle(&t.hash, &None);
    assert_eq!(fund_bal(&f, &f.native), FUNDED);
    assert_eq!(fund_bal(&f, &f.token), FUNDED);
    assert_eq!(f.dm.claimable(&f.fund.address), 0, "paid, not credited");
}

#[test]
fn bond_lost_native_and_token_on_a_no_goes_to_the_requester() {
    let f = fixture();
    let n = posted(&f);
    let t = order(&f, false, true);
    assert_eq!(object(&f, &t), Ok(()));
    f.ad.settle(&n.hash, &Some(f.requester.clone()));
    f.portal.settle(&t.hash, &Some(f.requester.clone()));
    assert_eq!(fund_bal(&f, &f.native), FUNDED - BOND as i128);
    assert_eq!(fund_bal(&f, &f.token), FUNDED - TOKEN_BOND as i128);
    assert_eq!(bal(&f, &f.native, &f.requester), BOND as i128);
    assert_eq!(bal(&f, &f.token, &f.requester), TOKEN_BOND as i128);
}

// ── admin handover ───────────────────────────────────────────────────────

#[test]
fn admin_handover_the_new_admin_holds_the_brakes_the_old_one_does_not() {
    let f = fixture();
    let next = Address::generate(&f.env);
    f.fund.transfer_admin(&next);
    // Only the named admin can accept.
    for who in [f.stranger.clone(), f.admin.clone(), f.operator.clone()] {
        sign_only(&f, &who, "accept_admin", ().into_val(&f.env));
        assert!(f.fund.try_accept_admin().is_err());
    }
    assert_eq!(f.fund.get_admin(), Some(f.admin.clone()));
    sign_only(&f, &next, "accept_admin", ().into_val(&f.env));
    f.fund.accept_admin();
    assert_eq!(f.fund.get_admin(), Some(next.clone()));

    sign_only(&f, &f.admin, "pause", ().into_val(&f.env));
    assert!(f.fund.try_pause().is_err());
    sign_only(&f, &next, "pause", ().into_val(&f.env));
    f.fund.pause();
    assert!(f.fund.is_paused());
}

/// Once the timelock is on, a handover waits 24 hours and drops the old admin's waiting proposals.
#[test]
fn admin_handover_under_the_timelock_waits_24_hours_and_voids_waiting_proposals() {
    let f = fixture();
    f.fund.activate_timelock();
    let take = (f.native.clone(), f.stranger.clone(), 400u128);
    f.fund
        .propose_action(&sym(&f, "withdraw"), &xdr(&f, take.into_val(&f.env)));
    let next = Address::generate(&f.env);
    f.fund.transfer_admin(&next);
    at(&f, NOON + DAY - 1);
    assert_eq!(
        flat(f.fund.try_accept_admin()),
        Err(Some(Error::TimelockTooEarly))
    );
    at(&f, NOON + DAY);
    f.fund.accept_admin();
    assert_eq!(f.fund.get_admin(), Some(next));
    assert_eq!(
        flat(f.fund.try_withdraw(&f.native, &f.stranger, &400)),
        Err(Some(Error::TimelockNotProposed))
    );
}

/// Naming the current admin again withdraws the nomination: the nominee can no longer accept.
#[test]
fn admin_handover_a_nomination_can_be_withdrawn() {
    let f = fixture();
    let next = Address::generate(&f.env);
    f.fund.transfer_admin(&next);
    f.fund.transfer_admin(&f.admin);
    assert_eq!(
        flat(f.fund.try_accept_admin()),
        Err(Some(Error::NotInitialized))
    );
    assert_eq!(f.fund.get_admin(), Some(f.admin.clone()));
}

// ── waiting proposals: dropping them, and leaving them too long ──────────

/// Only the admin drops a waiting proposal, and a dropped one never runs.
#[test]
fn cancel_action_is_the_admins_and_the_proposal_never_runs() {
    let f = fixture();
    f.fund.activate_timelock();
    let take = (f.native.clone(), f.stranger.clone(), 400u128);
    let id = f
        .fund
        .propose_action(&sym(&f, "withdraw"), &xdr(&f, take.into_val(&f.env)));
    for who in [f.stranger.clone(), f.operator.clone()] {
        sign_only(&f, &who, "cancel_action", (id.clone(),).into_val(&f.env));
        assert!(f.fund.try_cancel_action(&id).is_err());
    }
    f.env.mock_all_auths();
    assert_eq!(f.fund.timelock_eta(&id), NOON + DAY);

    f.fund.cancel_action(&id);
    assert_eq!(f.fund.timelock_eta(&id), 0);
    at(&f, NOON + DAY);
    assert_eq!(
        flat(f.fund.try_withdraw(&f.native, &f.stranger, &400)),
        Err(Some(Error::TimelockNotProposed))
    );
    assert_eq!(fund_bal(&f, &f.native), FUNDED);
    assert_eq!(
        flat(f.fund.try_cancel_action(&id)),
        Err(Some(Error::TimelockNotProposed))
    );
}

/// A ripe proposal has 14 days to run. In the last second it still does; one later it is dead.
#[test]
fn a_proposal_runs_until_14_days_after_it_ripens_then_expires() {
    let f = fixture();
    f.fund.activate_timelock();
    for to in [f.stranger.clone(), f.requester.clone()] {
        let take = (f.native.clone(), to, 400u128);
        f.fund
            .propose_action(&sym(&f, "withdraw"), &xdr(&f, take.into_val(&f.env)));
    }
    at(&f, NOON + 15 * DAY);
    f.fund.withdraw(&f.native, &f.stranger, &400);
    at(&f, NOON + 15 * DAY + 1);
    assert_eq!(
        flat(f.fund.try_withdraw(&f.native, &f.requester, &400)),
        Err(Some(Error::TimelockExpired))
    );
    assert_eq!(bal(&f, &f.native, &f.requester), 0);
}

// ── events and storage life ──────────────────────────────────────────────

/// The fund's own events on this call. Only the last call's events are kept, so read them at once.
fn fund_events(f: &F) -> std::vec::Vec<soroban_sdk::xdr::ContractEvent> {
    use soroban_sdk::testutils::Events as _;
    let got = f.env.events().all().filter_by_contract(&f.fund.address);
    got.events().to_vec()
}

/// An objection is announced with its escrow, order, bond and evidence.
#[test]
fn object_emits_objected_with_the_order_and_the_bond() {
    use soroban_sdk::events::Event as _;
    let f = fixture();
    let o = order(&f, false, true);
    assert_eq!(object(&f, &o), Ok(()));
    let got = fund_events(&f);
    let want = events::Objected {
        escrow: f.portal.address.clone(),
        order_hash: o.hash.clone(),
        bond_token: f.token.clone(),
        bond: TOKEN_BOND,
        evidence: evidence(&f),
    }
    .to_xdr(&f.env, &f.fund.address);
    assert!(got.contains(&want), "no Objected: {got:?}");
}

#[test]
fn set_caps_emits_the_new_caps() {
    use soroban_sdk::events::Event as _;
    let f = fixture();
    f.fund.set_caps(&f.token, &7, &9);
    let got = fund_events(&f);
    let want = events::CapsSet {
        token: f.token.clone(),
        per_objection: 7,
        per_day: 9,
    }
    .to_xdr(&f.env, &f.fund.address);
    assert!(got.contains(&want), "no CapsSet: {got:?}");
}

fn instance_ttl(f: &F) -> u32 {
    use soroban_sdk::testutils::storage::Instance as _;
    f.env
        .as_contract(&f.fund.address, || f.env.storage().instance().get_ttl())
}

/// Let about two days pass, so the fund's instance is due for an extension on its next call.
fn age_the_instance(f: &F) -> u32 {
    use proofbridge_core::ttl::INSTANCE_MIN_EXTENSION;
    f.env
        .ledger()
        .with_mut(|l| l.sequence_number += 2 * INSTANCE_MIN_EXTENSION);
    instance_ttl(f)
}

/// The operator's calls keep the fund alive: an objection extends the instance's life.
#[test]
fn an_objection_extends_the_instances_life() {
    let f = fixture();
    let before = age_the_instance(&f);
    posted(&f);
    assert!(instance_ttl(&f) > before, "the objection extended nothing");
}

/// So do the admin's handover and cancel calls, like its other calls.
#[test]
fn the_handover_and_cancel_calls_extend_the_instances_life() {
    let f = fixture();
    let take = (f.native.clone(), f.stranger.clone(), 400u128);
    let id = f
        .fund
        .propose_action(&sym(&f, "withdraw"), &xdr(&f, take.into_val(&f.env)));
    let next = Address::generate(&f.env);
    let steps: [(&str, &dyn Fn()); 3] = [
        ("cancel_action", &|| f.fund.cancel_action(&id)),
        ("transfer_admin", &|| f.fund.transfer_admin(&next)),
        // The first proposal switched the timelock on, so the handover waits its 24 hours.
        ("accept_admin", &|| {
            at(&f, NOON + DAY);
            f.fund.accept_admin()
        }),
    ];
    for (name, call) in steps {
        let before = age_the_instance(&f);
        call();
        assert!(instance_ttl(&f) > before, "{name} extended nothing");
    }
}

// ── everything at once ───────────────────────────────────────────────────

/// A long seeded sequence of everything anyone can do: the operator objects (sometimes with a wrong
/// bond), disputes end either way, anyone funds, the admin withdraws, moves the caps and pauses,
/// time passes. After every step:
///   1. no bond went out past a cap, while paused, or in an amount the route did not ask for;
///   2. per token, the fund holds exactly: funded - withdrawn - bonds in flight - bonds lost.
#[test]
fn sequence_caps_hold_and_only_bonds_and_the_admin_move_money_out() {
    let f = fixture();
    let tokens = [f.native.clone(), f.token.clone()];
    let unit = [BOND, TOKEN_BOND];
    let mut funded = [FUNDED, FUNDED];
    let mut withdrawn = [0i128; 2];
    let mut in_flight = [0i128; 2];
    let mut lost = [0i128; 2];
    let mut posted_today = [0u128; 2];
    let mut day = NOON / DAY;
    let mut open: std::vec::Vec<(Order, usize)> = std::vec![];
    let (mut objections, mut returned, mut lost_count, mut days) = (0u32, 0u32, 0u32, 0u32);

    let mut seed: u64 = 0x0b1ec7104f0d;
    let mut rnd = |n: u64| {
        seed = seed
            .wrapping_mul(6364136223846793005)
            .wrapping_add(1442695040888963407);
        (seed >> 33) % n
    };

    for _ in 0..600 {
        match rnd(9) {
            0..=2 => {
                let i = rnd(2) as usize;
                let mut o = order(&f, rnd(2) == 0, i == 1);
                if rnd(4) == 0 {
                    o.bond = o.bond - 1 + rnd(3) as u128;
                }
                let caps = f.fund.caps(&tokens[i]);
                let paused = f.fund.is_paused();
                if object(&f, &o).is_ok() {
                    objections += 1;
                    posted_today[i] += o.bond;
                    in_flight[i] += o.bond as i128;
                    assert_eq!(o.bond, unit[i], "only the route's own bond is ever posted");
                    assert!(o.bond <= caps.per_objection, "over the per-objection cap");
                    assert!(posted_today[i] <= caps.per_day, "over the daily cap");
                    assert!(!paused, "an objection went through while paused");
                    open.push((o, i));
                }
            }
            3 => {
                if !open.is_empty() {
                    let (o, i) = open.swap_remove(rnd(open.len() as u64) as usize);
                    let is_lost = rnd(2) == 0;
                    let to = is_lost.then(|| f.requester.clone());
                    if o.ad_leg {
                        f.ad.settle(&o.hash, &to);
                    } else {
                        f.portal.settle(&o.hash, &to);
                    }
                    in_flight[i] -= o.bond as i128;
                    if is_lost {
                        lost[i] += o.bond as i128;
                        lost_count += 1;
                    } else {
                        returned += 1;
                    }
                }
            }
            4 => {
                let i = rnd(2) as usize;
                let amount = 1 + rnd(4 * unit[i] as u64) as i128;
                TokenContractClient::new(&f.env, &tokens[i]).mint(&f.fund.address, &amount);
                funded[i] += amount;
            }
            5 => {
                let i = rnd(2) as usize;
                let has = fund_bal(&f, &tokens[i]);
                if has > 0 {
                    let amount = 1 + rnd(has as u64 / 8 + 1) as i128;
                    f.fund.withdraw(&tokens[i], &f.admin, &(amount as u128));
                    withdrawn[i] += amount;
                }
            }
            6 => {
                let i = rnd(2) as usize;
                f.fund.set_caps(
                    &tokens[i],
                    &(unit[i] * rnd(3) as u128),
                    &(unit[i] * rnd(6) as u128),
                );
            }
            7 => {
                if f.fund.is_paused() {
                    f.fund.unpause();
                } else if rnd(3) == 0 {
                    f.fund.pause();
                }
            }
            _ => {
                at(&f, f.env.ledger().timestamp() + 1 + rnd(20 * 3600));
                let today = f.env.ledger().timestamp() / DAY;
                if today != day {
                    day = today;
                    days += 1;
                    posted_today = [0; 2];
                }
            }
        }
        for i in 0..2 {
            assert_eq!(f.fund.spent_today(&tokens[i]), posted_today[i]);
            assert_eq!(
                fund_bal(&f, &tokens[i]) + withdrawn[i] + in_flight[i] + lost[i],
                funded[i],
                "every unit is in the fund, in flight, lost to a no, or withdrawn by the admin"
            );
            assert!(bal(&f, &tokens[i], &f.dm.address) >= in_flight[i]);
        }
    }
    assert!(objections > 20 && returned > 5 && lost_count > 5 && days > 5);
}
