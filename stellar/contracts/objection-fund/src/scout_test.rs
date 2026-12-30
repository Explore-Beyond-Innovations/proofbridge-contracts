//! Scout findings on the ObjectionFund: rows OF-1 to OF-3 of `stellar/tests/scout/README.md`.
//! The fund and the dispute module are real. The two escrows are stand-ins that read the order as a
//! typed struct, as the real escrows do, so a map that is not exactly an order is refused there.

#![cfg(test)]

extern crate std;

use super::*;
use dispute_manager::{DisputeManagerContract, DisputeManagerContractClient};
use proofbridge_core::types::DisputeParams;
use soroban_sdk::{
    contract, contractimpl, contracttype, symbol_short,
    testutils::{Address as _, Ledger as _, MockAuth, MockAuthInvoke},
    Address, BytesN, Env, IntoVal, Map, String, Symbol, Val,
};
use test_token::{TokenContract, TokenContractClient};

const NOON: u64 = 20_000 * DAY + DAY / 2;
const PEER: u128 = 1_000_001;
const BOND: u128 = 10_0000000;
const FUNDED: i128 = 1_000_0000000;

#[contracttype]
#[derive(Clone)]
pub struct AdOrder {
    pub amount: u128,
    pub hash: BytesN<32>,
    pub order_chain_id: u128,
    pub token: Address,
}

#[contracttype]
#[derive(Clone)]
pub struct PortalOrder {
    pub ad_chain_id: u128,
    pub amount: u128,
    pub hash: BytesN<32>,
    pub token: Address,
}

fn file(
    env: &Env,
    hash: BytesN<32>,
    peer: u128,
    filer: Address,
    ev: BytesN<32>,
    token: Address,
    amount: u128,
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
    let module: Address = env
        .storage()
        .instance()
        .get(&symbol_short!("module"))
        .unwrap();
    DisputeManagerContractClient::new(env, &module).open_dispute(
        &env.current_contract_address(),
        &hash,
        &peer,
        &filer,
        &ev,
        &token,
        &amount,
    )
}

/// The ad-chain escrow's bond door. `idle` makes it say yes and take nothing.
#[contract]
pub struct AdStub;
#[contractimpl]
impl AdStub {
    pub fn __constructor(env: Env, module: Address, idle: bool) {
        env.storage()
            .instance()
            .set(&symbol_short!("module"), &module);
        env.storage().instance().set(&symbol_short!("idle"), &idle);
    }
    pub fn get_dispute_manager(env: Env) -> Option<Address> {
        env.storage().instance().get(&symbol_short!("module"))
    }
    pub fn dispute(env: Env, params: AdOrder, filer: Address, evidence: BytesN<32>) -> u128 {
        file(
            &env,
            params.hash,
            params.order_chain_id,
            filer,
            evidence,
            params.token,
            params.amount,
        )
    }
}

#[contract]
pub struct PortalStub;
#[contractimpl]
impl PortalStub {
    pub fn __constructor(env: Env, module: Address, idle: bool) {
        env.storage()
            .instance()
            .set(&symbol_short!("module"), &module);
        env.storage().instance().set(&symbol_short!("idle"), &idle);
    }
    pub fn get_dispute_manager(env: Env) -> Option<Address> {
        env.storage().instance().get(&symbol_short!("module"))
    }
    pub fn dispute(env: Env, params: PortalOrder, filer: Address, evidence: BytesN<32>) -> u128 {
        file(
            &env,
            params.hash,
            params.ad_chain_id,
            filer,
            evidence,
            params.token,
            params.amount,
        )
    }
}

/// A bond token whose next balance reads say whatever the test scripted.
#[contract]
pub struct Liar;
#[contractimpl]
impl Liar {
    pub fn script(env: Env, values: soroban_sdk::Vec<i128>) {
        env.storage()
            .instance()
            .set(&symbol_short!("script"), &values);
    }
    pub fn balance(env: Env, _id: Address) -> i128 {
        let key = symbol_short!("script");
        let mut s: soroban_sdk::Vec<i128> = env.storage().instance().get(&key).unwrap();
        let v = s.pop_front().unwrap();
        env.storage().instance().set(&key, &s);
        v
    }
}

struct F {
    env: Env,
    fund: ObjectionFundContractClient<'static>,
    dm: DisputeManagerContractClient<'static>,
    operator: Address,
    native: Address,
    next: core::cell::Cell<u8>,
}

fn fixture(idle: bool) -> F {
    let env = Env::default();
    env.mock_all_auths();
    env.ledger().set_timestamp(NOON);
    let (admin, operator) = (Address::generate(&env), Address::generate(&env));
    let native = env.register(
        TokenContract,
        (
            admin.clone(),
            0i128,
            7u32,
            String::from_str(&env, "W"),
            String::from_str(&env, "W"),
        ),
    );
    let dm_id = env.register(DisputeManagerContract, (admin.clone(), native.clone()));
    let dm = DisputeManagerContractClient::new(&env, &dm_id);
    let ad = env.register(AdStub, (dm_id.clone(), idle));
    let portal = env.register(PortalStub, (dm_id.clone(), idle));
    dm.set_escrow(&ad, &true);
    dm.set_escrow(&portal, &true);
    dm.set_dispute_params(
        &PEER,
        &DisputeParams {
            challenge_period: 7_200,
            bond_floor: BOND,
        },
    );
    let fund_id = env.register(
        ObjectionFundContract,
        (admin, Some(operator.clone()), ad, portal),
    );
    let fund = ObjectionFundContractClient::new(&env, &fund_id);
    fund.set_caps(&native, &BOND, &(3 * BOND));
    TokenContractClient::new(&env, &native).mint(&fund_id, &FUNDED);
    F {
        env,
        fund,
        dm,
        operator,
        native,
        next: core::cell::Cell::new(1),
    }
}

fn sym(f: &F, s: &str) -> Symbol {
    Symbol::new(&f.env, s)
}

/// A well-formed order map for one leg, and its hash.
fn order(f: &F, ad_leg: bool) -> (Map<Symbol, Val>, BytesN<32>) {
    let n = f.next.get();
    f.next.set(n + 1);
    let hash = BytesN::from_array(&f.env, &[n; 32]);
    let mut m: Map<Symbol, Val> = Map::new(&f.env);
    let peer_key = if ad_leg {
        "order_chain_id"
    } else {
        "ad_chain_id"
    };
    m.set(sym(f, peer_key), PEER.into_val(&f.env));
    m.set(sym(f, "hash"), hash.clone().into_val(&f.env));
    m.set(sym(f, "token"), Address::generate(&f.env).into_val(&f.env));
    m.set(sym(f, "amount"), 100u128.into_val(&f.env));
    refill(f, &mut m);
    (m, hash)
}

/// Stand-in escrows read four fields; filler entries bring a map back to an order's real size, so a
/// case that removes a field still reaches the check it is about.
fn refill(f: &F, m: &mut Map<Symbol, Val>) {
    let mut i = 0u32;
    while m.len() < crate::ORDER_FIELDS {
        m.set(sym(f, &std::format!("pad_{i}")), i.into_val(&f.env));
        i += 1;
    }
}

/// Object with `params`, stating the native bond. A named refusal is `Some`, a host failure `None`.
fn object(
    f: &F,
    ad_leg: bool,
    params: &Map<Symbol, Val>,
    hash: &BytesN<32>,
    bond_token: &Address,
) -> Result<(), Option<Error>> {
    let ev = BytesN::from_array(&f.env, &[0xEE; 32]);
    // The operator states the token the map names; a map without one gets a made-up token.
    let token = params
        .get(sym(f, "token"))
        .and_then(|v| Address::try_from_val(&f.env, &v).ok())
        .unwrap_or(Address::generate(&f.env));
    let r = if ad_leg {
        f.fund
            .try_object_ad(params, &ev, bond_token, &BOND, hash, &token, &100)
    } else {
        f.fund
            .try_object_order(params, &ev, bond_token, &BOND, hash, &token, &100)
    };
    match r {
        Ok(_) => Ok(()),
        Err(Ok(e)) => Err(Some(e)),
        Err(Err(_)) => Err(None),
    }
}

/// Nothing was spent, nothing left the fund and no objection exists.
fn assert_untouched(f: &F, hash: &BytesN<32>, why: &str) {
    assert_eq!(f.fund.spent_today(&f.native), 0, "{why}: spent");
    assert_eq!(f.fund.balance(&f.native), FUNDED, "{why}: balance");
    assert!(!f.dm.is_disputed(hash), "{why}: disputed");
}

// ── OF-3: the peer chain id read from the map ────────────────────────────

/// OF-3: the one map read the fund makes. A missing key or a value that is not a u128 is refused by
/// name on both legs; it never panics, and the day's spend is rolled back.
#[test]
fn scout_of3_missing_or_wrong_typed_chain_id_is_bad_params() {
    let f = fixture(false);
    let e = &f.env;
    for ad_leg in [true, false] {
        let key = if ad_leg {
            "order_chain_id"
        } else {
            "ad_chain_id"
        };
        let other = if ad_leg {
            "ad_chain_id"
        } else {
            "order_chain_id"
        };
        let (good, hash) = order(&f, ad_leg);

        let mut missing = good.clone();
        missing.remove(sym(&f, key));
        let mut other_leg = missing.clone();
        other_leg.set(sym(&f, other), PEER.into_val(e));
        refill(&f, &mut missing);
        assert_eq!(other_leg.len(), crate::ORDER_FIELDS);
        let wrong: [Val; 6] = [
            1_000_001u64.into_val(e),
            1_000_001i128.into_val(e),
            1_000_001u32.into_val(e),
            String::from_str(e, "1000001").into_val(e),
            Address::generate(e).into_val(e),
            ().into_val(e),
        ];
        let mut cases = std::vec![Map::new(e), missing, other_leg];
        for v in wrong {
            let mut m = good.clone();
            m.set(sym(&f, key), v);
            cases.push(m);
        }
        for (i, m) in cases.iter().enumerate() {
            assert_eq!(
                object(&f, ad_leg, m, &hash, &f.native),
                Err(Some(Error::BadParams)),
                "leg {ad_leg} case {i}"
            );
            assert_untouched(&f, &hash, "bad chain id");
        }
    }
}

// ── OF-2: the order map itself ───────────────────────────────────────────

/// OF-2: the fund passes the map on untouched and the escrow reads it as an order. A map missing an
/// order field, or holding one of the wrong type, is refused there; the fund reports it, spends
/// nothing and keeps its tokens.
#[test]
fn scout_of2_broken_maps_are_refused_and_spend_nothing() {
    let f = fixture(false);
    let e = &f.env;
    for ad_leg in [true, false] {
        let (good, hash) = order(&f, ad_leg);
        let mut cases: std::vec::Vec<(&str, Map<Symbol, Val>)> = std::vec![];
        for field in ["hash", "token", "amount"] {
            let mut gone = good.clone();
            gone.remove(sym(&f, field));
            refill(&f, &mut gone);
            cases.push((field, gone));
            let mut number = good.clone();
            number.set(sym(&f, field), 7u32.into_val(e));
            cases.push((field, number));
            let mut nested = good.clone();
            nested.set(sym(&f, field), good.clone().into_val(e));
            cases.push((field, nested));
        }
        let mut other_amount = good.clone();
        other_amount.set(sym(&f, "amount"), 101u128.into_val(e));
        cases.push(("amount differs from the operator's statement", other_amount));

        for (i, (why, m)) in cases.iter().enumerate() {
            let got = object(&f, ad_leg, m, &hash, &f.native);
            assert_eq!(
                got,
                Err(Some(Error::EscrowRefused)),
                "leg {ad_leg} case {i}: {why}"
            );
            assert_untouched(&f, &hash, why);
        }

        // A map whose keys are numbers, not names, passed off as an order: the chain id is not found.
        let mut numbered: Map<u32, Val> = Map::new(e);
        numbered.set(1, PEER.into_val(e));
        let passed_off = Map::<Symbol, Val>::try_from_val(e, numbered.as_val()).unwrap();
        assert_eq!(
            object(&f, ad_leg, &passed_off, &hash, &f.native),
            Err(Some(Error::BadParams))
        );
        assert_untouched(&f, &hash, "numbered keys");
    }
}

/// OF-2: an order is exactly its own fields. A map with one entry more, hundreds more, or one fewer
/// is refused by the fund before anything is spent, on both legs; the clean order then goes through.
#[test]
fn scout_of2_a_map_that_is_not_exactly_an_order_is_refused() {
    for ad_leg in [true, false] {
        let f = fixture(false);
        let e = &f.env;
        let (good, hash) = order(&f, ad_leg);
        let mut cases = std::vec![];
        for extra in [1u32, 500] {
            let mut m = good.clone();
            for i in 0..extra {
                m.set(sym(&f, &std::format!("junk_{i}")), i.into_val(e));
            }
            cases.push(m);
        }
        let mut short = good.clone();
        short.remove(sym(&f, "pad_4"));
        cases.push(short);
        for (i, m) in cases.iter().enumerate() {
            assert_eq!(
                object(&f, ad_leg, m, &hash, &f.native),
                Err(Some(Error::BadParams)),
                "leg {ad_leg} case {i}"
            );
            assert_untouched(&f, &hash, "wrong size");
        }
        let before = f.fund.balance(&f.native);
        assert_eq!(object(&f, ad_leg, &good, &hash, &f.native), Ok(()));
        assert_eq!(f.fund.balance(&f.native), before - BOND as i128);
    }
}

/// OF-2: only the operator can hand the fund a map at all. A stranger's call, good map or junk,
/// stops at the signature; with no operator named it stops by name.
#[test]
fn scout_of2_a_stranger_cannot_object_with_any_map() {
    let f = fixture(false);
    let e = &f.env;
    let stranger = Address::generate(e);
    let (good, hash) = order(&f, true);
    let mut junk = good.clone();
    junk.set(sym(&f, "junk"), 1u32.into_val(e));
    let ev = BytesN::from_array(e, &[0xEE; 32]);
    let token = Address::generate(e);
    for m in [good.clone(), junk, Map::new(e)] {
        let args = (
            m.clone(),
            ev.clone(),
            f.native.clone(),
            BOND,
            hash.clone(),
            token.clone(),
            100u128,
        );
        e.mock_auths(&[MockAuth {
            address: &stranger,
            invoke: &MockAuthInvoke {
                contract: &f.fund.address,
                fn_name: "object_ad",
                args: args.into_val(e),
                sub_invokes: &[],
            },
        }]);
        let got = f
            .fund
            .try_object_ad(&m, &ev, &f.native, &BOND, &hash, &token, &100);
        assert!(matches!(got, Err(Err(_))), "{got:?}");
        assert_untouched(&f, &hash, "stranger");
    }
    e.mock_all_auths();
    f.fund.set_operator(&None);
    assert_eq!(
        object(&f, true, &good, &hash, &f.native),
        Err(Some(Error::NoOperator))
    );
    let _ = &f.operator;
}

// ── OF-1: the balance difference ─────────────────────────────────────────

/// OF-1: a bond token that lies about the fund's balance. Reads that overflow the difference trap,
/// reads that are merely wrong are a `BondMismatch`; neither records a spend. The token has to be
/// one the admin gave a cap to.
#[test]
fn scout_of1_lying_bond_token_never_passes_the_balance_check() {
    let f = fixture(true);
    let e = &f.env;
    let liar = e.register(Liar, ());
    f.fund.set_caps(&liar, &BOND, &(10 * BOND));
    let (good, hash) = order(&f, true);
    let bond = BOND as i128;
    let run = |before: i128, after: i128| {
        LiarClient::new(e, &liar).script(&soroban_sdk::Vec::from_slice(e, &[before, after]));
        let got = object(&f, true, &good, &hash, &liar);
        assert_eq!(f.fund.spent_today(&liar), 0, "({before}, {after}) spent");
        got
    };
    // A wrapped difference of the second pair would equal the bond.
    assert_eq!(run(i128::MIN, i128::MAX), Err(None));
    assert_eq!(run(i128::MIN, i128::MAX - bond + 1), Err(None));
    assert_eq!(run(i128::MAX, -1), Err(None));
    for (before, after) in [
        (0, 0),
        (bond, 1),
        (bond - 1, 0),
        (0, bond),
        (i128::MAX, i128::MAX),
    ] {
        assert_eq!(
            run(before, after),
            Err(Some(Error::BondMismatch)),
            "({before}, {after})"
        );
    }
    // The control: an exact drop of one bond passes, at any offset.
    for before in [bond, bond + 5, i128::MAX, i128::MIN + bond] {
        LiarClient::new(e, &liar)
            .script(&soroban_sdk::Vec::from_slice(e, &[before, before - bond]));
        assert_eq!(object(&f, true, &good, &hash, &liar), Ok(()));
    }
}
