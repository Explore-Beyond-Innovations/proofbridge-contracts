//! Scout findings on the DisputeManager: rows DM-1 to DM-5 of `stellar/tests/scout/README.md`.
//! The module runs for real. The bond token is a stand-in the test can make lie or refuse.

#![cfg(test)]

extern crate std;

use super::*;
use proofbridge_core::types::{BondConfig, DisputeParams};
use soroban_sdk::{
    symbol_short,
    testutils::{Address as _, Ledger as _},
    Address, BytesN, Env,
};

const T0: u64 = 1_700_000_000;
const CHAIN: u128 = 1_000_002;
const CHALLENGE: u64 = 2 * 60 * 60;
const EXT: u64 = proofbridge_core::dispute::EXTENSION_PERIOD;
const BOND: u128 = 1_000;
const MAX: u128 = i128::MAX as u128;

#[soroban_sdk::contract]
pub struct Escrow;
#[soroban_sdk::contractimpl]
impl Escrow {
    pub fn noop(_env: Env) {}
}

/// A token under the test's control: `script` makes the next balance reads say anything, and
/// `refuse` makes every transfer out of one address fail.
#[soroban_sdk::contract]
pub struct Liar;
#[soroban_sdk::contractimpl]
impl Liar {
    pub fn script(env: Env, values: soroban_sdk::Vec<i128>) {
        env.storage()
            .instance()
            .set(&symbol_short!("script"), &values);
    }
    pub fn refuse(env: Env, from: Option<Address>) {
        env.storage()
            .instance()
            .set(&symbol_short!("refuse"), &from);
    }
    pub fn mint(env: Env, to: Address, amount: i128) {
        let key = (symbol_short!("bal"), to);
        let old: i128 = env.storage().persistent().get(&key).unwrap_or(0);
        env.storage()
            .persistent()
            .set(&key, &old.saturating_add(amount));
    }
    pub fn balance(env: Env, id: Address) -> i128 {
        let key = symbol_short!("script");
        let mut s: soroban_sdk::Vec<i128> = env
            .storage()
            .instance()
            .get(&key)
            .unwrap_or(soroban_sdk::Vec::new(&env));
        if let Some(v) = s.pop_front() {
            env.storage().instance().set(&key, &s);
            return v;
        }
        env.storage()
            .persistent()
            .get(&(symbol_short!("bal"), id))
            .unwrap_or(0)
    }
    pub fn transfer(env: Env, from: Address, to: Address, amount: i128) {
        from.require_auth();
        let refused: Option<Address> = env
            .storage()
            .instance()
            .get(&symbol_short!("refuse"))
            .unwrap_or(None);
        assert!(refused != Some(from.clone()), "transfer refused");
        let key = (symbol_short!("bal"), from);
        let old: i128 = env.storage().persistent().get(&key).unwrap_or(0);
        env.storage()
            .persistent()
            .set(&key, &old.saturating_sub(amount));
        Self::mint(env, to, amount);
    }
}

struct F {
    env: Env,
    client: DisputeManagerContractClient<'static>,
    arbiter: Address,
    escrow: Address,
    filer: Address,
    token: LiarClient<'static>,
}

/// `flat`: the Liar is the wrapped native token (the flat-bond ledger). Otherwise it is a routed
/// token with its own bond of `bond` (the per-token ledger).
fn fixture(flat: bool, bond: u128) -> F {
    let env = Env::default();
    env.mock_all_auths();
    env.ledger().set_timestamp(T0);
    let (admin, arbiter, filer) = (
        Address::generate(&env),
        Address::generate(&env),
        Address::generate(&env),
    );
    let escrow = env.register(Escrow, ());
    let liar = env.register(Liar, ());
    let w_native = if flat {
        liar.clone()
    } else {
        Address::generate(&env)
    };
    let id = env.register(DisputeManagerContract, (admin, w_native));
    let client = DisputeManagerContractClient::new(&env, &id);
    client.set_escrow(&escrow, &true);
    client.set_arbiter(&arbiter);
    let floor = if flat { bond } else { 7 };
    client.set_dispute_params(
        &CHAIN,
        &DisputeParams {
            challenge_period: CHALLENGE,
            bond_floor: floor,
        },
    );
    if !flat {
        client.set_bond_config(
            &liar,
            &CHAIN,
            &BondConfig {
                min_bond: bond,
                bond_bps: 0,
            },
        );
    }
    let token = LiarClient::new(&env, &liar);
    token.mint(&filer, &i128::MAX);
    F {
        env,
        client,
        arbiter,
        escrow,
        filer,
        token,
    }
}

fn h(env: &Env, fill: u8) -> BytesN<32> {
    BytesN::from_array(env, &[fill; 32])
}

/// A filing's result: the bond, a named refusal (`Some`), or a trap (`None`).
fn file(f: &F, hash: &BytesN<32>) -> Result<u128, Option<Error>> {
    let got = f.client.try_open_dispute(
        &f.escrow,
        hash,
        &CHAIN,
        &f.filer,
        &h(&f.env, 0xEE),
        &f.token.address,
        &0,
    );
    match got {
        Ok(Ok(bond)) => Ok(bond),
        Err(Ok(e)) => Err(Some(e)),
        _ => Err(None),
    }
}

fn script(f: &F, values: &[i128]) {
    f.token
        .script(&soroban_sdk::Vec::from_slice(&f.env, values));
}

// ── DM-1: the bond balance difference ────────────────────────────────────

/// DM-1: a token that lies about its balance cannot get an objection filed without the exact bond
/// arriving. Reads that would overflow the difference trap; reads that are merely wrong are refused
/// by name. Either way no objection is recorded.
#[test]
fn scout_dm1_lying_balances_never_file_an_objection() {
    let f = fixture(false, BOND);
    let bond = BOND as i128;
    // (before, after): the first two overflow `after - before`; a wrapped result of the second would equal the bond.
    let traps = [
        (i128::MIN, i128::MAX),
        (i128::MAX, i128::MIN + bond - 1),
        (-1, i128::MAX),
    ];
    for (i, (before, after)) in traps.iter().enumerate() {
        script(&f, &[*before, *after]);
        let got = file(&f, &h(&f.env, i as u8));
        assert_eq!(got, Err(None), "case {i}");
        assert!(!f.client.is_disputed(&h(&f.env, i as u8)));
    }
    let short = [
        (0, bond - 1),
        (0, bond + 1),
        (0, 0),
        (bond, 0),
        (i128::MIN, i128::MIN + bond + 1),
    ];
    for (i, (before, after)) in short.iter().enumerate() {
        script(&f, &[*before, *after]);
        assert_eq!(
            file(&f, &h(&f.env, 0x10 + i as u8)),
            Err(Some(Error::BondTransferShort)),
            "case {i}"
        );
        assert!(!f.client.is_disputed(&h(&f.env, 0x10 + i as u8)));
    }
    // The control: exact reads at any offset file it.
    for (i, before) in [0, 5, i128::MAX - bond, i128::MIN].iter().enumerate() {
        script(&f, &[*before, *before + bond]);
        assert_eq!(file(&f, &h(&f.env, 0x20 + i as u8)), Ok(BOND));
        assert!(f.client.is_disputed(&h(&f.env, 0x20 + i as u8)));
    }
}

// ── DM-2: the deadline sums ──────────────────────────────────────────────

/// DM-2: the deadline sum overflows only when the ledger clock is within the dispute period of the
/// top of u64. There the filing traps, the bond is not taken and nothing is recorded.
#[test]
fn scout_dm2_filing_at_the_end_of_time_traps() {
    let f = fixture(true, BOND);
    f.env.ledger().set_timestamp(u64::MAX - CHALLENGE + 1);
    let got = file(&f, &h(&f.env, 1));
    assert_eq!(got, Err(None));
    assert!(!f.client.is_disputed(&h(&f.env, 1)));
    assert_eq!(
        f.token.balance(&f.filer),
        i128::MAX,
        "the bond stayed with the filer"
    );

    // The last second the sum fits: filed, with the deadline at the very top.
    f.env.ledger().set_timestamp(u64::MAX - CHALLENGE);
    assert_eq!(file(&f, &h(&f.env, 1)), Ok(BOND));
    assert_eq!(
        f.client.effective_challenge_deadline(&h(&f.env, 1)),
        u64::MAX
    );
    assert_eq!(f.client.outcome_of(&h(&f.env, 1)).1, false);

    // A "yes" this late puts the extension's end past the top: the reads trap, they do not wrap.
    f.client
        .resolve_dispute(&h(&f.env, 1), &DisputeOutcome::TradeProceeds);
    assert!(f
        .client
        .try_effective_challenge_deadline(&h(&f.env, 1))
        .is_err());
    assert!(f.client.try_extension_window(&h(&f.env, 1)).is_err());
    assert!(f.client.try_outcome_of(&h(&f.env, 1)).is_err());
}

/// DM-2: at any real time the two sums are exact: the period from the filing, and the extension
/// from the answer.
#[test]
fn scout_dm2_deadlines_are_exact_at_real_times() {
    let f = fixture(true, BOND);
    let (a, b) = (h(&f.env, 1), h(&f.env, 2));
    assert_eq!(file(&f, &a), Ok(BOND));
    assert_eq!(file(&f, &b), Ok(BOND));
    assert_eq!(f.client.effective_challenge_deadline(&a), T0 + CHALLENGE);
    assert_eq!(f.client.extension_window(&a), (0, 0));

    f.env.ledger().set_timestamp(T0 + 600);
    f.client.resolve_dispute(&a, &DisputeOutcome::TradeProceeds);
    assert_eq!(f.client.extension_window(&a), (T0 + 600, T0 + 600 + EXT));
    assert_eq!(f.client.effective_challenge_deadline(&a), T0 + 600 + EXT);
    f.env.ledger().set_timestamp(T0 + 600 + EXT - 1);
    assert_eq!(f.client.outcome_of(&a).1, false);
    f.env.ledger().set_timestamp(T0 + 600 + EXT);
    assert_eq!(f.client.outcome_of(&a).1, true);

    // The unanswered one ended at its period, to the second; a late answer is refused.
    assert_eq!(f.client.effective_challenge_deadline(&b), T0 + CHALLENGE);
    assert_eq!(
        f.client
            .try_resolve_dispute(&b, &DisputeOutcome::MutualRefund),
        Err(Ok(Error::ChallengeClosed))
    );
}

// ── DM-3: the credited totals ────────────────────────────────────────────

/// DM-3: credits of the largest bond a route can set, on both ledgers. Two fit. A third would pass
/// the top of u128: the routing traps, the objection stays on record and the credit is unchanged.
/// Getting here needs a token that reports three times more than any i128 balance can hold.
#[test]
fn scout_dm3_credits_of_the_largest_bond_trap_before_they_wrap() {
    for flat in [true, false] {
        let f = fixture(flat, MAX);
        let owed = |who: &Address| f.client.claimable_token(who, &f.token.address);
        let payee = Address::generate(&f.env);
        f.token.refuse(&Some(f.client.address.clone()));
        for i in 0..3u8 {
            script(&f, &[0, i128::MAX]);
            assert_eq!(file(&f, &h(&f.env, i)), Ok(MAX), "flat {flat} filing {i}");
        }
        f.client
            .settle_bond(&f.escrow, &h(&f.env, 0), &Some(payee.clone()));
        assert_eq!(owed(&payee), MAX);
        f.client
            .settle_bond(&f.escrow, &h(&f.env, 1), &Some(payee.clone()));
        assert_eq!(owed(&payee), 2 * MAX);

        let third = f
            .client
            .try_settle_bond(&f.escrow, &h(&f.env, 2), &Some(payee.clone()));
        assert!(matches!(third, Err(Err(_))), "flat {flat}: {third:?}");
        assert!(
            f.client.is_disputed(&h(&f.env, 2)),
            "the third objection is still on record"
        );
        assert_eq!(owed(&payee), 2 * MAX);

        // It can still go to someone else, and a credit above an i128 cannot be paid out.
        f.client.settle_bond(&f.escrow, &h(&f.env, 2), &None);
        assert_eq!(owed(&f.filer), MAX);
        f.token.refuse(&None);
        let paid = if flat {
            f.client.try_claim(&payee)
        } else {
            f.client.try_claim_token(&payee, &f.token.address)
        };
        assert_eq!(paid, Err(Ok(Error::BondTransferFailed)));
        assert_eq!(owed(&payee), 2 * MAX, "the credit is kept");
    }
}

/// DM-3: with an ordinary bond, credits add up exactly and one claim pays the whole sum once.
#[test]
fn scout_dm3_ordinary_credits_add_up_and_pay_once() {
    for flat in [true, false] {
        let f = fixture(flat, BOND);
        let payee = Address::generate(&f.env);
        f.token.refuse(&Some(f.client.address.clone()));
        for i in 0..5u8 {
            assert_eq!(file(&f, &h(&f.env, i)), Ok(BOND));
            f.client
                .settle_bond(&f.escrow, &h(&f.env, i), &Some(payee.clone()));
        }
        assert_eq!(f.client.claimable_token(&payee, &f.token.address), 5 * BOND);
        assert_eq!(f.token.balance(&f.client.address), 5 * BOND as i128);
        f.token.refuse(&None);
        f.client.claim_token(&payee, &f.token.address);
        assert_eq!(f.token.balance(&payee), 5 * BOND as i128);
        assert_eq!(f.token.balance(&f.client.address), 0);
        assert_eq!(
            f.client.try_claim_token(&payee, &f.token.address),
            Err(Ok(Error::NothingToClaim))
        );
    }
}

// ── DM-4: the panic in set_dispute_params ────────────────────────────────

/// DM-4: `dispute::validate` names field 1 or field 2 and nothing else, over every edge of both
/// fields, so the `panic!` arm for an unknown field is never taken. The entry point agrees.
#[test]
fn scout_dm4_validate_only_names_fields_the_setter_knows() {
    let f = fixture(true, BOND);
    let periods = [
        0,
        1,
        3_599,
        3_600,
        3_601,
        100_000,
        259_199,
        259_200,
        259_201,
        u64::MAX - 1,
        u64::MAX,
    ];
    let floors = [0, 1, 2, MAX - 1, MAX, MAX + 1, u128::MAX - 1, u128::MAX];
    for challenge_period in periods {
        for bond_floor in floors {
            let p = DisputeParams {
                challenge_period,
                bond_floor,
            };
            let period_ok = (3_600..=259_200).contains(&challenge_period);
            let floor_ok = (1..=MAX).contains(&bond_floor);
            let want = match (period_ok, floor_ok) {
                (false, _) => Err(1),
                (true, false) => Err(2),
                (true, true) => Ok(()),
            };
            assert_eq!(proofbridge_core::dispute::validate(&p), want, "{p:?}");
            let got = f.client.try_set_dispute_params(&77, &p);
            match want {
                Ok(()) => assert_eq!(got, Ok(Ok(()))),
                Err(1) => assert_eq!(got, Err(Ok(Error::InvalidChallengePeriod))),
                _ => assert_eq!(got, Err(Ok(Error::InvalidBondFloor))),
            }
        }
    }
}

// ── DM-5: claim_token_to ─────────────────────────────────────────────────

/// DM-5: `claim_token_to` has a real error side. Each refusal is named and keeps the credit; the
/// one success pays the address the owner chose, once.
#[test]
fn scout_dm5_claim_token_to_returns_each_outcome() {
    let f = fixture(false, BOND);
    let (owner, to) = (Address::generate(&f.env), Address::generate(&f.env));
    let t = &f.token.address;
    f.token.refuse(&Some(f.client.address.clone()));
    assert_eq!(file(&f, &h(&f.env, 1)), Ok(BOND));
    f.client
        .settle_bond(&f.escrow, &h(&f.env, 1), &Some(owner.clone()));
    assert_eq!(f.client.claimable_token(&owner, t), BOND);

    assert_eq!(
        f.client.try_claim_token_to(&owner, t, &f.client.address),
        Err(Ok(Error::ClaimToSelf))
    );
    assert_eq!(
        f.client.try_claim_token_to(&to, t, &to),
        Err(Ok(Error::NothingToClaim))
    );
    assert_eq!(
        f.client.try_claim_token_to(&owner, t, &to),
        Err(Ok(Error::BondTransferFailed))
    );
    assert_eq!(
        f.client.claimable_token(&owner, t),
        BOND,
        "every refusal kept the credit"
    );

    // Without the owner's signature nobody can send the credit elsewhere.
    f.token.refuse(&None);
    f.env.set_auths(&[]);
    assert!(f.client.try_claim_token_to(&owner, t, &to).is_err());
    assert_eq!(f.client.claimable_token(&owner, t), BOND);

    f.env.mock_all_auths();
    assert_eq!(f.client.try_claim_token_to(&owner, t, &to), Ok(Ok(())));
    assert_eq!(
        (f.token.balance(&to), f.token.balance(&owner)),
        (BOND as i128, 0)
    );
    assert_eq!(f.client.claimable_token(&owner, t), 0);
    assert_eq!(
        f.client.try_claim_token_to(&owner, t, &to),
        Err(Ok(Error::NothingToClaim))
    );
    let _ = &f.arbiter;
}
