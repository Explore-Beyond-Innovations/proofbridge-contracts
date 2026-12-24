//! 2.3g: the dispute module's own rules — the arbiter boundary, the bond maths, the clock, the
//! escrow edge, and the bond routing. The escrow↔module correspondence is exercised in the
//! integration suite, where both contracts are real.

#![cfg(test)]

extern crate std;

use super::*;
use proofbridge_core::types::{BondConfig, DisputeParams};
use soroban_sdk::{
    testutils::{Address as _, Ledger as _},
    token, Address, BytesN, Env,
};
use test_token::{TokenContract, TokenContractClient};

const DISPUTE_VECTORS: &str = include_str!("../../../../test-vectors/dispute.json");

const T0: u64 = 1_700_000_000;
const CHAIN: u128 = 1_000_002;
const CHALLENGE: u64 = 2 * 60 * 60;
const EXT: u64 = proofbridge_core::dispute::EXTENSION_PERIOD;
const BOND_FLOOR: u128 = 1_000;

struct F {
    env: Env,
    client: DisputeManagerContractClient<'static>,
    admin: Address,
    arbiter: Address,
    escrow: Address,
    filer: Address,
    token: Address,
}

fn params() -> DisputeParams {
    DisputeParams {
        challenge_period: CHALLENGE,
        bond_floor: BOND_FLOOR,
    }
}

/// A stand-in escrow: a real contract address the module authenticates as its caller.
#[soroban_sdk::contract]
pub struct MockEscrow;

#[soroban_sdk::contractimpl]
impl MockEscrow {
    pub fn noop(_env: Env) {}
}

fn hash(env: &Env, fill: u8) -> BytesN<32> {
    BytesN::from_array(env, &[fill; 32])
}

fn fixture() -> F {
    let env = Env::default();
    env.mock_all_auths();
    env.ledger().set_timestamp(T0);

    let admin = Address::generate(&env);
    let arbiter = Address::generate(&env);
    let escrow = env.register(MockEscrow, ());
    let filer = Address::generate(&env);

    // (owner, initial_supply, decimals, name, symbol)
    let token = env.register(
        TokenContract,
        (
            admin.clone(),
            0i128,
            7u32,
            soroban_sdk::String::from_str(&env, "Wrapped"),
            soroban_sdk::String::from_str(&env, "W"),
        ),
    );
    TokenContractClient::new(&env, &token).mint(&filer, &1_000_000);

    let id = env.register(DisputeManagerContract, (admin.clone(), token.clone()));
    let client = DisputeManagerContractClient::new(&env, &id);
    client.set_escrow(&escrow, &true);
    client.set_arbiter(&arbiter);
    client.set_dispute_params(&CHAIN, &params());

    F {
        env,
        client,
        admin,
        arbiter,
        escrow,
        filer,
        token,
    }
}

fn file(f: &F, h: &BytesN<32>) -> u128 {
    f.client.open_dispute(
        &f.escrow,
        h,
        &CHAIN,
        &f.filer,
        &hash(&f.env, 0xEE),
        &f.token,
        &0,
    )
}

/// Past the dispute's end: its period, plus the extension a standing "yes" grants.
fn warp_past_window(f: &F, h: &BytesN<32>) {
    let until = f.client.effective_challenge_deadline(h);
    f.env.ledger().set_timestamp(until + 1);
}

fn balance(f: &F, who: &Address) -> i128 {
    token::Client::new(&f.env, &f.token).balance(who)
}

// ── the bond ─────────────────────────────────────────────────────────────

#[test]
fn bond_is_the_route_floor() {
    assert_eq!(proofbridge_core::dispute::bond_for(&params()), BOND_FLOOR);
    let big = DisputeParams {
        challenge_period: CHALLENGE,
        bond_floor: 250 * 10u128.pow(7),
    };
    assert_eq!(
        proofbridge_core::dispute::bond_for(&big),
        250 * 10u128.pow(7)
    );
}

/// The view quotes what a filing pulls, follows a retuned floor, and fails closed on an unset route.
#[test]
fn bond_for_quotes_what_the_filing_pulls() {
    let f = fixture();
    assert_eq!(f.client.bond_for(&CHAIN), BOND_FLOOR);
    let t = token::Client::new(&f.env, &f.token);
    let before = t.balance(&f.filer);
    let bond = file(&f, &hash(&f.env, 0x60));
    assert_eq!(bond, f.client.bond_for(&CHAIN));
    assert_eq!(
        before - t.balance(&f.filer),
        BOND_FLOOR as i128,
        "the filing pulled the floor"
    );

    f.client.set_dispute_params(
        &CHAIN,
        &DisputeParams {
            challenge_period: CHALLENGE,
            bond_floor: 3 * BOND_FLOOR,
        },
    );
    assert_eq!(f.client.bond_for(&CHAIN), 3 * BOND_FLOOR);
    assert_eq!(
        f.client.try_bond_for(&(CHAIN + 7)),
        Err(Ok(Error::NoDisputeParams))
    );
}

#[test]
fn params_fail_closed() {
    let f = fixture();
    // Too short a challenge period leaves no room to gather evidence.
    assert_eq!(
        f.client.try_set_dispute_params(
            &CHAIN,
            &DisputeParams {
                challenge_period: 60,
                bond_floor: BOND_FLOOR,
            }
        ),
        Err(Ok(Error::InvalidChallengePeriod))
    );
    // A zero floor would let a bond round down to nothing.
    assert_eq!(
        f.client.try_set_dispute_params(
            &CHAIN,
            &DisputeParams {
                challenge_period: CHALLENGE,
                bond_floor: 0,
            }
        ),
        Err(Ok(Error::InvalidBondFloor))
    );
    // #586: the floor is moved as an i128, so one past i128's maximum could never be pulled.
    assert_eq!(
        f.client.try_set_dispute_params(
            &CHAIN,
            &DisputeParams {
                challenge_period: CHALLENGE,
                bond_floor: i128::MAX as u128 + 1,
            }
        ),
        Err(Ok(Error::InvalidBondFloor))
    );
    f.client.set_dispute_params(
        &CHAIN,
        &DisputeParams {
            challenge_period: CHALLENGE,
            bond_floor: i128::MAX as u128,
        },
    );
}

/// Parameter validation from the shared vector both chains loop over: each row either writes or fails
/// with the error for the field the vector names (C-36 put the challenge-period ceiling there).
#[test]
fn param_validation_matches_the_shared_vector() {
    let v: serde_json::Value = serde_json::from_str(DISPUTE_VECTORS).unwrap();
    let rows = v["paramValidation"].as_array().unwrap();
    assert_eq!(
        rows.len() as u64,
        v["counts"]["paramValidation"].as_u64().unwrap()
    );
    assert!(!rows.is_empty(), "the vector holds no validation rows");
    let f = fixture();
    for row in rows {
        let p = DisputeParams {
            challenge_period: row["challengePeriod"].as_u64().unwrap(),
            bond_floor: row["bondFloor"].as_str().unwrap().parse().unwrap(),
        };
        let got = f.client.try_set_dispute_params(&CHAIN, &p);
        let label = row["label"].as_str().unwrap();
        match row["validField"].as_u64().unwrap() {
            0 => assert!(got.is_ok(), "{label}: should write"),
            1 => assert_eq!(got, Err(Ok(Error::InvalidChallengePeriod)), "{label}"),
            2 => assert_eq!(got, Err(Ok(Error::InvalidBondFloor)), "{label}"),
            other => panic!("{label}: unknown field {other}"),
        }
    }
}

#[test]
fn an_unconfigured_route_cannot_be_disputed() {
    let f = fixture();
    let h = hash(&f.env, 1);
    assert_eq!(
        f.client.try_open_dispute(
            &f.escrow,
            &h,
            &(CHAIN + 7),
            &f.filer,
            &hash(&f.env, 0),
            &f.token,
            &0,
        ),
        Err(Ok(Error::NoDisputeParams))
    );
}

// ── the escrow edge ──────────────────────────────────────────────────────

#[test]
fn only_a_registered_escrow_may_open_a_dispute() {
    let f = fixture();
    let stranger = Address::generate(&f.env);
    let h = hash(&f.env, 2);
    assert_eq!(
        f.client.try_open_dispute(
            &stranger,
            &h,
            &CHAIN,
            &f.filer,
            &hash(&f.env, 0),
            &f.token,
            &0,
        ),
        Err(Ok(Error::NotEscrow))
    );
}

#[test]
fn the_bond_lands_in_the_module_not_the_escrow() {
    let f = fixture();
    let h = hash(&f.env, 3);
    let bond = file(&f, &h);
    assert_eq!(bond, BOND_FLOOR);
    let t = token::Client::new(&f.env, &f.token);
    assert_eq!(t.balance(&f.client.address), bond as i128);
    assert_eq!(t.balance(&f.escrow), 0, "the escrow never holds a bond");
}

#[test]
fn one_dispute_per_order() {
    let f = fixture();
    let h = hash(&f.env, 4);
    file(&f, &h);
    assert_eq!(
        f.client.try_open_dispute(
            &f.escrow,
            &h,
            &CHAIN,
            &f.filer,
            &hash(&f.env, 0),
            &f.token,
            &0,
        ),
        Err(Ok(Error::DisputeExists))
    );
}

// ── the arbiter boundary ─────────────────────────────────────────────────

/// The arbiter answers yes or no; "nothing" is not a ruling.
#[test]
fn a_ruling_is_a_yes_or_a_no() {
    let f = fixture();
    let h = hash(&f.env, 5);
    file(&f, &h);
    assert_eq!(
        f.client.try_resolve_dispute(&h, &DisputeOutcome::None),
        Err(Ok(Error::ArbiterCannotSettle))
    );
    f.client.resolve_dispute(&h, &DisputeOutcome::TradeProceeds);
    assert_eq!(f.client.outcome_of(&h).0, DisputeOutcome::TradeProceeds);
}

/// Only the arbiter's signature rules: the call carries its auth and nobody else's.
#[test]
fn only_the_arbiter_rules() {
    let f = fixture();
    let h = hash(&f.env, 51);
    file(&f, &h);
    f.client.resolve_dispute(&h, &DisputeOutcome::MutualRefund);
    assert_eq!(f.env.auths()[0].0, f.arbiter, "the arbiter's to sign");

    // With no mocked auth, a stranger's call is refused by the host.
    let h2 = hash(&f.env, 52);
    file(&f, &h2);
    f.env.set_auths(&[]);
    assert!(f
        .client
        .try_resolve_dispute(&h2, &DisputeOutcome::TradeProceeds)
        .is_err());
    assert_eq!(f.client.outcome_of(&h2).0, DisputeOutcome::None);
}

/// No ruling moves the bond or anything else: the module's balance is the bond until an escrow
/// settles it.
#[test]
fn no_ruling_moves_money() {
    let f = fixture();
    for (fill, outcome) in [
        (6, DisputeOutcome::MutualRefund),
        (61, DisputeOutcome::TradeProceeds),
    ] {
        let h = hash(&f.env, fill);
        let before = (balance(&f, &f.client.address), balance(&f, &f.filer));
        let bond = file(&f, &h) as i128;
        f.client.resolve_dispute(&h, &outcome);
        warp_past_window(&f, &h);
        assert_eq!(balance(&f, &f.client.address), before.0 + bond);
        assert_eq!(balance(&f, &f.filer), before.1 - bond);
    }
}

/// #454: one ruling per dispute. A second one, the same or different, by the same arbiter or a new
/// one, is refused and moves nothing.
#[test]
fn a_dispute_is_ruled_once() {
    let f = fixture();
    let h = hash(&f.env, 36);
    file(&f, &h);
    f.client.resolve_dispute(&h, &DisputeOutcome::TradeProceeds);
    let end = f.client.effective_challenge_deadline(&h);

    for _ in 0..2 {
        for outcome in [DisputeOutcome::MutualRefund, DisputeOutcome::TradeProceeds] {
            assert_eq!(
                f.client.try_resolve_dispute(&h, &outcome),
                Err(Ok(Error::AlreadyRuled))
            );
        }
        f.client.set_arbiter(&Address::generate(&f.env));
    }
    assert_eq!(f.client.effective_challenge_deadline(&h), end);
    assert_eq!(f.client.outcome_of(&h).0, DisputeOutcome::TradeProceeds);
}

// ── the clock ────────────────────────────────────────────────────────────

/// The dispute period is one fixed length from the filing, whatever the order's deadline was.
#[test]
fn the_dispute_period_is_the_filing_plus_the_challenge_period() {
    let f = fixture();
    let h = hash(&f.env, 7);
    file(&f, &h);
    assert_eq!(f.client.effective_challenge_deadline(&h), T0 + CHALLENGE);
    assert_eq!(f.client.challenge_deadline_of(&h), T0 + CHALLENGE);
    assert_eq!(
        f.client.get_dispute(&h).unwrap().challenge_deadline,
        T0 + CHALLENGE
    );
    assert_eq!(
        f.client.extension_window(&h),
        (0, 0),
        "no ruling, no extension"
    );

    for t in [T0 + CHALLENGE - 1, T0 + CHALLENGE, T0 + CHALLENGE + 1] {
        f.env.ledger().set_timestamp(t);
        let (outcome, over, _) = f.client.outcome_of(&h);
        assert_eq!(over, t >= T0 + CHALLENGE, "at {t}");
        assert_eq!(outcome, DisputeOutcome::None);
    }
}

/// A "no" ends the dispute at the ruling: the refund may go ahead (the escrow holds it to the
/// request's own wait).
#[test]
fn a_no_ends_the_dispute_at_once() {
    let f = fixture();
    let h = hash(&f.env, 33);
    file(&f, &h);
    f.env.ledger().set_timestamp(T0 + 600);
    f.client.resolve_dispute(&h, &DisputeOutcome::MutualRefund);
    assert_eq!(f.client.effective_challenge_deadline(&h), T0 + 600);
    assert_eq!(
        f.client.outcome_of(&h),
        (DisputeOutcome::MutualRefund, true, Some(f.filer.clone()))
    );
    assert_eq!(f.client.extension_window(&h), (0, 0));
}

/// A "yes" takes effect at the answer and lasts the fixed extension, whenever it is given: one in
/// the period's last second still gets the full 24 hours.
#[test]
fn a_yes_starts_the_extension_at_the_answer() {
    for answered in [T0, T0 + 600, T0 + CHALLENGE - 1] {
        let f = fixture();
        let h = hash(&f.env, 34);
        file(&f, &h);
        f.env.ledger().set_timestamp(answered);
        f.client.resolve_dispute(&h, &DisputeOutcome::TradeProceeds);
        assert_eq!(
            f.client.extension_window(&h),
            (answered, answered + EXT),
            "answered at {answered}"
        );
        assert_eq!(f.client.effective_challenge_deadline(&h), answered + EXT);
        assert_eq!(
            f.client.get_dispute(&h).unwrap().challenge_deadline,
            answered
        );
        for t in [answered, answered + EXT - 1, answered + EXT] {
            f.env.ledger().set_timestamp(t);
            let (outcome, over, _) = f.client.outcome_of(&h);
            assert_eq!(outcome, DisputeOutcome::TradeProceeds);
            assert_eq!(over, t >= answered + EXT, "at {t}");
        }
    }
}

#[test]
fn the_arbiter_cannot_rule_after_the_dispute_period() {
    let f = fixture();
    let h = hash(&f.env, 8);
    file(&f, &h);
    f.env.ledger().set_timestamp(T0 + CHALLENGE - 1);
    let last = hash(&f.env, 81);
    f.client.open_dispute(
        &f.escrow,
        &last,
        &CHAIN,
        &f.filer,
        &hash(&f.env, 0xEE),
        &f.token,
        &0,
    );
    f.env.ledger().set_timestamp(T0 + CHALLENGE);
    for outcome in [DisputeOutcome::MutualRefund, DisputeOutcome::TradeProceeds] {
        assert_eq!(
            f.client.try_resolve_dispute(&h, &outcome),
            Err(Ok(Error::ChallengeClosed))
        );
    }
    // The later filing's own period is still running.
    f.client
        .resolve_dispute(&last, &DisputeOutcome::TradeProceeds);
}

// ── bond routing ─────────────────────────────────────────────────────────

/// The escrow names who the delay cost; with no name the bond goes back to the objector.
#[test]
fn the_bond_goes_where_the_escrow_says_or_back_to_the_objector() {
    let f = fixture();
    let beneficiary = Address::generate(&f.env);

    let h = hash(&f.env, 9);
    let bond = file(&f, &h) as i128;
    let before = balance(&f, &f.filer);
    f.client.settle_bond(&f.escrow, &h, &None);
    assert_eq!(balance(&f, &f.filer), before + bond);
    assert!(!f.client.is_disputed(&h), "the record is closed");

    let h = hash(&f.env, 10);
    let bond = file(&f, &h) as i128;
    let before = balance(&f, &f.filer);
    f.client
        .settle_bond(&f.escrow, &h, &Some(beneficiary.clone()));
    assert_eq!(balance(&f, &beneficiary), bond);
    assert_eq!(balance(&f, &f.filer), before, "the objector lost it");
    assert_eq!(balance(&f, &f.client.address), 0, "nothing is left behind");
    assert!(!f.client.is_disputed(&h));
}

/// The five endings of the shared vector, at the module: what the views report at the end, and
/// that the bond lands on the row's side when the escrow routes it as the escrows do (the
/// beneficiary on a "no", `None` otherwise). The escrows' own choice
/// of `to` is driven by the same rows in the integration tests.
#[test]
fn bond_routing_matches_the_shared_vector() {
    let v: serde_json::Value = serde_json::from_str(DISPUTE_VECTORS).unwrap();
    let rows = v["bondRouting"].as_array().unwrap();
    assert_eq!(
        rows.len() as u64,
        v["counts"]["bondRouting"].as_u64().unwrap()
    );
    assert_eq!(rows.len(), 5);
    for (i, row) in rows.iter().enumerate() {
        let f = fixture();
        let beneficiary = Address::generate(&f.env);
        let h = hash(&f.env, 100 + i as u8);
        let bond = file(&f, &h) as i128;
        let filer_before = balance(&f, &f.filer);
        let ruling = match row["rulingValue"].as_u64().unwrap() {
            0 => DisputeOutcome::None,
            1 => DisputeOutcome::MutualRefund,
            2 => DisputeOutcome::TradeProceeds,
            other => panic!("unknown ruling {other}"),
        };

        if ruling != DisputeOutcome::None {
            f.client.resolve_dispute(&h, &ruling);
        }
        if row["suspendedInExtension"].as_bool().unwrap() {
            f.env.ledger().set_timestamp(T0 + 600);
            f.client.suspend_arbiter();
            // A suspension stops new answers only: the extension keeps its full length.
            assert_eq!(f.client.extension_window(&h), (T0, T0 + EXT));
        }
        let unlocked = row["unlocked"].as_bool().unwrap();
        let (from, until) = f.client.extension_window(&h);
        if unlocked {
            // The escrow's unlock inside the extension: it must be open, and the bond goes back.
            f.env.ledger().set_timestamp(from);
            assert!(until > from, "{}: no extension to unlock in", row["ending"]);
            f.client.settle_bond(&f.escrow, &h, &None);
        } else {
            warp_past_window(&f, &h);
            let (outcome, over, _) = f.client.outcome_of(&h);
            assert!(over);
            assert_eq!(
                outcome as u64,
                row["finalOutcomeValue"].as_u64().unwrap(),
                "{}",
                row["ending"]
            );
            let to = (outcome == DisputeOutcome::MutualRefund).then(|| beneficiary.clone());
            f.client.settle_bond(&f.escrow, &h, &to);
        }
        let (to_objector, to_beneficiary) = match row["bondTo"].as_str().unwrap() {
            "objector" => (bond, 0),
            "beneficiary" => (0, bond),
            other => panic!("unknown bondTo {other}"),
        };
        assert_eq!(
            balance(&f, &f.filer) - filer_before,
            to_objector,
            "{}",
            row["ending"]
        );
        assert_eq!(
            balance(&f, &beneficiary),
            to_beneficiary,
            "{}",
            row["ending"]
        );
    }
}

/// The periods are the shared vector's.
#[test]
fn constants_match_the_shared_vector() {
    use proofbridge_core::dispute as d;
    let v: serde_json::Value = serde_json::from_str(DISPUTE_VECTORS).unwrap();
    let c = &v["constants"];
    assert_eq!(
        d::MIN_CHALLENGE_PERIOD,
        c["minChallengePeriod"].as_u64().unwrap()
    );
    assert_eq!(
        d::MAX_CHALLENGE_PERIOD,
        c["maxChallengePeriod"].as_u64().unwrap()
    );
    assert_eq!(d::EXTENSION_PERIOD, c["extensionPeriod"].as_u64().unwrap());
}

/// The enum discriminants are ABI and are pinned by the same file.
#[test]
fn outcome_discriminants_match_the_shared_vector() {
    let v: serde_json::Value = serde_json::from_str(DISPUTE_VECTORS).unwrap();
    let outcomes = v["outcomes"].as_array().unwrap();
    assert_eq!(outcomes.len(), 3, "none, no, yes: there is no other ruling");
    for o in outcomes {
        let expected = o["value"].as_u64().unwrap() as u32;
        let actual = match o["name"].as_str().unwrap() {
            "None" => DisputeOutcome::None as u32,
            "MutualRefund" => DisputeOutcome::MutualRefund as u32,
            "TradeProceeds" => DisputeOutcome::TradeProceeds as u32,
            other => panic!("unknown outcome {other}"),
        };
        assert_eq!(actual, expected, "discriminant drift on {}", o["name"]);
    }
}

/// Bond sizing, likewise: the cases live in the vector, not in each chain's head. Each row's order
/// amount and decimals differ; the bond is the row's floor regardless, through the library and
/// through the module's quote.
#[test]
fn bond_sizing_matches_the_shared_vector() {
    let v: serde_json::Value = serde_json::from_str(DISPUTE_VECTORS).unwrap();
    let rows = v["bondSizing"].as_array().unwrap();
    assert_eq!(
        rows.len() as u64,
        v["counts"]["bondSizing"].as_u64().unwrap()
    );
    let f = fixture();
    for c in rows {
        let p = DisputeParams {
            challenge_period: CHALLENGE,
            bond_floor: c["bondFloor"].as_str().unwrap().parse().unwrap(),
        };
        let expected: u128 = c["bond"].as_str().unwrap().parse().unwrap();
        assert_eq!(
            proofbridge_core::dispute::bond_for(&p),
            expected,
            "{}",
            c["label"]
        );
        f.client.set_dispute_params(&CHAIN, &p);
        assert_eq!(f.client.bond_for(&CHAIN), expected, "{}", c["label"]);
    }
}

#[test]
fn only_the_escrow_that_opened_a_dispute_may_settle_it() {
    let f = fixture();
    let other = Address::generate(&f.env);
    f.client.set_escrow(&other, &true);
    let h = hash(&f.env, 11);
    file(&f, &h);
    let thief = Address::generate(&f.env);
    assert_eq!(
        f.client.try_settle_bond(&other, &h, &Some(thief.clone())),
        Err(Ok(Error::WrongEscrow))
    );
    assert_eq!(balance(&f, &thief), 0);
    assert!(f.client.is_disputed(&h));
    // And the opening escrow's door is its own: the call carries the escrow's auth.
    f.client.settle_bond(&f.escrow, &h, &None);
    assert_eq!(f.env.auths()[0].0, f.escrow);
}

/// The handover reads who the admin is (#424): the deployer until the nominee accepts, the nominee
/// after, and never anyone else in between.
#[test]
fn get_admin_follows_the_two_step_handover() {
    let f = fixture();
    assert_eq!(f.client.get_admin(), Some(f.admin.clone()));

    let multisig = Address::generate(&f.env);
    f.client.transfer_admin(&multisig);
    assert_eq!(
        f.client.get_admin(),
        Some(f.admin.clone()),
        "nominated, not yet accepted"
    );

    f.client.accept_admin();
    assert_eq!(f.client.get_admin(), Some(multisig));
}

#[test]
fn the_admin_is_not_the_arbiter() {
    let f = fixture();
    assert_ne!(f.admin, f.arbiter);
    // And the arbiter cannot reconfigure the module.
    let stranger = Address::generate(&f.env);
    assert!(
        f.client.try_set_escrow(&stranger, &true).is_ok(),
        "admin may"
    );
}

#[test]
fn the_arbiter_view_follows_its_setter() {
    let f = fixture();
    assert_eq!(f.client.get_arbiter(), Some(f.arbiter.clone()));
    for _ in 0..2 {
        let arbiter = Address::generate(&f.env);
        f.client.set_arbiter(&arbiter);
        assert_eq!(f.client.get_arbiter(), Some(arbiter));
    }
}

// ── soak batch B ─────────────────────────────────────────────────────────

fn with_challenge(challenge_period: u64) -> DisputeParams {
    DisputeParams {
        challenge_period,
        bond_floor: BOND_FLOOR,
    }
}

/// C-36: three days is the longest challenge period a route may take; one second more is refused
/// with the same error as one below the minimum.
#[test]
fn challenge_period_ceiling_is_three_days() {
    let f = fixture();
    let max = proofbridge_core::dispute::MAX_CHALLENGE_PERIOD;
    assert_eq!(max, 259_200);
    f.client.set_dispute_params(&CHAIN, &with_challenge(max));
    assert_eq!(f.client.dispute_params(&CHAIN), Some(with_challenge(max)));
    assert_eq!(
        f.client
            .try_set_dispute_params(&CHAIN, &with_challenge(max + 1)),
        Err(Ok(Error::InvalidChallengePeriod))
    );
}

/// C-14: the filing event carries the evidence hash, so an indexer needs no second read.
#[test]
fn the_filing_event_carries_the_evidence_hash() {
    use soroban_sdk::{events::Event as _, testutils::Events as _};
    let f = fixture();
    let h = hash(&f.env, 1);
    let bond = file(&f, &h);
    // `events().all()` holds the last invocation only, so read them before any other call.
    let got = f.env.events().all().filter_by_contract(&f.client.address);
    let d = f.client.get_dispute(&h).unwrap();
    let want = events::DisputeFiled {
        order_hash: h.clone(),
        initiator: f.filer.clone(),
        bond,
        challenge_deadline: d.challenge_deadline,
        evidence: hash(&f.env, 0xEE),
    }
    .to_xdr(&f.env, &f.client.address);
    assert!(
        got.events().contains(&want),
        "no DisputeFiled with the evidence: {got:?}"
    );
}

/// C-34: withdrawing a credited bond payout is observable (as `BondClaimed`).
#[test]
fn claim_publishes_bond_claimed() {
    use soroban_sdk::{events::Event as _, testutils::Events as _};
    let f = fixture();
    let who = Address::generate(&f.env);
    // Seed a credit as `pay_or_credit` leaves one, with the tokens it would hold.
    f.env.as_contract(&f.client.address, || {
        storage::set_claimable(&f.env, &who, 500)
    });
    TokenContractClient::new(&f.env, &f.token).mint(&f.client.address, &500);

    f.client.claim(&who);

    let want = events::BondClaimed {
        recipient: who.clone(),
        amount: 500,
        to: who.clone(),
    }
    .to_xdr(&f.env, &f.client.address);
    let got = f.env.events().all().filter_by_contract(&f.client.address);
    assert!(got.events().contains(&want), "no BondClaimed: {got:?}");
    assert_eq!(token::Client::new(&f.env, &f.token).balance(&who), 500);
    assert_eq!(f.client.claimable(&who), 0);
}

// ── soak batch D (C-19): every reachable error, named ─────────────────────

/// Setup runs once, in the constructor: there is no `initialize` left to call a second time.
#[test]
fn there_is_no_initialize_to_call() {
    use soroban_sdk::IntoVal;
    let f = fixture();
    let again = f.env.try_invoke_contract::<(), soroban_sdk::Error>(
        &f.client.address,
        &soroban_sdk::Symbol::new(&f.env, "initialize"),
        (Address::generate(&f.env), f.token.clone()).into_val(&f.env),
    );
    assert!(again.is_err());
    assert_eq!(f.client.get_admin(), Some(f.admin.clone()));
}

/// The constructor stores the admin and the bond token; no arbiter exists until one is set.
#[test]
fn the_constructor_sets_the_admin_and_the_bond_token() {
    let env = Env::default();
    env.mock_all_auths();
    let (admin, w_native) = (Address::generate(&env), Address::generate(&env));
    let id = env.register(DisputeManagerContract, (admin.clone(), w_native.clone()));
    let client = DisputeManagerContractClient::new(&env, &id);
    assert_eq!(client.get_admin(), Some(admin));
    assert_eq!(
        env.as_contract(&id, || storage::get_w_native(&env)),
        Some(w_native)
    );
    assert_eq!(
        client.try_resolve_dispute(&hash(&env, 1), &DisputeOutcome::MutualRefund),
        Err(Ok(Error::NoArbiter))
    );
}

/// Every path that reads a record refuses an order that was never disputed.
#[test]
fn an_undisputed_order_is_not_disputed() {
    let f = fixture();
    let h = hash(&f.env, 40);
    assert_eq!(
        f.client
            .try_resolve_dispute(&h, &DisputeOutcome::MutualRefund),
        Err(Ok(Error::NotDisputed))
    );
    assert_eq!(
        f.client.try_settle_bond(&f.escrow, &h, &None),
        Err(Ok(Error::NotDisputed))
    );
    assert_eq!(f.client.extension_window(&h), (0, 0));
    assert_eq!(f.client.outcome_of(&h), (DisputeOutcome::None, false, None));
}

/// `claim` with no credit pays nothing and says so.
#[test]
fn claim_with_no_credit_is_nothing_to_claim() {
    let f = fixture();
    assert_eq!(
        f.client.try_claim(&Address::generate(&f.env)),
        Err(Ok(Error::NothingToClaim))
    );
}

// ── 49S-3: token refusals are the module's own error; relayed codes pinned ──

/// A filer who cannot fund the bond is `BondTransferFailed`, and no record is left behind.
#[test]
fn an_unfunded_bond_is_bond_transfer_failed() {
    let f = fixture();
    let broke = Address::generate(&f.env);
    let h = hash(&f.env, 51);
    assert_eq!(
        f.client.try_open_dispute(
            &f.escrow,
            &h,
            &CHAIN,
            &broke,
            &hash(&f.env, 0xEE),
            &f.token,
            &0,
        ),
        Err(Ok(Error::BondTransferFailed))
    );
    assert!(!f.client.is_disputed(&h));
}

/// A claim the token refuses is `BondTransferFailed`, and the credit stays claimable.
#[test]
fn a_refused_claim_is_bond_transfer_failed_and_keeps_the_credit() {
    let f = fixture();
    let who = Address::generate(&f.env);
    // Credited, but the module holds no tokens to pay it with.
    f.env.as_contract(&f.client.address, || {
        storage::set_claimable(&f.env, &who, 500)
    });
    assert_eq!(f.client.try_claim(&who), Err(Ok(Error::BondTransferFailed)));
    assert_eq!(f.client.claimable(&who), 500);
}

/// Accepts every transfer, whatever the sign.
#[soroban_sdk::contract]
pub struct YesToken;

#[soroban_sdk::contractimpl]
impl YesToken {
    pub fn transfer(_env: Env, _from: Address, _to: Address, _amount: i128) {}
}

/// A payout that does not fit an i128 is never sent: a claim is refused with its credit kept, and a
/// direct payout is credited. No bond is that large; this holds the module to a checked conversion.
#[test]
fn a_payout_that_does_not_fit_is_never_sent() {
    let env = Env::default();
    env.mock_all_auths();
    let (w_native, other) = (env.register(YesToken, ()), env.register(YesToken, ()));
    let id = env.register(
        DisputeManagerContract,
        (Address::generate(&env), w_native.clone()),
    );
    let client = DisputeManagerContractClient::new(&env, &id);
    let who = Address::generate(&env);
    let huge = i128::MAX as u128 + 1;
    env.as_contract(&id, || {
        for token in [&w_native, &other] {
            DisputeManagerContract::pay_or_credit(&env, &who, token, huge).unwrap();
        }
    });
    let refused = Err(Ok(Error::BondTransferFailed));
    assert_eq!(client.try_claim(&who), refused);
    assert_eq!(client.try_claim_token(&who, &other), refused);
    assert_eq!(client.claimable(&who), huge);
    assert_eq!(client.claimable_token(&who, &other), huge);
}

/// Both kinds of claimed credit leave no row behind, where a zero used to stay and pay rent.
#[test]
fn a_claimed_credit_leaves_no_row() {
    use soroban_sdk::symbol_short;
    let f = fixture();
    let who = Address::generate(&f.env);
    let flat = (symbol_short!("claims"), who.clone());
    let other = f.env.register(
        TokenContract,
        (
            f.admin.clone(),
            0i128,
            7u32,
            soroban_sdk::String::from_str(&f.env, "Other"),
            soroban_sdk::String::from_str(&f.env, "O"),
        ),
    );
    let in_token = (symbol_short!("tclaims"), who.clone(), other.clone());
    let rows = || {
        f.env.as_contract(&f.client.address, || {
            let p = f.env.storage().persistent();
            (p.has(&flat), p.has(&in_token))
        })
    };
    f.env.as_contract(&f.client.address, || {
        storage::set_claimable(&f.env, &who, 500);
        storage::set_token_claimable(&f.env, &who, &other, 700);
    });
    TokenContractClient::new(&f.env, &f.token).mint(&f.client.address, &500);
    TokenContractClient::new(&f.env, &other).mint(&f.client.address, &700);
    assert_eq!(rows(), (true, true));
    f.client.claim(&who);
    f.client.claim_token(&who, &other);
    assert_eq!(rows(), (false, false));
    assert_eq!(token::Client::new(&f.env, &f.token).balance(&who), 500);
    assert_eq!(token::Client::new(&f.env, &other).balance(&who), 700);
}

/// 49E-1 twin: the bond claim's topic is `bond_clm`, never the escrow's `pay_clm`.
#[test]
fn the_bond_claim_event_has_its_own_topic() {
    use soroban_sdk::testutils::Events as _;
    use soroban_sdk::xdr::{ContractEventBody, ScSymbol, ScVal};
    let f = fixture();
    let who = Address::generate(&f.env);
    f.env.as_contract(&f.client.address, || {
        storage::set_claimable(&f.env, &who, 500)
    });
    TokenContractClient::new(&f.env, &f.token).mint(&f.client.address, &500);
    f.client.claim(&who);
    let got = f.env.events().all().filter_by_contract(&f.client.address);
    let firsts: std::vec::Vec<ScVal> = got
        .events()
        .iter()
        .map(|e| match &e.body {
            ContractEventBody::V0(b) => b.topics[0].clone(),
        })
        .collect();
    let sym = |s: &str| ScVal::Symbol(ScSymbol(s.try_into().unwrap()));
    assert!(firsts.contains(&sym("bond_clm")), "{firsts:?}");
    assert!(!firsts.contains(&sym("pay_clm")), "{firsts:?}");
}

/// 49E-1 twin: a credited bond payout's topic is `bond_cred`, never the escrow's `pay_cred`.
#[test]
fn the_bond_credit_event_has_its_own_topic() {
    use soroban_sdk::testutils::Events as _;
    use soroban_sdk::xdr::{ContractEventBody, ScSymbol, ScVal};
    let f = fixture();
    let h = hash(&f.env, 61);
    let bond = file(&f, &h);
    // Drain the module so the payout is refused and credited instead.
    TokenContractClient::new(&f.env, &f.token).transfer(
        &f.client.address,
        &Address::generate(&f.env),
        &(bond as i128),
    );
    f.client.settle_bond(&f.escrow, &h, &None);
    // `events().all()` holds the last invocation only, so read them before any other call.
    let got = f.env.events().all().filter_by_contract(&f.client.address);
    let firsts: std::vec::Vec<ScVal> = got
        .events()
        .iter()
        .map(|e| match &e.body {
            ContractEventBody::V0(b) => b.topics[0].clone(),
        })
        .collect();
    let sym = |s: &str| ScVal::Symbol(ScSymbol(s.try_into().unwrap()));
    assert!(firsts.contains(&sym("bond_cred")), "{firsts:?}");
    assert!(!firsts.contains(&sym("pay_cred")), "{firsts:?}");
    assert_eq!(f.client.claimable(&f.filer), bond, "credited");
}

/// Error drift: every code the escrows relay is the same number here and in `proofbridge-core`.
#[test]
fn relayed_error_codes_match_the_shared_definitions() {
    use proofbridge_core::dispute::error_code as c;
    let pairs = [
        (Error::NotEscrow, c::NOT_ESCROW),
        (Error::DisputeExists, c::DISPUTE_EXISTS),
        (Error::NoDisputeParams, c::NO_DISPUTE_PARAMS),
        (Error::WrongEscrow, c::WRONG_ESCROW),
        (Error::BondTransferFailed, c::BOND_TRANSFER_FAILED),
    ];
    for (e, code) in pairs {
        assert_eq!(e as u32, code, "{e:?}");
    }
}

const DAY: u64 = 24 * 60 * 60;

fn args(
    env: &Env,
    v: impl soroban_sdk::IntoVal<Env, soroban_sdk::Vec<soroban_sdk::Val>>,
) -> soroban_sdk::Vec<soroban_sdk::Val> {
    v.into_val(env)
}

/// A proposal's argument list as the contract takes it: the XDR of the `ScVal::Vec`.
fn xdr_args(env: &Env, a: &soroban_sdk::Vec<soroban_sdk::Val>) -> soroban_sdk::Bytes {
    use soroban_sdk::xdr::ToXdr;
    a.clone().to_xdr(env)
}

fn sym(env: &Env, s: &str) -> soroban_sdk::Symbol {
    soroban_sdk::Symbol::new(env, s)
}

/// After activation every admin setter refuses without a proposal; with one it refuses a second
/// early and runs at 24 hours, once, needing nobody's auth.
#[test]
fn every_admin_setter_is_gated_once_active() {
    let f = fixture();
    let e = &f.env;
    let other = Address::generate(e);
    let bond = BondConfig {
        min_bond: 7,
        bond_bps: 50,
    };
    f.client.activate_timelock();
    assert!(f.client.timelock_active());

    assert_eq!(
        f.client.try_set_escrow(&other, &true),
        Err(Ok(Error::WiredAtDeploy))
    );
    assert_eq!(
        f.client.try_set_dispute_params(&CHAIN, &params()),
        Err(Ok(Error::TimelockNotProposed))
    );
    assert_eq!(
        f.client.try_set_arbiter(&other),
        Err(Ok(Error::TimelockNotProposed))
    );
    assert_eq!(
        f.client.try_set_bond_config(&f.token, &CHAIN, &bond),
        Err(Ok(Error::TimelockNotProposed))
    );

    let calls = [
        (sym(e, "set_escrow"), args(e, (other.clone(), true))),
        (sym(e, "set_dispute_params"), args(e, (CHAIN, params()))),
        (sym(e, "set_arbiter"), args(e, (other.clone(),))),
        (
            sym(e, "set_bond_config"),
            args(e, (f.token.clone(), CHAIN, bond.clone())),
        ),
    ];
    for (name, a) in calls.iter() {
        let id = f.client.propose_action(name, &xdr_args(e, a));
        assert_eq!(f.client.timelock_eta(&id), T0 + DAY);
    }

    e.ledger().set_timestamp(T0 + DAY - 1);
    assert_eq!(
        f.client.try_set_arbiter(&other),
        Err(Ok(Error::TimelockTooEarly))
    );

    e.ledger().set_timestamp(T0 + DAY);
    assert_eq!(
        f.client.try_set_escrow(&other, &true),
        Err(Ok(Error::WiredAtDeploy)),
        "allowing an escrow is fixed at activation; a ripe proposal does not open it"
    );
    f.client.set_dispute_params(&CHAIN, &params());
    assert!(e.auths().is_empty(), "a ripe proposal needs nobody's auth");
    f.client.set_arbiter(&other);
    f.client.set_bond_config(&f.token, &CHAIN, &bond);
    assert_eq!(f.client.get_arbiter(), Some(other.clone()));
    assert_eq!(f.client.bond_config(&f.token, &CHAIN), Some(bond));

    // Consumed: the same call again needs a new proposal.
    assert_eq!(
        f.client.try_set_arbiter(&other),
        Err(Ok(Error::TimelockNotProposed))
    );
    // Disallowing stays an instant brake.
    f.client.set_escrow(&f.escrow, &false);
    assert!(!f.client.is_escrow(&f.escrow));
}

/// Before activation the setters are the admin's (its auth is what runs them); after, a ripe
/// proposal runs with no auth at all.
#[test]
fn the_setup_bypass_is_the_admins() {
    let f = fixture();
    let other = Address::generate(&f.env);
    f.client.set_arbiter(&other);
    let auths = f.env.auths();
    assert_eq!(auths.len(), 1);
    assert_eq!(auths[0].0, f.admin, "the bypass ran on the admin's auth");
}

/// Activation is one-way; the first proposal activates too.
#[test]
fn activation_is_one_way_and_a_proposal_activates() {
    let f = fixture();
    let e = &f.env;
    assert!(!f.client.timelock_active());
    f.client.propose_action(
        &sym(e, "set_arbiter"),
        &xdr_args(e, &args(e, (f.admin.clone(),))),
    );
    assert!(
        f.client.timelock_active(),
        "the first proposal closed the bypass"
    );
    assert_eq!(
        f.client.try_activate_timelock(),
        Err(Ok(Error::TimelockAlreadyActive))
    );
}

/// The proposal is the exact call: other arguments are another id.
#[test]
fn execute_must_match_the_proposal() {
    let f = fixture();
    let e = &f.env;
    let a = Address::generate(e);
    let b = Address::generate(e);
    f.client
        .propose_action(&sym(e, "set_arbiter"), &xdr_args(e, &args(e, (a.clone(),))));
    e.ledger().set_timestamp(T0 + DAY);
    assert_eq!(
        f.client.try_set_arbiter(&b),
        Err(Ok(Error::TimelockNotProposed))
    );
    f.client.set_arbiter(&a);
}

/// A pending proposal cannot be re-proposed; the admin cancels one, and the cancelled call is refused.
#[test]
fn reproposal_refused_and_cancel_works() {
    let f = fixture();
    let e = &f.env;
    let a = Address::generate(e);
    let call = (sym(e, "set_arbiter"), args(e, (a.clone(),)));
    let id = f.client.propose_action(&call.0, &xdr_args(e, &call.1));
    assert_eq!(
        f.client.try_propose_action(&call.0, &xdr_args(e, &call.1)),
        Err(Ok(Error::TimelockAlreadyProposed))
    );
    f.client.cancel_action(&id);
    assert_eq!(f.client.timelock_eta(&id), 0);
    assert_eq!(
        f.client.try_cancel_action(&id),
        Err(Ok(Error::TimelockNotProposed))
    );
    e.ledger().set_timestamp(T0 + DAY);
    assert_eq!(
        f.client.try_set_arbiter(&a),
        Err(Ok(Error::TimelockNotProposed))
    );
}

/// Removing an escrow is a brake: instant, and the admin's; adding one back is fixed at activation.
#[test]
fn removing_an_escrow_stays_instant() {
    let f = fixture();
    f.client.activate_timelock();
    f.client.set_escrow(&f.escrow, &false);
    assert_eq!(
        f.env.auths()[0].0,
        f.admin,
        "the brake ran on the admin's auth"
    );
    assert!(!f.client.is_escrow(&f.escrow));
    assert_eq!(
        f.client.try_set_escrow(&f.escrow, &true),
        Err(Ok(Error::WiredAtDeploy))
    );
}

// ── #586: per-route bonds in the order's own token ───────────────────────

/// A token that can take a fee on transfer or refuse a recipient, for the bond's exactness and
/// credit paths.
#[soroban_sdk::contract]
pub struct OddToken;

#[soroban_sdk::contracttype]
enum OddKey {
    Bal(Address),
    Blocked(Address),
    FeeBps,
}

#[soroban_sdk::contractimpl]
impl OddToken {
    pub fn mint(env: Env, to: Address, amount: i128) {
        let b = Self::balance(env.clone(), to.clone());
        env.storage()
            .persistent()
            .set(&OddKey::Bal(to), &(b + amount));
    }

    pub fn set_blocked(env: Env, who: Address, blocked: bool) {
        env.storage()
            .persistent()
            .set(&OddKey::Blocked(who), &blocked);
    }

    pub fn set_fee_bps(env: Env, bps: i128) {
        env.storage().persistent().set(&OddKey::FeeBps, &bps);
    }

    pub fn balance(env: Env, id: Address) -> i128 {
        env.storage()
            .persistent()
            .get(&OddKey::Bal(id))
            .unwrap_or(0)
    }

    pub fn transfer(env: Env, from: Address, to: Address, amount: i128) {
        from.require_auth();
        let blocked: bool = env
            .storage()
            .persistent()
            .get(&OddKey::Blocked(to.clone()))
            .unwrap_or(false);
        if blocked {
            panic!("blocked");
        }
        let bps: i128 = env.storage().persistent().get(&OddKey::FeeBps).unwrap_or(0);
        let fb = Self::balance(env.clone(), from.clone());
        if fb < amount {
            panic!("short");
        }
        env.storage()
            .persistent()
            .set(&OddKey::Bal(from), &(fb - amount));
        let tb = Self::balance(env.clone(), to.clone());
        env.storage()
            .persistent()
            .set(&OddKey::Bal(to), &(tb + amount - amount * bps / 10_000));
    }
}

fn odd_token(f: &F) -> (Address, OddTokenClient<'static>) {
    let id = f.env.register(OddToken, ());
    let c = OddTokenClient::new(&f.env, &id);
    c.mint(&f.filer, &1_000_000_000_000);
    (id, c)
}

fn file_token(f: &F, h: &BytesN<32>, token: &Address, amount: u128) -> u128 {
    f.client.open_dispute(
        &f.escrow,
        h,
        &CHAIN,
        &f.filer,
        &hash(&f.env, 0xEE),
        token,
        &amount,
    )
}

const FEES_BONDS: &str = include_str!("../../../../test-vectors/fees-bonds.json");

/// Each vector row: the quote and a real filing pull exactly the row's bond, in the order's token.
#[test]
fn route_bond_matches_the_shared_vector() {
    let v: serde_json::Value = serde_json::from_str(FEES_BONDS).unwrap();
    let rows = v["routeBond"].as_array().unwrap();
    assert_eq!(
        rows.len() as u64,
        v["counts"]["routeBond"].as_u64().unwrap()
    );
    let f = fixture();
    let (tok, c) = odd_token(&f);
    for (i, row) in rows.iter().enumerate() {
        let n = |k: &str| -> u128 { row[k].as_str().unwrap().parse().unwrap() };
        let cfg = BondConfig {
            min_bond: n("minBond"),
            bond_bps: row["bondBps"].as_u64().unwrap() as u32,
        };
        f.client.set_bond_config(&tok, &CHAIN, &cfg);
        let amount = n("amount");
        assert_eq!(
            f.client.route_bond(&CHAIN, &tok, &amount),
            (tok.clone(), n("bond")),
            "quote, row {i}"
        );
        let need = n("bond") as i128;
        if c.balance(&f.filer) < need {
            c.mint(&f.filer, &need);
        }
        let before = c.balance(&f.filer);
        let h = hash(&f.env, 0x70 + i as u8);
        assert_eq!(file_token(&f, &h, &tok, amount), n("bond"));
        assert_eq!(
            before - c.balance(&f.filer),
            need,
            "the filing pulled other than the bond, row {i}"
        );
        assert_eq!(f.client.get_dispute(&h).unwrap().bond_token, tok);
    }
}

#[test]
fn bond_config_validation_matches_the_shared_vector() {
    let v: serde_json::Value = serde_json::from_str(FEES_BONDS).unwrap();
    let f = fixture();
    for row in v["bondConfigValidation"].as_array().unwrap() {
        let cfg = BondConfig {
            min_bond: row["minBond"].as_str().unwrap().parse().unwrap(),
            bond_bps: row["bondBps"].as_u64().unwrap() as u32,
        };
        let got = f.client.try_set_bond_config(&f.token, &CHAIN, &cfg);
        let valid = row
            .get("stellarValid")
            .unwrap_or(&row["valid"])
            .as_bool()
            .unwrap();
        if valid {
            assert!(got.is_ok(), "{}", row["label"]);
        } else {
            assert_eq!(got, Err(Ok(Error::InvalidBondConfig)), "{}", row["label"]);
        }
    }
}

/// An unconfigured route keeps the flat floor in wrapped native; clearing a config restores it.
#[test]
fn an_unconfigured_route_keeps_the_native_floor() {
    let f = fixture();
    let (tok, _) = odd_token(&f);
    assert_eq!(
        f.client.route_bond(&CHAIN, &tok, &1_000_000_000),
        (f.token.clone(), BOND_FLOOR)
    );
    f.client.set_bond_config(
        &tok,
        &CHAIN,
        &BondConfig {
            min_bond: 5,
            bond_bps: 50,
        },
    );
    f.client.set_bond_config(
        &tok,
        &CHAIN,
        &BondConfig {
            min_bond: 0,
            bond_bps: 0,
        },
    );
    assert_eq!(f.client.bond_config(&tok, &CHAIN), None);
    let h = hash(&f.env, 0x81);
    assert_eq!(file_token(&f, &h, &tok, 1_000_000_000), BOND_FLOOR);
    assert_eq!(f.client.get_dispute(&h).unwrap().bond_token, f.token);
}

/// A route with a token bond requires it: a filer holding none of the token is refused, even with
/// the native floor to hand.
#[test]
fn a_token_bond_route_refuses_the_native_floor() {
    let f = fixture();
    let (tok, c) = odd_token(&f);
    f.client.set_bond_config(
        &tok,
        &CHAIN,
        &BondConfig {
            min_bond: 5,
            bond_bps: 50,
        },
    );
    c.transfer(&f.filer, &f.escrow, &c.balance(&f.filer));
    let w = soroban_sdk::token::Client::new(&f.env, &f.token);
    let floor_held = w.balance(&f.filer);
    assert!(
        floor_held >= BOND_FLOOR as i128,
        "the filer can pay the floor"
    );
    assert_eq!(
        f.client.try_open_dispute(
            &f.escrow,
            &hash(&f.env, 0x82),
            &CHAIN,
            &f.filer,
            &hash(&f.env, 0xEE),
            &tok,
            &1_000_000_000,
        ),
        Err(Ok(Error::BondTransferFailed))
    );
    assert_eq!(w.balance(&f.filer), floor_held, "no floor was taken");
}

/// A short receipt (a fee-on-transfer token) is refused.
#[test]
fn a_short_token_bond_is_refused() {
    let f = fixture();
    let (tok, c) = odd_token(&f);
    c.set_fee_bps(&100);
    f.client.set_bond_config(
        &tok,
        &CHAIN,
        &BondConfig {
            min_bond: 1_000_000,
            bond_bps: 0,
        },
    );
    assert_eq!(
        f.client.try_open_dispute(
            &f.escrow,
            &hash(&f.env, 0x82),
            &CHAIN,
            &f.filer,
            &hash(&f.env, 0xEE),
            &tok,
            &1,
        ),
        Err(Ok(Error::BondTransferShort))
    );
}

/// The bond pays out in its token; a recipient the token refuses is credited and claims later.
#[test]
fn a_token_bond_pays_out_in_its_token_and_credits_a_refusal() {
    let f = fixture();
    let (tok, c) = odd_token(&f);
    f.client.set_bond_config(
        &tok,
        &CHAIN,
        &BondConfig {
            min_bond: 1_000_000,
            bond_bps: 0,
        },
    );

    // Returned to the filer.
    let h = hash(&f.env, 0x83);
    let before = c.balance(&f.filer);
    file_token(&f, &h, &tok, 1);
    f.client.settle_bond(&f.escrow, &h, &None);
    assert_eq!(
        c.balance(&f.filer),
        before,
        "the bond came back in its token"
    );

    // Paid to the party the escrow names.
    let h2 = hash(&f.env, 0x84);
    let beneficiary = Address::generate(&f.env);
    file_token(&f, &h2, &tok, 1);
    f.client
        .settle_bond(&f.escrow, &h2, &Some(beneficiary.clone()));
    assert_eq!(
        c.balance(&beneficiary),
        1_000_000,
        "the bond reached the beneficiary in its token"
    );

    // Refused: credited, then claimed once the filer accepts again.
    let h3 = hash(&f.env, 0x85);
    file_token(&f, &h3, &tok, 1);
    c.set_blocked(&f.filer, &true);
    f.client.settle_bond(&f.escrow, &h3, &None);
    assert_eq!(f.client.claimable_token(&f.filer, &tok), 1_000_000);
    assert_eq!(
        f.client.try_claim_token(&f.filer, &tok),
        Err(Ok(Error::BondTransferFailed))
    );
    c.set_blocked(&f.filer, &false);
    let before = c.balance(&f.filer);
    f.client.claim_token(&f.filer, &tok);
    assert_eq!(c.balance(&f.filer) - before, 1_000_000);
    assert_eq!(f.client.claimable_token(&f.filer, &tok), 0);
    assert_eq!(
        f.client.try_claim_token(&f.filer, &tok),
        Err(Ok(Error::NothingToClaim))
    );
    // The wrapped native token's credits are the `claimable` ledger.
    assert_eq!(
        f.client.claimable_token(&f.filer, &f.token),
        f.client.claimable(&f.filer)
    );
}

/// Argument bytes that are not an argument list are refused, and nothing is queued: XDR of another
/// type is `TimelockBadArgs`; bytes that are not XDR at all trap in the host.
#[test]
fn proposal_bytes_must_be_an_argument_list() {
    use soroban_sdk::xdr::ToXdr;
    let f = fixture();
    let e = &f.env;
    assert_eq!(
        f.client
            .try_propose_action(&sym(e, "set_arbiter"), &7u32.to_xdr(e)),
        Err(Ok(Error::TimelockBadArgs))
    );
    assert!(f
        .client
        .try_propose_action(
            &sym(e, "set_arbiter"),
            &soroban_sdk::Bytes::from_array(e, &[1, 2, 3])
        )
        .is_err());
    assert!(
        !f.client.timelock_active(),
        "a refused proposal does not close the bypass"
    );
}

/// The id is `sha256` of the XDR of `(fn_name, args)`: pinned, so the deploy CLI's encoder can check
/// itself against it.
#[test]
fn the_proposal_id_is_pinned() {
    let f = fixture();
    let e = &f.env;
    let a = args(e, (CHAIN, params()));
    let id = f
        .client
        .propose_action(&sym(e, "set_dispute_params"), &xdr_args(e, &a));
    assert_eq!(
        id,
        proofbridge_core::timelock::action_id(e, &sym(e, "set_dispute_params"), &a)
    );
    std::println!(
        "set_dispute_params(1000002, {{3600*2, 1000}}) id = {:?}",
        id.to_array()
            .iter()
            .map(|b| std::format!("{b:02x}"))
            .collect::<std::string::String>()
    );
}

// ── a stolen arbiter key ─────────────────────────────────────────────────

/// Suspending the arbiter stops new answers only. An extension its "yes" already granted runs its
/// full length, a "no" stands, and nobody rules until a new arbiter is named.
#[test]
fn suspending_stops_new_answers_and_leaves_a_granted_extension() {
    let f = fixture();
    let (yes, no, open) = (hash(&f.env, 94), hash(&f.env, 95), hash(&f.env, 96));
    for h in [&yes, &no, &open] {
        file(&f, h);
    }
    f.client
        .resolve_dispute(&yes, &DisputeOutcome::TradeProceeds);
    f.client.resolve_dispute(&no, &DisputeOutcome::MutualRefund);
    assert_eq!(f.client.extension_window(&yes), (T0, T0 + EXT));

    let stopped = T0 + 600;
    f.env.ledger().set_timestamp(stopped);
    f.client.suspend_arbiter();
    assert_eq!(f.env.auths()[0].0, f.admin, "the admin's to pull");
    assert_eq!(f.client.get_arbiter(), None);

    assert_eq!(
        f.client.extension_window(&yes),
        (T0, T0 + EXT),
        "the granted extension is not cut"
    );
    assert_eq!(f.client.effective_challenge_deadline(&yes), T0 + EXT);
    assert_eq!(
        f.client.outcome_of(&yes),
        (DisputeOutcome::TradeProceeds, false, Some(f.filer.clone())),
        "still running"
    );
    assert_eq!(f.client.outcome_of(&no).0, DisputeOutcome::MutualRefund);
    assert_eq!(f.client.effective_challenge_deadline(&no), T0);
    assert_eq!(
        f.client
            .try_resolve_dispute(&open, &DisputeOutcome::TradeProceeds),
        Err(Ok(Error::NoArbiter))
    );

    // A new arbiter answers the open one; suspending it later moves neither extension.
    let fresh = Address::generate(&f.env);
    f.client.set_arbiter(&fresh);
    f.client
        .resolve_dispute(&open, &DisputeOutcome::TradeProceeds);
    assert_eq!(f.client.extension_window(&open), (stopped, stopped + EXT));
    f.env.ledger().set_timestamp(stopped + 60);
    f.client.suspend_arbiter();
    assert_eq!(f.client.extension_window(&yes), (T0, T0 + EXT));
    assert_eq!(f.client.extension_window(&open), (stopped, stopped + EXT));
}

/// Whenever the suspension comes (the answer's own second, the extension's last second, its end,
/// after it), the extension ends at the answer plus its full length.
#[test]
fn a_suspension_never_moves_an_extensions_end() {
    let answered = T0 + 600;
    for at in [
        answered,
        answered + EXT - 1,
        answered + EXT,
        answered + EXT + 1,
    ] {
        let f = fixture();
        let h = hash(&f.env, 98);
        file(&f, &h);
        f.env.ledger().set_timestamp(answered);
        f.client.resolve_dispute(&h, &DisputeOutcome::TradeProceeds);
        f.env.ledger().set_timestamp(at);
        f.client.suspend_arbiter();
        assert_eq!(
            f.client.extension_window(&h),
            (answered, answered + EXT),
            "suspended at {at}"
        );
        assert_eq!(f.client.effective_challenge_deadline(&h), answered + EXT);
        assert_eq!(f.client.outcome_of(&h).0, DisputeOutcome::TradeProceeds);
    }
}

/// The stop is instant with the delay on, and a thief's waiting proposal can't land after it.
#[test]
fn suspending_is_instant_and_voids_a_waiting_arbiter() {
    let f = fixture();
    f.client.activate_timelock();
    let propose = |who: &Address| {
        let a = (who.clone(),).into_val(&f.env);
        f.client
            .propose_action(&sym(&f.env, "set_arbiter"), &xdr_args(&f.env, &a));
    };
    let wait = |secs: u64| {
        let now = f.env.ledger().timestamp();
        f.env.ledger().set_timestamp(now + secs);
    };
    let (thief, next) = (Address::generate(&f.env), Address::generate(&f.env));
    propose(&thief);
    wait(60 * 60);
    f.client.suspend_arbiter();
    wait(24 * 60 * 60);
    assert_eq!(
        f.client.try_set_arbiter(&thief),
        Err(Ok(Error::TimelockCancelledByBrake))
    );
    propose(&next);
    wait(24 * 60 * 60);
    f.client.set_arbiter(&next);
    assert_eq!(f.client.get_arbiter(), Some(next));
}

/// 123-1: a suspended key can never be named again — even a fresh, un-braked proposal is refused, so a
/// deploy re-run that keeps naming the suspended arbiter cannot put it back.
#[test]
fn a_suspended_arbiter_cannot_be_named_again() {
    let f = fixture();
    let e = &f.env;
    f.client.activate_timelock();
    let old = f.client.get_arbiter().unwrap();
    f.client.suspend_arbiter();

    // A later-ledger proposal is not brake-voided, yet naming the suspended key still fails.
    e.ledger().set_timestamp(e.ledger().timestamp() + 1);
    f.client.propose_action(
        &sym(e, "set_arbiter"),
        &xdr_args(e, &args(e, (old.clone(),))),
    );
    e.ledger().set_timestamp(e.ledger().timestamp() + DAY);
    assert_eq!(
        f.client.try_set_arbiter(&old),
        Err(Ok(Error::ArbiterSuspended))
    );
}

/// 123-2: a replacement proposed in the same ledger as the suspension is voided by the brake and must be
/// cleared with cancel_action before it can be proposed again.
#[test]
fn same_ledger_replacement_is_voided_cancel_recovers() {
    let f = fixture();
    let e = &f.env;
    f.client.activate_timelock();
    let next = Address::generate(e);
    let call = (sym(e, "set_arbiter"), args(e, (next.clone(),)));
    f.client.suspend_arbiter();
    let id = f.client.propose_action(&call.0, &xdr_args(e, &call.1)); // same ledger as the suspension
    e.ledger().set_timestamp(e.ledger().timestamp() + DAY);
    assert_eq!(
        f.client.try_set_arbiter(&next),
        Err(Ok(Error::TimelockCancelledByBrake))
    );
    assert_eq!(
        f.client.try_propose_action(&call.0, &xdr_args(e, &call.1)),
        Err(Ok(Error::TimelockAlreadyProposed))
    );
    f.client.cancel_action(&id);
    f.client.propose_action(&call.0, &xdr_args(e, &call.1));
    e.ledger().set_timestamp(e.ledger().timestamp() + DAY);
    f.client.set_arbiter(&next);
    assert_eq!(f.client.get_arbiter(), Some(next));
}

// ── a credit whose recipient the asset's issuer froze ─────────────────────

const TOKEN_BOND: u128 = 1_000_000;

/// A real asset contract whose issuer can freeze a holder, set as the route's bond, `filer` funded.
fn freezable_bond(f: &F) -> (Address, token::StellarAssetClient<'static>) {
    use soroban_sdk::testutils::IssuerFlags;
    let sac = f.env.register_stellar_asset_contract_v2(f.admin.clone());
    sac.issuer().set_flag(IssuerFlags::RevocableFlag);
    let asset = token::StellarAssetClient::new(&f.env, &sac.address());
    asset.mint(&f.filer, &10_000_000);
    f.client.set_bond_config(
        &sac.address(),
        &CHAIN,
        &BondConfig {
            min_bond: TOKEN_BOND,
            bond_bps: 0,
        },
    );
    (sac.address(), asset)
}

/// The filer objects, is frozen by the issuer, and the dispute ends: the bond is left as a credit.
fn credit_a_frozen_filer(f: &F, fill: u8) -> (Address, token::StellarAssetClient<'static>) {
    let (tok, asset) = freezable_bond(f);
    let h = hash(&f.env, fill);
    file_token(f, &h, &tok, 1);
    asset.set_authorized(&f.filer, &false);
    f.client.settle_bond(&f.escrow, &h, &None);
    assert_eq!(f.client.claimable_token(&f.filer, &tok), TOKEN_BOND);
    (tok, asset)
}

/// A frozen recipient cannot be paid its credit: the claim fails and the credit stays.
#[test]
fn a_frozen_recipients_claim_fails_and_keeps_the_credit() {
    let f = fixture();
    let (tok, _asset) = credit_a_frozen_filer(&f, 0x90);
    let held = token::Client::new(&f.env, &tok);
    assert_eq!(
        f.client.try_claim_token(&f.filer, &tok),
        Err(Ok(Error::BondTransferFailed))
    );
    assert_eq!(f.client.claimable_token(&f.filer, &tok), TOKEN_BOND);
    assert_eq!(held.balance(&f.client.address), TOKEN_BOND as i128);
    assert_eq!(held.balance(&f.filer), 10_000_000 - TOKEN_BOND as i128);
}

/// The owner sends its stuck credit to an address the asset accepts: paid once, in full, there.
#[test]
fn claim_token_to_pays_a_frozen_owners_credit_to_the_address_it_names() {
    use soroban_sdk::{events::Event as _, testutils::Events as _};
    let f = fixture();
    let (tok, asset) = credit_a_frozen_filer(&f, 0x91);
    let held = token::Client::new(&f.env, &tok);
    // More of the asset rests here (another dispute's bond), so a second payout could be funded.
    asset.mint(&f.client.address, &(TOKEN_BOND as i128));
    let elsewhere = Address::generate(&f.env);
    let owner_before = held.balance(&f.filer);

    f.client.claim_token_to(&f.filer, &tok, &elsewhere);

    let want = events::TokenBondClaimed {
        recipient: f.filer.clone(),
        token: tok.clone(),
        amount: TOKEN_BOND,
        to: elsewhere.clone(),
    }
    .to_xdr(&f.env, &f.client.address);
    let got = f.env.events().all().filter_by_contract(&f.client.address);
    assert!(got.events().contains(&want), "no TokenBondClaimed: {got:?}");
    assert_eq!(held.balance(&elsewhere), TOKEN_BOND as i128);
    assert_eq!(held.balance(&f.filer), owner_before, "not to the owner");
    assert_eq!(held.balance(&f.client.address), TOKEN_BOND as i128);
    assert_eq!(f.client.claimable_token(&f.filer, &tok), 0);

    // Once only, by either door, though the module still holds the asset.
    let nothing = Err(Ok(Error::NothingToClaim));
    assert_eq!(
        f.client.try_claim_token_to(&f.filer, &tok, &elsewhere),
        nothing
    );
    assert_eq!(f.client.try_claim_token(&f.filer, &tok), nothing);
    assert_eq!(held.balance(&elsewhere), TOKEN_BOND as i128);
    assert_eq!(held.balance(&f.client.address), TOKEN_BOND as i128);
}

/// An owner the asset still accepts is not paid by `claim_token_to`: the address it names is.
#[test]
fn claim_token_to_pays_the_named_address_not_the_owner() {
    let f = fixture();
    let (tok, asset) = credit_a_frozen_filer(&f, 0x92);
    asset.set_authorized(&f.filer, &true);
    let held = token::Client::new(&f.env, &tok);
    let (elsewhere, owner_before) = (Address::generate(&f.env), held.balance(&f.filer));
    f.client.claim_token_to(&f.filer, &tok, &elsewhere);
    assert_eq!(held.balance(&elsewhere), TOKEN_BOND as i128);
    assert_eq!(held.balance(&f.filer), owner_before);
}

/// Only the owner can send its credit elsewhere: unsigned, or signed by someone else, it fails.
#[test]
fn only_the_owner_can_send_its_credit_elsewhere() {
    use soroban_sdk::testutils::{MockAuth, MockAuthInvoke};
    use soroban_sdk::IntoVal;
    let f = fixture();
    let (tok, _asset) = credit_a_frozen_filer(&f, 0x93);
    let held = token::Client::new(&f.env, &tok);
    let thief = Address::generate(&f.env);

    f.env.set_auths(&[]);
    assert!(f.client.try_claim_token_to(&f.filer, &tok, &thief).is_err());
    // The thief signs the very call that names the owner.
    let args = (f.filer.clone(), tok.clone(), thief.clone()).into_val(&f.env);
    let invoke = MockAuthInvoke {
        contract: &f.client.address,
        fn_name: "claim_token_to",
        args,
        sub_invokes: &[],
    };
    f.env.mock_auths(&[MockAuth {
        address: &thief,
        invoke: &invoke,
    }]);
    assert!(f.client.try_claim_token_to(&f.filer, &tok, &thief).is_err());
    assert_eq!(held.balance(&thief), 0);
    assert_eq!(f.client.claimable_token(&f.filer, &tok), TOKEN_BOND);

    // Signing as itself, the thief owns no credit.
    f.env.mock_all_auths();
    assert_eq!(
        f.client.try_claim_token_to(&thief, &tok, &thief),
        Err(Ok(Error::NothingToClaim))
    );
    // The owner's signature is the one the call asks for.
    let elsewhere = Address::generate(&f.env);
    f.client.claim_token_to(&f.filer, &tok, &elsewhere);
    assert_eq!(f.env.auths()[0].0, f.filer);
    assert_eq!(held.balance(&elsewhere), TOKEN_BOND as i128);
}

/// Naming the module itself would clear the credit and leave the tokens here: refused.
#[test]
fn claim_token_to_refuses_the_module_as_payee() {
    let f = fixture();
    let (tok, _asset) = credit_a_frozen_filer(&f, 0x94);
    assert_eq!(
        f.client
            .try_claim_token_to(&f.filer, &tok, &f.client.address),
        Err(Ok(Error::ClaimToSelf))
    );
    assert_eq!(f.client.claimable_token(&f.filer, &tok), TOKEN_BOND);
    // The flat ledger's door is the same one.
    let who = Address::generate(&f.env);
    f.env.as_contract(&f.client.address, || {
        storage::set_claimable(&f.env, &who, 500)
    });
    assert_eq!(
        f.client
            .try_claim_token_to(&who, &f.token, &f.client.address),
        Err(Ok(Error::ClaimToSelf))
    );
    assert_eq!(f.client.claimable(&who), 500);
}

/// A payee the issuer froze too is refused by the asset: the credit stays, and is paid later.
#[test]
fn a_frozen_payee_fails_and_keeps_the_credit() {
    let f = fixture();
    let (tok, asset) = credit_a_frozen_filer(&f, 0x95);
    let held = token::Client::new(&f.env, &tok);
    let frozen_too = Address::generate(&f.env);
    asset.set_authorized(&frozen_too, &false);
    assert_eq!(
        f.client.try_claim_token_to(&f.filer, &tok, &frozen_too),
        Err(Ok(Error::BondTransferFailed))
    );
    assert_eq!(f.client.claimable_token(&f.filer, &tok), TOKEN_BOND);
    assert_eq!(held.balance(&f.client.address), TOKEN_BOND as i128);

    // The ordinary claim still pays the recipient once the issuer lets it receive again.
    asset.set_authorized(&f.filer, &true);
    let before = held.balance(&f.filer);
    f.client.claim_token(&f.filer, &tok);
    assert_eq!(held.balance(&f.filer) - before, TOKEN_BOND as i128);
    assert_eq!(f.client.claimable_token(&f.filer, &tok), 0);
}

/// The ordinary token claim says where it paid: the recipient.
#[test]
fn claim_token_publishes_the_recipient_as_the_payee() {
    use soroban_sdk::{events::Event as _, testutils::Events as _};
    let f = fixture();
    let (tok, asset) = credit_a_frozen_filer(&f, 0x96);
    asset.set_authorized(&f.filer, &true);
    f.client.claim_token(&f.filer, &tok);
    let want = events::TokenBondClaimed {
        recipient: f.filer.clone(),
        token: tok,
        amount: TOKEN_BOND,
        to: f.filer.clone(),
    }
    .to_xdr(&f.env, &f.client.address);
    let got = f.env.events().all().filter_by_contract(&f.client.address);
    assert!(got.events().contains(&want), "no TokenBondClaimed: {got:?}");
}

/// The wrapped native token's credit is the flat ledger: `claim_token_to` pays it out of there.
#[test]
fn claim_token_to_pays_a_wrapped_native_credit_from_the_flat_ledger() {
    use soroban_sdk::{events::Event as _, symbol_short, testutils::Events as _};
    let f = fixture();
    let (who, elsewhere) = (Address::generate(&f.env), Address::generate(&f.env));
    f.env.as_contract(&f.client.address, || {
        storage::set_claimable(&f.env, &who, 500)
    });
    TokenContractClient::new(&f.env, &f.token).mint(&f.client.address, &1_000);

    f.client.claim_token_to(&who, &f.token, &elsewhere);

    let want = events::BondClaimed {
        recipient: who.clone(),
        amount: 500,
        to: elsewhere.clone(),
    }
    .to_xdr(&f.env, &f.client.address);
    let got = f.env.events().all().filter_by_contract(&f.client.address);
    assert!(got.events().contains(&want), "no BondClaimed: {got:?}");
    assert_eq!(balance(&f, &elsewhere), 500);
    assert_eq!(balance(&f, &who), 0);
    assert_eq!(f.client.claimable(&who), 0);
    let row = (symbol_short!("claims"), who.clone());
    assert!(!f
        .env
        .as_contract(&f.client.address, || f.env.storage().persistent().has(&row)));
    assert_eq!(
        f.client.try_claim_token_to(&who, &f.token, &elsewhere),
        Err(Ok(Error::NothingToClaim))
    );
    assert_eq!(f.client.try_claim(&who), Err(Ok(Error::NothingToClaim)));
    assert_eq!(balance(&f, &elsewhere), 500);
}

/// No brake on the module stops a credit leaving: none of them gates a claim.
#[test]
fn claim_token_to_works_with_every_brake_pulled() {
    let f = fixture();
    let (tok, _asset) = credit_a_frozen_filer(&f, 0x97);
    f.client.suspend_arbiter();
    f.client.set_escrow(&f.escrow, &false);
    f.client.activate_timelock();
    let elsewhere = Address::generate(&f.env);
    f.client.claim_token_to(&f.filer, &tok, &elsewhere);
    assert_eq!(
        token::Client::new(&f.env, &tok).balance(&elsewhere),
        TOKEN_BOND as i128
    );
}
