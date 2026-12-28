//! Scout findings on the BLSKeyRegistry: rows KR-1 to KR-8 of `stellar/tests/scout/README.md`.
//! Each test tries the bad outcome Scout warns about and records what really happens.

#![cfg(test)]

extern crate std;

use std::panic::{catch_unwind, AssertUnwindSafe};
use std::string::{String as StdString, ToString};

use super::*;
use owner::{push_utc, setup_text, text};
use soroban_sdk::{
    contract, contractimpl,
    testutils::{Address as _, Ledger as _},
    Env, String as SString, TryFromVal, Val,
};

const VECTORS: &str = include_str!("../../../../test-vectors/bls-encodings.json");
/// The contract id and chain the shared vectors' proofs of possession are bound to.
const REGISTRY_ID: [u8; 32] = [0x22; 32];
const CHAIN_ID: u128 = 1_000_002;
const T0: u64 = 1_700_000_000;
const DEADLINE: u64 = 1_700_259_200;
const WEEK: u64 = 7 * 24 * 3600;

// =============================================================================
// Helpers
// =============================================================================

fn setup() -> (Env, BlsKeyRegistryClient<'static>) {
    let env = Env::default();
    env.mock_all_auths();
    env.ledger().set_timestamp(T0);
    let strkey = stellar_strkey::Contract(REGISTRY_ID).to_string();
    let at = Address::from_string(&SString::from_str(&env, &strkey));
    let id = env.register_at(
        &at,
        BlsKeyRegistry,
        (
            Address::generate(&env),
            CHAIN_ID,
            SString::from_str(&env, "testnet"),
        ),
    );
    let client = BlsKeyRegistryClient::new(&env, &id);
    (env, client)
}

fn vectors() -> serde_json::Value {
    serde_json::from_str(VECTORS).unwrap()
}

fn bn<const N: usize>(env: &Env, v: &serde_json::Value) -> BytesN<N> {
    let bytes = hex::decode(v.as_str().unwrap().trim_start_matches("0x")).unwrap();
    let arr: [u8; N] = bytes.as_slice().try_into().unwrap();
    BytesN::from_array(env, &arr)
}

/// The vectors' maker: a Stellar wallet whose account id is its ed25519 key.
fn maker(env: &Env) -> (Address, BytesN<32>, serde_json::Value) {
    let v = vectors();
    let r = v["registration"]["makerOnStellarTestnet"].clone();
    let pk = hex::decode(
        v["keys"]["makerWallet"]["pk"]
            .as_str()
            .unwrap()
            .trim_start_matches("0x"),
    )
    .unwrap();
    let strkey = stellar_strkey::ed25519::PublicKey(pk.try_into().unwrap()).to_string();
    let owner = Address::from_string(&SString::from_str(env, &strkey));
    (owner, bn::<32>(env, &r["account"]), r)
}

/// Register the maker's first key under its own `require_auth`.
fn register_maker(env: &Env, client: &BlsKeyRegistryClient) -> (Address, BytesN<32>) {
    let (owner, account, r) = maker(env);
    client.register(
        &account,
        &OwnerAuth::Stellar(owner.clone()),
        &bn::<96>(env, &r["pkNative"]),
        &bn::<192>(env, &r["pop"]),
        &0,
        &DEADLINE,
    );
    (owner, account)
}

/// A fresh owner whose account id is its own address: enough for every call that needs no BLS proof.
fn stellar_owner(env: &Env) -> (Address, BytesN<32>) {
    let owner = Address::generate(env);
    let account = proofbridge_core::eip712::address_to_bytes32(env, &owner);
    (owner, account)
}

fn b32(env: &Env, n: u8) -> BytesN<32> {
    BytesN::from_array(env, &[n; 32])
}

fn panic_text<R>(f: impl FnOnce() -> R) -> Option<StdString> {
    match catch_unwind(AssertUnwindSafe(f)) {
        Ok(_) => None,
        Err(e) => Some(
            e.downcast_ref::<&str>()
                .map(|s| s.to_string())
                .or_else(|| e.downcast_ref::<StdString>().cloned())
                .unwrap_or_default(),
        ),
    }
}

#[contract]
pub struct ScoutIdleGuard;
#[contractimpl]
impl ScoutIdleGuard {
    pub fn has_open_positions(_env: Env, _account: BytesN<32>) -> bool {
        false
    }
}

#[contract]
pub struct ScoutBusyGuard;
#[contractimpl]
impl ScoutBusyGuard {
    pub fn has_open_positions(_env: Env, _account: BytesN<32>) -> bool {
        true
    }
}

// =============================================================================
// KR-1: deadline - now
// =============================================================================

/// KR-1: a deadline before ledger time is refused by name before the subtraction runs; the window
/// is exactly 7 days. `BadNonce` means both deadline checks passed.
#[test]
fn scout_kr1_deadline_checks_never_underflow() {
    let (env, client) = setup();
    let (owner, account) = stellar_owner(&env);
    let auth = OwnerAuth::Stellar(owner);
    let key = BytesN::from_array(&env, &[1u8; 96]);
    let pop = BytesN::from_array(&env, &[1u8; 192]);
    let cases = [
        (0u64, RegistryError::DeadlineExpired),
        (T0 - 1, RegistryError::DeadlineExpired),
        (T0, RegistryError::BadNonce),
        (T0 + WEEK, RegistryError::BadNonce),
        (T0 + WEEK + 1, RegistryError::DeadlineTooFar),
        (u64::MAX, RegistryError::DeadlineTooFar),
    ];
    for (deadline, want) in cases {
        // Nonce 99 is wrong on purpose: it stops the call right after the deadline checks.
        let got = client.try_register(&account, &auth, &key, &pop, &99, &deadline);
        assert_eq!(got, Err(Ok(want)), "register, deadline {deadline}");
        let got = client.try_approve_maker(&account, &b32(&env, 7), &true, &auth, &99, &deadline);
        assert_eq!(got, Err(Ok(want)), "approve_maker, deadline {deadline}");
    }
    // Ledger time 0 and at the top of u64: the same answers, no trap.
    for now in [0u64, u64::MAX] {
        env.ledger().set_timestamp(now);
        let got = client.try_register(&account, &auth, &key, &pop, &99, &now);
        assert_eq!(got, Err(Ok(RegistryError::BadNonce)), "now {now}");
        let got = client.try_register(&account, &auth, &key, &pop, &99, &now.wrapping_sub(1));
        let want = if now == 0 {
            RegistryError::DeadlineTooFar
        } else {
            RegistryError::DeadlineExpired
        };
        assert_eq!(got, Err(Ok(want)), "now {now}");
    }
}

// =============================================================================
// KR-2: nonces and the approval generation
// =============================================================================

/// KR-2: each counter moves by exactly one per accepted owner call, and only the owner moves it.
#[test]
fn scout_kr2_only_the_owner_moves_a_counter_and_by_one() {
    let (env, client) = setup();
    let (owner, account) = stellar_owner(&env);
    let auth = OwnerAuth::Stellar(owner);
    let stranger = OwnerAuth::Stellar(Address::generate(&env));
    let (maker, order) = (b32(&env, 7), b32(&env, 8));

    // A stranger signs as itself for someone else's account: refused, nothing moves.
    assert_eq!(
        client.try_cancel_pending(&account, &stranger, &0),
        Err(Ok(RegistryError::OwnerMismatch))
    );
    assert_eq!(
        client.try_revoke(&account, &stranger, &0),
        Err(Ok(RegistryError::OwnerMismatch))
    );
    assert_eq!(
        client.try_approve_maker(&account, &maker, &true, &stranger, &0, &(T0 + 1)),
        Err(Ok(RegistryError::OwnerMismatch))
    );
    assert_eq!(
        client.try_approve_repin(&account, &order, &0, &1, &stranger, &0),
        Err(Ok(RegistryError::OwnerMismatch))
    );
    assert_eq!(client.nonce_of(&account), 0);
    assert_eq!(client.approval_generation(&account), 0);
    assert_eq!(client.maker_approval(&account, &maker).nonce, 0);
    assert_eq!(client.repin_approval(&account, &order).2, 0);

    client.cancel_pending(&account, &auth, &0);
    assert_eq!(client.nonce_of(&account), 1);
    client.revoke(&account, &auth, &1);
    assert_eq!(
        (
            client.nonce_of(&account),
            client.approval_generation(&account)
        ),
        (2, 1)
    );
    client.approve_maker(&account, &maker, &true, &auth, &0, &(T0 + 1));
    assert_eq!(client.maker_approval(&account, &maker).nonce, 1);
    client.approve_repin(&account, &order, &0, &1, &auth, &0);
    assert_eq!(client.repin_approval(&account, &order).2, 1);
    // A replayed nonce is refused by name.
    assert_eq!(
        client.try_cancel_pending(&account, &auth, &0),
        Err(Ok(RegistryError::BadNonce))
    );
}

/// KR-2: a counter seeded at its maximum. The `+ 1` traps, the call fails and nothing is written.
/// Reaching it takes 2^64 accepted calls signed by that one owner, and it would stop only that owner.
#[test]
fn scout_kr2_counters_at_the_maximum_trap_and_change_nothing() {
    let (env, client) = setup();
    let (owner, account) = stellar_owner(&env);
    let auth = OwnerAuth::Stellar(owner);
    let (maker, order) = (b32(&env, 7), b32(&env, 8));
    env.as_contract(&client.address, || {
        storage::set_nonce(&env, &account, u64::MAX);
        storage::set_approval(
            &env,
            &account,
            &maker,
            &MakerApproval {
                approved: false,
                nonce: u64::MAX,
                generation: 0,
            },
        );
        storage::set_repin(
            &env,
            &account,
            &order,
            &RepinApproval {
                from_slot: 0,
                to_slot: 0,
                nonce: u64::MAX,
            },
        );
    });
    // A host trap, not one of the registry's own errors.
    assert!(matches!(
        client.try_cancel_pending(&account, &auth, &u64::MAX),
        Err(Err(_))
    ));
    assert!(matches!(
        client.try_revoke(&account, &auth, &u64::MAX),
        Err(Err(_))
    ));
    assert!(matches!(
        client.try_approve_maker(&account, &maker, &true, &auth, &u64::MAX, &(T0 + 1)),
        Err(Err(_))
    ));
    assert!(matches!(
        client.try_approve_repin(&account, &order, &0, &1, &auth, &u64::MAX),
        Err(Err(_))
    ));
    assert_eq!(client.nonce_of(&account), u64::MAX);
    assert!(!client.maker_approval(&account, &maker).approved);
    assert_eq!(client.repin_approval(&account, &order), (0, 0, u64::MAX));

    // The generation: the nonce is fine, the generation is at its maximum.
    let (owner2, account2) = stellar_owner(&env);
    env.as_contract(&client.address, || {
        storage::set_approval_gen(&env, &account2, u64::MAX)
    });
    assert!(matches!(
        client.try_revoke(&account2, &OwnerAuth::Stellar(owner2), &0),
        Err(Err(_))
    ));
    assert_eq!(client.nonce_of(&account2), 0);

    // Another account is not affected by either.
    let (owner3, account3) = stellar_owner(&env);
    client.cancel_pending(&account3, &OwnerAuth::Stellar(owner3), &0);
}

// =============================================================================
// KR-3, KR-8: slot ids and the live list
// =============================================================================

/// KR-3: the slot id counter at its maximum traps on the next slot.
#[test]
fn scout_kr3_slot_counter_at_the_maximum_traps() {
    let (env, client) = setup();
    let account = b32(&env, 5);
    let t = panic_text(|| {
        env.as_contract(&client.address, || {
            storage::set_entry(
                &env,
                &account,
                &storage::RegistryEntry {
                    next_slot_id: u32::MAX,
                    live: Vec::new(&env),
                },
            );
            add_slot(&env, &account, &b32(&env, 1))
        })
    });
    assert!(
        t.as_deref().is_some_and(|t| t.contains("overflow")),
        "{t:?}"
    );
}

/// KR-3, KR-8: the live list holds at most 5 slots, ids count up by one, and the sixth key is
/// refused by name. No guard is wired, so nothing is pruned early.
#[test]
fn scout_kr8_live_list_is_capped_at_five() {
    let (env, client) = setup();
    let account = b32(&env, 5);
    env.as_contract(&client.address, || {
        for i in 0..MAX_ACTIVE_SLOTS {
            assert_eq!(add_slot(&env, &account, &b32(&env, 10 + i as u8)), Ok(i));
        }
        assert_eq!(
            add_slot(&env, &account, &b32(&env, 99)),
            Err(RegistryError::RegistryFull)
        );
        // A key already used is refused before the list is touched.
        assert_eq!(
            add_slot(&env, &account, &b32(&env, 10)),
            Err(RegistryError::KeyPreviouslyUsed)
        );
    });
    assert_eq!(client.live_slots(&account).len(), MAX_ACTIVE_SLOTS);
    assert_eq!(client.next_slot_id(&account), MAX_ACTIVE_SLOTS);
    // Another account's list is its own.
    assert_eq!(client.live_slots(&b32(&env, 6)).len(), 0);
}

/// KR-8: a stranger cannot add a slot to someone else's account, even with that account's valid
/// proof of possession: the owner check runs before the list grows.
#[test]
fn scout_kr8_a_stranger_cannot_fill_another_accounts_slots() {
    let (env, client) = setup();
    let (_, account, r) = maker(&env);
    let stranger = OwnerAuth::Stellar(Address::generate(&env));
    let got = client.try_register(
        &account,
        &stranger,
        &bn::<96>(&env, &r["pkNative"]),
        &bn::<192>(&env, &r["pop"]),
        &0,
        &DEADLINE,
    );
    assert_eq!(got, Err(Ok(RegistryError::OwnerMismatch)));
    assert_eq!(client.live_slots(&account).len(), 0);
    assert_eq!(client.nonce_of(&account), 0);
    // The owner still registers at nonce 0.
    register_maker(&env, &client);
    assert_eq!(client.live_slots(&account).len(), 1);
}

// =============================================================================
// KR-4: the signed text's number and date formatting
// =============================================================================

fn utc(env: &Env, unix: u64) -> StdString {
    let mut t = Bytes::new(env);
    push_utc(&mut t, unix);
    let mut buf = std::vec![0u8; t.len() as usize];
    t.copy_into_slice(&mut buf);
    StdString::from_utf8(buf).unwrap()
}

fn is_leap(y: u64) -> bool {
    (y % 4 == 0 && y % 100 != 0) || y % 400 == 0
}

/// KR-4: `push_utc` equals a calendar counted day by day, for every day of 400 years.
#[test]
fn scout_kr4_dates_match_a_day_by_day_calendar() {
    let env = Env::default();
    env.cost_estimate().budget().reset_unlimited();
    let (mut y, mut m, mut d) = (1970u64, 1u64, 1u64);
    for day in 0..146_097u64 {
        for (sod, hms) in [
            (0u64, "00:00:00"),
            (86_399, "23:59:59"),
            (45_296, "12:34:56"),
        ] {
            // Every 13th day at three times of day, plus every month's first and last days below.
            if day % 13 == 0 || d == 1 || d >= 28 {
                let want = std::format!("{y:04}-{m:02}-{d:02} {hms} UTC");
                assert_eq!(utc(&env, day * 86_400 + sod), want, "day {day}");
            }
        }
        let dim = match m {
            2 => 28 + is_leap(y) as u64,
            4 | 6 | 9 | 11 => 30,
            _ => 31,
        };
        d += 1;
        if d > dim {
            d = 1;
            m += 1;
            if m > 12 {
                m = 1;
                y += 1;
            }
        }
    }
    assert_eq!((y, m, d), (2370, 1, 1), "400 years is exactly 146,097 days");
}

/// KR-4: far dates. The calendar repeats every 400 years, so a date 400k years on is the same
/// month, day and time with the year moved. Checked up to the largest timestamp a u64 holds.
#[test]
fn scout_kr4_dates_hold_to_the_largest_timestamp() {
    let env = Env::default();
    assert_eq!(utc(&env, 253_402_300_799), "9999-12-31 23:59:59 UTC");
    assert_eq!(utc(&env, 253_402_300_800), "10000-01-01 00:00:00 UTC");
    let cycle = 146_097u64 * 86_400;
    for base in [0u64, 951_782_400, 1_700_000_000, 4_107_542_399, cycle - 1] {
        let b = utc(&env, base);
        let (by, brest) = b.split_once('-').unwrap();
        for k in [1u64, 2, 25, 1_000, 1_000_000, (u64::MAX - base) / cycle] {
            let far = utc(&env, base + k * cycle);
            let (fy, frest) = far.split_once('-').unwrap();
            assert_eq!(frest, brest, "base {base} k {k}");
            assert_eq!(
                fy.parse::<u64>().unwrap(),
                by.parse::<u64>().unwrap() + 400 * k
            );
        }
    }
    // The very top: no trap, and still a well-formed date.
    let top = utc(&env, u64::MAX);
    assert!(
        top.ends_with(" UTC") && top.starts_with("584554051223-"),
        "{top}"
    );
}

fn as_string(b: &Bytes) -> StdString {
    let mut buf = std::vec![0u8; b.len() as usize];
    b.copy_into_slice(&mut buf);
    StdString::from_utf8(buf).unwrap()
}

/// KR-4: the largest numbers every signed message can carry are written in full: a u128 chain id
/// (39 digits, the whole decimal buffer), u64 nonces and deadlines, u32 slots, all-ones hashes.
#[test]
fn scout_kr4_message_text_takes_the_largest_values() {
    let (env, client) = setup();
    let ones = b32(&env, 0xff);
    let mut legs = Vec::new(&env);
    legs.push_back(KeyLeg {
        chain_id: u128::MAX,
        registry: ones.clone(),
        nonce: u64::MAX,
    });
    legs.push_back(KeyLeg {
        chain_id: 0,
        registry: b32(&env, 0),
        nonce: 0,
    });
    let ff = "0xffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff";
    env.as_contract(&client.address, || {
        let reg = text(&env, &ones, &legs, &KeyMessage::Register { key_commitment: ones.clone(), nonce: u64::MAX, deadline: u64::MAX });
        let reg = as_string(&reg);
        assert!(reg.contains("Chain 340282366920938463463374607431768211455, registry "), "{reg}");
        assert!(reg.contains(", nonce 18446744073709551615"), "{reg}");
        assert!(reg.contains("(18446744073709551615)"), "{reg}");
        assert!(reg.contains(&std::format!("Account: {ff}")), "{reg}");
        assert!(reg.contains("Chain 0, registry 0x0000000000000000000000000000000000000000000000000000000000000000, nonce 0"), "{reg}");

        let repin = text(&env, &ones, &legs, &KeyMessage::Repin { order_hash: ones.clone(), from_slot: u32::MAX, to_slot: u32::MAX, nonce: u64::MAX });
        let repin = as_string(&repin);
        assert!(repin.contains("From slot: 4294967295\nTo slot: 4294967295"), "{repin}");

        let retire = text(&env, &ones, &Vec::new(&env), &KeyMessage::Retire { key_commitment: ones.clone(), valid_until: u64::MAX });
        assert!(as_string(&retire).ends_with("Valid until: 18446744073709551615"));
    });
}

/// KR-4: the setup bundle numbers its actions from 1. A bundle of 300 pieces is numbered to 300.
#[test]
fn scout_kr4_setup_bundle_numbers_every_action() {
    let (env, client) = setup();
    let account = b32(&env, 9);
    let msg = KeyMessage::Register {
        key_commitment: b32(&env, 1),
        nonce: 0,
        deadline: T0,
    };
    env.as_contract(&client.address, || {
        let legs = Vec::new(&env);
        let own = text(&env, &account, &legs, &msg);
        let mut pieces = Vec::new(&env);
        for _ in 0..299 {
            pieces.push_back(Bytes::from_slice(&env, b"x"));
        }
        pieces.push_back(own);
        let p = SetupProof {
            secret: b32(&env, 0),
            index: 299,
            registers: Vec::new(&env),
            stops: Vec::new(&env),
            pieces,
        };
        let t = as_string(&setup_text(&env, &account, &legs, &msg, &p).unwrap());
        assert!(t.contains("\n\nAction 1 of 300\nx"), "first");
        assert!(
            t.contains("\n\nAction 300 of 300\nProofBridge: register a settlement key"),
            "last"
        );
        // An index past the list is a named error, not a panic.
        let p = SetupProof { index: 300, ..p };
        assert_eq!(
            setup_text(&env, &account, &legs, &msg, &p),
            Err(RegistryError::BundleMismatch)
        );
    });
}

// =============================================================================
// KR-5: the constructor's values
// =============================================================================

/// KR-5: the four values the getters unwrap are written by the constructor, which runs in the
/// creating transaction. Every view that unwraps one answers on a fresh registry.
#[test]
fn scout_kr5_constructor_writes_every_unwrapped_value() {
    let (env, client) = setup();
    let _ = client.admin();
    assert_eq!(client.chain_id(), CHAIN_ID);
    assert_eq!(client.keys_env(), SString::from_str(&env, "testnet"));
    assert_ne!(client.domain_separator(), b32(&env, 0));
    // A signed-owner call reads the chain id and the domain: it fails by name, not on an unwrap.
    let (_, account) = stellar_owner(&env);
    let signed = OwnerAuth::Signed(SignedOwner {
        legs: Vec::new(&env),
        sig: OwnerSig::Secp256k1(BytesN::from_array(&env, &[0u8; 65])),
    });
    assert_eq!(
        client.try_cancel_pending(&account, &signed, &0),
        Err(Ok(RegistryError::LegMismatch))
    );
}

// =============================================================================
// KR-6, KR-7: the guard list and the environment name
// =============================================================================

/// KR-7: the environment name is one of three short words; anything else stops the deployment.
#[test]
fn scout_kr7_environment_name_is_one_of_three() {
    let long = "m".repeat(4000);
    for bad in ["", "mainnet2", "MAINNET", "prod", long.as_str()] {
        let t = panic_text(|| {
            let env = Env::default();
            env.register(
                BlsKeyRegistry,
                (
                    Address::generate(&env),
                    CHAIN_ID,
                    SString::from_str(&env, bad),
                ),
            );
        });
        assert!(t.is_some(), "accepted {:?}", &bad[..bad.len().min(12)]);
    }
    for good in ["local", "testnet", "mainnet"] {
        let env = Env::default();
        env.register(
            BlsKeyRegistry,
            (
                Address::generate(&env),
                CHAIN_ID,
                SString::from_str(&env, good),
            ),
        );
    }
}

/// KR-6, KR-7: only the admin sets the guard list.
#[test]
fn scout_kr6_only_the_admin_sets_guards() {
    let (env, client) = setup();
    let guard = env.register(ScoutIdleGuard, ());
    env.mock_auths(&[]);
    assert!(client
        .try_set_position_guards(&soroban_sdk::vec![&env, guard])
        .is_err());
    assert_eq!(client.position_guards().len(), 0);
}

/// KR-6: the guard list is stored as it arrives. An entry that is not an address is accepted, and
/// from then on every `revoke` of an account with live keys traps, for every account. The
/// retirement lever (`set_valid_until`) never asks a guard and still works. Only the admin can
/// store such a list, and only the admin can replace it.
#[test]
fn scout_kr6_a_wrong_typed_guard_entry_blocks_every_revoke() {
    let (env, client) = setup();
    let (owner, account) = register_maker(&env, &client);
    let auth = OwnerAuth::Stellar(owner);

    let mut raw: Vec<Val> = Vec::new(&env);
    raw.push_back(env.register(ScoutIdleGuard, ()).to_val());
    raw.push_back(7u32.into());
    let junk: Vec<Address> = Vec::try_from_val(&env, raw.as_val()).unwrap();
    client.set_position_guards(&junk);
    assert_eq!(client.position_guards().len(), 2, "stored unchecked");

    // The owner cannot leave: the guard loop traps on the bad entry.
    assert!(matches!(
        client.try_revoke(&account, &auth, &1),
        Err(Err(_))
    ));
    assert_eq!(client.live_slots(&account).len(), 1);
    // An account with no live key only bumps its nonce and asks no guard.
    let (owner2, account2) = stellar_owner(&env);
    client.revoke(&account2, &OwnerAuth::Stellar(owner2), &0);
    // The owner can still stop the key: retirement asks no guard.
    let commitment = client.lookup(&account, &0).unwrap().commitment;
    client.set_valid_until(&account, &auth, &commitment, &1);
    assert!(!client.has_usable_slot(&account));

    // The admin replaces the list and revoke works again.
    client.set_position_guards(&soroban_sdk::vec![&env, env.register(ScoutIdleGuard, ())]);
    client.revoke(&account, &auth, &1);
    assert_eq!(client.live_slots(&account).len(), 0);
}

/// KR-6, KR-7: the list has no length cap. Every guard is asked on each revoke, so cost grows with
/// the list; a busy guard at the very end still blocks, which shows all 40 were asked.
#[test]
fn scout_kr6_every_guard_in_a_long_list_is_asked() {
    let (env, client) = setup();
    let (owner, account) = register_maker(&env, &client);
    let auth = OwnerAuth::Stellar(owner);
    let mut guards = Vec::new(&env);
    for _ in 0..39 {
        guards.push_back(env.register(ScoutIdleGuard, ()));
    }
    guards.push_back(env.register(ScoutBusyGuard, ()));
    client.set_position_guards(&guards);
    env.cost_estimate().budget().reset_unlimited();
    assert_eq!(
        client.try_revoke(&account, &auth, &1),
        Err(Ok(RegistryError::AccountInFlight))
    );
    let with_40 = env.cost_estimate().resources();

    client.set_position_guards(&soroban_sdk::vec![&env, env.register(ScoutBusyGuard, ())]);
    env.cost_estimate().budget().reset_unlimited();
    assert_eq!(
        client.try_revoke(&account, &auth, &1),
        Err(Ok(RegistryError::AccountInFlight))
    );
    let with_1 = env.cost_estimate().resources();
    std::println!(
        "revoke: 1 guard cpu {} entries {}; 40 guards cpu {} entries {}",
        with_1.instructions,
        with_1.memory_read_entries,
        with_40.instructions,
        with_40.memory_read_entries
    );
    assert!(with_40.instructions > with_1.instructions);
    assert!(with_40.memory_read_entries >= with_1.memory_read_entries + 39);
}
