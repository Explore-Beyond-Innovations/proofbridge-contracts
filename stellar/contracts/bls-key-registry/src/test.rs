//! Vector-driven tests; the EVM registry suite consumes the same JSON.

#![cfg(test)]

extern crate std;

use super::*;
use soroban_sdk::{
    contract, contractimpl,
    testutils::{Address as _, Ledger as _},
    Env, String as SString,
};

const VECTORS: &str = include_str!("../../../../test-vectors/bls-encodings.json");

// The vectors bind the Soroban registry to chain 1000002 + this dummy id.
const REGISTRY_ID: [u8; 32] = [0x22; 32];
const CHAIN_ID: u128 = 1_000_002;
const T0: u64 = 1_700_000_000;
/// `ownerAuth.*.register[i]` deadline (`_meta.deadline.register`): 72 h after T0.
const DEADLINE: u64 = 1_700_259_200;
/// `ownerAuth.*.registerLate[i]` deadline: 72 h after graceTs.
const LATE_DEADLINE: u64 = 2_000_259_200;
const MAX_TTL: u64 = 604_800;

fn vectors() -> serde_json::Value {
    serde_json::from_str(VECTORS).unwrap()
}

fn hexval(v: &serde_json::Value) -> std::vec::Vec<u8> {
    hex::decode(v.as_str().unwrap().trim_start_matches("0x")).unwrap()
}

fn bn<const N: usize>(env: &Env, v: &serde_json::Value) -> BytesN<N> {
    let bytes = hexval(v);
    let arr: [u8; N] = bytes.as_slice().try_into().unwrap();
    BytesN::from_array(env, &arr)
}

/// The maker's Stellar wallet address (G-strkey of the vector ed25519 pubkey).
fn maker_owner(env: &Env, v: &serde_json::Value) -> Address {
    let pk = hexval(&v["keys"]["makerWallet"]["pk"]);
    let strkey = stellar_strkey::ed25519::PublicKey(pk.try_into().unwrap()).to_string();
    Address::from_string(&SString::from_str(env, &strkey))
}

/// Deploys the registry at the exact contract id the vectors bind, so the
/// vector PoPs / digests verify end-to-end.
fn setup() -> (Env, BlsKeyRegistryClient<'static>, serde_json::Value) {
    let env = Env::default();
    env.mock_all_auths();
    env.ledger().set_timestamp(T0);

    let strkey = stellar_strkey::Contract(REGISTRY_ID).to_string();
    let at = Address::from_string(&SString::from_str(&env, &strkey));
    let contract_id = env.register_at(
        &at,
        BlsKeyRegistry,
        (
            Address::generate(&env),
            CHAIN_ID,
            SString::from_str(&env, "testnet"),
        ),
    );
    let client = BlsKeyRegistryClient::new(&env, &contract_id);
    (env, client, vectors())
}

/// The same registry initialized for another environment (D3).
fn setup_env(name: &str) -> (Env, BlsKeyRegistryClient<'static>, serde_json::Value) {
    let env = Env::default();
    env.mock_all_auths();
    env.ledger().set_timestamp(T0);
    let strkey = stellar_strkey::Contract(REGISTRY_ID).to_string();
    let at = Address::from_string(&SString::from_str(&env, &strkey));
    let contract_id = env.register_at(
        &at,
        BlsKeyRegistry,
        (
            Address::generate(&env),
            CHAIN_ID,
            SString::from_str(&env, name),
        ),
    );
    let client = BlsKeyRegistryClient::new(&env, &contract_id);
    (env, client, vectors())
}

fn reg(v: &serde_json::Value, who: &str) -> serde_json::Value {
    v["registration"][who].clone()
}

// ---- registry v2 slot vectors: `slots.<who>.registrations[i]` (nonce i, distinct key) ----

const MAKER: &str = "makerOnStellarTestnet";
const BRIDGER: &str = "bridgerOnStellarTestnet";

fn slot_reg(v: &serde_json::Value, who: &str, i: usize) -> serde_json::Value {
    v["slots"][who]["registrations"][i].clone()
}

fn slot_account(env: &Env, v: &serde_json::Value, who: &str) -> BytesN<32> {
    bn::<32>(env, &v["slots"][who]["account"])
}

// ---- 2.6 owner auth: `ownerAuth.<maker|bridger>` (one signature, both registries) ----

/// The `ownerAuth` actor for a slots name: the maker signs ed25519 (SEP-53), the bridger secp256k1.
fn oa<'a>(v: &'a serde_json::Value, who: &str) -> &'a serde_json::Value {
    &v["ownerAuth"][if who == MAKER { "maker" } else { "bridger" }]
}

fn legs_of(env: &Env, e: &serde_json::Value) -> Vec<KeyLeg> {
    let mut legs = Vec::new(env);
    for l in e["legs"].as_array().into_iter().flatten() {
        legs.push_back(KeyLeg {
            chain_id: l["chainId"].as_str().unwrap().parse().unwrap(),
            registry: bn::<32>(env, &l["registry"]),
            nonce: l["nonce"].as_str().unwrap().parse().unwrap(),
        });
    }
    legs
}

fn sig_of(env: &Env, e: &serde_json::Value) -> OwnerSig {
    if e["scheme"] == "sep53" {
        OwnerSig::Sep53(bn::<64>(env, &e["sig"]))
    } else {
        OwnerSig::Secp256k1(bn::<65>(env, &e["sig"]))
    }
}

/// A vector entry as the signed owner auth it is.
fn signed(env: &Env, e: &serde_json::Value) -> OwnerAuth {
    signed_with(env, legs_of(env, e), sig_of(env, e))
}

fn signed_with(_env: &Env, legs: Vec<KeyLeg>, sig: OwnerSig) -> OwnerAuth {
    OwnerAuth::Signed(SignedOwner { legs, sig })
}

/// Registers slot vector i for `who` at nonce i under its `ownerAuth.register[i]` signature.
fn register_slot(
    env: &Env,
    client: &BlsKeyRegistryClient,
    v: &serde_json::Value,
    who: &str,
    i: usize,
) -> u32 {
    let r = slot_reg(v, who, i);
    // D2: at or after graceTs the clock is past `register[i]`'s deadline; `registerLate[i]` fits it.
    let (entry, deadline) = if env.ledger().timestamp() >= grace_ts(v) {
        ("registerLate", LATE_DEADLINE)
    } else {
        ("register", DEADLINE)
    };
    client.register(
        &slot_account(env, v, who),
        &signed(env, &oa(v, who)[entry][i]),
        &bn::<96>(env, &r["pkNative"]),
        &bn::<192>(env, &r["pop"]),
        &(i as u64),
        &deadline,
    )
}

fn slot_commitment(env: &Env, v: &serde_json::Value, who: &str, i: usize) -> BytesN<32> {
    bn::<32>(env, &slot_reg(v, who, i)["commitment"])
}

/// The commitment key i is named by in the owner's messages and stored under (keccak of its
/// EIP-2537 form).
fn key_commit(env: &Env, v: &serde_json::Value, who: &str, i: usize) -> BytesN<32> {
    bn::<32>(env, &oa(v, who)["register"][i]["keyCommitment"])
}

fn grace_ts(v: &serde_json::Value) -> u64 {
    v["slots"]["graceTs"].as_str().unwrap().parse().unwrap()
}

/// `ownerAuth.<who>.retire[]` is (key, validUntil) x {1, graceTs}: index = key*2 + (retire ? 0 : 1).
fn svu_owner(env: &Env, v: &serde_json::Value, who: &str, key: u32, retire: bool) -> OwnerAuth {
    signed(
        env,
        &oa(v, who)["retire"][(key as usize) * 2 + if retire { 0 } else { 1 }],
    )
}

/// Retires key i (whatever slot it occupies) under its pre-signed `RetireKey`.
fn set_valid_until(
    env: &Env,
    client: &BlsKeyRegistryClient,
    v: &serde_json::Value,
    who: &str,
    key: u32,
    retire: bool,
) {
    client.set_valid_until(
        &slot_account(env, v, who),
        &svu_owner(env, v, who, key, retire),
        &key_commit(env, v, who, key as usize),
        &if retire { 1 } else { grace_ts(v) },
    );
}

fn busy_guard(env: &Env, client: &BlsKeyRegistryClient) {
    let guard = env.register(MockGuard, ());
    client.set_position_guards(&soroban_sdk::vec![env, guard]);
}

fn idle_guard(env: &Env, client: &BlsKeyRegistryClient) {
    let guard = env.register(IdleGuard, ());
    client.set_position_guards(&soroban_sdk::vec![env, guard]);
}

// =============================================================================
// Happy paths
// =============================================================================

#[test]
fn register_stellar_home_account_via_require_auth() {
    let (env, client, v) = setup();
    let r = reg(&v, "makerOnStellarTestnet");

    client.register(
        &bn::<32>(&env, &r["account"]),
        &OwnerAuth::Stellar(maker_owner(&env, &v)),
        &bn::<96>(&env, &r["pkNative"]),
        &bn::<192>(&env, &r["pop"]),
        &0,
        &DEADLINE,
    );

    assert_eq!(
        client.commitment_at(&bn::<32>(&env, &r["account"]), &0),
        bn::<32>(&env, &r["commitment"])
    );
    assert_eq!(client.nonce_of(&bn::<32>(&env, &r["account"])), 1);
}

#[test]
fn register_evm_home_account_via_secp256k1() {
    let (env, client, v) = setup();
    let r = reg(&v, "bridgerOnStellarTestnet");

    client.register(
        &bn::<32>(&env, &r["account"]),
        &signed(&env, &oa(&v, BRIDGER)["register"][0]),
        &bn::<96>(&env, &r["pkNative"]),
        &bn::<192>(&env, &r["pop"]),
        &0,
        &DEADLINE,
    );

    assert_eq!(
        client.commitment_at(&bn::<32>(&env, &r["account"]), &0),
        bn::<32>(&env, &r["commitment"])
    );
}

#[test]
fn revoke_stellar_home_then_key_is_gone() {
    let (env, client, v) = setup();
    idle_guard(&env, &client);
    let r = reg(&v, "makerOnStellarTestnet");
    let account = bn::<32>(&env, &r["account"]);
    let owner = maker_owner(&env, &v);

    client.register(
        &account,
        &OwnerAuth::Stellar(owner.clone()),
        &bn::<96>(&env, &r["pkNative"]),
        &bn::<192>(&env, &r["pop"]),
        &0,
        &DEADLINE,
    );
    client.revoke(&account, &OwnerAuth::Stellar(owner), &1);

    assert_eq!(
        client.try_commitment_at(&account, &0),
        Err(Ok(RegistryError::NoSuchSlot))
    );
    assert_eq!(client.nonce_of(&account), 2);
}

#[test]
fn revoke_evm_home_with_nonce1_signature() {
    let (env, client, v) = setup();
    idle_guard(&env, &client);
    let account = slot_account(&env, &v, BRIDGER);
    register_slot(&env, &client, &v, BRIDGER, 0);
    client.revoke(&account, &signed(&env, &oa(&v, BRIDGER)["revoke"][1]), &1);

    assert_eq!(
        client.try_commitment_at(&account, &0),
        Err(Ok(RegistryError::NoSuchSlot))
    );
}

// =============================================================================
// Negative paths
// =============================================================================

/// Same nonce → BadNonce; bumped nonce with a stale PoP → InvalidPop.
#[test]
fn reregister_without_fresh_pop_reverts() {
    let (env, client, v) = setup();
    let r = reg(&v, "makerOnStellarTestnet");
    let account = bn::<32>(&env, &r["account"]);
    let owner = maker_owner(&env, &v);
    let pk = bn::<96>(&env, &r["pkNative"]);
    let pop = bn::<192>(&env, &r["pop"]);

    client.register(
        &account,
        &OwnerAuth::Stellar(owner.clone()),
        &pk,
        &pop,
        &0,
        &DEADLINE,
    );

    assert_eq!(
        client.try_register(
            &account,
            &OwnerAuth::Stellar(owner.clone()),
            &pk,
            &pop,
            &0,
            &DEADLINE
        ),
        Err(Ok(RegistryError::BadNonce))
    );
    assert_eq!(
        client.try_register(
            &account,
            &OwnerAuth::Stellar(owner),
            &pk,
            &pop,
            &1,
            &DEADLINE
        ),
        Err(Ok(RegistryError::InvalidPop))
    );
}

#[test]
fn identity_pubkey_rejected() {
    let (env, client, v) = setup();
    let r = reg(&v, "makerOnStellarTestnet");
    let neg = &v["negative"]["identityPubkey"];

    assert_eq!(
        client.try_register(
            &bn::<32>(&env, &r["account"]),
            &OwnerAuth::Stellar(maker_owner(&env, &v)),
            &bn::<96>(&env, &neg["uncompressed"]),
            &bn::<192>(&env, &r["pop"]),
            &0,
            &DEADLINE,
        ),
        Err(Ok(RegistryError::IdentityKey))
    );
}

#[test]
fn pop_signed_with_wrong_dst_rejected() {
    let (env, client, v) = setup();
    let r = reg(&v, "makerOnStellarTestnet");
    let neg = &v["negative"]["popWrongDst"];

    assert_eq!(
        client.try_register(
            &bn::<32>(&env, &r["account"]),
            &OwnerAuth::Stellar(maker_owner(&env, &v)),
            &bn::<96>(&env, &r["pkNative"]),
            &bn::<192>(&env, &neg["pop"]),
            &0,
            &DEADLINE,
        ),
        Err(Ok(RegistryError::InvalidPop))
    );
}

#[test]
fn stellar_owner_that_is_not_the_account_rejected() {
    let (env, client, v) = setup();
    let r = reg(&v, "makerOnStellarTestnet");

    assert_eq!(
        client.try_register(
            &bn::<32>(&env, &r["account"]),
            &OwnerAuth::Stellar(Address::generate(&env)),
            &bn::<96>(&env, &r["pkNative"]),
            &bn::<192>(&env, &r["pop"]),
            &0,
            &DEADLINE,
        ),
        Err(Ok(RegistryError::OwnerMismatch))
    );
}

#[test]
fn evm_owner_sig_by_wrong_signer_rejected() {
    let (env, client, v) = setup();
    let r = reg(&v, "bridgerOnStellarTestnet");
    let e = &oa(&v, BRIDGER)["register"][0];

    // Flip the recovery parity: recovers a different key → different address.
    let mut bad = bn::<65>(&env, &e["sig"]).to_array();
    bad[64] = if bad[64] == 27 { 28 } else { 27 };

    assert_eq!(
        client.try_register(
            &bn::<32>(&env, &r["account"]),
            &signed_with(
                &env,
                legs_of(&env, e),
                OwnerSig::Secp256k1(BytesN::from_array(&env, &bad))
            ),
            &bn::<96>(&env, &r["pkNative"]),
            &bn::<192>(&env, &r["pop"]),
            &0,
            &DEADLINE,
        ),
        Err(Ok(RegistryError::OwnerMismatch))
    );
}

/// D2: with no slots here, revoke skips the guard, bumps the nonce and emits, so a pending
/// registration signed at the old nonce is dead at this registry.
#[test]
fn revoke_with_no_slots_bumps_the_nonce_and_kills_a_pending_registration() {
    let (env, client, v) = setup();
    busy_guard(&env, &client);
    let account = slot_account(&env, &v, BRIDGER);
    client.revoke(&account, &signed(&env, &oa(&v, BRIDGER)["revoke"][0]), &0);
    {
        use soroban_sdk::{events::Event as _, testutils::Events as _};
        // `events().all()` holds the last invocation only, so read them before any other call
        let want = events::KeyRevoked {
            account: account.clone(),
            nonce: 0,
        }
        .to_xdr(&env, &client.address);
        let got = env.events().all().filter_by_contract(&client.address);
        assert!(got.events().contains(&want), "no KeyRevoked: {got:?}");
    }
    assert_eq!(client.nonce_of(&account), 1);
    let r = slot_reg(&v, BRIDGER, 0);
    assert_eq!(
        client.try_register(
            &account,
            &signed(&env, &oa(&v, BRIDGER)["register"][0]),
            &bn::<96>(&env, &r["pkNative"]),
            &bn::<192>(&env, &r["pop"]),
            &0,
            &DEADLINE,
        ),
        Err(Ok(RegistryError::BadNonce))
    );
    // the maker's Stellar path too
    let maker = bn::<32>(&env, &reg(&v, "makerOnStellarTestnet")["account"]);
    client.revoke(&maker, &OwnerAuth::Stellar(maker_owner(&env, &v)), &0);
    assert_eq!(client.nonce_of(&maker), 1);
}

/// Review D2 follow-up: cancel at a registry holding an older live key moves the nonce, emits, asks
/// no guard, and leaves the key live; the pending registration at the old nonce is dead.
#[test]
fn cancel_at_a_registry_holding_an_older_live_key_leaves_that_key_live() {
    let (env, client, v) = setup();
    busy_guard(&env, &client);
    for who in [MAKER, BRIDGER] {
        let account = slot_account(&env, &v, who);
        let slot = register_slot(&env, &client, &v, who, 0); // nonce 0 -> 1
        client.cancel_pending(&account, &signed(&env, &oa(&v, who)["cancel"][1]), &1);
        {
            use soroban_sdk::{events::Event as _, testutils::Events as _};
            let want = events::RegistrationCancelled {
                account: account.clone(),
                nonce: 1,
            }
            .to_xdr(&env, &client.address);
            let got = env.events().all().filter_by_contract(&client.address);
            assert!(
                got.events().contains(&want),
                "no RegistrationCancelled: {got:?}"
            );
        }
        assert_eq!(client.nonce_of(&account), 2);
        assert_eq!(
            client.commitment_at(&account, &slot),
            slot_commitment(&env, &v, who, 0)
        );
        assert_eq!(client.live_slots(&account).len(), 1);
        let r = slot_reg(&v, who, 1);
        assert_eq!(
            client.try_register(
                &account,
                &signed(&env, &oa(&v, who)["register"][1]),
                &bn::<96>(&env, &r["pkNative"]),
                &bn::<192>(&env, &r["pop"]),
                &1,
                &DEADLINE,
            ),
            Err(Ok(RegistryError::BadNonce))
        );
    }
}

#[test]
fn cancel_checks_nonce_legs_and_signature() {
    let (env, client, v) = setup();
    let account = slot_account(&env, &v, BRIDGER);
    let a = oa(&v, BRIDGER);
    assert_eq!(
        client.try_cancel_pending(&account, &signed(&env, &a["cancel"][1]), &1),
        Err(Ok(RegistryError::BadNonce))
    );
    assert_eq!(
        client.try_cancel_pending(&account, &signed(&env, &a["cancel"][1]), &0),
        Err(Ok(RegistryError::LegMismatch))
    );
    assert_eq!(
        client.try_cancel_pending(
            &account,
            &signed(&env, &a["cancelSameRegistryTwoNonces"]),
            &0
        ),
        Err(Ok(RegistryError::LegMismatch))
    );
    // a RevokeKeys signature over the same legs is not a cancel
    assert_eq!(
        client.try_cancel_pending(&account, &signed(&env, &a["revoke"][0]), &0),
        Err(Ok(RegistryError::OwnerMismatch))
    );
    assert_eq!(client.nonce_of(&account), 0);
}

// =============================================================================
// I-NEW-RV: revoke blocked while the account has open positions
// =============================================================================

#[contract]
pub struct MockGuard;

#[contractimpl]
impl MockGuard {
    pub fn has_open_positions(_env: Env, _account: BytesN<32>) -> bool {
        true
    }
}

/// A wired guard whose answer the test sets: an account's position opens and closes.
#[contract]
pub struct ToggleGuard;

#[contractimpl]
impl ToggleGuard {
    pub fn has_open_positions(env: Env, _account: BytesN<32>) -> bool {
        env.storage()
            .instance()
            .get(&soroban_sdk::symbol_short!("open"))
            .unwrap_or(false)
    }

    pub fn set_open(env: Env, open: bool) {
        env.storage()
            .instance()
            .set(&soroban_sdk::symbol_short!("open"), &open);
    }
}

/// A wired guard that reports no positions.
#[contract]
pub struct IdleGuard;

#[contractimpl]
impl IdleGuard {
    pub fn has_open_positions(_env: Env, _account: BytesN<32>) -> bool {
        false
    }
}

#[test]
fn revoke_blocked_while_in_flight() {
    let (env, client, v) = setup();
    let r = reg(&v, "makerOnStellarTestnet");
    let account = bn::<32>(&env, &r["account"]);
    let owner = maker_owner(&env, &v);

    client.register(
        &account,
        &OwnerAuth::Stellar(owner.clone()),
        &bn::<96>(&env, &r["pkNative"]),
        &bn::<192>(&env, &r["pop"]),
        &0,
        &DEADLINE,
    );

    let guard = env.register(MockGuard, ());
    client.set_position_guards(&soroban_sdk::vec![&env, guard]);

    assert_eq!(
        client.try_revoke(&account, &OwnerAuth::Stellar(owner), &1),
        Err(Ok(RegistryError::AccountInFlight))
    );
}

/// With live slots and no guard wired, revoke cannot rule out an open order: it refuses, and an
/// empty guard list counts as none. Nothing changes.
#[test]
fn revoke_with_live_slots_and_no_guards_is_refused() {
    let (env, client, v) = setup();
    let account = slot_account(&env, &v, MAKER);
    register_slot(&env, &client, &v, MAKER, 0);
    let owner = OwnerAuth::Stellar(maker_owner(&env, &v));
    assert_eq!(
        client.try_revoke(&account, &owner, &1),
        Err(Ok(RegistryError::GuardsUnset))
    );
    client.set_position_guards(&soroban_sdk::vec![&env]);
    assert_eq!(
        client.try_revoke(&account, &owner, &1),
        Err(Ok(RegistryError::GuardsUnset))
    );
    assert_eq!(client.nonce_of(&account), 1);
    assert_eq!(client.live_slots(&account).len(), 1);
}

/// With no slots there is nothing to guard: revoke still burns the nonce with no guard wired.
#[test]
fn revoke_with_no_slots_and_no_guards_bumps_the_nonce() {
    let (env, client, v) = setup();
    let account = slot_account(&env, &v, BRIDGER);
    client.revoke(&account, &signed(&env, &oa(&v, BRIDGER)["revoke"][0]), &0);
    assert_eq!(client.nonce_of(&account), 1);
}

#[test]
fn first_registration_ignores_busy_guards() {
    let (env, client, v) = setup();
    let r = reg(&v, "makerOnStellarTestnet");
    let account = bn::<32>(&env, &r["account"]);
    let owner = maker_owner(&env, &v);

    let guard = env.register(MockGuard, ());
    client.set_position_guards(&soroban_sdk::vec![&env, guard]);

    client.register(
        &account,
        &OwnerAuth::Stellar(owner),
        &bn::<96>(&env, &r["pkNative"]),
        &bn::<192>(&env, &r["pop"]),
        &0,
        &DEADLINE,
    );
    assert_eq!(
        client.commitment_at(&account, &0),
        bn::<32>(&env, &r["commitment"])
    );
    // and a second (additive) slot too
    assert_eq!(register_slot(&env, &client, &v, MAKER, 1), 1);
}

/// Pause brakes register/revoke; retirement (the incident lever) still lands.
#[test]
fn pause_blocks_register_and_revoke_but_not_retirement() {
    let (env, client, v) = setup();
    let account = slot_account(&env, &v, MAKER);
    let owner = maker_owner(&env, &v);
    register_slot(&env, &client, &v, MAKER, 0);

    client.pause();
    let r1 = slot_reg(&v, MAKER, 1);
    assert_eq!(
        client.try_register(
            &account,
            &OwnerAuth::Stellar(owner.clone()),
            &bn::<96>(&env, &r1["pkNative"]),
            &bn::<192>(&env, &r1["pop"]),
            &1,
            &DEADLINE
        ),
        Err(Ok(RegistryError::ContractPaused))
    );
    assert_eq!(
        client.try_revoke(&account, &OwnerAuth::Stellar(owner.clone()), &1),
        Err(Ok(RegistryError::ContractPaused))
    );
    set_valid_until(&env, &client, &v, MAKER, 0, true);
    assert_eq!(
        client.try_commitment_at(&account, &0),
        Err(Ok(RegistryError::SlotExpired))
    );

    client.unpause();
    assert_eq!(register_slot(&env, &client, &v, MAKER, 1), 1);
}

#[test]
fn has_usable_slot_follows_validity() {
    let (env, client, v) = setup();
    let account = slot_account(&env, &v, MAKER);
    assert!(!client.has_usable_slot(&account));
    register_slot(&env, &client, &v, MAKER, 0);
    assert!(client.has_usable_slot(&account));
    set_valid_until(&env, &client, &v, MAKER, 0, false); // in grace
    assert!(client.has_usable_slot(&account));
    env.ledger().set_timestamp(grace_ts(&v));
    assert!(!client.has_usable_slot(&account));
    register_slot(&env, &client, &v, MAKER, 1);
    assert!(client.has_usable_slot(&account));
}

#[test]
fn two_step_admin_transfer() {
    let (env, client, _v) = setup();

    assert_eq!(
        client.try_accept_admin(),
        Err(Ok(RegistryError::NotPendingAdmin))
    );

    let next = Address::generate(&env);
    client.transfer_admin(&next);
    client.accept_admin();
    assert_eq!(client.admin(), next);
}

// =============================================================================
// Slots: additive register, monotonic ids, cap + prune, key reuse
// =============================================================================

#[test]
fn additive_register_assigns_monotonic_slot_ids() {
    let (env, client, v) = setup();
    let account = slot_account(&env, &v, BRIDGER);
    for i in 0..3u32 {
        assert_eq!(register_slot(&env, &client, &v, BRIDGER, i as usize), i);
        assert_eq!(
            client.commitment_at(&account, &i),
            slot_commitment(&env, &v, BRIDGER, i as usize)
        );
    }
    assert_eq!(client.nonce_of(&account), 3);
    assert_eq!(client.live_slots(&account).len(), 3);
    assert_eq!(
        client.commitment_at(&account, &0),
        slot_commitment(&env, &v, BRIDGER, 0)
    );
    let slot = client.lookup(&account, &0).unwrap();
    assert_eq!(slot.valid_until, 0);
    assert_eq!(slot.registered_at, T0);
}

#[test]
fn sixth_slot_reverts_registry_full() {
    let (env, client, v) = setup();
    for i in 0..5 {
        register_slot(&env, &client, &v, MAKER, i);
    }
    let r = slot_reg(&v, MAKER, 5);
    assert_eq!(
        client.try_register(
            &slot_account(&env, &v, MAKER),
            &OwnerAuth::Stellar(maker_owner(&env, &v)),
            &bn::<96>(&env, &r["pkNative"]),
            &bn::<192>(&env, &r["pop"]),
            &5,
            &DEADLINE,
        ),
        Err(Ok(RegistryError::RegistryFull))
    );
}

/// A slot past valid_until + GRACE_PERIOD is pruned to make room; its id is never reissued.
#[test]
fn register_at_cap_prunes_expired_slot() {
    let (env, client, v) = setup();
    let account = slot_account(&env, &v, MAKER);
    idle_guard(&env, &client);
    for i in 0..5 {
        register_slot(&env, &client, &v, MAKER, i);
    }
    set_valid_until(&env, &client, &v, MAKER, 2, true); // valid_until = 1, expired at the kill (D14)
    env.ledger().set_timestamp(T0 + 1);
    // D17: the guard is wired and reports no positions, so no order can need the dead slot's
    // history — pruned at once.

    assert_eq!(register_slot(&env, &client, &v, MAKER, 5), 5);
    assert_eq!(client.lookup(&account, &2), None);
    assert_eq!(client.live_slots(&account).len(), 5);
    assert_eq!(client.next_slot_id(&account), 6);
}

/// While a guard reports an open position a dead slot keeps its place inside the 30-day grace — an
/// open order's cancel may still ask about it; once the position closes it is pruned at once.
#[test]
fn register_at_cap_keeps_a_dead_slot_while_in_flight_inside_the_grace() {
    let (env, client, v) = setup();
    let account = slot_account(&env, &v, MAKER);
    let guard = env.register(ToggleGuard, ());
    let toggle = ToggleGuardClient::new(&env, &guard);
    toggle.set_open(&true);
    client.set_position_guards(&soroban_sdk::vec![&env, guard]);
    for i in 0..5 {
        register_slot(&env, &client, &v, MAKER, i);
    }
    set_valid_until(&env, &client, &v, MAKER, 2, true);
    let r = slot_reg(&v, MAKER, 5);
    let full = |c: &BlsKeyRegistryClient| {
        let (entry, deadline) = if env.ledger().timestamp() >= grace_ts(&v) {
            ("registerLate", LATE_DEADLINE)
        } else {
            ("register", DEADLINE)
        };
        c.try_register(
            &account,
            &signed(&env, &oa(&v, MAKER)[entry][5]),
            &bn::<96>(&env, &r["pkNative"]),
            &bn::<192>(&env, &r["pop"]),
            &5,
            &deadline,
        )
    };
    env.ledger().set_timestamp(T0 + 1);
    assert_eq!(full(&client), Err(Ok(RegistryError::RegistryFull)));
    assert!(client.lookup(&account, &2).is_some());
    toggle.set_open(&false);
    assert_eq!(register_slot(&env, &client, &v, MAKER, 5), 5);
    assert_eq!(client.lookup(&account, &2), None);
}

/// The 30 days bound the wait whatever the guards say: a dead slot goes past the grace while a
/// position is still open. Every finalize a kill can still touch happens inside those 30 days, so
/// keeping the slot longer only fills the cap of an account that always has an order in flight.
#[test]
fn register_at_cap_prunes_a_dead_slot_past_the_grace_while_still_in_flight() {
    let (env, client, v) = setup();
    let account = slot_account(&env, &v, MAKER);
    let guard = env.register(ToggleGuard, ());
    let toggle = ToggleGuardClient::new(&env, &guard);
    toggle.set_open(&true);
    client.set_position_guards(&soroban_sdk::vec![&env, guard]);
    for i in 0..5 {
        register_slot(&env, &client, &v, MAKER, i);
    }
    set_valid_until(&env, &client, &v, MAKER, 2, true);
    env.ledger().set_timestamp(grace_ts(&v)); // past the 30-day grace, in registerLate's window
    assert_eq!(register_slot(&env, &client, &v, MAKER, 5), 5);
    assert_eq!(client.lookup(&account, &2), None);
}

/// #422 D17b: with no guard wired there is nobody to ask, so a dead slot keeps its place for the grace.
#[test]
fn register_at_cap_no_guard_wired_keeps_a_dead_slot_until_the_grace() {
    let (env, client, v) = setup();
    let account = slot_account(&env, &v, MAKER);
    for i in 0..5 {
        register_slot(&env, &client, &v, MAKER, i);
    }
    set_valid_until(&env, &client, &v, MAKER, 2, true);
    env.ledger().set_timestamp(T0 + 1);
    let r = slot_reg(&v, MAKER, 5);
    assert_eq!(
        client.try_register(
            &account,
            &signed(&env, &oa(&v, MAKER)["register"][5]),
            &bn::<96>(&env, &r["pkNative"]),
            &bn::<192>(&env, &r["pop"]),
            &5,
            &DEADLINE,
        ),
        Err(Ok(RegistryError::RegistryFull))
    );
    env.ledger().set_timestamp(grace_ts(&v)); // past the 30-day grace, in registerLate's window
    assert_eq!(register_slot(&env, &client, &v, MAKER, 5), 5);
    assert_eq!(client.lookup(&account, &2), None);
}

/// The grace boundary second: a dead slot is kept at exactly expiry + GRACE_PERIOD and pruned one
/// second later. The kill lands at grace_ts - 30 d so the boundary falls on grace_ts, the clock the
/// `registerLate` vectors are signed for (D2).
#[test]
fn register_at_cap_grace_boundary_kept_at_expiry_plus_grace_pruned_the_second_after() {
    let (env, client, v) = setup();
    let account = slot_account(&env, &v, MAKER);
    for i in 0..5 {
        register_slot(&env, &client, &v, MAKER, i);
    }
    let g = grace_ts(&v);
    env.ledger().set_timestamp(g - GRACE_PERIOD);
    set_valid_until(&env, &client, &v, MAKER, 2, true); // expiry recorded at the kill: grace_ts - 30 d

    env.ledger().set_timestamp(g); // expiry + GRACE_PERIOD exactly: still kept
    let r = slot_reg(&v, MAKER, 5);
    assert_eq!(
        client.try_register(
            &account,
            &signed(&env, &oa(&v, MAKER)["registerLate"][5]),
            &bn::<96>(&env, &r["pkNative"]),
            &bn::<192>(&env, &r["pop"]),
            &5,
            &LATE_DEADLINE,
        ),
        Err(Ok(RegistryError::RegistryFull))
    );
    assert!(client.lookup(&account, &2).is_some());

    env.ledger().set_timestamp(g + 1); // one second past the grace: pruned
    assert_eq!(register_slot(&env, &client, &v, MAKER, 5), 5);
    assert_eq!(client.lookup(&account, &2), None);
}

/// The at-once arm's boundary second: with a guard wired and nothing open, a slot that dies at `vu`
/// is kept at `vu` itself (D17a: a lock in that second still counts the kill) and pruned one second
/// later. The slot is shortened to grace_ts so the boundary falls on the `registerLate` clock.
#[test]
fn register_at_cap_at_once_boundary_kept_at_expiry_pruned_the_second_after() {
    let (env, client, v) = setup();
    let account = slot_account(&env, &v, MAKER);
    idle_guard(&env, &client);
    for i in 0..5 {
        register_slot(&env, &client, &v, MAKER, i);
    }
    set_valid_until(&env, &client, &v, MAKER, 2, false); // valid_until = grace_ts, still ahead at T0
    let g = grace_ts(&v);

    env.ledger().set_timestamp(g); // the expiry second itself: dead, but still kept
    assert_eq!(
        client.try_commitment_at(&account, &2),
        Err(Ok(RegistryError::SlotExpired))
    );
    let r = slot_reg(&v, MAKER, 5);
    assert_eq!(
        client.try_register(
            &account,
            &signed(&env, &oa(&v, MAKER)["registerLate"][5]),
            &bn::<96>(&env, &r["pkNative"]),
            &bn::<192>(&env, &r["pop"]),
            &5,
            &LATE_DEADLINE,
        ),
        Err(Ok(RegistryError::RegistryFull))
    );
    assert!(client.lookup(&account, &2).is_some());

    env.ledger().set_timestamp(g + 1); // one second past the expiry, nothing open: pruned at once
    assert_eq!(register_slot(&env, &client, &v, MAKER, 5), 5);
    assert_eq!(client.lookup(&account, &2), None);
}

/// #422 D14b: a shorten on a slot that already died cannot move its death later — a re-kill after
/// an order's window must not erase an expiry inside it.
#[test]
fn set_valid_until_recorded_expiry_only_moves_earlier() {
    let (env, client, v) = setup();
    let account = slot_account(&env, &v, MAKER);
    register_slot(&env, &client, &v, MAKER, 0);
    set_valid_until(&env, &client, &v, MAKER, 0, false); // at T0, naming grace_ts
    let g = grace_ts(&v);
    env.ledger().set_timestamp(g + 100);
    set_valid_until(&env, &client, &v, MAKER, 0, true); // a kill to 1, after the slot died at g
    assert_eq!(
        client.expired_at(&account, &0),
        g,
        "still died at g, not at the re-kill"
    );
}

/// In-grace slots still count toward the cap and are not pruned.
#[test]
fn in_grace_slot_is_not_pruned() {
    let (env, client, v) = setup();
    for i in 0..5 {
        register_slot(&env, &client, &v, MAKER, i);
    }
    set_valid_until(&env, &client, &v, MAKER, 0, false); // grace_ts, in the future
    let r = slot_reg(&v, MAKER, 5);
    assert_eq!(
        client.try_register(
            &slot_account(&env, &v, MAKER),
            &OwnerAuth::Stellar(maker_owner(&env, &v)),
            &bn::<96>(&env, &r["pkNative"]),
            &bn::<192>(&env, &r["pop"]),
            &5,
            &DEADLINE,
        ),
        Err(Ok(RegistryError::RegistryFull))
    );
}

/// The T1 "re-register the same key at nonce 1" vector is now a reuse: rejected.
#[test]
fn reused_key_rejected() {
    let (env, client, v) = setup();
    let r = reg(&v, MAKER);
    let rot = &r["registerAtNonce1"];
    let account = bn::<32>(&env, &r["account"]);
    let owner = maker_owner(&env, &v);
    client.register(
        &account,
        &OwnerAuth::Stellar(owner.clone()),
        &bn::<96>(&env, &r["pkNative"]),
        &bn::<192>(&env, &r["pop"]),
        &0,
        &DEADLINE,
    );
    assert_eq!(
        client.try_register(
            &account,
            &OwnerAuth::Stellar(owner),
            &bn::<96>(&env, &rot["pkNative"]),
            &bn::<192>(&env, &rot["pop"]),
            &1,
            &DEADLINE,
        ),
        Err(Ok(RegistryError::KeyPreviouslyUsed))
    );
    assert!(client.is_used(&account, &bn::<32>(&env, &r["commitment"])));
}

/// A retired key stays used: it cannot re-enter a slot.
#[test]
fn reused_key_rejected_after_retirement() {
    let (env, client, v) = setup();
    let r = reg(&v, MAKER);
    let rot = &r["registerAtNonce1"];
    let account = bn::<32>(&env, &r["account"]);
    let owner = maker_owner(&env, &v);
    client.register(
        &account,
        &OwnerAuth::Stellar(owner.clone()),
        &bn::<96>(&env, &r["pkNative"]),
        &bn::<192>(&env, &r["pop"]),
        &0,
        &DEADLINE,
    );
    set_valid_until(&env, &client, &v, MAKER, 0, true);
    assert_eq!(
        client.try_register(
            &account,
            &OwnerAuth::Stellar(owner),
            &bn::<96>(&env, &rot["pkNative"]),
            &bn::<192>(&env, &rot["pop"]),
            &1,
            &DEADLINE,
        ),
        Err(Ok(RegistryError::KeyPreviouslyUsed))
    );
}

/// revoke drops every slot; the next registration continues the id sequence.
#[test]
fn revoke_clears_all_slots_and_next_id_keeps_advancing() {
    let (env, client, v) = setup();
    idle_guard(&env, &client);
    let account = slot_account(&env, &v, MAKER);
    register_slot(&env, &client, &v, MAKER, 0);
    client.revoke(&account, &OwnerAuth::Stellar(maker_owner(&env, &v)), &1);
    assert_eq!(client.live_slots(&account).len(), 0);

    assert_eq!(register_slot(&env, &client, &v, MAKER, 2), 1); // nonce 2, fresh key -> slot 1
    assert_eq!(client.live_slots(&account).len(), 1);
    assert_eq!(client.next_slot_id(&account), 2);
    assert_eq!(client.lookup(&account, &0), None);
}

// =============================================================================
// set_valid_until: shorten-only, nonce-free, use-time expiry
// =============================================================================

#[test]
fn set_valid_until_retires_immediately() {
    let (env, client, v) = setup();
    let account = slot_account(&env, &v, BRIDGER);
    register_slot(&env, &client, &v, BRIDGER, 0);
    let nonce_before = client.nonce_of(&account);

    set_valid_until(&env, &client, &v, BRIDGER, 0, true);

    assert_eq!(
        client.try_commitment_at(&account, &0),
        Err(Ok(RegistryError::SlotExpired))
    );
    assert_eq!(client.lookup(&account, &0).unwrap().valid_until, 1); // history kept
    assert_eq!(client.nonce_of(&account), nonce_before); // nonce-free
}

#[test]
fn set_valid_until_grace_boundary() {
    let (env, client, v) = setup();
    let account = slot_account(&env, &v, MAKER);
    register_slot(&env, &client, &v, MAKER, 0);
    set_valid_until(&env, &client, &v, MAKER, 0, false);
    let g = grace_ts(&v);

    env.ledger().set_timestamp(g - 1);
    assert_eq!(
        client.commitment_at(&account, &0),
        slot_commitment(&env, &v, MAKER, 0)
    );
    env.ledger().set_timestamp(g);
    assert_eq!(
        client.try_commitment_at(&account, &0),
        Err(Ok(RegistryError::SlotExpired))
    );
}

#[test]
fn set_valid_until_shorten_only_and_never_zero() {
    let (env, client, v) = setup();
    let account = slot_account(&env, &v, BRIDGER);
    register_slot(&env, &client, &v, BRIDGER, 0);
    assert_eq!(
        client.try_set_valid_until(
            &account,
            &svu_owner(&env, &v, BRIDGER, 0, true),
            &key_commit(&env, &v, BRIDGER, 0),
            &0
        ),
        Err(Ok(RegistryError::BadValidUntil))
    );
    set_valid_until(&env, &client, &v, BRIDGER, 0, true); // -> 1
    assert_eq!(
        client.try_set_valid_until(
            &account,
            &svu_owner(&env, &v, BRIDGER, 0, false),
            &key_commit(&env, &v, BRIDGER, 0),
            &grace_ts(&v)
        ),
        Err(Ok(RegistryError::BadValidUntil))
    );
}

#[test]
fn set_valid_until_unknown_slot_rejected() {
    let (env, client, v) = setup();
    let account = slot_account(&env, &v, BRIDGER);
    register_slot(&env, &client, &v, BRIDGER, 0);
    assert_eq!(
        client.try_set_valid_until(
            &account,
            &svu_owner(&env, &v, BRIDGER, 1, true),
            &key_commit(&env, &v, BRIDGER, 1),
            &1
        ),
        Err(Ok(RegistryError::NoSuchSlot))
    );
}

#[test]
fn set_valid_until_sig_bound_to_key_value_and_signer() {
    let (env, client, v) = setup();
    let account = slot_account(&env, &v, BRIDGER);
    register_slot(&env, &client, &v, BRIDGER, 0);
    register_slot(&env, &client, &v, BRIDGER, 1);
    let fp0 = key_commit(&env, &v, BRIDGER, 0);
    // key-0 signature replayed against key 1
    assert_eq!(
        client.try_set_valid_until(
            &account,
            &svu_owner(&env, &v, BRIDGER, 0, true),
            &key_commit(&env, &v, BRIDGER, 1),
            &1
        ),
        Err(Ok(RegistryError::OwnerMismatch))
    );
    // value-1 signature used for a different value
    assert_eq!(
        client.try_set_valid_until(&account, &svu_owner(&env, &v, BRIDGER, 0, true), &fp0, &2),
        Err(Ok(RegistryError::OwnerMismatch))
    );
    // parity flipped -> different recovered signer
    let e = &oa(&v, BRIDGER)["retire"][0];
    let mut bad = bn::<65>(&env, &e["sig"]).to_array();
    bad[64] = if bad[64] == 27 { 28 } else { 27 };
    assert_eq!(
        client.try_set_valid_until(
            &account,
            &signed_with(
                &env,
                Vec::new(&env),
                OwnerSig::Secp256k1(BytesN::from_array(&env, &bad))
            ),
            &fp0,
            &1
        ),
        Err(Ok(RegistryError::OwnerMismatch))
    );
}

/// A retirement signed before later writes still lands (no nonce), and replay is a no-op.
#[test]
fn pre_signed_retirement_survives_later_writes_and_replay_is_noop() {
    let (env, client, v) = setup();
    let account = slot_account(&env, &v, BRIDGER);
    register_slot(&env, &client, &v, BRIDGER, 0);
    let pre_signed = svu_owner(&env, &v, BRIDGER, 0, true);

    register_slot(&env, &client, &v, BRIDGER, 1); // rotation
    set_valid_until(&env, &client, &v, BRIDGER, 1, false); // another retirement, other slot
    let nonce = client.nonce_of(&account);

    let fp0 = key_commit(&env, &v, BRIDGER, 0);
    client.set_valid_until(&account, &pre_signed, &fp0, &1);
    assert_eq!(
        client.try_commitment_at(&account, &0),
        Err(Ok(RegistryError::SlotExpired))
    );

    assert_eq!(
        client.try_set_valid_until(&account, &pre_signed, &fp0, &1), // replay
        Err(Ok(RegistryError::BadValidUntil))
    );
    assert_eq!(client.nonce_of(&account), nonce);
    assert_eq!(
        client.commitment_at(&account, &1),
        slot_commitment(&env, &v, BRIDGER, 1)
    );
}

// =============================================================================
// T-01 / T-04: guards never gate retirement or additive register; PoP per slot
// =============================================================================

/// T-01: with the account in flight, retirement and a new slot both succeed.
#[test]
fn t01_retire_and_register_while_in_flight() {
    let (env, client, v) = setup();
    let account = slot_account(&env, &v, MAKER);
    register_slot(&env, &client, &v, MAKER, 0);
    busy_guard(&env, &client);

    set_valid_until(&env, &client, &v, MAKER, 0, true);
    assert_eq!(
        client.try_commitment_at(&account, &0),
        Err(Ok(RegistryError::SlotExpired))
    );

    assert_eq!(register_slot(&env, &client, &v, MAKER, 1), 1);
    assert_eq!(
        client.commitment_at(&account, &1),
        slot_commitment(&env, &v, MAKER, 1)
    );
}

#[test]
fn t01_evm_home_retire_and_register_while_in_flight() {
    let (env, client, v) = setup();
    register_slot(&env, &client, &v, BRIDGER, 0);
    busy_guard(&env, &client);
    set_valid_until(&env, &client, &v, BRIDGER, 0, true);
    assert_eq!(register_slot(&env, &client, &v, BRIDGER, 1), 1);
}

/// T-04: a second slot needs its own PoP; a PoP bound to another nonce/key fails.
#[test]
fn t04_second_slot_needs_fresh_pop() {
    let (env, client, v) = setup();
    register_slot(&env, &client, &v, BRIDGER, 0);
    let r1 = slot_reg(&v, BRIDGER, 1);
    let r0 = slot_reg(&v, BRIDGER, 0);
    assert_eq!(
        client.try_register(
            &slot_account(&env, &v, BRIDGER),
            &signed(&env, &oa(&v, BRIDGER)["register"][1]),
            &bn::<96>(&env, &r1["pkNative"]),
            &bn::<192>(&env, &r0["pop"]), // slot-0 PoP
            &1,
            &DEADLINE,
        ),
        Err(Ok(RegistryError::InvalidPop))
    );
}

// =============================================================================
// 2.6: the ed25519 owner signs the fixed text (SEP-53) — also the maker's pre-signed kill switch
// =============================================================================

/// Sign `text` the way a Stellar wallet does (SEP-53: sha256(prefix ‖ text)), with any ed25519 key.
fn sep53_sign_text(env: &Env, text: &str, sk: &[u8; 32]) -> BytesN<64> {
    use ed25519_dalek::{Signer, SigningKey};
    use sha2::{Digest, Sha256};
    let mut msg = b"Stellar Signed Message:\n".to_vec();
    msg.extend_from_slice(text.as_bytes());
    let payload = Sha256::digest(&msg);
    let sig = SigningKey::from_bytes(sk).sign(&payload);
    BytesN::from_array(env, &sig.to_bytes())
}

/// Sign an EIP-712 digest the way an EVM wallet does: r ‖ s ‖ v, v = 27/28.
fn secp_sign(env: &Env, digest: &[u8; 32], sk: &[u8]) -> BytesN<65> {
    let key = k256::ecdsa::SigningKey::from_slice(sk).unwrap();
    let (sig, rec) = key.sign_prehash_recoverable(digest).unwrap();
    let mut out = [0u8; 65];
    out[..64].copy_from_slice(&sig.to_bytes());
    out[64] = rec.to_byte() + 27;
    BytesN::from_array(env, &out)
}

fn maker_wallet_sk(v: &serde_json::Value) -> [u8; 32] {
    hexval(&v["keys"]["makerWallet"]["sk"]).try_into().unwrap()
}

fn text_of(e: &serde_json::Value) -> &str {
    e["text"].as_str().unwrap()
}

/// The panic a failing call raises, as text. A bad ed25519 signature traps in the host; the
/// generated `try_` client folds that into `InvokeError::Abort`, so the type is only visible here.
fn panic_message(f: impl FnOnce()) -> std::string::String {
    let payload = std::panic::catch_unwind(std::panic::AssertUnwindSafe(f))
        .expect_err("the call should trap");
    payload
        .downcast_ref::<std::string::String>()
        .cloned()
        .or_else(|| {
            payload
                .downcast_ref::<&str>()
                .map(|m| std::string::String::from(*m))
        })
        .unwrap_or_default()
}

/// The exact host error the relayer's `isPermanentRevert` keys on (`Error(Crypto`).
const CRYPTO_TRAP: &str = "HostError: Error(Crypto, InvalidInput)";

fn assert_crypto_trap(f: impl FnOnce(), what: &str) {
    let msg = panic_message(f);
    assert!(
        msg.starts_with(CRYPTO_TRAP),
        "{what}: wanted a Crypto trap, got: {msg}"
    );
}

/// The vector's SEP-53 retirement (the generator's signature, not this test's) retires the slot.
#[test]
fn sep53_vector_retires_the_makers_slot() {
    let (env, client, v) = setup();
    let account = slot_account(&env, &v, MAKER);
    register_slot(&env, &client, &v, MAKER, 0);
    let e = &oa(&v, MAKER)["retire"][0];
    assert_eq!(e["scheme"], "sep53");
    client.set_valid_until(
        &account,
        &signed(&env, e),
        &key_commit(&env, &v, MAKER, 0),
        &1,
    );
    assert_eq!(
        client.try_commitment_at(&account, &0),
        Err(Ok(RegistryError::SlotExpired))
    );
}

/// Any SEP-53 wallet's output lands: a fresh signature by the maker's key over the vector's text.
#[test]
fn sep53_fresh_signature_over_the_text_verifies() {
    let (env, client, v) = setup();
    idle_guard(&env, &client);
    let account = slot_account(&env, &v, MAKER);
    let sk = maker_wallet_sk(&v);
    let r0 = slot_reg(&v, MAKER, 0);
    let e0 = &oa(&v, MAKER)["register"][0];
    client.register(
        &account,
        &signed_with(
            &env,
            legs_of(&env, e0),
            OwnerSig::Sep53(sep53_sign_text(&env, text_of(e0), &sk)),
        ),
        &bn::<96>(&env, &r0["pkNative"]),
        &bn::<192>(&env, &r0["pop"]),
        &0,
        &DEADLINE,
    );
    let e = &oa(&v, MAKER)["retire"][1]; // (key 0, graceTs)
    client.set_valid_until(
        &account,
        &signed_with(
            &env,
            Vec::new(&env),
            OwnerSig::Sep53(sep53_sign_text(&env, text_of(e), &sk)),
        ),
        &key_commit(&env, &v, MAKER, 0),
        &grace_ts(&v),
    );
    assert_eq!(
        client.lookup(&account, &0).unwrap().valid_until,
        grace_ts(&v)
    );
    let e1 = &oa(&v, MAKER)["revoke"][1];
    client.revoke(
        &account,
        &signed_with(
            &env,
            legs_of(&env, e1),
            OwnerSig::Sep53(sep53_sign_text(&env, text_of(e1), &sk)),
        ),
        &1,
    );
    assert_eq!(client.live_slots(&account).len(), 0);
}

/// A stranger's key over the same text traps in the host's ed25519 verify: nothing changes.
#[test]
fn sep53_wrong_key_traps_and_changes_nothing() {
    let (env, client, v) = setup();
    let account = slot_account(&env, &v, MAKER);
    register_slot(&env, &client, &v, MAKER, 0);
    let sig = sep53_sign_text(&env, text_of(&oa(&v, MAKER)["retire"][0]), &[7u8; 32]);
    assert_crypto_trap(
        || {
            client.set_valid_until(
                &account,
                &signed_with(&env, Vec::new(&env), OwnerSig::Sep53(sig)),
                &key_commit(&env, &v, MAKER, 0),
                &1,
            );
        },
        "a stranger's retirement",
    );
    assert_eq!(client.lookup(&account, &0).unwrap().valid_until, 0);
}

#[test]
fn register_stellar_home_account_via_sep53() {
    let (env, client, v) = setup();
    let account = slot_account(&env, &v, MAKER);
    assert_eq!(register_slot(&env, &client, &v, MAKER, 0), 0);
    assert_eq!(
        client.commitment_at(&account, &0),
        slot_commitment(&env, &v, MAKER, 0)
    );
    assert_eq!(client.nonce_of(&account), 1);
}

#[test]
fn revoke_stellar_home_account_via_sep53() {
    let (env, client, v) = setup();
    idle_guard(&env, &client);
    let account = slot_account(&env, &v, MAKER);
    register_slot(&env, &client, &v, MAKER, 0);
    client.revoke(&account, &signed(&env, &oa(&v, MAKER)["revoke"][1]), &1);
    assert_eq!(
        client.try_commitment_at(&account, &0),
        Err(Ok(RegistryError::NoSuchSlot))
    );
    assert_eq!(client.nonce_of(&account), 2);
}

/// The message kind is bound: a register signature (with its own legs at nonce 1) is not a revoke.
#[test]
fn sep53_register_signature_does_not_authorise_the_revoke() {
    let (env, client, v) = setup();
    idle_guard(&env, &client);
    let account = slot_account(&env, &v, MAKER);
    register_slot(&env, &client, &v, MAKER, 0);
    let replayed = signed(&env, &oa(&v, MAKER)["register"][1]); // legs at nonce 1, a RegisterKey
    assert_crypto_trap(
        || {
            client.revoke(&account, &replayed, &1);
        },
        "a register signature presented as a revoke",
    );
    assert_eq!(client.nonce_of(&account), 1);
    assert_eq!(client.live_slots(&account).len(), 1);
}

#[test]
fn sep53_signature_bound_to_key_and_value() {
    let (env, client, v) = setup();
    let account = slot_account(&env, &v, MAKER);
    register_slot(&env, &client, &v, MAKER, 0);
    register_slot(&env, &client, &v, MAKER, 1);
    let key0_retire = svu_owner(&env, &v, MAKER, 0, true);
    assert_crypto_trap(
        || {
            client.set_valid_until(&account, &key0_retire, &key_commit(&env, &v, MAKER, 1), &1);
        },
        "key 1 under key 0's retirement",
    );
    assert_crypto_trap(
        || {
            client.set_valid_until(
                &account,
                &key0_retire,
                &key_commit(&env, &v, MAKER, 0),
                &grace_ts(&v),
            );
        },
        "another value under value 1's signature",
    );
    assert_eq!(client.lookup(&account, &0).unwrap().valid_until, 0);
    assert_eq!(client.lookup(&account, &1).unwrap().valid_until, 0);
}

// =============================================================================
// 2.6 plan §4: every refusal, both signature schemes
// =============================================================================

/// One signature registers on both registries: the vector's legs name Sepolia and this chain.
#[test]
fn one_signature_names_both_registries() {
    let (_env, _client, v) = setup();
    for who in [MAKER, BRIDGER] {
        let legs = oa(&v, who)["register"][0]["legs"]
            .as_array()
            .unwrap()
            .clone();
        assert_eq!(legs.len(), 2);
        assert_eq!(legs[0]["chainId"], v["chains"]["sepolia"]["chainId"]);
        assert_eq!(legs[1]["chainId"], v["chains"]["stellarTestnet"]["chainId"]);
    }
}

/// A single-leg signature naming only this registry is enough here.
#[test]
fn a_signature_naming_only_this_registry_registers() {
    let (env, client, v) = setup();
    for who in [MAKER, BRIDGER] {
        let r = slot_reg(&v, who, 0);
        assert_eq!(
            client.register(
                &slot_account(&env, &v, who),
                &signed(&env, &oa(&v, who)["onlyStellarLeg"]),
                &bn::<96>(&env, &r["pkNative"]),
                &bn::<192>(&env, &r["pop"]),
                &0,
                &DEADLINE,
            ),
            0
        );
    }
}

/// Refusal: a signature over a different leg set (another registry's nonce moved, or a leg added).
#[test]
fn a_signature_over_a_different_leg_set_is_refused() {
    let (env, client, v) = setup();
    for who in [MAKER, BRIDGER] {
        let e = &oa(&v, who)["register"][0];
        let r = slot_reg(&v, who, 0);
        let account = slot_account(&env, &v, who);
        let mut moved = legs_of(&env, e);
        let mut sepolia = moved.get(0).unwrap();
        sepolia.nonce += 1;
        moved.set(0, sepolia);
        let mut added = legs_of(&env, e);
        added.push_back(KeyLeg {
            chain_id: 84532,
            registry: BytesN::from_array(&env, &[0x33; 32]),
            nonce: 0,
        });
        for legs in [moved, added] {
            let auth = signed_with(&env, legs, sig_of(&env, e));
            let (pk, pop) = (bn::<96>(&env, &r["pkNative"]), bn::<192>(&env, &r["pop"]));
            if who == BRIDGER {
                assert_eq!(
                    client.try_register(&account, &auth, &pk, &pop, &0, &DEADLINE),
                    Err(Ok(RegistryError::OwnerMismatch))
                );
            } else {
                assert_crypto_trap(
                    || {
                        client.register(&account, &auth, &pk, &pop, &0, &DEADLINE);
                    },
                    "sep53 over another leg set",
                );
            }
        }
        assert_eq!(client.nonce_of(&account), 0);
    }
}

/// Refusal: `legs` without this registry's own leg (a valid signature naming only the EVM leg).
#[test]
fn legs_without_the_own_leg_are_refused() {
    let (env, client, v) = setup();
    for who in [MAKER, BRIDGER] {
        let r = slot_reg(&v, who, 0);
        assert_eq!(
            client.try_register(
                &slot_account(&env, &v, who),
                &signed(&env, &oa(&v, who)["onlySepoliaLeg"]),
                &bn::<96>(&env, &r["pkNative"]),
                &bn::<192>(&env, &r["pop"]),
                &0,
                &DEADLINE,
            ),
            Err(Ok(RegistryError::LegMismatch))
        );
    }
}

/// Refusal: this registry's own leg twice, under a valid signature over exactly those legs.
#[test]
fn the_own_leg_twice_is_refused() {
    let (env, client, v) = setup();
    for who in [MAKER, BRIDGER] {
        let r = slot_reg(&v, who, 0);
        assert_eq!(
            client.try_register(
                &slot_account(&env, &v, who),
                &signed(&env, &oa(&v, who)["duplicateLegs"]),
                &bn::<96>(&env, &r["pkNative"]),
                &bn::<192>(&env, &r["pop"]),
                &0,
                &DEADLINE,
            ),
            Err(Ok(RegistryError::LegMismatch))
        );
    }
}

/// Refusal: a stale nonce. The owner really signed a revoke at nonce 0; once the nonce is 1 its leg
/// is no longer this registry's, whatever `nonce` the caller passes.
#[test]
fn a_stale_nonce_is_refused() {
    let (env, client, v) = setup();
    idle_guard(&env, &client);
    for who in [MAKER, BRIDGER] {
        let account = slot_account(&env, &v, who);
        register_slot(&env, &client, &v, who, 0);
        let stale = signed(&env, &oa(&v, who)["revoke"][0]);
        assert_eq!(
            client.try_revoke(&account, &stale, &1),
            Err(Ok(RegistryError::LegMismatch))
        );
        assert_eq!(
            client.try_revoke(&account, &stale, &0),
            Err(Ok(RegistryError::BadNonce))
        );
        assert_eq!(client.live_slots(&account).len(), 1);
    }
}

/// Refusal: a text with one byte changed. The maker signed a text one byte off the one the
/// registry rebuilds from the call's arguments.
#[test]
fn a_text_with_one_byte_changed_is_refused() {
    let (env, client, v) = setup();
    let n = &v["ownerAuth"]["negative"]["tamperedText"];
    let real = &oa(&v, MAKER)["register"][0];
    assert_eq!(n["signedText"].as_str().unwrap().len(), text_of(real).len());
    let r = slot_reg(&v, MAKER, 0);
    let auth = signed_with(
        &env,
        legs_of(&env, real),
        OwnerSig::Sep53(bn::<64>(&env, &n["sig"])),
    );
    assert_crypto_trap(
        || {
            client.register(
                &slot_account(&env, &v, MAKER),
                &auth,
                &bn::<96>(&env, &r["pkNative"]),
                &bn::<192>(&env, &r["pop"]),
                &0,
                &DEADLINE,
            );
        },
        "a one-byte-off text",
    );
    assert_eq!(client.nonce_of(&slot_account(&env, &v, MAKER)), 0);
}

/// Refusal: a secp256k1 signature on an ed25519 (non-padded) account. The signature is valid and its
/// signer is the account's low 20 bytes: only the padding rule refuses it.
#[test]
fn a_secp256k1_signature_on_an_ed25519_account_is_refused() {
    let (env, client, v) = setup();
    let n = &v["ownerAuth"]["negative"]["secpOnNonEvmAccount"];
    assert_eq!(
        client.try_register(
            &bn::<32>(&env, &n["account"]),
            &signed(&env, n),
            &bn::<96>(&env, &n["stellarTestnet"]["pkNative"]),
            &bn::<192>(&env, &n["stellarTestnet"]["pop"]),
            &0,
            &DEADLINE,
        ),
        Err(Ok(RegistryError::OwnerMismatch))
    );
}

/// Refusal: an ed25519 signature on an EVM-shaped (padded) account, register and retire.
#[test]
fn an_ed25519_signature_on_an_evm_account_is_refused() {
    let (env, client, v) = setup();
    let n = &v["ownerAuth"]["negative"]["sep53OnEvmAccount"];
    let r = slot_reg(&v, BRIDGER, 0);
    let account = slot_account(&env, &v, BRIDGER);
    assert_eq!(bn::<32>(&env, &n["account"]), account);
    assert_eq!(
        client.try_register(
            &account,
            &signed(&env, n),
            &bn::<96>(&env, &r["pkNative"]),
            &bn::<192>(&env, &r["pop"]),
            &0,
            &DEADLINE
        ),
        Err(Ok(RegistryError::OwnerMismatch))
    );
    register_slot(&env, &client, &v, BRIDGER, 0);
    let sig = sep53_sign_text(
        &env,
        text_of(&oa(&v, BRIDGER)["retire"][0]),
        &maker_wallet_sk(&v),
    );
    assert_eq!(
        client.try_set_valid_until(
            &account,
            &signed_with(&env, Vec::new(&env), OwnerSig::Sep53(sig)),
            &key_commit(&env, &v, BRIDGER, 0),
            &1
        ),
        Err(Ok(RegistryError::OwnerMismatch))
    );
}

/// A retirement names no legs: one that carries any is refused, even when the signature is sound.
#[test]
fn a_retirement_with_legs_is_refused() {
    let (env, client, v) = setup();
    let account = slot_account(&env, &v, BRIDGER);
    register_slot(&env, &client, &v, BRIDGER, 0);
    let e = &oa(&v, BRIDGER)["retire"][0];
    let auth = signed_with(
        &env,
        legs_of(&env, &oa(&v, BRIDGER)["register"][0]),
        sig_of(&env, e),
    );
    assert_eq!(
        client.try_set_valid_until(&account, &auth, &key_commit(&env, &v, BRIDGER, 0), &1),
        Err(Ok(RegistryError::LegMismatch))
    );
}

/// A valid signature for a key the account already used still hits KeyPreviouslyUsed.
#[test]
fn reused_key_rejected_under_a_valid_signature() {
    let (env, client, v) = setup();
    let account = slot_account(&env, &v, MAKER);
    register_slot(&env, &client, &v, MAKER, 0);
    let rot = &reg(&v, MAKER)["registerAtNonce1"]; // the same key's PoP at nonce 1
    assert_eq!(
        client.try_register(
            &account,
            &signed(&env, &oa(&v, MAKER)["reuseKey0AtNonce1"]),
            &bn::<96>(&env, &rot["pkNative"]),
            &bn::<192>(&env, &rot["pop"]),
            &1,
            &DEADLINE
        ),
        Err(Ok(RegistryError::KeyPreviouslyUsed))
    );
}

// =============================================================================
// 2.6: the builders equal the vectors byte for byte
// =============================================================================

fn message_of(env: &Env, e: &serde_json::Value) -> KeyMessage {
    let fp = || bn::<32>(env, &e["keyCommitment"]);
    match e["kind"].as_str().unwrap() {
        "register" => KeyMessage::Register {
            key_commitment: fp(),
            nonce: 0,
            deadline: e["deadline"].as_str().unwrap().parse().unwrap(),
        },
        "revoke" => KeyMessage::Revoke { nonce: 0 },
        "cancel" => KeyMessage::Cancel { nonce: 0 },
        "approveMaker" => KeyMessage::ApproveMaker {
            maker: bn::<32>(env, &e["maker"]),
            approved: e["approved"].as_bool().unwrap(),
            nonce: 0,
            deadline: e["deadline"].as_str().unwrap().parse().unwrap(),
        },
        _ => KeyMessage::Retire {
            key_commitment: fp(),
            valid_until: e["validUntil"].as_str().unwrap().parse().unwrap(),
        },
    }
}

#[test]
fn text_and_struct_hash_match_every_vector() {
    let v = vectors();
    let mut entries = std::vec::Vec::new();
    for who in ["maker", "bridger"] {
        let a = &v["ownerAuth"][who];
        for k in [
            "register",
            "registerLate",
            "revoke",
            "cancel",
            "retire",
            "approveMaker",
        ] {
            entries.extend(a[k].as_array().unwrap().iter().cloned());
        }
        for k in [
            "approveOtherMaker",
            "approveMakerOnlySepoliaLeg",
            "approveMakerOnlyStellarLeg",
            "reuseKey0AtNonce1",
            "onlySepoliaLeg",
            "onlyStellarLeg",
            "duplicateLegs",
            "sameRegistryTwoNonces",
            "revokeSameRegistryTwoNonces",
            "cancelSameRegistryTwoNonces",
            "otherEnv",
        ] {
            entries.push(a[k].clone());
        }
    }
    for k in ["secpOnNonEvmAccount", "sep53OnEvmAccount"] {
        entries.push(v["ownerAuth"]["negative"][k].clone());
    }
    assert!(entries.len() > 50);
    for e in &entries {
        // each entry's text is rebuilt by a registry initialized for the entry's env (D3)
        let (env, client, _) = setup_env(e["env"].as_str().unwrap());
        env.as_contract(&client.address, || {
            let account = bn::<32>(&env, &e["account"]);
            let legs = legs_of(&env, e);
            let msg = message_of(&env, e);
            let text = owner::text(&env, &account, &legs, &msg);
            let mut buf = std::vec![0u8; text.len() as usize];
            text.copy_into_slice(&mut buf);
            assert_eq!(std::str::from_utf8(&buf).unwrap(), text_of(e));
            assert_eq!(
                owner::struct_hash(&env, &account, &legs, &msg).to_vec(),
                hexval(&e["structHash"])
            );
        });
    }
}

/// D2: the Valid-until line's calendar arithmetic equals bls-encodings' utcText.
#[test]
fn utc_text_matches_the_vectors() {
    let env = Env::default();
    let v = vectors();
    for (unix, want) in v["ownerAuth"]["_meta"]["deadline"]["utc"]
        .as_object()
        .unwrap()
    {
        let mut t = Bytes::new(&env);
        owner::push_utc(&mut t, unix.parse().unwrap());
        let mut buf = std::vec![0u8; t.len() as usize];
        t.copy_into_slice(&mut buf);
        assert_eq!(
            std::str::from_utf8(&buf).unwrap(),
            want.as_str().unwrap(),
            "{unix}"
        );
    }
}

#[test]
fn constants_match_the_vectors() {
    let (env, _client, v) = setup();
    let m = &v["ownerAuth"]["_meta"];
    let k = |s: &str| {
        env.crypto()
            .keccak256(&Bytes::from_slice(&env, s.as_bytes()))
            .to_array()
            .to_vec()
    };
    assert_eq!(
        owner::KEY_LEG_TYPEHASH.to_vec(),
        k(m["typeStrings"]["keyLeg"].as_str().unwrap())
    );
    assert_eq!(
        owner::REGISTER_KEY_TYPEHASH.to_vec(),
        k(m["typeStrings"]["registerKey"].as_str().unwrap())
    );
    assert_eq!(
        owner::REVOKE_KEYS_TYPEHASH.to_vec(),
        k(m["typeStrings"]["revokeKeys"].as_str().unwrap())
    );
    assert_eq!(
        owner::CANCEL_PENDING_TYPEHASH.to_vec(),
        k(m["typeStrings"]["cancelPending"].as_str().unwrap())
    );
    assert_eq!(
        owner::RETIRE_KEY_TYPEHASH.to_vec(),
        k(m["typeStrings"]["retireKey"].as_str().unwrap())
    );
    assert_eq!(client_domain(&env, &_client), hexval(&m["domainSeparator"]));
    assert_eq!(_client.keys_env(), SString::from_str(&env, "testnet"));
    // D3: each environment's separator, rebuilt here from the salt keccak256("proofbridge:" || env)
    for name in ["local", "testnet", "mainnet"] {
        let salt = k(&std::format!("proofbridge:{name}"));
        assert_eq!(salt, hexval(&m["envs"][name]["salt"]));
        let mut dom = std::vec::Vec::new();
        dom.extend_from_slice(&k(m["domainType"].as_str().unwrap()));
        dom.extend_from_slice(&k("ProofBridge Keys"));
        dom.extend_from_slice(&k("2"));
        dom.extend_from_slice(&salt);
        let sep = env
            .crypto()
            .keccak256(&Bytes::from_slice(&env, &dom))
            .to_array()
            .to_vec();
        assert_eq!(sep, hexval(&m["envs"][name]["domainSeparator"]));
        let (e2, c2, _) = setup_env(name);
        assert_eq!(client_domain(&e2, &c2), sep, "{name}");
    }
}

fn client_domain(_env: &Env, client: &BlsKeyRegistryClient) -> std::vec::Vec<u8> {
    client.domain_separator().to_array().to_vec()
}

/// One key commitment: the padded 96-byte key hashes to the value the owner's messages name, the
/// EVM slot stores and this registry stores, never to the hash of the 96-byte form.
#[test]
fn one_key_commitment_matches_evm_and_the_messages() {
    let (env, client, v) = setup();
    for who in [MAKER, BRIDGER] {
        let evm = if who == MAKER {
            "makerOnSepolia"
        } else {
            "bridgerOnSepolia"
        };
        let account = slot_account(&env, &v, who);
        for i in 0..3 {
            let pk = bn::<96>(&env, &slot_reg(&v, who, i)["pkNative"]);
            let c = proofbridge_core::cross_contract::key_commitment(&env, &pk);
            assert_eq!(
                c,
                key_commit(&env, &v, who, i),
                "the owner message names it"
            );
            assert_eq!(
                c,
                bn::<32>(&env, &slot_reg(&v, evm, i)["commitment"]),
                "EVM stores it"
            );
            assert_eq!(
                c,
                slot_commitment(&env, &v, who, i),
                "the Soroban vector stores it"
            );

            let slot_id = register_slot(&env, &client, &v, who, i);
            assert_eq!(
                client.commitment_at(&account, &slot_id),
                c,
                "commitment_at returns it"
            );
            assert_eq!(client.lookup(&account, &slot_id).unwrap().commitment, c);
            assert_eq!(client.slot_of_key(&account, &c), Some(slot_id));
            assert!(client.is_used(&account, &c));
            let native: BytesN<32> = env
                .crypto()
                .keccak256(&Bytes::from_slice(&env, &pk.to_array()))
                .to_bytes();
            assert!(
                !client.is_used(&account, &native),
                "the 96-byte hash is not stored"
            );
            assert_eq!(client.slot_of_key(&account, &native), None);
        }
    }
}

/// A secp256k1 signature built here over the vector digest lands: the EIP-712 rule is the wallet's.
#[test]
fn a_fresh_secp256k1_signature_over_the_vector_digest_registers() {
    let (env, client, v) = setup();
    let e = &oa(&v, BRIDGER)["register"][2];
    let digest: [u8; 32] = hexval(&e["digest"]).try_into().unwrap();
    let sig = secp_sign(&env, &digest, &hexval(&v["keys"]["bridgerWallet"]["sk"]));
    let r = slot_reg(&v, BRIDGER, 2);
    let account = slot_account(&env, &v, BRIDGER);
    register_slot(&env, &client, &v, BRIDGER, 0);
    register_slot(&env, &client, &v, BRIDGER, 1);
    client.register(
        &account,
        &signed_with(&env, legs_of(&env, e), OwnerSig::Secp256k1(sig)),
        &bn::<96>(&env, &r["pkNative"]),
        &bn::<192>(&env, &r["pop"]),
        &2,
        &DEADLINE,
    );
    assert_eq!(
        client.slot_of_key(&account, &key_commit(&env, &v, BRIDGER, 2)),
        Some(2)
    );
}

/// The commitment-to-slot map follows the slots: a key maps to its slot, a pruned or revoked key to none.
#[test]
fn slot_of_key_follows_registration_and_revoke() {
    let (env, client, v) = setup();
    idle_guard(&env, &client);
    let account = slot_account(&env, &v, MAKER);
    assert_eq!(
        client.slot_of_key(&account, &key_commit(&env, &v, MAKER, 0)),
        None
    );
    register_slot(&env, &client, &v, MAKER, 0);
    assert_eq!(
        client.slot_of_key(&account, &key_commit(&env, &v, MAKER, 0)),
        Some(0)
    );
    client.revoke(&account, &OwnerAuth::Stellar(maker_owner(&env, &v)), &1);
    assert_eq!(
        client.slot_of_key(&account, &key_commit(&env, &v, MAKER, 0)),
        None
    );
    assert_eq!(register_slot(&env, &client, &v, MAKER, 2), 1);
    assert_eq!(
        client.slot_of_key(&account, &key_commit(&env, &v, MAKER, 2)),
        Some(1)
    );
    // the retired-then-revoked key's retirement now finds no slot
    assert_eq!(
        client.try_set_valid_until(
            &account,
            &svu_owner(&env, &v, MAKER, 0, true),
            &key_commit(&env, &v, MAKER, 0),
            &1
        ),
        Err(Ok(RegistryError::NoSuchSlot))
    );
}

#[test]
fn position_guards_view_follows_set_position_guards() {
    let (env, client, _) = setup();
    assert_eq!(client.position_guards().len(), 0);
    let guard = Address::generate(&env);
    client.set_position_guards(&soroban_sdk::vec![&env, guard.clone()]);
    assert_eq!(client.position_guards(), soroban_sdk::vec![&env, guard]);
}

/// C-13: the escrows and the verifier read this registry on every lock and unlock, so each read
/// and write entry point keeps the instance alive. Each step ages the instance past the threshold
/// first, so a step that stopped extending is caught by name.
#[test]
fn read_and_write_entry_points_extend_the_instance_ttl() {
    use proofbridge_core::ttl::{INSTANCE_BUMP_AMOUNT, INSTANCE_LIFETIME_THRESHOLD};
    use soroban_sdk::testutils::storage::Instance as _;

    let (env, client, v) = setup();
    let account = slot_account(&env, &v, MAKER);
    register_slot(&env, &client, &v, MAKER, 0);

    let ttl = || env.as_contract(&client.address, || env.storage().instance().get_ttl());
    let age = || {
        env.as_contract(&client.address, || {
            env.storage()
                .instance()
                .extend_ttl(INSTANCE_BUMP_AMOUNT, INSTANCE_BUMP_AMOUNT)
        });
        let by = ttl() - INSTANCE_LIFETIME_THRESHOLD + 1;
        env.ledger().with_mut(|l| l.sequence_number += by);
        assert!(
            ttl() < INSTANCE_LIFETIME_THRESHOLD,
            "set-up: the instance is due"
        );
    };
    let steps: [(&str, &dyn Fn()); 5] = [
        ("has_usable_slot", &|| {
            assert!(client.has_usable_slot(&account))
        }),
        ("expired_at", &|| {
            client.expired_at(&account, &0);
        }),
        ("lookup", &|| assert!(client.lookup(&account, &0).is_some())),
        ("commitment_at", &|| {
            client.commitment_at(&account, &0);
        }),
        ("register", &|| {
            register_slot(&env, &client, &v, MAKER, 1);
        }),
    ];
    for (name, step) in steps {
        age();
        step();
        assert_eq!(
            ttl(),
            INSTANCE_BUMP_AMOUNT,
            "{name} did not extend the instance"
        );
    }
}

// ---- soak batch D (C-19): every reachable error, named ----

/// Setup runs once, in the constructor: there is no `initialize` left to call a second time.
#[test]
fn there_is_no_initialize_to_call() {
    use soroban_sdk::IntoVal;
    let (env, client, _) = setup();
    let again = env.try_invoke_contract::<(), soroban_sdk::Error>(
        &client.address,
        &soroban_sdk::Symbol::new(&env, "initialize"),
        (
            Address::generate(&env),
            7u128,
            SString::from_str(&env, "testnet"),
        )
            .into_val(&env),
    );
    assert!(again.is_err());
    assert_eq!(client.chain_id(), CHAIN_ID);
}

/// The constructor stores the admin, the chain id and the environment, and announces them.
#[test]
fn the_constructor_sets_admin_chain_and_env_and_announces() {
    use soroban_sdk::{testutils::Events as _, Event as _};
    let env = Env::default();
    let admin = Address::generate(&env);
    let name = SString::from_str(&env, "testnet");
    let id = env.register(BlsKeyRegistry, (admin.clone(), CHAIN_ID, name.clone()));
    let want = crate::events::Initialized {
        admin: admin.clone(),
        chain_id: CHAIN_ID,
        deploy_env: name.clone(),
    }
    .to_xdr(&env, &id);
    assert_eq!(env.events().all().events(), &[want]);
    let client = BlsKeyRegistryClient::new(&env, &id);
    assert_eq!(client.admin(), admin);
    assert_eq!(client.chain_id(), CHAIN_ID);
    assert_eq!(client.keys_env(), name);
}

// "Use before setup" has no test any more: the constructor runs in the creating transaction, so a
// registry without its admin cannot exist.

// =============================================================================
// 2.6 review: D1 (one secp256k1 rule), D2 (deadline), D3 (env), 50-2, 50-3
// =============================================================================

/// D1: every v / s form of the bridger's register[0] gets the verifiers' shared answer; a refusal
/// is OwnerMismatch, never a host trap.
#[test]
fn secp_forms_accept_v_0_1_27_28_and_refuse_high_s() {
    let v = vectors();
    let forms = v["ownerAuth"]["secpForms"]["forms"]
        .as_array()
        .unwrap()
        .clone();
    assert!(forms.len() >= 8);
    for f in forms {
        let (env, client, _) = setup();
        let e = &oa(&v, BRIDGER)["register"][0];
        let r = slot_reg(&v, BRIDGER, 0);
        let got = client.try_register(
            &slot_account(&env, &v, BRIDGER),
            &signed_with(
                &env,
                legs_of(&env, e),
                OwnerSig::Secp256k1(bn::<65>(&env, &f["sig"])),
            ),
            &bn::<96>(&env, &r["pkNative"]),
            &bn::<192>(&env, &r["pop"]),
            &0,
            &DEADLINE,
        );
        let name = f["name"].as_str().unwrap();
        if f["expect"] == "accept" {
            assert_eq!(got, Ok(Ok(0)), "{name}");
        } else {
            assert_eq!(got, Err(Ok(RegistryError::OwnerMismatch)), "{name}");
        }
    }
}

fn try_register0(
    env: &Env,
    client: &BlsKeyRegistryClient,
    v: &serde_json::Value,
    who: &str,
    entry: &str,
    deadline: u64,
) -> Result<
    Result<u32, soroban_sdk::ConversionError>,
    Result<RegistryError, soroban_sdk::InvokeError>,
> {
    let r = slot_reg(v, who, 0);
    let e = if entry == "register" {
        oa(v, who)["register"][0].clone()
    } else {
        oa(v, who)[entry].clone()
    };
    client.try_register(
        &slot_account(env, v, who),
        &signed(env, &e),
        &bn::<96>(env, &r["pkNative"]),
        &bn::<192>(env, &r["pop"]),
        &0,
        &deadline,
    )
}

/// D2: accepted from deadline − 7 days through the deadline, refused either side, for both schemes
/// and for the require_auth path.
#[test]
fn register_deadline_window() {
    let v = vectors();
    assert_eq!(
        v["ownerAuth"]["_meta"]["deadline"]["register"],
        std::string::ToString::to_string(&DEADLINE)
    );
    assert_eq!(
        v["ownerAuth"]["_meta"]["deadline"]["maxTtl"],
        std::string::ToString::to_string(&MAX_TTL)
    );
    for who in [MAKER, BRIDGER] {
        for (at, want) in [
            (DEADLINE, Ok(Ok(0))),
            (DEADLINE - MAX_TTL, Ok(Ok(0))),
            (DEADLINE + 1, Err(Ok(RegistryError::DeadlineExpired))),
            (
                DEADLINE - MAX_TTL - 1,
                Err(Ok(RegistryError::DeadlineTooFar)),
            ),
        ] {
            let (env, client, _) = setup();
            env.ledger().set_timestamp(at);
            assert_eq!(
                try_register0(&env, &client, &v, who, "register", DEADLINE),
                want,
                "{who} at {at}"
            );
        }
    }
    let (env, client, _) = setup();
    let r = reg(&v, "makerOnStellarTestnet");
    let (pk, pop) = (bn::<96>(&env, &r["pkNative"]), bn::<192>(&env, &r["pop"]));
    let account = bn::<32>(&env, &r["account"]);
    let owner = OwnerAuth::Stellar(maker_owner(&env, &v));
    assert_eq!(
        client.try_register(&account, &owner, &pk, &pop, &0, &(T0 - 1)),
        Err(Ok(RegistryError::DeadlineExpired))
    );
    assert_eq!(
        client.try_register(&account, &owner, &pk, &pop, &0, &(T0 + MAX_TTL + 1)),
        Err(Ok(RegistryError::DeadlineTooFar))
    );
    // the deadline is inside the signature: a later one under the same signature is refused
    let (env, client, _) = setup();
    assert_eq!(
        try_register0(&env, &client, &v, BRIDGER, "register", DEADLINE + 1),
        Err(Ok(RegistryError::OwnerMismatch))
    );
}

/// D3: a signature for another environment never applies; init refuses an unknown env.
#[test]
fn the_environment_is_bound() {
    let v = vectors();
    for who in [MAKER, BRIDGER] {
        // secp256k1 refuses with OwnerMismatch; the host's ed25519 verify traps (no boolean form)
        let refused = |got: &Result<
            Result<u32, soroban_sdk::ConversionError>,
            Result<RegistryError, soroban_sdk::InvokeError>,
        >| {
            if who == BRIDGER {
                *got == Err(Ok(RegistryError::OwnerMismatch))
            } else {
                matches!(got, Err(Err(_)))
            }
        };
        let (env, client, _) = setup_env("local");
        let got = try_register0(&env, &client, &v, who, "register", DEADLINE);
        assert!(
            refused(&got),
            "{who}: a testnet signature on a local registry: {got:?}"
        );
        let (env, client, _) = setup();
        let got = try_register0(&env, &client, &v, who, "otherEnv", DEADLINE);
        assert!(
            refused(&got),
            "{who}: a mainnet signature on a testnet registry: {got:?}"
        );
        let (env, client, _) = setup_env("mainnet");
        assert_eq!(
            try_register0(&env, &client, &v, who, "otherEnv", DEADLINE),
            Ok(Ok(0)),
            "{who}: mainnet on mainnet"
        );
    }
    // The constructor refuses any other name, so no such registry is created.
    for bad in ["staging", "", "Testnet", "testnet2"] {
        let created = std::panic::catch_unwind(|| {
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
        let why = created.expect_err(bad);
        let why = why.downcast_ref::<std::string::String>().expect(bad);
        let code = RegistryError::BadEnv as u32;
        assert!(
            why.contains(&std::format!("Error(Contract, #{code})")),
            "{bad:?}: {why}"
        );
    }
}

/// 50-3: a leg list naming this registry twice is refused whatever the nonces, so a malformed
/// RevokeKeys cannot be replayed after the nonce moves.
#[test]
fn a_registry_named_twice_is_refused_at_either_nonce() {
    let v = vectors();
    for who in [MAKER, BRIDGER] {
        let (env, client, _) = setup();
        idle_guard(&env, &client);
        assert_eq!(
            try_register0(&env, &client, &v, who, "sameRegistryTwoNonces", DEADLINE),
            Err(Ok(RegistryError::LegMismatch)),
            "{who}"
        );
        let account = slot_account(&env, &v, who);
        let revoke = signed(&env, &oa(&v, who)["revokeSameRegistryTwoNonces"]);
        assert_eq!(
            client.try_revoke(&account, &revoke, &0),
            Err(Ok(RegistryError::LegMismatch))
        );
        register_slot(&env, &client, &v, who, 0); // nonce 0 -> 1
        assert_eq!(
            client.try_revoke(&account, &revoke, &1),
            Err(Ok(RegistryError::LegMismatch))
        );
    }
}

/// 50-2: the unlock read keeps the keyslot row alive with the slot, so a retirement long after
/// registration needs no restore.
#[test]
fn commitment_at_extends_the_keyslot_row() {
    use proofbridge_core::ttl::{PERSISTENT_BUMP_AMOUNT, PERSISTENT_LIFETIME_THRESHOLD};
    let (env, client, v) = setup();
    let account = slot_account(&env, &v, MAKER);
    register_slot(&env, &client, &v, MAKER, 0);
    let fp = key_commit(&env, &v, MAKER, 0);
    let ttl = || {
        env.as_contract(&client.address, || {
            storage::key_slot_ttl(&env, &account, &fp)
        })
    };
    // age the row below the bump threshold, keeping the instance alive on the way
    while ttl() >= PERSISTENT_LIFETIME_THRESHOLD {
        let by = (ttl() - PERSISTENT_LIFETIME_THRESHOLD + 1).min(400_000);
        env.ledger().with_mut(|l| l.sequence_number += by);
        client.has_usable_slot(&account);
    }
    client.commitment_at(&account, &0);
    assert_eq!(
        ttl(),
        PERSISTENT_BUMP_AMOUNT,
        "commitment_at did not extend the keyslot row"
    );
    set_valid_until(&env, &client, &v, MAKER, 0, true);
}

// =============================================================================
// Real wallet signatures (wallet-signatures.json): MetaMask v13.49.0 + Freighter 5.48.0
// =============================================================================

/// Replays the signatures the wallet-check page took from real wallets, at the contract id and
/// chain id (1000001) its Stellar localnet registries had. The BLS side (test key + PoP) comes
/// from wallet-signatures-pop.json; the EVM registry suite replays the same two files.
mod wallet_signatures {
    use super::*;

    const WALLET: &str = include_str!("../../../../test-vectors/wallet-signatures.json");
    const POP: &str = include_str!("../../../../test-vectors/wallet-signatures-pop.json");
    const CHAIN: u128 = 1_000_001;
    /// Inside every positive deadline (<= 7 days out) and past both registerExpired deadlines.
    const NOW: u64 = 1_790_926_000;

    struct W {
        env: Env,
        client: BlsKeyRegistryClient<'static>,
        v: serde_json::Value,
        p: serde_json::Value,
        w: &'static str,
    }

    impl W {
        /// The registry `reg_env`'s strkey names, initialized for `reg_env` and given a guard as the
        /// deploy CLI does.
        fn new(w: &'static str, reg_env: &str) -> W {
            let v: serde_json::Value = serde_json::from_str(WALLET).unwrap();
            let p: serde_json::Value = serde_json::from_str(POP).unwrap();
            let env = Env::default();
            env.mock_all_auths();
            env.ledger().set_timestamp(NOW);
            let strkey = v["_meta"]["registries"][reg_env]["soroban"]
                .as_str()
                .unwrap();
            let at = Address::from_string(&SString::from_str(&env, strkey));
            let id = env.register_at(
                &at,
                BlsKeyRegistry,
                (
                    Address::generate(&env),
                    CHAIN,
                    SString::from_str(&env, reg_env),
                ),
            );
            let client = BlsKeyRegistryClient::new(&env, &id);
            idle_guard(&env, &client);
            assert_eq!(
                bn::<32>(&env, &p[w]["pop"][reg_env]["sorobanRegistry"]),
                contract_address_bytes(&env, &id)
            );
            W {
                env,
                client,
                v,
                p,
                w,
            }
        }

        fn e(&self, group: &str) -> &serde_json::Value {
            &self.v["ownerAuth"][self.w][group][0]
        }

        fn account(&self) -> BytesN<32> {
            bn::<32>(&self.env, &self.v["ownerAuth"][self.w]["account"])
        }

        fn auth(&self, group: &str) -> OwnerAuth {
            signed(&self.env, self.e(group))
        }

        fn nonce(&self, group: &str) -> u64 {
            self.e(group)["legs"][1]["nonce"]
                .as_str()
                .unwrap()
                .parse()
                .unwrap()
        }

        fn num(&self, group: &str, field: &str) -> u64 {
            self.e(group)[field].as_str().unwrap().parse().unwrap()
        }

        fn try_register(
            &self,
            group: &str,
            reg_env: &str,
            owner: &OwnerAuth,
        ) -> Result<
            Result<u32, soroban_sdk::ConversionError>,
            Result<RegistryError, soroban_sdk::InvokeError>,
        > {
            self.client.try_register(
                &self.account(),
                owner,
                &bn::<96>(&self.env, &self.p[self.w]["sorobanPk"]),
                &bn::<192>(&self.env, &self.p[self.w]["pop"][reg_env]["soroban"]),
                &self.nonce(group),
                &self.num(group, "deadline"),
            )
        }

        /// The plain client call: a refusal traps with its host error, as on chain.
        fn file(&self, group: &str, reg_env: &str, owner: &OwnerAuth) -> u32 {
            self.client.register(
                &self.account(),
                owner,
                &bn::<96>(&self.env, &self.p[self.w]["sorobanPk"]),
                &bn::<192>(&self.env, &self.p[self.w]["pop"][reg_env]["soroban"]),
                &self.nonce(group),
                &self.num(group, "deadline"),
            )
        }

        fn register(&self) -> u32 {
            self.try_register("register", "testnet", &self.auth("register"))
                .unwrap()
                .unwrap()
        }

        fn retire(&self, owner: &OwnerAuth) {
            self.client.set_valid_until(
                &self.account(),
                owner,
                &bn::<32>(&self.env, &self.e("retire")["keyCommitment"]),
                &self.num("retire", "validUntil"),
            );
        }

        fn sep53(&self) -> bool {
            self.v["ownerAuth"][self.w]["scheme"] == "sep53"
        }

        /// The refusal the page saw for a bad owner signature: OwnerMismatch (secp) or the ed25519 trap.
        fn assert_refused(&self, f: impl FnOnce(), what: &str) {
            if self.sep53() {
                assert_crypto_trap(f, what);
            } else {
                let msg = panic_message(f);
                assert!(
                    msg.contains("Error(Contract, #6)"),
                    "{what}: wanted OwnerMismatch, got: {msg}"
                );
            }
        }
    }

    fn contract_address_bytes(env: &Env, id: &Address) -> BytesN<32> {
        env.as_contract(id, || {
            proofbridge_core::eip712::contract_address_to_bytes32(env)
        })
    }

    fn flip(o: OwnerAuth) -> OwnerAuth {
        let OwnerAuth::Signed(mut s) = o else {
            panic!("signed")
        };
        s.sig = match s.sig {
            OwnerSig::Secp256k1(b) => {
                let mut a = b.to_array();
                a[63] ^= 1; // the low byte of s: r stays a curve point, so recovery yields another signer
                OwnerSig::Secp256k1(BytesN::from_array(b.env(), &a))
            }
            OwnerSig::Sep53(b) => {
                let mut a = b.to_array();
                a[0] ^= 1;
                OwnerSig::Sep53(BytesN::from_array(b.env(), &a))
            }
            other => other,
        };
        OwnerAuth::Signed(s)
    }

    fn check_register(w: &'static str) {
        let t = W::new(w, "testnet");
        let slot = t.register();
        let account = t.account();
        assert_eq!(t.client.nonce_of(&account), 1);
        // the slot stores the commitment the wallet signed: one value, the EIP-2537 hash
        let c = t.client.commitment_at(&account, &slot);
        assert_eq!(c, bn::<32>(&t.env, &t.e("register")["keyCommitment"]));
        let pk: [u8; 96] = hexval(&t.p[w]["sorobanPk"]).try_into().unwrap();
        assert_eq!(
            c,
            proofbridge_core::cross_contract::key_commitment(
                &t.env,
                &BytesN::from_array(&t.env, &pk)
            )
        );
    }

    fn check_retire(w: &'static str) {
        let t = W::new(w, "testnet");
        let slot = t.register();
        t.retire(&t.auth("retire"));
        assert_eq!(
            t.client.lookup(&t.account(), &slot).unwrap().valid_until,
            t.num("retire", "validUntil")
        );
    }

    // CancelPending and RevokeKeys both sign nonce 1 (the page simulated each from the post-register
    // state), so they are alternatives: each test files the register (and the retire) first, then one.
    fn check_cancel(w: &'static str) {
        let t = W::new(w, "testnet");
        let slot = t.register();
        t.retire(&t.auth("retire"));
        assert_eq!(t.nonce("cancel"), 1);
        t.client.cancel_pending(&t.account(), &t.auth("cancel"), &1);
        assert_eq!(t.client.nonce_of(&t.account()), 2);
        assert_eq!(t.client.live_slots(&t.account()).len(), 1); // a cancel leaves live keys
        assert!(t.client.lookup(&t.account(), &slot).is_some());
    }

    fn check_revoke(w: &'static str) {
        let t = W::new(w, "testnet");
        let slot = t.register();
        t.retire(&t.auth("retire"));
        assert_eq!(t.nonce("revoke"), 1);
        t.client.revoke(&t.account(), &t.auth("revoke"), &1);
        assert_eq!(t.client.nonce_of(&t.account()), 2);
        assert_eq!(t.client.live_slots(&t.account()).len(), 0);
        assert!(t.client.lookup(&t.account(), &slot).is_none());
    }

    fn check_expired(w: &'static str) {
        let t = W::new(w, "testnet");
        let dl = t.num("registerExpired", "deadline");
        assert!(dl < NOW);
        assert_eq!(
            t.try_register("registerExpired", "testnet", &t.auth("registerExpired")),
            Err(Ok(RegistryError::DeadlineExpired))
        );
        // the same entry at its deadline: the time check is the only refusal
        t.env.ledger().set_timestamp(dl);
        t.try_register("registerExpired", "testnet", &t.auth("registerExpired"))
            .unwrap()
            .unwrap();
        assert_eq!(t.client.nonce_of(&t.account()), 1);
    }

    /// Signed for testnet, filed at the local-env registry its legs name: the Network line / salt differ.
    fn check_other_env(w: &'static str) {
        let t = W::new(w, "local");
        let o = t.auth("otherEnv");
        t.assert_refused(
            || {
                t.file("otherEnv", "local", &o);
            },
            "otherEnv",
        );
        assert_eq!(t.client.nonce_of(&t.account()), 0);
    }

    fn check_mutated(w: &'static str) {
        let t = W::new(w, "testnet");
        let account = t.account();
        let bad = flip(t.auth("register"));
        t.assert_refused(
            || {
                t.file("register", "testnet", &bad);
            },
            "register",
        );
        t.register();
        let bad = flip(t.auth("retire"));
        t.assert_refused(|| t.retire(&bad), "retire");
        let bad = flip(t.auth("cancel"));
        t.assert_refused(|| t.client.cancel_pending(&account, &bad, &1), "cancel");
        let bad = flip(t.auth("revoke"));
        t.assert_refused(|| t.client.revoke(&account, &bad, &1), "revoke");
    }

    /// The SEP-53 text the contract rebuilds is the text Freighter displayed and signed, byte for byte.
    #[test]
    fn freighter_text_is_rebuilt_byte_for_byte() {
        let t = W::new("freighter", "testnet");
        let account = t.account();
        let fp = bn::<32>(&t.env, &t.e("register")["keyCommitment"]);
        let cases = [
            (
                "register",
                KeyMessage::Register {
                    key_commitment: fp.clone(),
                    nonce: 0,
                    deadline: t.num("register", "deadline"),
                },
            ),
            (
                "retire",
                KeyMessage::Retire {
                    key_commitment: fp,
                    valid_until: t.num("retire", "validUntil"),
                },
            ),
            ("cancel", KeyMessage::Cancel { nonce: 1 }),
            ("revoke", KeyMessage::Revoke { nonce: 1 }),
        ];
        for (group, msg) in cases {
            let legs = legs_of(&t.env, t.e(group));
            let built = t.env.as_contract(&t.client.address, || {
                crate::owner::text(&t.env, &account, &legs, &msg)
            });
            assert_eq!(
                built,
                Bytes::from_slice(&t.env, text_of(t.e(group)).as_bytes()),
                "{group}"
            );
        }
    }

    #[test]
    fn metamask_register() {
        check_register("metamask");
    }
    #[test]
    fn metamask_retire() {
        check_retire("metamask");
    }
    #[test]
    fn metamask_cancel_pending() {
        check_cancel("metamask");
    }
    #[test]
    fn metamask_revoke() {
        check_revoke("metamask");
    }
    #[test]
    fn metamask_register_expired_is_deadline_expired() {
        check_expired("metamask");
    }
    #[test]
    fn metamask_other_env_is_owner_mismatch() {
        check_other_env("metamask");
    }
    #[test]
    fn metamask_one_byte_flip_is_refused() {
        check_mutated("metamask");
    }

    #[test]
    fn freighter_register() {
        check_register("freighter");
    }
    #[test]
    fn freighter_retire() {
        check_retire("freighter");
    }
    #[test]
    fn freighter_cancel_pending() {
        check_cancel("freighter");
    }
    #[test]
    fn freighter_revoke() {
        check_revoke("freighter");
    }
    #[test]
    fn freighter_register_expired_is_deadline_expired() {
        check_expired("freighter");
    }
    #[test]
    fn freighter_other_env_is_a_crypto_trap() {
        check_other_env("freighter");
    }
    #[test]
    fn freighter_one_byte_flip_is_a_crypto_trap() {
        check_mutated("freighter");
    }
}

// =============================================================================
// ApproveMaker: the signer's consent to be named by a maker
// =============================================================================

fn maker_id(env: &Env, v: &serde_json::Value, which: &str) -> BytesN<32> {
    bn::<32>(env, &v["ownerAuth"]["_meta"]["makers"][which])
}

/// Files `ownerAuth.<who>.<entry>` (an ApproveMaker entry) for the actor's account.
fn try_file_approval(
    env: &Env,
    client: &BlsKeyRegistryClient,
    e: &serde_json::Value,
) -> Result<(), RegistryError> {
    let legs = legs_of(env, e);
    let nonce = legs.get(0).unwrap().nonce;
    match client.try_approve_maker(
        &bn::<32>(env, &e["account"]),
        &bn::<32>(env, &e["maker"]),
        &e["approved"].as_bool().unwrap(),
        &signed(env, e),
        &nonce,
        &DEADLINE,
    ) {
        Ok(Ok(())) => Ok(()),
        Err(Ok(err)) => Err(err),
        other => panic!("unexpected: {other:?}"),
    }
}

#[test]
fn approve_maker_approve_withdraw_reapprove_both_schemes() {
    let (env, client, v) = setup();
    for who in [MAKER, BRIDGER] {
        let a = oa(&v, who);
        let account = bn::<32>(&env, &a["account"]);
        let maker = maker_id(&env, &v, "approved");
        assert!(!client.is_approved_maker(&account, &maker));
        try_file_approval(&env, &client, &a["approveMaker"][0]).unwrap();
        assert!(client.is_approved_maker(&account, &maker), "approved");
        try_file_approval(&env, &client, &a["approveMaker"][1]).unwrap();
        assert!(!client.is_approved_maker(&account, &maker), "withdrawn");
        try_file_approval(&env, &client, &a["approveMaker"][2]).unwrap();
        assert!(client.is_approved_maker(&account, &maker), "approved again");
        assert_eq!(client.maker_approval(&account, &maker).nonce, 3);
        assert_eq!(
            client.nonce_of(&account),
            0,
            "the account nonce is untouched"
        );
    }
}

#[test]
fn approve_maker_cannot_be_replayed() {
    let (env, client, v) = setup();
    let a = oa(&v, MAKER);
    try_file_approval(&env, &client, &a["approveMaker"][0]).unwrap();
    try_file_approval(&env, &client, &a["approveMaker"][1]).unwrap();
    assert_eq!(
        try_file_approval(&env, &client, &a["approveMaker"][0]),
        Err(RegistryError::BadNonce)
    );
}

#[test]
fn approve_maker_leg_for_another_registry_is_refused() {
    let (env, client, v) = setup();
    for who in [MAKER, BRIDGER] {
        let a = oa(&v, who);
        assert_eq!(
            try_file_approval(&env, &client, &a["approveMakerOnlySepoliaLeg"]),
            Err(RegistryError::LegMismatch)
        );
        try_file_approval(&env, &client, &a["approveMakerOnlyStellarLeg"]).unwrap();
    }
}

#[test]
fn approve_maker_is_per_maker() {
    let (env, client, v) = setup();
    let a = oa(&v, BRIDGER);
    let account = bn::<32>(&env, &a["account"]);
    try_file_approval(&env, &client, &a["approveOtherMaker"]).unwrap();
    assert!(client.is_approved_maker(&account, &maker_id(&env, &v, "other")));
    assert!(!client.is_approved_maker(&account, &maker_id(&env, &v, "approved")));
    // Each pair keeps its own nonce.
    try_file_approval(&env, &client, &a["approveMaker"][0]).unwrap();
    assert!(client.is_approved_maker(&account, &maker_id(&env, &v, "approved")));
}

#[test]
fn approve_maker_pause_refuses_approval_not_withdrawal() {
    let (env, client, v) = setup();
    let a = oa(&v, MAKER);
    client.pause();
    assert_eq!(
        try_file_approval(&env, &client, &a["approveMaker"][0]),
        Err(RegistryError::ContractPaused)
    );
    client.unpause();
    try_file_approval(&env, &client, &a["approveMaker"][0]).unwrap();
    client.pause();
    try_file_approval(&env, &client, &a["approveMaker"][1]).unwrap();
    assert_eq!(
        try_file_approval(&env, &client, &a["approveMaker"][2]),
        Err(RegistryError::ContractPaused)
    );
}

#[test]
fn approve_maker_deadline() {
    let (env, client, v) = setup();
    let e = &oa(&v, MAKER)["approveMaker"][0];
    env.ledger().set_timestamp(DEADLINE + 1);
    assert_eq!(
        try_file_approval(&env, &client, e),
        Err(RegistryError::DeadlineExpired)
    );
    env.ledger().set_timestamp(DEADLINE - MAX_TTL - 1);
    assert_eq!(
        try_file_approval(&env, &client, e),
        Err(RegistryError::DeadlineTooFar)
    );
    env.ledger().set_timestamp(DEADLINE);
    try_file_approval(&env, &client, e).unwrap();
}

/// An account approves as itself by `require_auth`, with no signed message (G-account or contract).
#[test]
fn approve_maker_by_stellar_auth() {
    let (env, client, v) = setup();
    let owner = maker_owner(&env, &v);
    let account = bn::<32>(&env, &oa(&v, MAKER)["account"]);
    let maker = maker_id(&env, &v, "approved");
    client.approve_maker(
        &account,
        &maker,
        &true,
        &OwnerAuth::Stellar(owner),
        &0,
        &DEADLINE,
    );
    assert!(client.is_approved_maker(&account, &maker));
    assert_eq!(
        client.try_approve_maker(
            &account,
            &maker,
            &false,
            &OwnerAuth::Stellar(Address::generate(&env)),
            &1,
            &DEADLINE,
        ),
        Err(Ok(RegistryError::OwnerMismatch))
    );
}

#[test]
fn revoke_drops_every_approval() {
    let (env, client, v) = setup();
    idle_guard(&env, &client); // a revoke with live slots asks the guards (14c)
    let account = slot_account(&env, &v, MAKER);
    register_slot(&env, &client, &v, MAKER, 0);
    let a = oa(&v, MAKER);
    try_file_approval(&env, &client, &a["approveMaker"][0]).unwrap();
    let maker = maker_id(&env, &v, "approved");
    assert!(client.is_approved_maker(&account, &maker));

    client.revoke(&account, &signed(&env, &a["revoke"][1]), &1);
    assert_eq!(client.approval_generation(&account), 1);
    assert!(
        !client.is_approved_maker(&account, &maker),
        "revoke starts the account over"
    );

    try_file_approval(&env, &client, &a["approveMaker"][1]).unwrap();
    try_file_approval(&env, &client, &a["approveMaker"][2]).unwrap();
    assert!(client.is_approved_maker(&account, &maker));
}

// ---- 2.7 plan 12 C: the re-pin consent and the per-slot expiry ----

fn try_file_repin(
    env: &Env,
    client: &BlsKeyRegistryClient,
    e: &serde_json::Value,
) -> Result<(), RegistryError> {
    let legs = legs_of(env, e);
    let nonce = legs.get(0).unwrap().nonce;
    let slot = |k: &str| e[k].as_str().unwrap().parse::<u32>().unwrap();
    match client.try_approve_repin(
        &bn::<32>(env, &e["account"]),
        &bn::<32>(env, &e["orderHash"]),
        &slot("fromSlot"),
        &slot("toSlot"),
        &signed(env, e),
        &nonce,
    ) {
        Ok(Ok(())) => Ok(()),
        Err(Ok(err)) => Err(err),
        other => panic!("unexpected: {other:?}"),
    }
}

/// Both owner schemes consent to 0 -> 1, then 1 -> 2, at the (account, order) pair's own nonce; the
/// text and the EIP-712 digest are the generator's byte for byte; a replay is refused.
#[test]
fn approve_repin_both_schemes_in_order_no_replay() {
    let (env, client, v) = setup();
    let order = bn::<32>(&env, &v["ownerAuth"]["_meta"]["repinOrder"]);
    for who in [MAKER, BRIDGER] {
        let a = oa(&v, who);
        let account = bn::<32>(&env, &a["account"]);
        assert_eq!(client.repin_approval(&account, &order), (0, 0, 0));
        try_file_repin(&env, &client, &a["repin"][0]).unwrap();
        assert_eq!(client.repin_approval(&account, &order), (0, 1, 1));
        try_file_repin(&env, &client, &a["repin"][1]).unwrap();
        assert_eq!(client.repin_approval(&account, &order), (1, 2, 2));
        assert_eq!(
            try_file_repin(&env, &client, &a["repin"][0]),
            Err(RegistryError::BadNonce)
        );
        assert_eq!(
            client.nonce_of(&account),
            0,
            "the account nonce is untouched"
        );
    }
}

/// `expired_at` reads the recorded expiry: a kill names 1 but is stamped at the kill.
#[test]
fn expired_at_is_the_kill_stamp_not_the_named_date() {
    let (env, client, v) = setup();
    let account = slot_account(&env, &v, MAKER);
    register_slot(&env, &client, &v, MAKER, 0);
    register_slot(&env, &client, &v, MAKER, 1);
    assert_eq!(client.expired_at(&account, &0), 0, "unbounded");
    let killed_at = env.ledger().timestamp();
    set_valid_until(&env, &client, &v, MAKER, 0, true);
    assert_eq!(
        client.lookup(&account, &0).unwrap().valid_until,
        1,
        "the kill names 1"
    );
    assert_eq!(
        client.expired_at(&account, &0),
        killed_at,
        "but expired at the kill"
    );
    assert_eq!(
        client.expired_at(&account, &1),
        0,
        "the other slot is untouched"
    );
}

// ---- One KeySetup signature; key-setup-bundle.json (the EVM suite reads it too) ----

const BUNDLES: &str = include_str!("../../../../test-vectors/key-setup-bundle.json");

fn bundle_sig(env: &Env, b: &serde_json::Value, entry: &serde_json::Value) -> OwnerSig {
    let s = &entry["soroban"];
    let list = |k: &str| {
        let mut out = Vec::new(env);
        for h in s[k].as_array().unwrap() {
            out.push_back(bn::<32>(env, h));
        }
        out
    };
    let mut pieces = Vec::new(env);
    for p in s["pieces"].as_array().unwrap() {
        pieces.push_back(Bytes::from_slice(env, &hexval(p)));
    }
    let proof = SetupProof {
        secret: bn::<32>(env, &s["secret"]),
        index: s["index"].as_u64().unwrap() as u32,
        registers: list("registers"),
        stops: list("stops"),
        pieces,
    };
    if b["scheme"] == "sep53" {
        OwnerSig::Sep53Bundle(bn::<64>(env, &b["sig"]), proof)
    } else {
        OwnerSig::Secp256k1Bundle(bn::<65>(env, &b["sig"]), proof)
    }
}

/// Registers slot 0 from the bundle and slot 1 from its plain vector; returns (account, slot 0 id).
fn bundle_setup(
    env: &Env,
    client: &BlsKeyRegistryClient,
    v: &serde_json::Value,
    who: &str,
    b: &serde_json::Value,
) -> (BytesN<32>, u32) {
    let account = bn::<32>(env, &b["account"]);
    let r = slot_reg(v, who, 0);
    let s0 = client.register(
        &account,
        &signed_with(
            env,
            legs_of(env, &b["register"]),
            bundle_sig(env, b, &b["register"]),
        ),
        &bn::<96>(env, &r["pkNative"]),
        &bn::<192>(env, &r["pop"]),
        &0,
        &b["register"]["deadline"].as_str().unwrap().parse().unwrap(),
    );
    register_slot(env, client, v, who, 1);
    (account, s0)
}

fn bundle_stop(
    env: &Env,
    client: &BlsKeyRegistryClient,
    account: &BytesN<32>,
    b: &serde_json::Value,
    entry: &serde_json::Value,
) -> Result<(), RegistryError> {
    match client.try_set_valid_until(
        account,
        &signed_with(env, Vec::new(env), bundle_sig(env, b, entry)),
        &bn::<32>(env, &entry["keyCommitment"]),
        &1,
    ) {
        Ok(_) => Ok(()),
        Err(Ok(e)) => Err(e),
        Err(Err(_)) => Err(RegistryError::OwnerMismatch),
    }
}

fn one_signature_for_all(who: &str, actor: &str) {
    let (env, client, v) = setup();
    let all: serde_json::Value = serde_json::from_str(BUNDLES).unwrap();
    let b = &all[actor];
    let (account, s0) = bundle_setup(&env, &client, &v, who, b);
    bundle_stop(&env, &client, &account, b, &b["stops"][1]).unwrap();
    bundle_stop(&env, &client, &account, b, &b["stops"][0]).unwrap();
    assert_eq!(client.lookup(&account, &s0).unwrap().valid_until, 1);
    assert_eq!(client.lookup(&account, &(s0 + 1)).unwrap().valid_until, 1);
}

#[test]
fn sandbox_bundle_secp_registers_and_files_both_stops() {
    one_signature_for_all(BRIDGER, "bridger");
}

#[test]
fn sandbox_bundle_sep53_registers_and_files_both_stops() {
    one_signature_for_all(MAKER, "maker");
}

fn stop_needs_secret(who: &str, actor: &str) {
    let (env, client, v) = setup();
    let all: serde_json::Value = serde_json::from_str(BUNDLES).unwrap();
    let b = &all[actor];
    let (account, _) = bundle_setup(&env, &client, &v, who, b);
    assert_eq!(
        bundle_stop(&env, &client, &account, b, &b["stopWrongSecret"]),
        Err(RegistryError::BundleMismatch)
    );
    // nor is stop 1's proof good for key 0
    let mut other = b["stops"][1].clone();
    other["keyCommitment"] = b["stops"][0]["keyCommitment"].clone();
    assert_eq!(
        bundle_stop(&env, &client, &account, b, &other),
        Err(RegistryError::BundleMismatch)
    );
}

#[test]
fn sandbox_bundle_secp_stop_without_secret_refused() {
    stop_needs_secret(BRIDGER, "bridger");
}

#[test]
fn sandbox_bundle_sep53_stop_without_secret_refused() {
    stop_needs_secret(MAKER, "maker");
}

/// Review: an ed25519 setup lists only registrations and stops, as the EVM text bundle (an allow is its own signature).
#[test]
fn sandbox_bundle_sep53_text_refuses_other_kinds() {
    let (env, client, _v) = setup();
    let account = BytesN::from_array(&env, &[7u8; 32]);
    let legs: Vec<KeyLeg> = Vec::new(&env);
    let proof = |own: Bytes| {
        let mut pieces = Vec::new(&env);
        pieces.push_back(own);
        crate::owner::SetupProof {
            secret: BytesN::from_array(&env, &[0u8; 32]),
            index: 0,
            registers: Vec::new(&env),
            stops: Vec::new(&env),
            pieces,
        }
    };
    env.as_contract(&client.address, || {
        let reg = KeyMessage::Register {
            key_commitment: BytesN::from_array(&env, &[1u8; 32]),
            nonce: 0,
            deadline: 1,
        };
        let own = crate::owner::text(&env, &account, &legs, &reg);
        assert!(crate::owner::setup_text(&env, &account, &legs, &reg, &proof(own)).is_ok());
        for msg in [
            KeyMessage::Revoke { nonce: 0 },
            KeyMessage::Cancel { nonce: 0 },
            KeyMessage::ApproveMaker {
                maker: BytesN::from_array(&env, &[2u8; 32]),
                approved: true,
                nonce: 0,
                deadline: 1,
            },
        ] {
            let own = crate::owner::text(&env, &account, &legs, &msg);
            assert_eq!(
                crate::owner::setup_text(&env, &account, &legs, &msg, &proof(own)).err(),
                Some(RegistryError::BundleMismatch)
            );
        }
    });
}

/// D6: a secp setup lists registrations and stops only; an approval in a bundle is refused (it's its own signature).
#[test]
fn sandbox_bundle_secp_refuses_an_approval() {
    let (env, client, _v) = setup();
    let account = BytesN::from_array(&env, &[7u8; 32]);
    let own = [9u8; 32];
    let mut listed = Vec::new(&env);
    listed.push_back(BytesN::from_array(&env, &own));
    let proof = crate::owner::SetupProof {
        secret: BytesN::from_array(&env, &[0u8; 32]),
        index: 0,
        registers: listed.clone(),
        stops: listed,
        pieces: Vec::new(&env),
    };
    env.as_contract(&client.address, || {
        let reg = KeyMessage::Register {
            key_commitment: BytesN::from_array(&env, &[1u8; 32]),
            nonce: 0,
            deadline: 1,
        };
        assert!(crate::owner::setup_digest(&env, &account, &reg, &own, &proof).is_ok());
        let allow = KeyMessage::ApproveMaker {
            maker: BytesN::from_array(&env, &[2u8; 32]),
            approved: true,
            nonce: 0,
            deadline: 1,
        };
        assert_eq!(
            crate::owner::setup_digest(&env, &account, &allow, &own, &proof).err(),
            Some(RegistryError::BundleMismatch)
        );
    });
}

/// Review: an EVM account (12 zero bytes, then 20) never takes an ed25519 bundle.
#[test]
fn sandbox_bundle_sep53_refuses_a_padded_evm_account() {
    let (env, client, _v) = setup();
    let all: serde_json::Value = serde_json::from_str(BUNDLES).unwrap();
    let b = &all["maker"];
    let mut padded = [0u8; 32];
    padded[12..].copy_from_slice(&[0x5bu8; 20]);
    let account = BytesN::from_array(&env, &padded);
    let entry = &b["stops"][1];
    let auth = signed_with(&env, Vec::new(&env), bundle_sig(&env, b, entry));
    let msg = KeyMessage::Retire {
        key_commitment: bn::<32>(&env, &entry["keyCommitment"]),
        valid_until: 1,
    };
    env.as_contract(&client.address, || {
        assert_eq!(
            crate::owner::check_owner(&env, &account, auth, msg).err(),
            Some(RegistryError::OwnerMismatch)
        );
    });
}

/// The host traps on a point it can't decode, that is off the curve or outside the subgroup. The
/// registry names each one `InvalidPop`, for the key and for the proof of possession.
#[test]
fn a_bad_curve_point_is_invalid_pop_not_a_trap() {
    const G1_OUTSIDE_SUBGROUP: &str = "0000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000040a989badd40d6212b33cffc3f3763e9bc760f988c9926b26da9dd85e928483446346b8ed00e1de5d5ea93e354abe706c";
    const G2_OUTSIDE_SUBGROUP: &str = "000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000002172e93db764a8400a7d5071b6b6f5de0da2f0f4a063119abca014006b7c40a2cfe291a1924e65db0d6d0fcfbf3bf3d5c18c6b864ae17dc9da64203ffefb966306425a7bc6aeb7c75247438372716284a4173830420cd476ba1a365b95bfcec38";
    let (env, client, v) = setup();
    let r = reg(&v, "makerOnStellarTestnet");
    let account = bn::<32>(&env, &r["account"]);
    let owner = OwnerAuth::Stellar(maker_owner(&env, &v));
    let pk = bn::<96>(&env, &r["pkNative"]).to_array();
    let pop = bn::<192>(&env, &r["pop"]).to_array();

    fn bad<const N: usize>(good: [u8; N], outside: &str) -> std::vec::Vec<(&'static str, [u8; N])> {
        let mut off_curve = good;
        off_curve[N - 1] ^= 1;
        let mut x_is_prime = good;
        x_is_prime[..48].copy_from_slice(&FP_MODULUS);
        let mut y_too_big = good;
        y_too_big[N - 48..].fill(0xff);
        let mut flagged = good;
        flagged[0] |= 0x80;
        let mut identity = [0u8; N];
        identity[0] = 0x40;
        std::vec![
            ("off the curve", off_curve),
            ("x is the prime", x_is_prime),
            ("y above the prime", y_too_big),
            ("compression flag", flagged),
            ("all zero", [0u8; N]),
            ("identity", identity),
            (
                "outside the subgroup",
                hex::decode(outside).unwrap().try_into().unwrap()
            ),
        ]
    }
    let register = |pk: &[u8; 96], pop: &[u8; 192]| {
        client.try_register(
            &account,
            &owner,
            &BytesN::from_array(&env, pk),
            &BytesN::from_array(&env, pop),
            &0,
            &DEADLINE,
        )
    };
    for (name, key) in bad(pk, G1_OUTSIDE_SUBGROUP) {
        let want = if name == "identity" {
            RegistryError::IdentityKey
        } else {
            RegistryError::InvalidPop
        };
        assert_eq!(register(&key, &pop), Err(Ok(want)), "key: {name}");
    }
    for (name, proof) in bad(pop, G2_OUTSIDE_SUBGROUP) {
        assert_eq!(
            register(&pk, &proof),
            Err(Ok(RegistryError::InvalidPop)),
            "proof: {name}"
        );
    }
    assert!(register(&pk, &pop).is_ok(), "the good pair still registers");
}

// =============================================================================
// commitment_as_of: the key an order opened under settles it
// =============================================================================

/// A kill answers for every order opened before it or in its own second, and for none opened
/// after it, whenever the question is asked.
#[test]
fn commitment_as_of_a_kill_keeps_the_orders_opened_before_it() {
    let (env, client, v) = setup();
    let account = slot_account(&env, &v, MAKER);
    register_slot(&env, &client, &v, MAKER, 0);
    let want = slot_commitment(&env, &v, MAKER, 0);
    assert_eq!(client.commitment_as_of(&account, &0, &T0), want, "live");

    let killed = T0 + 100;
    env.ledger().set_timestamp(killed);
    set_valid_until(&env, &client, &v, MAKER, 0, true);
    assert_eq!(client.expired_at(&account, &0), killed);
    env.ledger().set_timestamp(killed + 86_400); // asked long after the kill
    assert_eq!(client.commitment_as_of(&account, &0, &(killed - 1)), want);
    assert_eq!(
        client.commitment_as_of(&account, &0, &killed),
        want,
        "an order opened in the kill's own second still settles"
    );
    assert_eq!(
        client.try_commitment_as_of(&account, &0, &(killed + 1)),
        Err(Ok(RegistryError::SlotExpired))
    );
    // The live view is unchanged: the slot is dead now.
    assert_eq!(
        client.try_commitment_at(&account, &0),
        Err(Ok(RegistryError::SlotExpired))
    );
}

/// A slot that times out at its own `valid_until` reads the same way: that second is the last one it answers for.
#[test]
fn commitment_as_of_a_timed_out_slot_boundary() {
    let (env, client, v) = setup();
    let account = slot_account(&env, &v, MAKER);
    register_slot(&env, &client, &v, MAKER, 0);
    set_valid_until(&env, &client, &v, MAKER, 0, false);
    let g = grace_ts(&v);
    env.ledger().set_timestamp(g + 10);
    assert_eq!(
        client.commitment_as_of(&account, &0, &(g - 1)),
        slot_commitment(&env, &v, MAKER, 0)
    );
    // The expiry's own second still answers; the second after it does not.
    assert_eq!(
        client.commitment_as_of(&account, &0, &g),
        slot_commitment(&env, &v, MAKER, 0)
    );
    assert_eq!(
        client.try_commitment_as_of(&account, &0, &(g + 1)),
        Err(Ok(RegistryError::SlotExpired))
    );
}

#[test]
fn commitment_as_of_an_unknown_slot_is_refused() {
    let (env, client, v) = setup();
    let account = slot_account(&env, &v, MAKER);
    assert_eq!(
        client.try_commitment_as_of(&account, &0, &T0),
        Err(Ok(RegistryError::NoSuchSlot))
    );
    register_slot(&env, &client, &v, MAKER, 0);
    assert_eq!(
        client.try_commitment_as_of(&account, &1, &T0),
        Err(Ok(RegistryError::NoSuchSlot))
    );
}
