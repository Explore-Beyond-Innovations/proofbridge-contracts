//! Scout findings on the AdManager: rows AM-1 to AM-3 of `stellar/tests/scout/README.md`.
//! The escrow runs for real; the contracts around it (registry, tree, verifiers, dispute module)
//! are small stand-ins that always agree, so only the escrow's own arithmetic is under test.

#![cfg(test)]

extern crate std;

use std::vec::Vec as StdVec;

use soroban_sdk::{
    contract, contractimpl,
    testutils::{Address as _, Ledger as _},
    token::{StellarAssetClient, TokenClient},
    Address, Bytes, BytesN, Env, String, U256,
};

use proofbridge_core::types::{DisputeOutcome, RouteTiming};

use crate::errors::AdManagerError;
use crate::storage;
use crate::types::{OrderParams, Status};
use crate::{AdManagerContract, AdManagerContractClient};

// =============================================================================
// Stand-ins
// =============================================================================

#[contract]
pub struct YesRegistry;
#[contractimpl]
impl YesRegistry {
    pub fn has_usable_slot(_env: Env, _account: BytesN<32>) -> bool {
        true
    }
    pub fn is_approved_maker(_env: Env, _account: BytesN<32>, _maker: BytesN<32>) -> bool {
        true
    }
    pub fn commitment_at(env: Env, _account: BytesN<32>, _slot_id: u32) -> BytesN<32> {
        BytesN::from_array(&env, &[1u8; 32])
    }
}

#[contract]
pub struct YesTree;
#[contractimpl]
impl YesTree {
    pub fn append_order_hash(
        _env: Env,
        _manager: Address,
        _order_hash: BytesN<32>,
        _side: u32,
    ) -> bool {
        true
    }
}

#[contract]
pub struct YesVerifier;
#[contractimpl]
impl YesVerifier {
    pub fn verify_proof(_env: Env, _public_inputs: Bytes, _proof_bytes: Bytes) {}
    pub fn is_root_valid(
        _env: Env,
        _source_chain_id: u128,
        _root: BytesN<32>,
        _metadata: Bytes,
    ) -> bool {
        true
    }
}

/// A dispute module that takes any objection and answers "no" at once.
#[contract]
pub struct NoDisputes;
#[contractimpl]
impl NoDisputes {
    #[allow(clippy::too_many_arguments)]
    pub fn open_dispute(
        _env: Env,
        _escrow: Address,
        _order_hash: BytesN<32>,
        _peer_chain_id: u128,
        _filer: Address,
        _evidence: BytesN<32>,
        _token: Address,
        _amount: u128,
    ) -> u128 {
        1
    }
    pub fn settle_bond(_env: Env, _escrow: Address, _order_hash: BytesN<32>, _to: Option<Address>) {
    }
    pub fn outcome_of(
        _env: Env,
        _order_hash: BytesN<32>,
    ) -> (DisputeOutcome, bool, Option<Address>) {
        (DisputeOutcome::MutualRefund, true, None)
    }
    pub fn challenge_deadline_of(_env: Env, _order_hash: BytesN<32>) -> u64 {
        0
    }
    pub fn extension_window(_env: Env, _order_hash: BytesN<32>) -> (u64, u64) {
        (0, 0)
    }
}

// =============================================================================
// Harness
// =============================================================================

const ORDER_CHAIN: u128 = 1;
const T0: u64 = 1_800_000_000;
const BUFFER: u64 = 3_600;
const LP_BPS: u32 = 100;
const PROTOCOL_BPS: u32 = 50;
const RECIPIENT: [u8; 32] = [0x51; 32];
const POOL: [u8; 32] = [0x52; 32];

struct World {
    env: Env,
    client: AdManagerContractClient<'static>,
    token: Address,
    token_id: BytesN<32>,
    order_token: BytesN<32>,
    salt: u32,
}

fn id_of(env: &Env, a: &Address) -> BytesN<32> {
    proofbridge_core::eip712::address_to_bytes32(env, a)
}

fn world(with_fees: bool) -> World {
    let env = Env::default();
    env.mock_all_auths();
    env.ledger().set_timestamp(T0);
    env.cost_estimate().budget().reset_unlimited();
    let admin = Address::generate(&env);
    let verifier = env.register(YesVerifier, ());
    let tree = env.register(YesTree, ());
    let w_native = env
        .register_stellar_asset_contract_v2(Address::generate(&env))
        .address();
    let token = env
        .register_stellar_asset_contract_v2(Address::generate(&env))
        .address();
    let id = env.register(
        AdManagerContract,
        (admin, verifier.clone(), tree, w_native, 2_000_000_002u128),
    );
    let client = AdManagerContractClient::new(&env, &id);
    let token_id = id_of(&env, &token);
    let order_token = BytesN::from_array(&env, &[0xBB; 32]);
    client.set_chain(&ORDER_CHAIN, &BytesN::from_array(&env, &[0xFF; 32]));
    client.set_token_route(&token_id, &order_token, &ORDER_CHAIN);
    client.set_key_registry(&env.register(YesRegistry, ()));
    client.set_route_timing(
        &ORDER_CHAIN,
        &RouteTiming {
            min_window: 0,
            buffer: BUFFER,
        },
    );
    client.set_root_verifier(
        &ORDER_CHAIN,
        &verifier,
        &BytesN::from_array(&env, &[0u8; 32]),
        &Bytes::new(&env),
    );
    client.set_dispute_manager(&env.register(NoDisputes, ()));
    if with_fees {
        client.set_protocol_fee_pool(&BytesN::from_array(&env, &POOL));
        client.set_fee_bps(&LP_BPS, &PROTOCOL_BPS);
    }
    World {
        env,
        client,
        token,
        token_id,
        order_token,
        salt: 0,
    }
}

impl World {
    fn fees(&self) -> (u32, u32) {
        let f = self.client.fee_config();
        (f.lp_bps, f.protocol_bps)
    }

    fn mint(&self, to: &Address, amount: i128) {
        StellarAssetClient::new(&self.env, &self.token).mint(to, &amount);
    }

    /// A maker with `amount` minted and an ad holding all of it.
    fn ad(&mut self, amount: u128) -> (Address, String) {
        let maker = Address::generate(&self.env);
        self.mint(&maker, amount as i128);
        self.salt += 1;
        let ad_id = self.client.create_ad(
            &maker,
            &BytesN::from_array(&self.env, &[self.salt as u8; 32]),
            &self.token_id,
            &amount,
            &ORDER_CHAIN,
            &BytesN::from_array(&self.env, &[0xCC; 32]),
            &id_of(&self.env, &maker),
        );
        (maker, ad_id)
    }

    /// An order of `amount` (in `order_decimals`) against `ad_id`; the token here has 7 decimals.
    fn order(
        &mut self,
        maker: &Address,
        ad_id: &String,
        amount: u128,
        order_decimals: u32,
    ) -> OrderParams {
        self.salt += 1;
        let (lp_fee_bps, protocol_fee_bps) = self.fees();
        OrderParams {
            order_chain_token: self.order_token.clone(),
            ad_chain_token: self.token_id.clone(),
            amount,
            bridger: BytesN::from_array(&self.env, &[0xB1; 32]),
            order_chain_id: ORDER_CHAIN,
            src_order_portal: BytesN::from_array(&self.env, &[0xFF; 32]),
            order_recipient: BytesN::from_array(&self.env, &RECIPIENT),
            ad_id: ad_id.clone(),
            ad_creator: id_of(&self.env, maker),
            ad_recipient: BytesN::from_array(&self.env, &[0xCC; 32]),
            salt: U256::from_u32(&self.env, self.salt),
            order_decimals,
            ad_decimals: 7,
            deadline: self.env.ledger().timestamp() + 1_000,
            ad_settlement_signer: id_of(&self.env, maker),
            lp_fee_bps,
            protocol_fee_bps,
        }
    }

    fn unlock(&self, p: &OrderParams) -> Result<(), AdManagerError> {
        // A small number is below the field order, so it is a canonical nullifier.
        let mut n = [0u8; 32];
        n[28..].copy_from_slice(&p.salt.to_u128().unwrap().to_be_bytes()[12..]);
        let genesis = BytesN::from_array(&self.env, &proofbridge_core::genesis::GENESIS_ROOT);
        match self.client.try_unlock(
            p,
            &BytesN::from_array(&self.env, &n),
            &BytesN::from_array(&self.env, &n),
            &genesis,
            &Bytes::new(&self.env),
            &Bytes::new(&self.env),
        ) {
            Ok(_) => Ok(()),
            Err(e) => Err(e.expect("a host trap, not an escrow error")),
        }
    }

    fn held(&self) -> u128 {
        TokenClient::new(&self.env, &self.token).balance(&self.client.address) as u128
    }

    fn credited(&self) -> u128 {
        let t = &self.token_id;
        self.client
            .claimable(&BytesN::from_array(&self.env, &RECIPIENT), t)
            + self
                .client
                .claimable(&BytesN::from_array(&self.env, &POOL), t)
    }

    fn pass(&self, seconds: u64) {
        self.env
            .ledger()
            .set_timestamp(self.env.ledger().timestamp() + seconds);
    }
}

struct Rng(u64);
impl Rng {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0
    }
    fn below(&mut self, n: u64) -> u64 {
        self.next() % n
    }
}

// =============================================================================
// AM-1: balance and locked
// =============================================================================

/// AM-1: the largest amounts a real token can hold. A Stellar asset balance is an i128, the pull is
/// checked to be exact, and the ad's sums are u128, so no sum can pass the top. Every over-limit
/// call is refused by name; none traps.
#[test]
fn scout_am1_the_largest_token_amounts_never_overflow_an_ad() {
    let mut w = world(true);
    let max = i128::MAX as u128;
    let maker = Address::generate(&w.env);
    w.mint(&maker, i128::MAX);
    let ad_id = w.client.create_ad(
        &maker,
        &BytesN::from_array(&w.env, &[9u8; 32]),
        &w.token_id,
        &(max - 10),
        &ORDER_CHAIN,
        &BytesN::from_array(&w.env, &[0xCC; 32]),
        &id_of(&w.env, &maker),
    );
    w.client.fund_ad(&maker, &ad_id, &10);
    assert_eq!(w.client.get_ad(&ad_id).unwrap().balance, max);

    // More than the maker holds, more than an i128, and the top of u128: all refused by name.
    for amount in [1u128, max, max + 1, u128::MAX] {
        let got = w.client.try_fund_ad(&maker, &ad_id, &amount);
        assert!(matches!(got, Err(Ok(_))), "fund {amount}: {got:?}");
    }
    assert_eq!(w.client.get_ad(&ad_id).unwrap().balance, max);

    // An order whose scaled amount cannot fit: a named error, before any sum.
    let huge = w.order(&maker, &ad_id, u128::MAX, 0);
    assert_eq!(
        w.client.try_lock_for_order(&maker, &huge, &0),
        Err(Ok(AdManagerError::DecimalOverflow))
    );
    let over = w.order(&maker, &ad_id, max + 1, 7);
    assert_eq!(
        w.client.try_lock_for_order(&maker, &over, &0),
        Err(Ok(AdManagerError::InsufficientLiquidity))
    );

    // Lock every unit, then try each exit and one more lock.
    let all = w.order(&maker, &ad_id, max, 7);
    w.client.lock_for_order(&maker, &all, &0);
    let ad = w.client.get_ad(&ad_id).unwrap();
    assert_eq!((ad.balance, ad.locked), (max, max));
    assert_eq!(w.client.available_liquidity(&ad_id), 0);
    assert_eq!(
        w.client.try_withdraw_from_ad(&maker, &ad_id, &1, &maker),
        Err(Ok(AdManagerError::InsufficientLiquidity))
    );
    assert_eq!(
        w.client.try_close_ad(&maker, &ad_id, &maker),
        Err(Ok(AdManagerError::ActiveLocks))
    );
    let one = w.order(&maker, &ad_id, 1, 7);
    assert_eq!(
        w.client.try_lock_for_order(&maker, &one, &0),
        Err(Ok(AdManagerError::InsufficientLiquidity))
    );

    // Pay it out with both fees on: the LP fee stays in the ad, the rest leaves it.
    assert_eq!(w.unlock(&all), Ok(()));
    let ad = w.client.get_ad(&ad_id).unwrap();
    let (lp, protocol) = proofbridge_core::fees::split_fee(max, LP_BPS, PROTOCOL_BPS);
    assert_eq!((ad.balance, ad.locked), (lp, 0));
    assert_eq!(w.credited(), max - lp, "net and protocol fee, credited");
    assert_eq!(
        w.client
            .claimable(&BytesN::from_array(&w.env, &POOL), &w.token_id),
        protocol
    );
    assert_eq!(
        w.held(),
        max,
        "nothing left the escrow yet: the recipient has no trustline"
    );
}

/// AM-1: every exit of a lock releases it exactly once. A second unlock, cancel or dispute finalize
/// on the same order is refused by name, so `locked` can never be taken below zero.
#[test]
fn scout_am1_a_lock_is_released_exactly_once() {
    let mut w = world(true);
    let (maker, ad_id) = w.ad(1_000_000);

    // Paid out.
    let a = w.order(&maker, &ad_id, 300_000, 7);
    let hash_a = w.client.lock_for_order(&maker, &a, &0);
    assert_eq!(w.unlock(&a), Ok(()));
    assert_eq!(w.unlock(&a), Err(AdManagerError::NullifierUsed));
    assert_eq!(
        w.client.try_finalize_cancel(&a),
        Err(Ok(AdManagerError::NotClaimed))
    );
    assert_eq!(
        w.client.try_claim_cancel(&a),
        Err(Ok(AdManagerError::NotClaimable))
    );
    assert_eq!(w.client.get_order_status(&hash_a), Status::Filled);

    // Cancelled after the wait.
    let b = w.order(&maker, &ad_id, 200_000, 7);
    w.client.lock_for_order(&maker, &b, &0);
    assert_eq!(
        w.client.try_claim_cancel(&b),
        Err(Ok(AdManagerError::TooEarly))
    );
    w.pass(1_000);
    w.client.claim_cancel(&b);
    assert_eq!(
        w.client.try_finalize_cancel(&b),
        Err(Ok(AdManagerError::TooEarly))
    );
    w.pass(BUFFER);
    w.client.finalize_cancel(&b);
    assert_eq!(
        w.client.try_finalize_cancel(&b),
        Err(Ok(AdManagerError::NotClaimed))
    );
    assert_eq!(w.unlock(&b), Err(AdManagerError::OrderNotOpen));

    // Disputed, answered "no", then finalized.
    let c = w.order(&maker, &ad_id, 100_000, 7);
    w.client.lock_for_order(&maker, &c, &0);
    w.pass(1_000);
    w.client.dispute(
        &c,
        &Address::generate(&w.env),
        &BytesN::from_array(&w.env, &[3u8; 32]),
    );
    assert_eq!(
        w.client.try_finalize_cancel(&c),
        Err(Ok(AdManagerError::NotClaimed))
    );
    w.pass(BUFFER);
    w.client.finalize_dispute(&c);
    assert_eq!(
        w.client.try_finalize_dispute(&c),
        Err(Ok(AdManagerError::NotClaimable))
    );
    assert_eq!(
        w.client.try_finalize_cancel(&c),
        Err(Ok(AdManagerError::NotClaimed))
    );

    let ad = w.client.get_ad(&ad_id).unwrap();
    let lp = proofbridge_core::fees::bps_of(300_000, LP_BPS);
    assert_eq!((ad.balance, ad.locked), (1_000_000 - 300_000 + lp, 0));
    assert_eq!(w.client.in_flight_of(&id_of(&w.env, &maker)), 0);
}

#[derive(Clone, Copy, PartialEq, Debug)]
enum Fate {
    Open,
    Done,
}

/// AM-1: 600 random steps over two ads: fund, withdraw, lock, pay out, cancel, replay, close. After
/// every step the ad's `balance` and `locked` equal a model kept beside it, `locked <= balance`, and
/// the tokens the escrow holds equal every ad balance plus every credit. No step traps.
#[test]
fn scout_am1_random_sequences_keep_locked_within_balance() {
    for seed in [0x5eed_0001u64, 0x5eed_0002, 0x5eed_0003] {
        let mut w = world(true);
        let mut rng = Rng(seed);
        let mut ads: StdVec<(Address, String, u128, u128, bool)> = StdVec::new(); // maker, id, balance, locked, open
        for _ in 0..2 {
            let (maker, id) = w.ad(50_000);
            ads.push((maker, id, 50_000, 0, true));
        }
        let mut orders: StdVec<(OrderParams, usize, u128, Fate)> = StdVec::new();
        let mut credited = 0u128;

        for step in 0..200 {
            let i = rng.below(2) as usize;
            let (maker, ad_id) = (ads[i].0.clone(), ads[i].1.clone());
            let avail = ads[i].2 - ads[i].3;
            match rng.below(8) {
                0 => {
                    let amount = 1 + rng.below(5_000) as u128;
                    w.mint(&maker, amount as i128);
                    let got = w.client.try_fund_ad(&maker, &ad_id, &amount);
                    if ads[i].4 {
                        assert!(got.is_ok(), "seed {seed} step {step}: fund {got:?}");
                        ads[i].2 += amount;
                    } else {
                        assert_eq!(got, Err(Ok(AdManagerError::AdClosed)));
                    }
                }
                1 => {
                    let amount = rng.below(avail as u64 + 3) as u128;
                    let got = w
                        .client
                        .try_withdraw_from_ad(&maker, &ad_id, &amount, &maker);
                    if amount > 0 && amount <= avail {
                        assert!(got.is_ok(), "seed {seed} step {step}: withdraw {got:?}");
                        ads[i].2 -= amount;
                    } else {
                        assert!(
                            matches!(got, Err(Ok(_))),
                            "seed {seed} step {step}: withdraw {got:?}"
                        );
                    }
                }
                2 | 3 => {
                    // Order decimals 6 or 7 against a 7-decimal token: scaled by 10 or by 1.
                    let dec = 6 + rng.below(2) as u32;
                    let scale = if dec == 6 { 10 } else { 1 };
                    let amount = 1 + rng.below(avail as u64 / scale as u64 + 3) as u128;
                    let p = w.order(&maker, &ad_id, amount, dec);
                    let got = w.client.try_lock_for_order(&maker, &p, &0);
                    if ads[i].4 && amount * scale <= avail {
                        assert!(got.is_ok(), "seed {seed} step {step}: lock {got:?}");
                        ads[i].3 += amount * scale;
                        orders.push((p, i, amount * scale, Fate::Open));
                    } else {
                        assert!(
                            matches!(got, Err(Ok(_))),
                            "seed {seed} step {step}: lock {got:?}"
                        );
                    }
                }
                4 | 5 => {
                    // Pay out an open order, if it is still before its deadline.
                    if let Some(k) = orders.iter().position(|o| o.3 == Fate::Open) {
                        let (p, j, a, _) = orders[k].clone();
                        let got = w.unlock(&p);
                        if w.env.ledger().timestamp() < p.deadline {
                            assert_eq!(got, Ok(()), "seed {seed} step {step}");
                            let (lp, _) =
                                proofbridge_core::fees::split_fee(a, LP_BPS, PROTOCOL_BPS);
                            ads[j].3 -= a;
                            ads[j].2 -= a - lp;
                            credited += a - lp;
                            orders[k].3 = Fate::Done;
                        } else {
                            assert_eq!(got, Err(AdManagerError::OrderExpired));
                        }
                    }
                }
                6 => {
                    // Run the clock past the oldest open order's deadline and cancel it.
                    if let Some(k) = orders.iter().position(|o| o.3 == Fate::Open) {
                        let (p, j, a, _) = orders[k].clone();
                        let now = w.env.ledger().timestamp();
                        if now < p.deadline {
                            w.pass(p.deadline - now);
                        }
                        w.client.claim_cancel(&p);
                        w.pass(BUFFER);
                        w.client.finalize_cancel(&p);
                        ads[j].3 -= a;
                        orders[k].3 = Fate::Done;
                    }
                }
                _ => {
                    // Replay every exit on a finished order, then try to close the ad.
                    if let Some(k) = orders.iter().position(|o| o.3 == Fate::Done) {
                        let p = orders[k].0.clone();
                        assert!(w.unlock(&p).is_err());
                        assert!(matches!(w.client.try_finalize_cancel(&p), Err(Ok(_))));
                        assert!(matches!(w.client.try_finalize_dispute(&p), Err(Ok(_))));
                        assert!(matches!(w.client.try_claim_cancel(&p), Err(Ok(_))));
                    }
                    if rng.below(6) == 0 {
                        let got = w.client.try_close_ad(&maker, &ad_id, &maker);
                        if ads[i].3 == 0 {
                            assert!(got.is_ok(), "seed {seed} step {step}: close {got:?}");
                            ads[i].2 = 0;
                            ads[i].4 = false;
                        } else {
                            assert_eq!(got, Err(Ok(AdManagerError::ActiveLocks)));
                        }
                    }
                }
            }
            let mut total = 0u128;
            for (_, id, balance, locked, open) in ads.iter() {
                let ad = w.client.get_ad(id).unwrap();
                assert_eq!(
                    (ad.balance, ad.locked, ad.open),
                    (*balance, *locked, *open),
                    "seed {seed} step {step}"
                );
                assert!(ad.locked <= ad.balance);
                assert_eq!(w.client.available_liquidity(id), balance - locked);
                total += balance;
            }
            assert_eq!(w.credited(), credited, "seed {seed} step {step}");
            assert_eq!(
                w.held(),
                total + credited,
                "seed {seed} step {step}: tokens held"
            );
        }
    }
}

// =============================================================================
// AM-2, AM-3: counters
// =============================================================================

/// AM-2: the open-order counter at its maximum. The lock traps and nothing is written. It counts one
/// signer's open locks, so reaching it needs 2^64 locks open at once for that signer.
#[test]
fn scout_am2_open_order_counter_at_the_maximum_traps() {
    let mut w = world(false);
    let (maker, ad_id) = w.ad(1_000);
    let signer = id_of(&w.env, &maker);
    w.env.as_contract(&w.client.address, || {
        storage::set_in_flight(&w.env, &signer, u64::MAX)
    });
    let p = w.order(&maker, &ad_id, 10, 7);
    assert!(matches!(
        w.client.try_lock_for_order(&maker, &p, &0),
        Err(Err(_))
    ));
    let ad = w.client.get_ad(&ad_id).unwrap();
    assert_eq!((ad.balance, ad.locked), (1_000, 0));
    assert_eq!(w.client.in_flight_of(&signer), u64::MAX);
    // One below the maximum still locks, and another maker is not affected.
    w.env.as_contract(&w.client.address, || {
        storage::set_in_flight(&w.env, &signer, u64::MAX - 1)
    });
    w.client.lock_for_order(&maker, &p, &0);
    assert_eq!(w.client.in_flight_of(&signer), u64::MAX);
    let (maker2, ad2) = w.ad(1_000);
    let q = w.order(&maker2, &ad2, 10, 7);
    w.client.lock_for_order(&maker2, &q, &0);
}

/// AM-2: the counter goes up by one per lock and down by one per exit, and never below zero.
#[test]
fn scout_am2_open_order_counter_follows_locks_and_exits() {
    let mut w = world(false);
    let (maker, ad_id) = w.ad(1_000);
    let signer = id_of(&w.env, &maker);
    let a = w.order(&maker, &ad_id, 10, 7);
    let b = w.order(&maker, &ad_id, 10, 7);
    w.client.lock_for_order(&maker, &a, &0);
    w.client.lock_for_order(&maker, &b, &0);
    assert_eq!(w.client.in_flight_of(&signer), 2);
    assert!(w.client.has_open_positions(&signer));
    assert_eq!(w.unlock(&a), Ok(()));
    assert_eq!(w.client.in_flight_of(&signer), 1);
    w.pass(1_000);
    w.client.claim_cancel(&b);
    w.pass(BUFFER);
    w.client.finalize_cancel(&b);
    assert_eq!(w.client.in_flight_of(&signer), 0);
    assert!(!w.client.has_open_positions(&signer));
}

/// AM-3: the key-registry epoch at its maximum. Only the admin's `set_key_registry` moves it, one per
/// call, each behind the timelock once that is active.
#[test]
fn scout_am3_registry_epoch_at_the_maximum_traps() {
    let w = world(false);
    assert_eq!(w.client.registry_epoch(), 1);
    let next = w.env.register(YesRegistry, ());
    w.client.set_key_registry(&next);
    assert_eq!(w.client.registry_epoch(), 2);
    w.env.as_contract(&w.client.address, || {
        w.env
            .storage()
            .instance()
            .set(&soroban_sdk::symbol_short!("regepoch"), &u32::MAX);
    });
    let other = w.env.register(YesRegistry, ());
    assert!(matches!(w.client.try_set_key_registry(&other), Err(Err(_))));
    assert_eq!(
        w.client.key_registry(),
        Some(next),
        "the live registry did not change"
    );
    assert_eq!(w.client.registry_epoch(), u32::MAX);
}
