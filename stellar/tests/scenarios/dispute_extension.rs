//! A dispute is an extension, not a judgement: the Soroban twin of `evm/test/DisputeExtension.t.sol`,
//! one test per scenario there, same names in snake_case.
//!
//! 1. Trade: either side collects with the co-signed package, strictly before the deadline.
//! 2. Wait: from the deadline anyone requests the money back; the wait starts at the request and
//!    lasts the buffer; with no objection anyone finalizes.
//! 3. Objection: during a wait anyone may object with a bond. The arbiter's only power is an
//!    extension: a yes re-opens the unlock for a fixed time from the dispute period's end.
//!
//! The real `CounterpartyVerifier` checks the package, each escrow has its own dispute module, and
//! the bond is paid in its own token so no bond is mistaken for a payout.

use super::*;
use dispute_manager_contract::{Client as Dm, DisputeManagerError as DmErr, DisputeOutcome as Out};

const EXT: u64 = 86_400;
const BOND: i128 = DISPUTE_BOND_FLOOR as i128;
const CHALLENGE: u64 = DISPUTE_CHALLENGE;
const BUFFER: u64 = SUITE_BUFFER;

type AdParams = ad_manager_contract::OrderParams;
type OpParams = order_portal_contract::OrderParams;
type AdSt = ad_manager_contract::Status;
type OpSt = order_portal_contract::Status;

struct X {
    s: TestSetup<'static>,
    /// The ad chain's module, and the order chain's.
    dm: Dm<'static>,
    dmo: Dm<'static>,
    bond: TokenContractClient<'static>,
    /// The package both parties' keys signed for the fixture order.
    package: Bytes,
    a: AdParams,
    o: OpParams,
    h: BytesN<32>,
    maker: Address,
    bridger: Address,
    /// Where the maker is paid on the order chain, and the bridger on the ad chain.
    ad_recipient: Address,
    recipient: Address,
    stranger: Address,
    /// Balances as the trade opened.
    held: i128,
    portal0: i128,
    maker_paid0: i128,
    bridger_paid0: i128,
}

fn module(s: &TestSetup, escrow: &Address, peer: u128, bond: &Address) -> Dm<'static> {
    module_cfg(s, escrow, peer, bond, CHALLENGE, DISPUTE_BOND_FLOOR)
}

fn module_cfg(
    s: &TestSetup,
    escrow: &Address,
    peer: u128,
    bond: &Address,
    challenge_period: u64,
    bond_floor: u128,
) -> Dm<'static> {
    let addr = Address::generate(&s.env);
    s.env.register_at(
        &addr,
        DISPUTE_MANAGER_WASM,
        (s.admin_addr.clone(), bond.clone()),
    );
    let dm = Dm::new(&s.env, &addr);
    dm.set_escrow(escrow, &true);
    dm.set_arbiter(&Address::generate(&s.env));
    dm.set_dispute_params(
        &peer,
        &dispute_manager_contract::DisputeParams {
            challenge_period,
            bond_floor,
        },
    );
    dm
}

/// The fixture trade, open on both chains, with a module on each.
fn open() -> X {
    open_with(CHALLENGE)
}

fn open_with(challenge_period: u64) -> X {
    open_cfg(challenge_period, DISPUTE_BOND_FLOOR)
}

fn open_cfg(challenge_period: u64, bond_floor: u128) -> X {
    let s = setup();
    let package = wire_real_verifier_for_fixture(&s);
    let bond_addr = s.env.register(
        TokenContract,
        (
            s.admin_addr.clone(),
            0i128,
            7u32,
            SorobanString::from_str(&s.env, "Bond"),
            SorobanString::from_str(&s.env, "BND"),
        ),
    );
    let bond = TokenContractClient::new(&s.env, &bond_addr);
    let (ad, portal) = (&s.ad_manager.address, &s.order_portal.address);
    let dm = module_cfg(
        &s,
        ad,
        s.tp.order_chain_id,
        &bond_addr,
        challenge_period,
        bond_floor,
    );
    let dmo = module_cfg(
        &s,
        portal,
        s.tp.ad_chain_id,
        &bond_addr,
        challenge_period,
        bond_floor,
    );
    s.ad_manager.set_dispute_manager(&dm.address);
    s.order_portal.set_dispute_manager(&dmo.address);

    let maker = s.maker_addr.clone();
    let bridger = account_addr(&s, &s.tp.bridger);
    let ad_recipient = account_addr(&s, &s.tp.ad_recipient);
    let recipient = account_addr(&s, &s.tp.order_recipient);
    let stranger = Address::generate(&s.env);
    for who in [&maker, &bridger, &ad_recipient, &recipient] {
        if bond.balance(who) == 0 {
            bond.mint(who, &(10 * bond_floor as i128));
        }
    }
    let order_token = TokenContractClient::new(&s.env, &s.order_token_addr);
    let ad_token = TokenContractClient::new(&s.env, &s.ad_token_addr);
    let portal0 = order_token.balance(&s.order_portal.address);
    let a = locked_ad_order(&s);
    let o = created_portal_order(&s);
    let h = s.ad_manager.hash_order(&a);
    assert_eq!(h, s.order_portal.hash_order(&o));
    X {
        held: order_token.balance(&bridger),
        portal0,
        maker_paid0: order_token.balance(&ad_recipient),
        bridger_paid0: ad_token.balance(&recipient),
        s,
        dm,
        dmo,
        bond,
        package,
        a,
        o,
        h,
        maker,
        bridger,
        ad_recipient,
        recipient,
        stranger,
    }
}

/// One more order on the same ad and route, with no proof behind it: for requests and objections.
fn extra(x: &X, n: u128) -> (AdParams, OpParams, BytesN<32>) {
    let salt = soroban_sdk::U256::from_u128(&x.s.env, 900_000 + n);
    let mut a = ad_manager_order_params(&x.s.env, &x.s.tp);
    a.salt = salt.clone();
    x.s.ad_manager
        .fund_ad(&x.s.maker_addr, &ad_id(&x.s), &x.s.tp.amount);
    let h = x.s.ad_manager.lock_for_order(&x.s.maker_addr, &a, &0);
    let mut o = order_portal_order_params(&x.s.env, &x.s.tp);
    o.salt = salt;
    assert_eq!(x.s.order_portal.create_order(&o), h);
    (a, o, h)
}

/// A contract call's two layers of result, as one.
fn flat<T, C: core::fmt::Debug, E, I: core::fmt::Debug>(
    r: Result<Result<T, C>, Result<E, I>>,
) -> Result<T, E> {
    match r {
        Ok(v) => Ok(v.expect("the return value decodes")),
        Err(Ok(e)) => Err(e),
        Err(Err(e)) => panic!("host error: {e:?}"),
    }
}

fn at(x: &X, t: u64) {
    warp(&x.s, t);
}

fn now(x: &X) -> u64 {
    x.s.env.ledger().timestamp()
}

/// The earliest any refund can finalize: a request at the deadline.
fn end(x: &X) -> u64 {
    x.a.deadline + BUFFER
}

fn order_tokens(x: &X, who: &Address) -> i128 {
    TokenContractClient::new(&x.s.env, &x.s.order_token_addr).balance(who)
}

fn ad_tokens(x: &X, who: &Address) -> i128 {
    TokenContractClient::new(&x.s.env, &x.s.ad_token_addr).balance(who)
}

/// What the maker was paid on the order chain, and the bridger on the ad chain.
fn maker_paid(x: &X) -> i128 {
    order_tokens(x, &x.ad_recipient) - x.maker_paid0
}

fn bridger_paid(x: &X) -> i128 {
    ad_tokens(x, &x.recipient) - x.bridger_paid0
}

/// The bridger's deposits that came back.
fn refunded(x: &X) -> i128 {
    order_tokens(x, &x.bridger) - x.held
}

fn amount(x: &X) -> i128 {
    x.s.tp.amount as i128
}

/// Every balance a ruling could move: both escrows' holdings, both payouts, the ad's lock, the bonds.
fn money(x: &X) -> std::vec::Vec<i128> {
    std::vec![
        order_tokens(x, &x.s.order_portal.address),
        order_tokens(x, &x.ad_recipient),
        order_tokens(x, &x.bridger),
        ad_tokens(x, &x.s.ad_manager.address),
        ad_tokens(x, &x.recipient),
        ad_locked(&x.s) as i128,
        x.bond.balance(&x.dm.address),
        x.bond.balance(&x.dmo.address),
        x.bond.balance(&x.maker),
        x.bond.balance(&x.bridger),
        x.bond.balance(&x.ad_recipient),
        x.bond.balance(&x.recipient),
        x.bond.balance(&x.stranger),
    ]
}

fn ad_unlock_with(x: &X, package: &Bytes) -> Result<(), AdErr> {
    flat(x.s.ad_manager.try_unlock(
        &x.a,
        &bytes32_to_bytesn(&x.s.env, &x.s.tp.bridger_nullifier),
        &bytes32_to_bytesn(&x.s.env, &x.s.tp.order_root),
        &genesis_root(&x.s.ad_manager.env),
        &Bytes::from_slice(&x.s.env, PROOF_BRIDGER),
        package,
    ))
}

fn order_unlock_with(x: &X, package: &Bytes) -> Result<(), OpErr> {
    flat(x.s.order_portal.try_unlock(
        &x.o,
        &bytes32_to_bytesn(&x.s.env, &x.s.tp.ad_creator_nullifier),
        &bytes32_to_bytesn(&x.s.env, &x.s.tp.ad_root),
        &genesis_root(&x.s.order_portal.env),
        &Bytes::from_slice(&x.s.env, PROOF_AD_CREATOR),
        package,
    ))
}

/// The bridger collects on the ad chain; the maker collects on the order chain.
fn unlock_ad(x: &X) -> Result<(), AdErr> {
    ad_unlock_with(x, &x.package)
}

fn unlock_order(x: &X) -> Result<(), OpErr> {
    order_unlock_with(x, &x.package)
}

/// A package that is not the one both parties signed pays nobody, whatever the reason given.
fn refused_on_the_ad_chain(x: &X, package: &Bytes) -> bool {
    x.s.ad_manager
        .try_unlock(
            &x.a,
            &bytes32_to_bytesn(&x.s.env, &x.s.tp.bridger_nullifier),
            &bytes32_to_bytesn(&x.s.env, &x.s.tp.order_root),
            &genesis_root(&x.s.ad_manager.env),
            &Bytes::from_slice(&x.s.env, PROOF_BRIDGER),
            package,
        )
        .is_err()
}

fn refused_on_the_order_chain(x: &X, package: &Bytes) -> bool {
    x.s.order_portal
        .try_unlock(
            &x.o,
            &bytes32_to_bytesn(&x.s.env, &x.s.tp.ad_creator_nullifier),
            &bytes32_to_bytesn(&x.s.env, &x.s.tp.ad_root),
            &genesis_root(&x.s.order_portal.env),
            &Bytes::from_slice(&x.s.env, PROOF_AD_CREATOR),
            package,
        )
        .is_err()
}

fn fixture_auth(x: &X) -> CoSignAuth {
    CoSignAuth {
        order_chain_id: x.s.tp.order_chain_id,
        ad_chain_id: x.s.tp.ad_chain_id,
        order_hash: x.s.tp.order_hash,
        order_chain_root: x.s.tp.order_root,
        ad_chain_root: x.s.tp.ad_root,
        ad_leg_nullifier: x.s.tp.bridger_nullifier,
        order_leg_nullifier: x.s.tp.ad_creator_nullifier,
    }
}

/// The fixture order's package with the maker's key signing in the bridger's place too.
fn package_the_maker_signed_alone(x: &X) -> Bytes {
    use soroban_sdk::crypto::bls12_381::Fr;
    let env = &x.s.env;
    let a = fixture_auth(x);
    let v = vector_json();
    let bls = env.crypto().bls12_381();
    let msg = bls.hash_to_g2(
        &settlement_preimage(env, &a),
        &Bytes::from_slice(env, b"BLS_SIG_BLS12381G2_XMD:SHA-256_SSWU_RO_POP_"),
    );
    let sk: [u8; 32] = vhex(&v["keys"]["makerBls"]["sk"]).try_into().unwrap();
    let sig = bls.g2_mul(&msg, &Fr::from_bytes(BytesN::from_array(env, &sk)));
    let agg = bls.g2_add(&sig, &sig).to_bytes().to_array();
    let pk = vhex(&v["keys"]["makerBls"]["pk"]["uncompressed"]);
    let mut c = std::vec![4u8];
    c.extend_from_slice(&a.order_chain_id.to_be_bytes());
    c.extend_from_slice(&a.ad_chain_id.to_be_bytes());
    c.extend_from_slice(&a.order_hash);
    c.extend_from_slice(&a.order_chain_root);
    c.extend_from_slice(&a.ad_chain_root);
    c.extend_from_slice(&maker_key_commitment());
    c.extend_from_slice(&a.ad_leg_nullifier);
    c.extend_from_slice(&a.order_leg_nullifier);
    c.extend_from_slice(&0u32.to_be_bytes());
    c.extend_from_slice(&0u32.to_be_bytes());
    c.extend_from_slice(&pk);
    c.extend_from_slice(&pk);
    c.extend_from_slice(&agg);
    assert_eq!(c.len(), 617);
    Bytes::from_slice(env, &c)
}

fn ev(x: &X) -> BytesN<32> {
    evidence(&x.s, 0xEE)
}

fn ad_dispute(x: &X, p: &AdParams, who: &Address) -> Result<u128, AdErr> {
    flat(x.s.ad_manager.try_dispute(p, who, &ev(x)))
}

fn order_dispute(x: &X, p: &OpParams, who: &Address) -> Result<u128, OpErr> {
    flat(x.s.order_portal.try_dispute(p, who, &ev(x)))
}

/// The bridger's side objects to the maker's cancel request.
fn bridger_objects(x: &X) -> Result<u128, AdErr> {
    ad_dispute(x, &x.a, &x.recipient)
}

/// The maker's side objects to the bridger's refund request.
fn maker_objects(x: &X) -> Result<u128, OpErr> {
    order_dispute(x, &x.o, &x.ad_recipient)
}

fn claim_cancel(x: &X) -> Result<(), AdErr> {
    flat(x.s.ad_manager.try_claim_cancel(&x.a))
}

fn finalize_cancel(x: &X) -> Result<(), AdErr> {
    flat(x.s.ad_manager.try_finalize_cancel(&x.a))
}

fn ad_finalize_dispute(x: &X) -> Result<(), AdErr> {
    flat(x.s.ad_manager.try_finalize_dispute(&x.a))
}

fn claim_refund(x: &X) -> Result<(), OpErr> {
    flat(x.s.order_portal.try_claim_refund(&x.o))
}

fn finalize_refund(x: &X) -> Result<(), OpErr> {
    flat(x.s.order_portal.try_finalize_refund(&x.o))
}

fn order_finalize_dispute(x: &X) -> Result<(), OpErr> {
    flat(x.s.order_portal.try_finalize_dispute(&x.o))
}

fn ad_st(x: &X) -> AdSt {
    x.s.ad_manager.get_order_status(&x.h)
}

fn order_st(x: &X) -> OpSt {
    x.s.order_portal.get_order_status(&x.h)
}

/// The outcome the last call's `DisputeFinalized` named, on `escrow`.
fn finalized_as(x: &X, escrow: &Address) -> Out {
    let got = events_named(&x.s, escrow, "dsp_fin");
    assert_eq!(got.len(), 1, "one DisputeFinalized");
    assert_eq!(got[0].0[1], scval(&x.s.env, &x.h), "topic: the order hash");
    for o in [Out::None, Out::MutualRefund, Out::TradeProceeds] {
        if got[0].1 == scval(&x.s.env, &o) {
            return o;
        }
    }
    panic!("an outcome past yes and no");
}

// =============================================================================
// Phase 1: trade, one limit for both
// =============================================================================

/// Both sides collect up to the last second before the deadline and not at it. No stagger, no margin.
#[test]
fn test_trade_one_limit_both_collect_at_the_last_second_neither_at_the_deadline() {
    let x = open();
    at(&x, x.a.deadline - 1);
    assert_eq!(unlock_ad(&x), Ok(()));
    assert_eq!(unlock_order(&x), Ok(()));
    assert!(bridger_paid(&x) > 0 && maker_paid(&x) > 0);
    assert_eq!(ad_st(&x), AdSt::Filled);
    assert_eq!(order_st(&x), OpSt::Filled);
    // Nothing is left to request or object to.
    at(&x, x.a.deadline);
    assert_eq!(claim_cancel(&x), Err(AdErr::NotClaimable));
    assert_eq!(claim_refund(&x), Err(OpErr::NotClaimable));
    assert_eq!(bridger_objects(&x), Err(AdErr::NotDisputable));
    assert_eq!(maker_objects(&x), Err(OpErr::NotDisputable));

    // And never without an objection: not at the deadline, not in the old margin or buffer.
    let x = open();
    let mut t = x.a.deadline;
    while t < end(&x) + 2 * 3_600 {
        at(&x, t);
        assert_eq!(unlock_ad(&x), Err(AdErr::OrderExpired), "ad at {t}");
        assert_eq!(unlock_order(&x), Err(OpErr::OrderExpired), "order at {t}");
        t += 600;
    }
    assert_eq!(bridger_paid(&x) + maker_paid(&x), 0);
}

/// Before the deadline there is no request, and so no dispute, on either chain.
#[test]
fn test_trade_no_request_and_no_dispute_before_the_deadline() {
    let x = open();
    at(&x, x.a.deadline - 1);
    assert_eq!(claim_cancel(&x), Err(AdErr::TooEarly));
    assert_eq!(claim_refund(&x), Err(OpErr::TooEarly));
    assert_eq!(bridger_objects(&x), Err(AdErr::TooEarly));
    assert_eq!(maker_objects(&x), Err(OpErr::TooEarly));
    assert_eq!(ad_st(&x), AdSt::Open);
    assert_eq!(order_st(&x), OpSt::Open);
    assert_eq!(
        x.bond.balance(&x.dm.address) + x.bond.balance(&x.dmo.address),
        0
    );
}

// =============================================================================
// Phase 2: the wait starts at the request
// =============================================================================

/// Nobody collected, nobody objects: each side requests, waits the buffer, and goes home. No arbiter.
#[test]
fn test_wait_no_objection_both_go_home() {
    let x = open();
    at(&x, x.a.deadline);
    // Nobody signs a request: a stranger's transaction is as good as a party's.
    assert_eq!(claim_cancel(&x), Ok(()));
    assert_eq!(claim_refund(&x), Ok(()));
    at(&x, end(&x) - 1);
    assert_eq!(finalize_cancel(&x), Err(AdErr::TooEarly));
    assert_eq!(finalize_refund(&x), Err(OpErr::TooEarly));
    at(&x, end(&x));
    assert_eq!(finalize_cancel(&x), Ok(()));
    assert_eq!(finalize_refund(&x), Ok(()));
    assert_eq!(ad_st(&x), AdSt::Cancelled);
    assert_eq!(order_st(&x), OpSt::Cancelled);
    assert_eq!(refunded(&x), amount(&x));
    assert_eq!(ad_locked(&x.s), 0);
}

/// A request made hours after `deadline + buffer` still gives the other party the whole buffer to
/// object, on both chains.
#[test]
fn test_wait_a_late_request_still_gives_the_full_wait() {
    let requested_late = || {
        let x = open();
        let late = end(&x) + 5 * 3_600;
        at(&x, late);
        assert_eq!(claim_cancel(&x), Ok(()));
        assert_eq!(claim_refund(&x), Ok(()));
        assert_eq!(x.s.ad_manager.cancel_finalizes_at(&x.a), late + BUFFER);
        assert_eq!(x.s.order_portal.refund_opens_at(&x.o), late + BUFFER);
        at(&x, late + BUFFER - 1);
        assert_eq!(finalize_cancel(&x), Err(AdErr::TooEarly));
        assert_eq!(finalize_refund(&x), Err(OpErr::TooEarly));
        (x, late)
    };
    // The last second of the wait still takes an objection.
    let (x, _) = requested_late();
    assert_eq!(bridger_objects(&x), Ok(DISPUTE_BOND_FLOOR));
    assert_eq!(maker_objects(&x), Ok(DISPUTE_BOND_FLOOR));
    assert_eq!(ad_st(&x), AdSt::Disputed);
    assert_eq!(order_st(&x), OpSt::Disputed);

    // The first second after it takes none: the finalize owns it.
    let (x, late) = requested_late();
    at(&x, late + BUFFER);
    assert_eq!(bridger_objects(&x), Err(AdErr::DisputeWindowClosed));
    assert_eq!(maker_objects(&x), Err(OpErr::DisputeWindowClosed));
    assert_eq!(finalize_cancel(&x), Ok(()));
    assert_eq!(finalize_refund(&x), Ok(()));
}

/// Whenever the requests are made, the refunds wait `buffer` from them (so never before
/// `deadline + buffer`), and no request re-opens a collection: the limit stays the deadline.
/// The EVM test fuzzes the two request times; here a fixed sweep covers the edges and both orders.
#[test]
fn test_fuzz_wait_from_the_request_and_no_limit_moves() {
    let span = BUFFER + 86_400;
    let mut seed: u64 = 0x9E37_79B9_7F4A_7C15;
    let mut next = || {
        seed = seed
            .wrapping_mul(6_364_136_223_846_793_005)
            .wrapping_add(1_442_695_040_888_963_407);
        (seed >> 33) % (span + 1)
    };
    let mut cases = std::vec![
        (0, 0),
        (0, span),
        (span, 0),
        (0, 1),
        (1, 0),
        (BUFFER, BUFFER - 1)
    ];
    for _ in 0..6 {
        cases.push((next(), next()));
    }
    for (r, c) in cases {
        let x = open();
        let (refund_at, cancel_at) = (x.o.deadline + r, x.a.deadline + c);
        let refund_first = refund_at < cancel_at;
        at(&x, refund_at.min(cancel_at));
        if refund_first {
            assert_eq!(claim_refund(&x), Ok(()));
        } else {
            assert_eq!(claim_cancel(&x), Ok(()));
        }
        at(&x, refund_at.max(cancel_at));
        if refund_first {
            assert_eq!(claim_cancel(&x), Ok(()));
        } else {
            assert_eq!(claim_refund(&x), Ok(()));
        }
        assert_eq!(x.s.order_portal.refund_opens_at(&x.o), refund_at + BUFFER);
        assert_eq!(x.s.ad_manager.cancel_finalizes_at(&x.a), cancel_at + BUFFER);
        assert!(refund_at + BUFFER >= end(&x) && cancel_at + BUFFER >= end(&x));

        assert_eq!(unlock_ad(&x), Err(AdErr::OrderExpired), "{r} {c}");
        assert_eq!(unlock_order(&x), Err(OpErr::OrderExpired), "{r} {c}");

        // Each refund at its first second; then the package still pays nobody.
        at(&x, refund_at.min(cancel_at) + BUFFER - 1);
        if refund_first {
            assert_eq!(finalize_refund(&x), Err(OpErr::TooEarly));
        } else {
            assert_eq!(finalize_cancel(&x), Err(AdErr::TooEarly));
        }
        at(&x, refund_at.min(cancel_at) + BUFFER);
        if refund_first {
            assert_eq!(finalize_refund(&x), Ok(()));
        } else {
            assert_eq!(finalize_cancel(&x), Ok(()));
        }
        at(&x, refund_at.max(cancel_at) + BUFFER);
        if refund_first {
            assert_eq!(finalize_cancel(&x), Ok(()));
        } else {
            assert_eq!(finalize_refund(&x), Ok(()));
        }
        assert_eq!(unlock_ad(&x), Err(AdErr::OrderNotOpen));
        assert_eq!(unlock_order(&x), Err(OpErr::OrderNotOpen));
        assert_eq!(bridger_paid(&x) + maker_paid(&x), 0);
        assert_eq!(refunded(&x), amount(&x));
    }
}

/// A second request is refused, and a finalize needs a request.
#[test]
fn test_wait_one_request_and_no_finalize_without_one() {
    let x = open();
    at(&x, end(&x) + 86_400);
    assert_eq!(finalize_cancel(&x), Err(AdErr::NotClaimed));
    assert_eq!(finalize_refund(&x), Err(OpErr::NotClaimed));
    assert_eq!(claim_cancel(&x), Ok(()));
    assert_eq!(claim_refund(&x), Ok(()));
    assert_eq!(claim_cancel(&x), Err(AdErr::NotClaimable));
    assert_eq!(claim_refund(&x), Err(OpErr::NotClaimable));
}

// =============================================================================
// Story A: the maker was paid, the bridger left behind (ad chain)
// =============================================================================

/// The maker collected at the last second; nobody posted the bridger's side. The maker requests its
/// cancel, the bridger objects, the arbiter answers yes, and from that second the bridger collects
/// with the real package. Bond back.
#[test]
fn test_story_a_maker_paid_bridger_objects_yes_collects_in_the_extension_bond_back() {
    let x = open();
    at(&x, x.o.deadline - 1);
    assert_eq!(unlock_order(&x), Ok(())); // the maker has the deposit, one second before the limit
    at(&x, x.a.deadline);
    assert_eq!(claim_cancel(&x), Ok(())); // and asks for its lock back too
    let bond_before = x.bond.balance(&x.recipient);
    at(&x, x.a.deadline + 600);
    assert_eq!(bridger_objects(&x), Ok(DISPUTE_BOND_FLOOR));
    assert_eq!(x.bond.balance(&x.recipient), bond_before - BOND);

    // The cancel is refused while the objection stands, and with no answer the package is dead.
    at(&x, end(&x));
    assert_eq!(finalize_cancel(&x), Err(AdErr::NotClaimed));
    assert_eq!(unlock_ad(&x), Err(AdErr::OrderExpired));

    let before = money(&x);
    x.dm.resolve_dispute(&x.h, &Out::TradeProceeds);
    assert_eq!(money(&x), before, "the ruling moved nothing");
    let (from, until) = x.dm.extension_window(&x.h);
    assert_eq!(from, now(&x), "it takes effect at the answer");
    assert_eq!(until, from + EXT, "and lasts a fixed time");

    // In the answer's own second the real package pays.
    assert_eq!(unlock_ad(&x), Ok(()));
    assert_eq!(ad_st(&x), AdSt::Filled);
    assert!(bridger_paid(&x) > 0, "the bridger was paid");
    assert_eq!(
        x.bond.balance(&x.recipient),
        bond_before,
        "the bond is back"
    );
    assert_eq!(x.bond.balance(&x.dm.address), 0);
    assert!(!x.dm.is_disputed(&x.h));
    assert!(maker_paid(&x) > 0, "each party holds one side");
    assert_eq!(ad_locked(&x.s), 0);
}

/// The extension's bounds on the ad chain: its last second pays; at its end the package is dead and
/// the cancel goes ahead. The answer was yes, so the bond goes back to the objector.
#[test]
fn test_story_a_extension_bounds_then_the_cancel_goes_ahead_bond_back_to_the_objector() {
    let ruled_yes = || {
        let x = open();
        at(&x, x.a.deadline);
        assert_eq!(claim_cancel(&x), Ok(()));
        assert_eq!(bridger_objects(&x), Ok(DISPUTE_BOND_FLOOR));
        x.dm.resolve_dispute(&x.h, &Out::TradeProceeds);
        let (_, until) = x.dm.extension_window(&x.h);
        assert_eq!(
            x.s.ad_manager.dispute_finalizes_at(&x.a),
            until,
            "the view names the extension's end"
        );
        (x, until)
    };
    let (x, until) = ruled_yes();
    at(&x, until - 1);
    assert_eq!(ad_finalize_dispute(&x), Err(AdErr::DisputeNotResolved));
    assert_eq!(unlock_ad(&x), Ok(()));
    assert!(bridger_paid(&x) > 0);

    let (x, until) = ruled_yes();
    at(&x, until);
    assert_eq!(unlock_ad(&x), Err(AdErr::OrderExpired));
    let (maker_before, filer_before) = (x.bond.balance(&x.maker), x.bond.balance(&x.recipient));
    assert_eq!(ad_finalize_dispute(&x), Ok(()));
    assert_eq!(
        finalized_as(&x, &x.s.ad_manager.address),
        Out::TradeProceeds
    );
    assert_eq!(ad_st(&x), AdSt::Cancelled);
    assert_eq!(ad_locked(&x.s), 0, "the lock is back in the ad");
    assert_eq!(
        x.bond.balance(&x.maker),
        maker_before,
        "a yes never pays the bond to the maker"
    );
    assert_eq!(
        x.bond.balance(&x.recipient),
        filer_before + BOND,
        "the answer was yes: the bond is back with the objector"
    );
    assert_eq!(bridger_paid(&x), 0);
}

/// The arbiter answers no: the cancel goes ahead at once if the request's wait is over, and never
/// before it. The bond pays the maker.
#[test]
fn test_story_a_no_cancel_goes_ahead_not_before_the_wait_bond_to_the_maker() {
    let x = open();
    at(&x, x.a.deadline);
    assert_eq!(claim_cancel(&x), Ok(()));
    assert_eq!(bridger_objects(&x), Ok(DISPUTE_BOND_FLOOR));
    x.dm.resolve_dispute(&x.h, &Out::MutualRefund); // at once
    assert_eq!(
        x.s.ad_manager.dispute_finalizes_at(&x.a),
        end(&x),
        "the view: a no leaves the request's own wait"
    );
    let (maker_before, filer_before) = (x.bond.balance(&x.maker), x.bond.balance(&x.recipient));
    at(&x, end(&x) - 1);
    assert_eq!(ad_finalize_dispute(&x), Err(AdErr::TooEarly));
    at(&x, end(&x));
    assert_eq!(ad_finalize_dispute(&x), Ok(()));
    assert_eq!(ad_st(&x), AdSt::Cancelled);
    assert_eq!(ad_locked(&x.s), 0);
    assert_eq!(bridger_paid(&x), 0);
    assert_eq!(
        x.bond.balance(&x.maker),
        maker_before + BOND,
        "to the requester's side"
    );
    assert_eq!(x.bond.balance(&x.recipient), filer_before);
    assert_eq!(x.bond.balance(&x.dm.address), 0);
}

/// A no after the wait is over releases the cancel in the same second.
#[test]
fn test_story_a_no_after_the_wait_finalizes_right_away() {
    let x = open();
    at(&x, x.a.deadline);
    assert_eq!(claim_cancel(&x), Ok(()));
    at(&x, end(&x) - 1);
    assert_eq!(bridger_objects(&x), Ok(DISPUTE_BOND_FLOOR));
    at(&x, end(&x) + 600);
    assert_eq!(ad_finalize_dispute(&x), Err(AdErr::DisputeNotResolved));
    x.dm.resolve_dispute(&x.h, &Out::MutualRefund);
    assert_eq!(ad_finalize_dispute(&x), Ok(()));
    assert_eq!(ad_locked(&x.s), 0);
}

/// No answer by the dispute period's end: the cancel goes ahead and the objector's bond is returned.
#[test]
fn test_story_a_no_ruling_cancel_goes_ahead_bond_back_to_the_objector() {
    let x = open();
    at(&x, x.a.deadline);
    assert_eq!(claim_cancel(&x), Ok(()));
    let filer_before = x.bond.balance(&x.recipient);
    assert_eq!(bridger_objects(&x), Ok(DISPUTE_BOND_FLOOR));
    let maker_before = x.bond.balance(&x.maker);
    let period_end = now(&x) + CHALLENGE;
    at(&x, period_end - 1);
    assert_eq!(ad_finalize_dispute(&x), Err(AdErr::DisputeNotResolved));
    at(&x, period_end);
    assert_eq!(ad_finalize_dispute(&x), Ok(()));
    assert_eq!(ad_locked(&x.s), 0);
    assert_eq!(
        x.bond.balance(&x.recipient),
        filer_before,
        "back to the objector"
    );
    assert_eq!(x.bond.balance(&x.maker), maker_before);
}

// =============================================================================
// Story B: the bridger was paid, the maker left behind (order chain)
// =============================================================================

/// The bridger collected at the last second on the ad chain and then asks for the refund on the
/// order chain. The maker objects, the arbiter answers yes, and the maker collects in the extension.
#[test]
fn test_story_b_bridger_paid_maker_objects_yes_collects_in_the_extension_bond_back() {
    let x = open();
    at(&x, x.a.deadline - 1);
    assert_eq!(unlock_ad(&x), Ok(())); // the bridger has the ad side, one second before the limit

    at(&x, x.o.deadline);
    assert_eq!(claim_refund(&x), Ok(())); // the refund path on the other chain
    let bond_before = x.bond.balance(&x.ad_recipient);
    assert_eq!(maker_objects(&x), Ok(DISPUTE_BOND_FLOOR));
    assert_eq!(order_st(&x), OpSt::Disputed);

    // The refund is refused while the objection stands, whoever asks and whenever; with no answer
    // the package is dead.
    at(&x, end(&x) + 1);
    assert_eq!(finalize_refund(&x), Err(OpErr::NotClaimed));
    assert_eq!(claim_refund(&x), Err(OpErr::NotClaimable));
    assert_eq!(unlock_order(&x), Err(OpErr::OrderExpired));

    let before = money(&x);
    x.dmo.resolve_dispute(&x.h, &Out::TradeProceeds);
    assert_eq!(money(&x), before, "the ruling moved nothing");
    assert_eq!(order_st(&x), OpSt::Disputed);
    let answered = now(&x);
    assert_eq!(x.dmo.extension_window(&x.h), (answered, answered + EXT));

    assert_eq!(unlock_order(&x), Ok(()));
    assert_eq!(order_st(&x), OpSt::Filled);
    assert!(maker_paid(&x) > 0, "the maker was paid");
    assert_eq!(refunded(&x), 0, "the bridger was not refunded");
    assert!(bridger_paid(&x) > 0);
    assert_eq!(
        x.bond.balance(&x.ad_recipient),
        bond_before,
        "the bond is back"
    );
    assert!(!x.dmo.is_disputed(&x.h));
    assert_eq!(order_finalize_dispute(&x), Err(OpErr::NotClaimable));
}

/// A yes with no valid package pays nobody: a package for another order, an empty one. Then the
/// extension lapses and the refund goes ahead. The answer was yes, so the bond goes back to the
/// maker. The arbiter blocked nothing for longer than the extension.
#[test]
fn test_story_b_yes_with_no_valid_package_pays_nobody_then_the_refund_goes_ahead() {
    let x = open();
    at(&x, x.o.deadline);
    assert_eq!(claim_refund(&x), Ok(()));
    let bond_before = x.bond.balance(&x.ad_recipient);
    assert_eq!(maker_objects(&x), Ok(DISPUTE_BOND_FLOOR));
    x.dmo.resolve_dispute(&x.h, &Out::TradeProceeds);
    let (from, until) = x.dmo.extension_window(&x.h);
    let before = money(&x);

    at(&x, from);
    let mut other = fixture_auth(&x);
    other.order_hash = x.s.tp.second.order_hash;
    assert!(refused_on_the_order_chain(&x, &cosign(&x.s.env, &other)));
    assert!(refused_on_the_order_chain(&x, &Bytes::new(&x.s.env)));
    // Through the whole extension, with nobody presenting the package, not one balance moves and
    // the refund is held.
    let mut t = from;
    while t < until {
        at(&x, t);
        assert_eq!(order_finalize_dispute(&x), Err(OpErr::DisputeNotResolved));
        assert_eq!(money(&x), before);
        t += 4 * 3_600;
    }
    at(&x, until - 1);
    assert_eq!(order_finalize_dispute(&x), Err(OpErr::DisputeNotResolved));
    assert_eq!(
        x.s.order_portal.refund_opens_at(&x.o),
        until,
        "the view names the extension's end"
    );

    // At its end the unlock is gone, even with the real package, and the refund goes ahead.
    at(&x, until);
    assert_eq!(unlock_order(&x), Err(OpErr::OrderExpired));
    let bridger_bond = x.bond.balance(&x.bridger);
    assert_eq!(order_finalize_dispute(&x), Ok(()));
    assert_eq!(
        finalized_as(&x, &x.s.order_portal.address),
        Out::TradeProceeds
    );
    assert_eq!(refunded(&x), amount(&x), "the bridger is refunded");
    assert_eq!(order_st(&x), OpSt::Cancelled);
    assert_eq!(
        x.bond.balance(&x.bridger),
        bridger_bond,
        "a yes never pays the bond to the bridger"
    );
    assert_eq!(
        x.bond.balance(&x.ad_recipient),
        bond_before,
        "ruled yes, never collected: the bond is back with the objector"
    );
    assert_eq!(x.bond.balance(&x.dmo.address), 0);
}

/// The last second of the extension still pays.
#[test]
fn test_story_b_extension_last_second() {
    let x = open();
    at(&x, x.o.deadline);
    assert_eq!(claim_refund(&x), Ok(()));
    assert_eq!(maker_objects(&x), Ok(DISPUTE_BOND_FLOOR));
    x.dmo.resolve_dispute(&x.h, &Out::TradeProceeds);
    let (_, until) = x.dmo.extension_window(&x.h);
    at(&x, until - 1);
    assert_eq!(unlock_order(&x), Ok(()));
    assert!(maker_paid(&x) > 0);
}

/// A yes in the dispute period's last second still gets the full extension; a second later the
/// arbiter is too late. The refund is held while the extension runs.
#[test]
fn test_a_yes_in_the_last_second_of_the_period_gets_the_full_extension() {
    let filed = || {
        let x = open();
        at(&x, x.o.deadline);
        assert_eq!(claim_refund(&x), Ok(()));
        assert_eq!(maker_objects(&x), Ok(DISPUTE_BOND_FLOOR));
        let period_end = now(&x) + CHALLENGE;
        (x, period_end)
    };
    let (x, period_end) = filed();
    at(&x, period_end);
    assert_eq!(
        x.dmo.try_resolve_dispute(&x.h, &Out::TradeProceeds),
        Err(Ok(DmErr::ChallengeClosed))
    );

    let (x, period_end) = filed();
    at(&x, period_end - 1);
    x.dmo.resolve_dispute(&x.h, &Out::TradeProceeds);
    let (from, until) = x.dmo.extension_window(&x.h);
    assert_eq!(from, period_end - 1);
    assert_eq!(
        until,
        period_end - 1 + EXT,
        "a full extension, past the period's own end"
    );
    assert_eq!(x.s.order_portal.refund_opens_at(&x.o), until);
    at(&x, until - 1);
    assert_eq!(order_finalize_dispute(&x), Err(OpErr::DisputeNotResolved));
    assert_eq!(unlock_order(&x), Ok(()));
    assert!(maker_paid(&x) > 0);
}

/// Suspending the arbiter stops new answers only: an extension still running keeps its full
/// length on both chains, the unlock stays open to its end, and nothing finalizes before it.
#[test]
fn test_suspended_mid_extension_the_extension_runs_its_full_length_both_chains() {
    let suspended = || {
        let x = open();
        at(&x, x.a.deadline);
        assert_eq!(claim_refund(&x), Ok(()));
        assert_eq!(claim_cancel(&x), Ok(()));
        assert_eq!(maker_objects(&x), Ok(DISPUTE_BOND_FLOOR));
        assert_eq!(bridger_objects(&x), Ok(DISPUTE_BOND_FLOOR));
        x.dmo.resolve_dispute(&x.h, &Out::TradeProceeds);
        x.dm.resolve_dispute(&x.h, &Out::TradeProceeds);
        let answered = now(&x);
        at(&x, answered + 5 * 3_600);
        x.dmo.suspend_arbiter();
        x.dm.suspend_arbiter();
        assert_eq!(x.dmo.extension_window(&x.h), (answered, answered + EXT));
        assert_eq!(x.dm.extension_window(&x.h), (answered, answered + EXT));
        assert_eq!(x.s.order_portal.refund_opens_at(&x.o), answered + EXT);
        assert_eq!(x.s.ad_manager.dispute_finalizes_at(&x.a), answered + EXT);
        assert_eq!(order_finalize_dispute(&x), Err(OpErr::DisputeNotResolved));
        assert_eq!(ad_finalize_dispute(&x), Err(AdErr::DisputeNotResolved));
        (x, answered)
    };
    // Both packages still collect, to the extension's last second.
    let (x, answered) = suspended();
    at(&x, answered + EXT - 1);
    assert_eq!(unlock_order(&x), Ok(()));
    assert_eq!(unlock_ad(&x), Ok(()));
    assert!(maker_paid(&x) > 0 && bridger_paid(&x) > 0);
    assert_eq!(refunded(&x), 0);

    // Unused, the extension ends at its own end and the refunds go ahead.
    let (x, answered) = suspended();
    at(&x, answered + EXT);
    assert_eq!(unlock_order(&x), Err(OpErr::OrderExpired));
    assert_eq!(unlock_ad(&x), Err(AdErr::OrderExpired));
    assert_eq!(order_finalize_dispute(&x), Ok(()));
    assert_eq!(ad_finalize_dispute(&x), Ok(()));
    assert_eq!(refunded(&x), amount(&x));
    assert_eq!(maker_paid(&x) + bridger_paid(&x), 0);
    assert_eq!(ad_locked(&x.s), 0);
}

/// A collection made before the suspension stands.
#[test]
fn test_suspended_mid_extension_a_collection_already_made_stands() {
    let x = open();
    at(&x, x.o.deadline);
    assert_eq!(claim_refund(&x), Ok(()));
    let bond_before = x.bond.balance(&x.ad_recipient);
    assert_eq!(maker_objects(&x), Ok(DISPUTE_BOND_FLOOR));
    x.dmo.resolve_dispute(&x.h, &Out::TradeProceeds);
    at(&x, now(&x) + 3_600);
    assert_eq!(unlock_order(&x), Ok(()));
    let paid = maker_paid(&x);
    at(&x, now(&x) + 3_600);
    x.dmo.suspend_arbiter();
    assert_eq!(order_st(&x), OpSt::Filled);
    assert_eq!(maker_paid(&x), paid, "the maker keeps what it collected");
    assert!(paid > 0);
    assert_eq!(x.bond.balance(&x.ad_recipient), bond_before, "and its bond");
    assert_eq!(order_finalize_dispute(&x), Err(OpErr::NotClaimable));
}

/// Whenever the suspension comes, in the extension's last second or at its end, the extension
/// ends at its own end and the bond follows the yes.
#[test]
fn test_suspended_at_the_extensions_end_or_one_second_earlier_changes_nothing() {
    for early in [1, 0] {
        let x = open();
        at(&x, x.o.deadline);
        assert_eq!(claim_refund(&x), Ok(()));
        let bond_before = x.bond.balance(&x.ad_recipient);
        assert_eq!(maker_objects(&x), Ok(DISPUTE_BOND_FLOOR));
        x.dmo.resolve_dispute(&x.h, &Out::TradeProceeds);
        let (from, until) = x.dmo.extension_window(&x.h);
        at(&x, until - early);
        x.dmo.suspend_arbiter();
        assert_eq!(x.dmo.extension_window(&x.h), (from, until));
        if early == 1 {
            assert_eq!(
                order_finalize_dispute(&x),
                Err(OpErr::DisputeNotResolved),
                "the last second is still inside the extension"
            );
            at(&x, until);
        }
        let bridger_before = x.bond.balance(&x.bridger);
        assert_eq!(order_finalize_dispute(&x), Ok(()));
        assert_eq!(
            finalized_as(&x, &x.s.order_portal.address),
            Out::TradeProceeds
        );
        assert_eq!(
            x.bond.balance(&x.bridger),
            bridger_before,
            "a yes never pays the bond to the bridger"
        );
        assert_eq!(
            x.bond.balance(&x.ad_recipient),
            bond_before,
            "a full, unused extension: the bond is back with the objector"
        );
    }
}

/// A suspension reaches only the suspended arbiter's own answers: a yes from the next arbiter runs.
#[test]
fn test_a_suspension_does_not_touch_the_next_arbiters_yes() {
    let x = open();
    x.dmo.suspend_arbiter();
    x.dmo.set_arbiter(&Address::generate(&x.s.env));
    at(&x, x.o.deadline);
    assert_eq!(claim_refund(&x), Ok(()));
    assert_eq!(maker_objects(&x), Ok(DISPUTE_BOND_FLOOR));
    x.dmo.resolve_dispute(&x.h, &Out::TradeProceeds);
    let (from, until) = x.dmo.extension_window(&x.h);
    assert_eq!(until, from + EXT);
    at(&x, until - 1);
    assert_eq!(unlock_order(&x), Ok(()));
    assert!(maker_paid(&x) > 0);
}

// =============================================================================
// Story C: a baseless objection (order chain)
// =============================================================================

/// The bridger was never paid. The maker objects anyway; the arbiter answers no, at once; the
/// refund waits only for the request's own buffer; the bridger gets the deposit and the maker's bond.
#[test]
fn test_story_c_baseless_objection_no_refund_and_bond_to_the_bridger() {
    let x = open();
    at(&x, x.o.deadline);
    assert_eq!(claim_refund(&x), Ok(()));
    let maker_bond = x.bond.balance(&x.ad_recipient);
    assert_eq!(maker_objects(&x), Ok(DISPUTE_BOND_FLOOR));
    x.dmo.resolve_dispute(&x.h, &Out::MutualRefund); // the same second
    assert_eq!(x.dmo.extension_window(&x.h), (0, 0), "no extension");
    assert_eq!(
        x.s.order_portal.refund_opens_at(&x.o),
        end(&x),
        "the view: a no leaves the request's own wait"
    );
    assert_eq!(
        x.s.ad_manager.dispute_finalizes_at(&x.a),
        0,
        "nothing is disputed on the ad chain"
    );

    at(&x, end(&x) - 1);
    assert_eq!(order_finalize_dispute(&x), Err(OpErr::TooEarly));
    at(&x, end(&x));
    let bridger_bond = x.bond.balance(&x.bridger);
    assert_eq!(order_finalize_dispute(&x), Ok(()));
    assert_eq!(
        finalized_as(&x, &x.s.order_portal.address),
        Out::MutualRefund
    );

    assert_eq!(refunded(&x), amount(&x), "refunded");
    assert_eq!(
        x.bond.balance(&x.bridger),
        bridger_bond + BOND,
        "and paid the maker's bond"
    );
    assert_eq!(x.bond.balance(&x.ad_recipient), maker_bond - BOND);
    assert_eq!(order_st(&x), OpSt::Cancelled);
    assert_eq!(unlock_order(&x), Err(OpErr::OrderNotOpen));
}

/// A no given the moment the objection is filed cannot be followed by the requester collecting on
/// the other chain, because a request only exists after the one limit.
#[test]
fn test_story_c_an_early_no_is_safe_the_requester_cannot_collect_after_the_deadline() {
    let x = open();
    at(&x, x.o.deadline); // the earliest a request, an objection and a no can all be
    assert_eq!(claim_refund(&x), Ok(()));
    assert_eq!(maker_objects(&x), Ok(DISPUTE_BOND_FLOOR));
    x.dmo.resolve_dispute(&x.h, &Out::MutualRefund);
    // From here to long after the refund, the bridger's package pays nothing on the ad chain.
    let mut t = x.o.deadline;
    while t < end(&x) + 2 * 3_600 {
        at(&x, t);
        assert_eq!(unlock_ad(&x), Err(AdErr::OrderExpired));
        t += 900;
    }
    assert_eq!(order_finalize_dispute(&x), Ok(()));
    assert_eq!(claim_cancel(&x), Ok(()));
    at(&x, now(&x) + BUFFER);
    assert_eq!(finalize_cancel(&x), Ok(()));
    assert_eq!(refunded(&x), amount(&x));
    assert_eq!(bridger_paid(&x), 0);
    assert_eq!(ad_locked(&x.s), 0);
}

/// No answer by the dispute period's end: the refund goes ahead and the maker's bond is returned.
#[test]
fn test_story_c_no_ruling_refund_goes_ahead_makers_bond_returned() {
    let x = open();
    at(&x, x.o.deadline);
    assert_eq!(claim_refund(&x), Ok(()));
    let maker_bond = x.bond.balance(&x.ad_recipient);
    let bridger_bond = x.bond.balance(&x.bridger);
    assert_eq!(maker_objects(&x), Ok(DISPUTE_BOND_FLOOR));
    let period_end = now(&x) + CHALLENGE;
    assert_eq!(x.dmo.effective_challenge_deadline(&x.h), period_end);
    at(&x, period_end - 1);
    assert_eq!(order_finalize_dispute(&x), Err(OpErr::DisputeNotResolved));
    // The arbiter is too late after the period.
    at(&x, period_end);
    assert_eq!(
        x.dmo.try_resolve_dispute(&x.h, &Out::TradeProceeds),
        Err(Ok(DmErr::ChallengeClosed))
    );
    assert_eq!(order_finalize_dispute(&x), Ok(()));
    assert_eq!(refunded(&x), amount(&x));
    assert_eq!(
        x.bond.balance(&x.ad_recipient),
        maker_bond,
        "the arbiter never showed up: the bond is not taken"
    );
    assert_eq!(x.bond.balance(&x.bridger), bridger_bond);
}

// =============================================================================
// The left-behind party does not wait for a request
// =============================================================================

/// The party that was paid simply never asks for its money back. The left-behind party opens the
/// request and objects to it in ONE call, on either chain, and collects after a yes.
#[test]
fn test_left_behind_one_call_requests_and_objects_both_chains() {
    let x = open();
    // u: the fixture's second order, with its own proofs and its own package.
    let ua = locked_second_ad_order(&x.s);
    let uo = created_second_portal_order(&x.s);
    let uh = x.s.ad_manager.hash_order(&ua);
    let sec = &x.s.tp.second;
    let u_package = cosign(
        &x.s.env,
        &CoSignAuth {
            order_chain_id: x.s.tp.order_chain_id,
            ad_chain_id: x.s.tp.ad_chain_id,
            order_hash: sec.order_hash,
            order_chain_root: sec.order_root,
            ad_chain_root: sec.ad_root,
            ad_leg_nullifier: sec.bridger_nullifier,
            order_leg_nullifier: sec.ad_creator_nullifier,
        },
    );
    let u_unlock_order = || {
        flat(x.s.order_portal.try_unlock(
            &uo,
            &bytes32_to_bytesn(&x.s.env, &sec.ad_creator_nullifier),
            &bytes32_to_bytesn(&x.s.env, &sec.ad_root),
            &bytes32_to_bytesn(&x.s.env, &x.s.tp.genesis_root),
            &Bytes::from_slice(&x.s.env, PROOF_AD_CREATOR_B_GENESIS),
            &u_package,
        ))
    };
    let u_unlock_ad = || {
        flat(x.s.ad_manager.try_unlock(
            &ua,
            &bytes32_to_bytesn(&x.s.env, &sec.bridger_nullifier),
            &bytes32_to_bytesn(&x.s.env, &sec.order_root),
            &bytes32_to_bytesn(&x.s.env, &x.s.tp.genesis_root),
            &Bytes::from_slice(&x.s.env, PROOF_BRIDGER_B_GENESIS),
            &u_package,
        ))
    };
    let held = order_tokens(&x, &x.bridger);

    at(&x, x.a.deadline - 1);
    assert_eq!(unlock_ad(&x), Ok(())); // t: the bridger was paid, the maker left behind
    assert_eq!(u_unlock_order(), Ok(())); // u: the maker was paid, the bridger left behind
    let (one_ad, one_order) = (bridger_paid(&x), maker_paid(&x));
    assert!(one_ad > 0 && one_order > 0);

    at(&x, x.a.deadline + 3 * 3_600); // nobody has requested anything
    assert_eq!(order_st(&x), OpSt::Open);
    assert_eq!(x.s.ad_manager.get_order_status(&uh), AdSt::Open);
    assert_eq!(maker_objects(&x), Ok(DISPUTE_BOND_FLOOR)); // one call
    assert_eq!(
        x.s.order_portal.get_claim(&x.h).unwrap().finalize_at,
        now(&x) + BUFFER,
        "the one call opened the request"
    );
    assert_eq!(ad_dispute(&x, &ua, &x.recipient), Ok(DISPUTE_BOND_FLOOR)); // one call
    assert_eq!(
        x.s.ad_manager.get_claim(&uh).unwrap().finalize_at,
        now(&x) + BUFFER
    );
    assert_eq!(order_st(&x), OpSt::Disputed);
    assert_eq!(x.s.ad_manager.get_order_status(&uh), AdSt::Disputed);

    x.dmo.resolve_dispute(&x.h, &Out::TradeProceeds);
    x.dm.resolve_dispute(&uh, &Out::TradeProceeds);
    let (from, _) = x.dmo.extension_window(&x.h);
    at(&x, from);
    assert_eq!(unlock_order(&x), Ok(()));
    assert_eq!(u_unlock_ad(), Ok(()));
    assert_eq!(maker_paid(&x), 2 * one_order);
    assert_eq!(bridger_paid(&x), 2 * one_ad);
    assert_eq!(order_tokens(&x, &x.bridger), held, "no deposit came back");
}

/// The same in two calls: anyone may request, so the left-behind party requests on the other's
/// behalf and then objects.
#[test]
fn test_left_behind_two_calls_request_on_the_others_behalf_then_object() {
    let x = open();
    at(&x, x.a.deadline - 1);
    assert_eq!(unlock_ad(&x), Ok(()));
    at(&x, x.a.deadline);
    assert_eq!(claim_refund(&x), Ok(())); // the maker asks for the BRIDGER's refund
    assert_eq!(maker_objects(&x), Ok(DISPUTE_BOND_FLOOR)); // and objects to it
    x.dmo.resolve_dispute(&x.h, &Out::TradeProceeds);
    let (from, _) = x.dmo.extension_window(&x.h);
    at(&x, from);
    assert_eq!(unlock_order(&x), Ok(()));
    assert!(maker_paid(&x) > 0);
    assert_eq!(refunded(&x), 0);
}

/// A one-call filing that fails (no bond) leaves the order untouched: no request was opened.
#[test]
fn test_left_behind_a_failed_one_call_filing_opens_no_request() {
    let x = open();
    let short = Address::generate(&x.s.env);
    x.bond.mint(&short, &(BOND - 1));
    at(&x, x.o.deadline);
    for chain in ["order", "ad"] {
        let failed = if chain == "order" {
            order_dispute(&x, &x.o, &short).is_err()
        } else {
            ad_dispute(&x, &x.a, &short).is_err()
        };
        assert!(failed, "{chain}");
    }
    assert_eq!(order_st(&x), OpSt::Open);
    assert_eq!(ad_st(&x), AdSt::Open);
    assert_eq!(x.s.order_portal.dispute_module_of(&x.h), None);
    assert_eq!(x.s.ad_manager.dispute_module_of(&x.h), None);
    assert!(x.s.order_portal.get_claim(&x.h).is_none(), "no request");
    assert!(x.s.ad_manager.get_claim(&x.h).is_none(), "no request");
    assert_eq!(x.bond.balance(&short), BOND - 1);
    // And one on a requested order leaves the request standing: it still finalizes on time.
    assert_eq!(claim_refund(&x), Ok(()));
    assert_eq!(claim_cancel(&x), Ok(()));
    assert_eq!(
        order_dispute(&x, &x.o, &short),
        Err(OpErr::DisputeBondTransferFailed)
    );
    assert_eq!(
        ad_dispute(&x, &x.a, &short),
        Err(AdErr::DisputeBondTransferFailed)
    );
    assert_eq!(order_st(&x), OpSt::Claimed);
    assert_eq!(ad_st(&x), AdSt::Claimed);
    at(&x, end(&x));
    assert_eq!(finalize_refund(&x), Ok(()));
    assert_eq!(finalize_cancel(&x), Ok(()));
}

// =============================================================================
// Who may object, and how often
// =============================================================================

/// Anyone may object with the bond, on either chain: a stranger, or either party. Once per order.
#[test]
fn test_objection_anyone_with_the_bond_once() {
    for i in 0..4 {
        let x = open();
        let who = [&x.stranger, &x.bridger, &x.maker, &x.ad_recipient][i].clone();
        at(&x, x.o.deadline);
        assert_eq!(claim_refund(&x), Ok(()));
        assert_eq!(claim_cancel(&x), Ok(()));

        // Not without the bond: one unit short is refused, on both chains.
        let had = x.bond.balance(&who);
        if had > 0 {
            x.bond.transfer(&who, &x.s.admin_addr, &had);
        }
        x.bond.mint(&who, &(BOND - 1));
        assert_eq!(
            order_dispute(&x, &x.o, &who),
            Err(OpErr::DisputeBondTransferFailed)
        );
        assert_eq!(
            ad_dispute(&x, &x.a, &who),
            Err(AdErr::DisputeBondTransferFailed)
        );
        x.bond.mint(&who, &(BOND + 1));

        assert_eq!(order_dispute(&x, &x.o, &who), Ok(DISPUTE_BOND_FLOOR));
        assert_eq!(ad_dispute(&x, &x.a, &who), Ok(DISPUTE_BOND_FLOOR));
        assert_eq!(x.bond.balance(&who), 0, "exactly the bond, twice");
        assert_eq!(
            x.dmo.initiator_of(&x.h),
            Some(who.clone()),
            "the objector is the caller"
        );
        assert_eq!(x.dm.initiator_of(&x.h), Some(who.clone()));

        // One objection per order, whoever sends the second.
        x.bond.mint(&who, &(2 * BOND));
        assert_eq!(order_dispute(&x, &x.o, &who), Err(OpErr::NotDisputable));
        assert_eq!(ad_dispute(&x, &x.a, &who), Err(AdErr::NotDisputable));
        assert_eq!(maker_objects(&x), Err(OpErr::NotDisputable));
        assert_eq!(bridger_objects(&x), Err(AdErr::NotDisputable));
        assert_eq!(
            x.bond.balance(&x.dm.address) + x.bond.balance(&x.dmo.address),
            2 * BOND
        );
    }
}

/// A request is open to anyone, so its sender may be a stranger. On a no the bond pays the party
/// whose refund was delayed (the bridger here, the ad's maker there): never the request's sender,
/// the finalize's sender, or the objector.
#[test]
fn test_stranger_requests_and_objects_a_no_pays_the_beneficiary_not_the_sender() {
    let x = open(); // t, the fixture order: one call requests, another objects
    let (ua, uo, uh) = extra(&x, 1); // u: one call requests and objects
    x.bond.mint(&x.stranger, &(4 * BOND));
    at(&x, x.o.deadline);
    assert_eq!(claim_refund(&x), Ok(()));
    assert_eq!(claim_cancel(&x), Ok(()));
    assert_eq!(order_dispute(&x, &x.o, &x.stranger), Ok(DISPUTE_BOND_FLOOR));
    assert_eq!(ad_dispute(&x, &x.a, &x.stranger), Ok(DISPUTE_BOND_FLOOR));
    assert_eq!(order_dispute(&x, &uo, &x.stranger), Ok(DISPUTE_BOND_FLOOR));
    assert_eq!(ad_dispute(&x, &ua, &x.stranger), Ok(DISPUTE_BOND_FLOOR));
    assert_eq!(x.bond.balance(&x.stranger), 0);
    for h in [&x.h, &uh] {
        x.dmo.resolve_dispute(h, &Out::MutualRefund);
        x.dm.resolve_dispute(h, &Out::MutualRefund);
    }

    let (bridger_bond, maker_bond) = (x.bond.balance(&x.bridger), x.bond.balance(&x.maker));
    let deposit = order_tokens(&x, &x.bridger);
    at(&x, end(&x));
    assert_eq!(order_finalize_dispute(&x), Ok(()));
    assert_eq!(ad_finalize_dispute(&x), Ok(()));
    x.s.order_portal.finalize_dispute(&uo);
    x.s.ad_manager.finalize_dispute(&ua);

    assert_eq!(
        x.bond.balance(&x.bridger),
        bridger_bond + 2 * BOND,
        "order chain: the bonds pay the bridger"
    );
    assert_eq!(
        x.bond.balance(&x.maker),
        maker_bond + 2 * BOND,
        "ad chain: the bonds pay the ad's maker"
    );
    assert_eq!(
        order_tokens(&x, &x.bridger),
        deposit + 2 * amount(&x),
        "both deposits are back"
    );
    assert_eq!(ad_locked(&x.s), 0, "both locks are back in the ad");
    assert_eq!(x.bond.balance(&x.stranger), 0, "no sender was paid");
    assert_eq!(
        order_tokens(&x, &x.stranger) + ad_tokens(&x, &x.stranger),
        0
    );
}

/// A stranger's objection cannot redirect a payout. After a yes the package pays the order's own
/// recipients, whoever submits it; the stranger gets its bond back and nothing else.
#[test]
fn test_stranger_objector_cannot_redirect_any_payout() {
    let x = open();
    x.bond.mint(&x.stranger, &(2 * BOND));
    at(&x, x.o.deadline);
    assert_eq!(order_dispute(&x, &x.o, &x.stranger), Ok(DISPUTE_BOND_FLOOR));
    assert_eq!(ad_dispute(&x, &x.a, &x.stranger), Ok(DISPUTE_BOND_FLOOR));
    x.dmo.resolve_dispute(&x.h, &Out::TradeProceeds);
    x.dm.resolve_dispute(&x.h, &Out::TradeProceeds);
    let (from, _) = x.dmo.extension_window(&x.h);
    at(&x, from);

    // The stranger holds no package: a forged one is refused inside the extension.
    let forged = package_the_maker_signed_alone(&x);
    assert!(refused_on_the_order_chain(&x, &forged));
    assert!(refused_on_the_ad_chain(&x, &forged));
    assert_eq!(maker_paid(&x) + bridger_paid(&x), 0);
    // With the real one, whoever sends it is only the sender.
    assert_eq!(unlock_order(&x), Ok(()));
    assert_eq!(unlock_ad(&x), Ok(()));
    assert!(
        maker_paid(&x) > 0,
        "the deposit went to the maker's recipient"
    );
    assert!(
        bridger_paid(&x) > 0,
        "the lock went to the bridger's recipient"
    );
    assert_eq!(
        order_tokens(&x, &x.stranger) + ad_tokens(&x, &x.stranger),
        0,
        "nothing to the objector"
    );
    assert_eq!(x.bond.balance(&x.stranger), 2 * BOND, "but its bonds, back");
}

/// Objecting to every refund costs a bond each time the arbiter answers, and delays nothing past the
/// request's own wait.
#[test]
fn test_griefing_objecting_to_every_refund_costs_a_bond_each_time() {
    let x = open();
    let n = 3;
    x.bond.mint(&x.stranger, &(n * BOND));
    let bridger_bond = x.bond.balance(&x.bridger);
    let mut orders = std::vec![(x.o.clone(), x.h.clone())];
    for i in 1..n {
        let (_, o, h) = extra(&x, i as u128);
        orders.push((o, h));
    }
    at(&x, x.o.deadline);
    for (o, h) in &orders {
        // requests and objects at the first second
        assert_eq!(order_dispute(&x, o, &x.stranger), Ok(DISPUTE_BOND_FLOOR));
        x.dmo.resolve_dispute(h, &Out::MutualRefund);
        assert_eq!(
            x.s.order_portal.refund_opens_at(o),
            end(&x),
            "no later than an unobjected refund"
        );
    }
    at(&x, end(&x));
    for (o, _) in &orders {
        x.s.order_portal.finalize_dispute(o);
    }
    assert_eq!(x.bond.balance(&x.stranger), 0, "every bond is gone");
    assert_eq!(
        x.bond.balance(&x.bridger),
        bridger_bond + n * BOND,
        "to the bridger it held up"
    );
}

/// FINDING (griefing): with a silent arbiter an objection is free. The refund waits the whole dispute
/// period instead of the buffer, and the bond returns. The cost is the locked bond and fees.
#[test]
fn test_finding_a_silent_arbiter_makes_an_objection_free_the_refund_waits_the_dispute_period() {
    let x = open();
    x.bond.mint(&x.stranger, &BOND);
    let bridger_bond = x.bond.balance(&x.bridger);
    at(&x, x.o.deadline);
    assert_eq!(order_dispute(&x, &x.o, &x.stranger), Ok(DISPUTE_BOND_FLOOR));
    let period_end = now(&x) + CHALLENGE;
    assert!(
        period_end > end(&x),
        "this route's dispute period is longer than its buffer"
    );
    assert_eq!(x.s.order_portal.refund_opens_at(&x.o), period_end);
    at(&x, period_end - 1);
    assert_eq!(order_finalize_dispute(&x), Err(OpErr::DisputeNotResolved));
    at(&x, period_end);
    assert_eq!(order_finalize_dispute(&x), Ok(()));
    assert_eq!(refunded(&x), amount(&x), "refunded, late");
    assert_eq!(
        x.bond.balance(&x.stranger),
        BOND,
        "and the objector paid nothing"
    );
    assert_eq!(x.bond.balance(&x.bridger), bridger_bond);
}

/// After a no there is no second request and no second objection, before or after the refund lands.
#[test]
fn test_objection_after_a_no_no_second_request_no_second_objection() {
    let x = open();
    at(&x, x.o.deadline);
    assert_eq!(claim_refund(&x), Ok(()));
    assert_eq!(claim_cancel(&x), Ok(()));
    assert_eq!(maker_objects(&x), Ok(DISPUTE_BOND_FLOOR));
    assert_eq!(bridger_objects(&x), Ok(DISPUTE_BOND_FLOOR));
    x.dmo.resolve_dispute(&x.h, &Out::MutualRefund);
    x.dm.resolve_dispute(&x.h, &Out::MutualRefund);

    assert_eq!(maker_objects(&x), Err(OpErr::NotDisputable));
    assert_eq!(bridger_objects(&x), Err(AdErr::NotDisputable));
    assert_eq!(claim_refund(&x), Err(OpErr::NotClaimable));
    assert_eq!(claim_cancel(&x), Err(AdErr::NotClaimable));
    assert_eq!(
        x.dmo.try_resolve_dispute(&x.h, &Out::TradeProceeds),
        Err(Ok(DmErr::AlreadyRuled))
    );
    assert_eq!(
        x.dm.try_resolve_dispute(&x.h, &Out::TradeProceeds),
        Err(Ok(DmErr::AlreadyRuled))
    );

    at(&x, end(&x));
    assert_eq!(order_finalize_dispute(&x), Ok(()));
    assert_eq!(ad_finalize_dispute(&x), Ok(()));
    assert_eq!(maker_objects(&x), Err(OpErr::NotDisputable));
    assert_eq!(bridger_objects(&x), Err(AdErr::NotDisputable));
    assert_eq!(claim_refund(&x), Err(OpErr::NotClaimable));
    assert_eq!(claim_cancel(&x), Err(AdErr::NotClaimable));
}

/// The arbiter has two answers and no third: nothing beyond yes and no decodes, and "none" is
/// refused. Nobody but the opening escrow routes a bond.
#[test]
fn test_module_rulings_and_the_bond_door_is_the_escrows_only() {
    use soroban_sdk::{IntoVal, Symbol};
    let x = open();
    at(&x, x.o.deadline);
    assert_eq!(maker_objects(&x), Ok(DISPUTE_BOND_FLOOR));

    for v in 3u32..6 {
        let r = x.s.env.try_invoke_contract::<(), soroban_sdk::Error>(
            &x.dmo.address,
            &Symbol::new(&x.s.env, "resolve_dispute"),
            soroban_sdk::vec![&x.s.env, x.h.into_val(&x.s.env), v.into_val(&x.s.env)],
        );
        assert!(r.is_err(), "no ruling past yes and no exists: {v}");
    }
    assert_eq!(
        x.dmo.try_resolve_dispute(&x.h, &Out::None),
        Err(Ok(DmErr::ArbiterCannotSettle))
    );
    assert_eq!(x.dmo.outcome_of(&x.h).0, Out::None);

    assert_eq!(
        x.dmo
            .try_settle_bond(&x.stranger, &x.h, &Some(x.stranger.clone())),
        Err(Ok(DmErr::WrongEscrow))
    );
    x.dmo.set_escrow(&x.s.ad_manager.address, &true);
    // An allowed escrow, but not the one that opened this dispute.
    assert_eq!(
        x.dmo
            .try_settle_bond(&x.s.ad_manager.address, &x.h, &Some(x.stranger.clone())),
        Err(Ok(DmErr::WrongEscrow))
    );
    assert_eq!(x.bond.balance(&x.dmo.address), BOND);
    assert_eq!(x.bond.balance(&x.stranger), 0);
}

// =============================================================================
// The arbiter's only power is an extension
// =============================================================================

/// Whatever the arbiter rules, on both chains, with nobody else acting: not one balance moves, and
/// every refund still finalizes by the clock. It cannot pay, take, or block for good.
#[test]
fn test_arbiter_alone_pays_nothing_takes_nothing_blocks_nothing_for_good() {
    for answer in [Out::TradeProceeds, Out::MutualRefund] {
        let x = open();
        at(&x, x.o.deadline);
        assert_eq!(maker_objects(&x), Ok(DISPUTE_BOND_FLOOR));
        assert_eq!(bridger_objects(&x), Ok(DISPUTE_BOND_FLOOR));
        let before = money(&x);
        x.dmo.resolve_dispute(&x.h, &answer);
        x.dm.resolve_dispute(&x.h, &answer);
        assert_eq!(money(&x), before, "a ruling moves nothing");
        let over = x.dmo.effective_challenge_deadline(&x.h);
        assert!(
            over <= x.o.deadline + CHALLENGE + EXT,
            "the longest the arbiter can hold a refund"
        );
        if over > end(&x) {
            at(&x, over - 1);
            assert_eq!(
                money(&x),
                before,
                "and nothing moves by itself while it stands"
            );
            assert_eq!(order_finalize_dispute(&x), Err(OpErr::DisputeNotResolved));
            assert_eq!(ad_finalize_dispute(&x), Err(AdErr::DisputeNotResolved));
        }
        at(&x, over.max(end(&x)));
        assert_eq!(order_finalize_dispute(&x), Ok(()));
        assert_eq!(ad_finalize_dispute(&x), Ok(()));
        assert_eq!(refunded(&x), amount(&x), "the bridger has its deposit");
        assert_eq!(ad_locked(&x.s), 0, "the maker has its lock");
        assert_eq!(maker_paid(&x) + bridger_paid(&x), 0);
        assert_eq!(
            x.bond.balance(&x.dm.address) + x.bond.balance(&x.dmo.address),
            0,
            "no bond is left in a module"
        );
    }
}

// =============================================================================
// Trying to break it: both sides, or stuck
// =============================================================================

/// A true yes cannot be paired with a refund: the leg the requester collected on is `Filled`, and
/// the leg the objector collects on leaves the requester nothing to finalize.
#[test]
fn test_break_after_a_yes_each_ends_with_exactly_one_side() {
    let x = open();
    at(&x, x.a.deadline - 1);
    assert_eq!(unlock_ad(&x), Ok(()));
    at(&x, x.o.deadline);
    assert_eq!(claim_refund(&x), Ok(()));
    assert_eq!(maker_objects(&x), Ok(DISPUTE_BOND_FLOOR));
    x.dmo.resolve_dispute(&x.h, &Out::TradeProceeds);
    let (from, _) = x.dmo.extension_window(&x.h);
    at(&x, from);
    assert_eq!(unlock_order(&x), Ok(()));
    assert_eq!(claim_cancel(&x), Err(AdErr::NotClaimable));
    assert_eq!(order_finalize_dispute(&x), Err(OpErr::NotClaimable));
    assert_eq!(finalize_refund(&x), Err(OpErr::NotClaimed));
    assert!(bridger_paid(&x) > 0);
    assert!(maker_paid(&x) > 0);
    assert_eq!(refunded(&x), 0);
}

/// Objections with no cause, on both chains, with an arbiter that answers the fact: each objector
/// collects nothing and pays the other its bond.
#[test]
fn test_break_objections_with_no_cause_collect_nothing() {
    let x = open();
    at(&x, x.a.deadline);
    let (bridger_bond, maker_bond) = (x.bond.balance(&x.bridger), x.bond.balance(&x.maker));
    assert_eq!(maker_objects(&x), Ok(DISPUTE_BOND_FLOOR));
    assert_eq!(bridger_objects(&x), Ok(DISPUTE_BOND_FLOOR));
    x.dmo.resolve_dispute(&x.h, &Out::MutualRefund);
    x.dm.resolve_dispute(&x.h, &Out::MutualRefund);
    let mut t = x.a.deadline;
    while t < end(&x) + 3 * 3_600 {
        at(&x, t);
        assert_eq!(unlock_order(&x), Err(OpErr::OrderExpired));
        assert_eq!(unlock_ad(&x), Err(AdErr::OrderExpired));
        t += 1_800;
    }
    assert_eq!(order_finalize_dispute(&x), Ok(()));
    assert_eq!(ad_finalize_dispute(&x), Ok(()));
    assert_eq!(refunded(&x), amount(&x), "the bridger has its deposit");
    assert_eq!(ad_locked(&x.s), 0, "the maker has its lock");
    assert_eq!(maker_paid(&x) + bridger_paid(&x), 0);
    assert_eq!(
        x.bond.balance(&x.bridger),
        bridger_bond + BOND,
        "each objector paid the other for the delay"
    );
    assert_eq!(x.bond.balance(&x.maker), maker_bond + BOND);
}

/// FINDING (liveness): the left-behind party misses the wait. The paid requester ends with both.
#[test]
fn test_finding_the_objector_misses_the_wait_the_paid_requester_ends_with_both() {
    let x = open();
    at(&x, x.a.deadline - 1);
    assert_eq!(unlock_ad(&x), Ok(())); // the bridger collects at the last second
    at(&x, x.o.deadline);
    assert_eq!(claim_refund(&x), Ok(())); // and asks for the refund in the first
    at(&x, end(&x)); // the maker had exactly `buffer` to object
    assert_eq!(maker_objects(&x), Err(OpErr::DisputeWindowClosed));
    assert_eq!(finalize_refund(&x), Ok(()));
    assert!(bridger_paid(&x) > 0);
    assert_eq!(refunded(&x), amount(&x), "both sides");
    assert_eq!(maker_paid(&x), 0);
}

/// FINDING (liveness): the objector was in time and the arbiter never answered. Same loss.
#[test]
fn test_finding_the_arbiter_is_silent_the_paid_requester_ends_with_both() {
    let x = open();
    at(&x, x.o.deadline - 1);
    assert_eq!(unlock_order(&x), Ok(())); // the maker collects at the last second
    at(&x, x.a.deadline);
    assert_eq!(claim_cancel(&x), Ok(()));
    assert_eq!(bridger_objects(&x), Ok(DISPUTE_BOND_FLOOR));
    at(&x, now(&x) + CHALLENGE);
    assert_eq!(ad_finalize_dispute(&x), Ok(()));
    assert!(maker_paid(&x) > 0);
    assert_eq!(ad_locked(&x.s), 0, "both sides: the deposit and the lock");
    assert_eq!(bridger_paid(&x), 0);
}

/// The stated trust, order chain: an arbiter and a maker together take one deposit on a trade the
/// bridger really co-signed, after a bonded objection and the dispute period, and keep the lock too.
#[test]
fn test_trust_arbiter_and_maker_together_take_a_deposit_the_bridger_co_signed() {
    let x = open();
    at(&x, x.o.deadline);
    assert_eq!(claim_cancel(&x), Ok(()));
    assert_eq!(maker_objects(&x), Ok(DISPUTE_BOND_FLOOR));
    x.dmo.resolve_dispute(&x.h, &Out::TradeProceeds); // a false yes
    at(&x, end(&x));
    assert_eq!(finalize_cancel(&x), Ok(())); // the bridger never collected: the lock is back
    let (from, _) = x.dmo.extension_window(&x.h);
    at(&x, from);
    assert_eq!(unlock_order(&x), Ok(()));
    assert!(maker_paid(&x) > 0, "the maker took the deposit");
    assert_eq!(ad_locked(&x.s), 0, "and kept its own funds");
    assert_eq!(bridger_paid(&x), 0);
    assert_eq!(refunded(&x), 0);
}

/// The same trust on the ad chain: an arbiter and a bridger together take the maker's lock after
/// the bridger's refund.
#[test]
fn test_trust_arbiter_and_bridger_together_take_the_lock_after_the_refund() {
    let x = open();
    at(&x, x.o.deadline);
    assert_eq!(claim_refund(&x), Ok(()));
    assert_eq!(bridger_objects(&x), Ok(DISPUTE_BOND_FLOOR));
    x.dm.resolve_dispute(&x.h, &Out::TradeProceeds); // a false yes
    at(&x, end(&x));
    assert_eq!(finalize_refund(&x), Ok(())); // the maker never collected: the deposit is back
    let (from, _) = x.dm.extension_window(&x.h);
    at(&x, from);
    assert_eq!(unlock_ad(&x), Ok(()));
    assert!(bridger_paid(&x) > 0, "the bridger took the lock");
    assert_eq!(refunded(&x), amount(&x), "and has its deposit");
    assert_eq!(maker_paid(&x), 0);
}

/// Without the other party's signature the same pair gets nothing: an arbiter cannot invent the
/// package.
#[test]
fn test_trust_arbiter_and_maker_without_a_co_signed_package_get_nothing() {
    let x = open();
    at(&x, x.o.deadline);
    assert_eq!(maker_objects(&x), Ok(DISPUTE_BOND_FLOOR));
    assert_eq!(bridger_objects(&x), Ok(DISPUTE_BOND_FLOOR));
    x.dmo.resolve_dispute(&x.h, &Out::TradeProceeds);
    x.dm.resolve_dispute(&x.h, &Out::TradeProceeds);
    let (from, _) = x.dmo.extension_window(&x.h);
    at(&x, from);
    // The maker signs alone, twice, in place of the bridger.
    let forged = package_the_maker_signed_alone(&x);
    assert!(refused_on_the_order_chain(&x, &forged));
    assert!(refused_on_the_ad_chain(&x, &forged));
    assert!(refused_on_the_order_chain(&x, &Bytes::new(&x.s.env)));
    assert!(refused_on_the_ad_chain(&x, &Bytes::new(&x.s.env)));
    assert_eq!(maker_paid(&x) + bridger_paid(&x), 0);
    assert_eq!(order_st(&x), OpSt::Disputed);
    assert_eq!(ad_st(&x), AdSt::Disputed);
}

/// Nothing gets stuck: a disputed leg ends even when its module is no longer allowed, another one
/// is wired, and the arbiter is gone.
#[test]
fn test_no_stuck_funds_a_disputed_leg_ends_whatever_is_rewired() {
    let x = open();
    at(&x, x.o.deadline);
    assert_eq!(maker_objects(&x), Ok(DISPUTE_BOND_FLOOR));
    assert_eq!(bridger_objects(&x), Ok(DISPUTE_BOND_FLOOR));
    let fresh = module(
        &x.s,
        &x.s.order_portal.address,
        x.s.tp.ad_chain_id,
        &x.bond.address,
    );
    x.dmo.set_escrow(&x.s.order_portal.address, &false);
    x.s.order_portal.set_dispute_manager(&fresh.address);
    x.dm.set_escrow(&x.s.ad_manager.address, &false);
    x.s.ad_manager.set_dispute_manager(&fresh.address);
    x.dmo.suspend_arbiter();
    x.dm.suspend_arbiter();

    at(&x, now(&x) + CHALLENGE);
    assert_eq!(order_finalize_dispute(&x), Ok(()));
    assert_eq!(ad_finalize_dispute(&x), Ok(()));
    assert_eq!(refunded(&x), amount(&x));
    assert_eq!(ad_locked(&x.s), 0);
    assert_eq!(
        x.bond.balance(&x.dmo.address) + x.bond.balance(&x.dm.address),
        0,
        "no bond is left behind"
    );
}

/// Every status has an exit by the clock alone, with no arbiter and no package, however long the
/// order was abandoned: `Open` and `Claimed` by request and finalize, `Disputed` by the dispute's
/// end, ruled or not.
#[test]
fn test_no_stuck_funds_every_status_has_a_clock_exit() {
    let x = open(); // the fixture order stays `Open`
    let claimed = extra(&x, 1);
    let disputed = extra(&x, 2);
    let ruled_yes = extra(&x, 3);
    let bridger0 = order_tokens(&x, &x.bridger);
    at(&x, x.o.deadline + 30 * 86_400);
    x.s.order_portal.claim_refund(&claimed.1);
    x.s.ad_manager.claim_cancel(&claimed.0);
    for (a, o, _) in [&disputed, &ruled_yes] {
        assert_eq!(
            order_dispute(&x, o, &x.ad_recipient),
            Ok(DISPUTE_BOND_FLOOR)
        );
        assert_eq!(ad_dispute(&x, a, &x.recipient), Ok(DISPUTE_BOND_FLOOR));
    }
    x.dmo.resolve_dispute(&ruled_yes.2, &Out::TradeProceeds);
    x.dm.resolve_dispute(&ruled_yes.2, &Out::TradeProceeds);

    at(&x, now(&x) + 365 * 86_400);
    assert_eq!(claim_refund(&x), Ok(()));
    assert_eq!(claim_cancel(&x), Ok(()));
    at(&x, now(&x) + BUFFER);
    assert_eq!(finalize_refund(&x), Ok(()));
    assert_eq!(finalize_cancel(&x), Ok(()));
    x.s.order_portal.finalize_refund(&claimed.1);
    x.s.ad_manager.finalize_cancel(&claimed.0);
    for (a, o, _) in [&disputed, &ruled_yes] {
        x.s.order_portal.finalize_dispute(o);
        x.s.ad_manager.finalize_dispute(a);
    }
    assert_eq!(order_tokens(&x, &x.bridger), bridger0 + 4 * amount(&x));
    assert_eq!(order_tokens(&x, &x.s.order_portal.address), x.portal0);
    assert_eq!(ad_locked(&x.s), 0);
    assert_eq!(
        x.bond.balance(&x.dmo.address) + x.bond.balance(&x.dm.address),
        0
    );
}

/// Soroban only: an extension re-opens the clock and nothing else. Inside it each escrow still
/// checks the deposit proof, the linked root and the nullifier, with the real package in hand.
#[test]
fn test_unlock_in_the_extension_still_needs_the_proof() {
    let x = open();
    at(&x, x.o.deadline);
    assert_eq!(maker_objects(&x), Ok(DISPUTE_BOND_FLOOR));
    assert_eq!(bridger_objects(&x), Ok(DISPUTE_BOND_FLOOR));
    x.dmo.resolve_dispute(&x.h, &Out::TradeProceeds);
    x.dm.resolve_dispute(&x.h, &Out::TradeProceeds);
    let (from, _) = x.dmo.extension_window(&x.h);
    at(&x, from);
    let e = &x.s.env;
    let ad = |nullifier: &[u8; 32], root: &[u8; 32], prev: &[u8; 32], proof: &[u8]| {
        x.s.ad_manager
            .try_unlock(
                &x.a,
                &bytes32_to_bytesn(e, nullifier),
                &bytes32_to_bytesn(e, root),
                &bytes32_to_bytesn(e, prev),
                &Bytes::from_slice(e, proof),
                &x.package,
            )
            .is_ok()
    };
    let order = |nullifier: &[u8; 32], root: &[u8; 32], prev: &[u8; 32], proof: &[u8]| {
        x.s.order_portal
            .try_unlock(
                &x.o,
                &bytes32_to_bytesn(e, nullifier),
                &bytes32_to_bytesn(e, root),
                &bytes32_to_bytesn(e, prev),
                &Bytes::from_slice(e, proof),
                &x.package,
            )
            .is_ok()
    };
    let tp = &x.s.tp;
    let g = tp.genesis_root;
    // the other leg's proof, an empty proof, a root that is not in the book
    assert!(!ad(
        &tp.bridger_nullifier,
        &tp.order_root,
        &g,
        PROOF_AD_CREATOR
    ));
    assert!(!ad(&tp.bridger_nullifier, &tp.order_root, &g, &[]));
    assert!(!ad(
        &tp.bridger_nullifier,
        &tp.order_root,
        &[7u8; 32],
        PROOF_BRIDGER
    ));
    assert!(!order(
        &tp.ad_creator_nullifier,
        &tp.ad_root,
        &g,
        PROOF_BRIDGER
    ));
    assert!(!order(&tp.ad_creator_nullifier, &tp.ad_root, &g, &[]));
    assert!(!order(
        &tp.ad_creator_nullifier,
        &tp.ad_root,
        &[7u8; 32],
        PROOF_AD_CREATOR
    ));
    assert_eq!(maker_paid(&x) + bridger_paid(&x), 0);
    assert_eq!(ad_st(&x), AdSt::Disputed);
    assert_eq!(order_st(&x), OpSt::Disputed);
    // the real proofs still pay, once
    assert!(ad(&tp.bridger_nullifier, &tp.order_root, &g, PROOF_BRIDGER));
    assert!(order(
        &tp.ad_creator_nullifier,
        &tp.ad_root,
        &g,
        PROOF_AD_CREATOR
    ));
    assert!(!ad(
        &tp.bridger_nullifier,
        &tp.order_root,
        &g,
        PROOF_BRIDGER
    ));
    assert!(!order(
        &tp.ad_creator_nullifier,
        &tp.ad_root,
        &g,
        PROOF_AD_CREATOR
    ));
    assert!(maker_paid(&x) > 0 && bridger_paid(&x) > 0);
}

// =============================================================================
// The shared vector: where the bond goes, on both escrows
// =============================================================================

/// Every `bondRouting` row of `test-vectors/dispute.json`, driven as a real trade on each escrow.
/// A stranger objects, so the objector is neither party and "beneficiary" cannot be mistaken for it:
/// the bridger on the order chain, the ad's maker on the ad chain.
#[test]
fn test_bond_routing_rows_on_both_escrows() {
    let v: serde_json::Value =
        serde_json::from_str(include_str!("../../../test-vectors/dispute.json")).unwrap();
    let rows = v["bondRouting"].as_array().unwrap();
    assert_eq!(
        rows.len() as u64,
        v["counts"]["bondRouting"].as_u64().unwrap()
    );
    assert_eq!(v["constants"]["extensionPeriod"].as_u64().unwrap(), EXT);
    for row in rows {
        let name = row["ending"].as_str().unwrap();
        let ruling = match row["rulingValue"].as_u64().unwrap() {
            0 => Out::None,
            1 => Out::MutualRefund,
            2 => Out::TradeProceeds,
            n => panic!("{name}: ruling {n}"),
        };
        assert_eq!(
            row["ruling"].as_str().unwrap(),
            ["None", "MutualRefund", "TradeProceeds"][ruling as usize]
        );
        for chain in ["ad", "order"] {
            let x = open();
            let ad = chain == "ad";
            let (m, escrow) = if ad {
                (&x.dm, &x.s.ad_manager.address)
            } else {
                (&x.dmo, &x.s.order_portal.address)
            };
            let beneficiary = if ad { &x.maker } else { &x.bridger };
            x.bond.mint(&x.stranger, &BOND);
            let before = x.bond.balance(beneficiary);
            at(&x, x.a.deadline);
            if ad {
                assert_eq!(ad_dispute(&x, &x.a, &x.stranger), Ok(DISPUTE_BOND_FLOOR));
            } else {
                assert_eq!(order_dispute(&x, &x.o, &x.stranger), Ok(DISPUTE_BOND_FLOOR));
            }
            if ruling != Out::None {
                m.resolve_dispute(&x.h, &ruling);
            }
            if row["suspendedInExtension"].as_bool().unwrap() {
                let (from, until) = m.extension_window(&x.h);
                at(&x, from + 3_600);
                m.suspend_arbiter();
                // A suspension stops new answers only: the extension keeps its full length.
                assert_eq!(m.extension_window(&x.h), (from, until));
                assert!(until > from + 3_600, "{name}: it was still running");
            }
            if row["unlocked"].as_bool().unwrap() {
                let (from, _) = m.extension_window(&x.h);
                at(&x, from);
                if ad {
                    assert_eq!(unlock_ad(&x), Ok(()), "{name}");
                } else {
                    assert_eq!(unlock_order(&x), Ok(()), "{name}");
                }
            } else {
                let over = if ad {
                    x.s.ad_manager.dispute_finalizes_at(&x.a)
                } else {
                    x.s.order_portal.dispute_finalizes_at(&x.o)
                };
                at(&x, over - 1);
                if ad {
                    assert!(ad_finalize_dispute(&x).is_err(), "{name}: a second early");
                    at(&x, over);
                    assert_eq!(ad_finalize_dispute(&x), Ok(()), "{name}");
                } else {
                    assert!(
                        order_finalize_dispute(&x).is_err(),
                        "{name}: a second early"
                    );
                    at(&x, over);
                    assert_eq!(order_finalize_dispute(&x), Ok(()), "{name}");
                }
                assert_eq!(
                    finalized_as(&x, escrow) as u64,
                    row["finalOutcomeValue"].as_u64().unwrap(),
                    "{name} on the {chain} chain: the outcome published"
                );
            }
            let (to_objector, to_beneficiary) = match row["bondTo"].as_str().unwrap() {
                "objector" => (BOND, 0),
                "beneficiary" => (0, BOND),
                other => panic!("{name}: bondTo {other}"),
            };
            assert_eq!(
                x.bond.balance(&x.stranger),
                to_objector,
                "{name} on the {chain} chain: the objector"
            );
            assert_eq!(
                x.bond.balance(beneficiary) - before,
                to_beneficiary,
                "{name} on the {chain} chain: the beneficiary"
            );
            assert_eq!(x.bond.balance(&m.address), 0, "{name}: nothing left behind");
            assert!(!m.is_disputed(&x.h), "{name}: the record is closed");
        }
    }
}

// =============================================================================
// Soroban only: no record expires under an open dispute
// =============================================================================

/// The ledgers in `secs`, at the network's five-second close.
fn ledgers(secs: u64) -> u32 {
    (secs / 5) as u32
}

/// Move the clock and the ledger number together, as the network does.
fn pass(x: &X, secs: u64) {
    use soroban_sdk::testutils::Ledger as _;
    x.s.env.ledger().with_mut(|l| {
        l.timestamp += secs;
        l.sequence_number += ledgers(secs);
    });
}

fn ttl_of(x: &X, contract: &Address, key: impl soroban_sdk::IntoVal<Env, soroban_sdk::Val>) -> u32 {
    use soroban_sdk::testutils::storage::Persistent as _;
    let key: soroban_sdk::Val = key.into_val(&x.s.env);
    x.s.env
        .as_contract(contract, || x.s.env.storage().persistent().get_ttl(&key))
}

/// The records an open dispute stands on, and the ledgers each has left.
fn dispute_record_ttls(x: &X, ad: bool) -> std::vec::Vec<(&'static str, u32)> {
    use soroban_sdk::symbol_short as sym;
    let (escrow, m) = if ad {
        (&x.s.ad_manager.address, &x.dm)
    } else {
        (&x.s.order_portal.address, &x.dmo)
    };
    std::vec![
        (
            "order record",
            ttl_of(x, escrow, (sym!("orders"), x.h.clone()))
        ),
        (
            "request record",
            ttl_of(x, escrow, (sym!("claims"), x.h.clone()))
        ),
        (
            "module pointer",
            ttl_of(x, escrow, (sym!("dspord"), x.h.clone()))
        ),
        (
            "dispute record",
            ttl_of(x, &m.address, (sym!("disputes"), x.h.clone()))
        ),
    ]
}

/// The longest a dispute can run on any route: a three-day period, the 24-hour extension, and a
/// one-day buffer before it. Every record the dispute stands on is written with far more life than
/// that, so nothing expires under it and frees or strands the funds; nobody has to touch the order
/// in between. Both endings are then run with the ledger number moved along with the clock.
#[test]
fn test_ttl_every_record_outlives_the_longest_dispute() {
    use proofbridge_core::dispute::MAX_CHALLENGE_PERIOD;
    use proofbridge_core::ttl::PERSISTENT_BUMP_AMOUNT;
    let longest = MAX_BUFFER + MAX_CHALLENGE_PERIOD + EXT;
    // The order record is written when the trade opens, at most an order window earlier.
    assert!(ledgers(MAX_ORDER_WINDOW + longest) < PERSISTENT_BUMP_AMOUNT / 10);

    for ending in ["collected in the extension's last second", "left to lapse"] {
        let x = open_with(MAX_CHALLENGE_PERIOD);
        x.bond.mint(&x.stranger, &(2 * BOND));
        // The request is made a full day late, as late as the largest buffer.
        pass(&x, x.a.deadline + MAX_BUFFER - now(&x));
        assert_eq!(ad_dispute(&x, &x.a, &x.stranger), Ok(DISPUTE_BOND_FLOOR));
        assert_eq!(order_dispute(&x, &x.o, &x.stranger), Ok(DISPUTE_BOND_FLOOR));
        for ad in [true, false] {
            for (what, ttl) in dispute_record_ttls(&x, ad) {
                assert!(
                    ttl >= PERSISTENT_BUMP_AMOUNT - ledgers(MAX_ORDER_WINDOW + MAX_BUFFER),
                    "{what} (ad chain: {ad}) was written with {ttl} ledgers"
                );
            }
        }
        // The longest dispute: the yes comes in the period's last second.
        pass(&x, MAX_CHALLENGE_PERIOD - 1);
        x.dm.resolve_dispute(&x.h, &Out::TradeProceeds);
        x.dmo.resolve_dispute(&x.h, &Out::TradeProceeds);
        let (_, until) = x.dm.extension_window(&x.h);
        assert_eq!(until, now(&x) + EXT);

        // Nobody touches anything until the extension's last second.
        pass(&x, until - 1 - now(&x));
        for ad in [true, false] {
            for (what, ttl) in dispute_record_ttls(&x, ad) {
                assert!(
                    ttl > PERSISTENT_BUMP_AMOUNT - ledgers(MAX_ORDER_WINDOW + longest) - 2,
                    "{what} (ad chain: {ad}) has {ttl} ledgers left"
                );
            }
        }
        assert_eq!(
            x.bond.balance(&x.dm.address),
            BOND,
            "the bond is still held"
        );
        assert_eq!(x.bond.balance(&x.dmo.address), BOND);
        if ending == "left to lapse" {
            pass(&x, 1);
            assert_eq!(ad_finalize_dispute(&x), Ok(()));
            assert_eq!(order_finalize_dispute(&x), Ok(()));
            assert_eq!(refunded(&x), amount(&x));
            assert_eq!(ad_locked(&x.s), 0);
            assert_eq!(x.bond.balance(&x.stranger), 2 * BOND);
        } else {
            assert_eq!(unlock_ad(&x), Ok(()));
            assert_eq!(unlock_order(&x), Ok(()));
            assert!(bridger_paid(&x) > 0 && maker_paid(&x) > 0);
            assert_eq!(x.bond.balance(&x.stranger), 2 * BOND);
        }
        assert_eq!(
            x.bond.balance(&x.dm.address) + x.bond.balance(&x.dmo.address),
            0
        );
    }
}

/// A dispute abandoned for longer than its records live (200 days, against 180). On the network an
/// expired persistent record is archived, never deleted, and is restored when a transaction next
/// uses it; the test host does the same. The leg still ends by the clock and the bond is routed.
#[test]
fn test_ttl_an_abandoned_dispute_is_archived_not_lost() {
    use proofbridge_core::ttl::PERSISTENT_BUMP_AMOUNT;
    let x = open();
    x.bond.mint(&x.stranger, &(2 * BOND));
    pass(&x, x.a.deadline - now(&x));
    assert_eq!(ad_dispute(&x, &x.a, &x.stranger), Ok(DISPUTE_BOND_FLOOR));
    assert_eq!(order_dispute(&x, &x.o, &x.stranger), Ok(DISPUTE_BOND_FLOOR));
    let held = (ad_locked(&x.s), order_tokens(&x, &x.s.order_portal.address));

    pass(&x, 200 * 86_400);
    assert!(ledgers(200 * 86_400) > PERSISTENT_BUMP_AMOUNT);
    assert_eq!(
        ad_st(&x),
        AdSt::Disputed,
        "the status did not fall back to a default"
    );
    assert_eq!(order_st(&x), OpSt::Disputed);
    assert!(x.dm.is_disputed(&x.h) && x.dmo.is_disputed(&x.h));
    assert_eq!(
        (ad_locked(&x.s), order_tokens(&x, &x.s.order_portal.address)),
        held
    );
    // Nothing opened by itself: no unlock, no second request, no second objection.
    assert_eq!(unlock_ad(&x), Err(AdErr::OrderExpired));
    assert_eq!(unlock_order(&x), Err(OpErr::OrderExpired));
    assert_eq!(claim_cancel(&x), Err(AdErr::NotClaimable));
    assert_eq!(claim_refund(&x), Err(OpErr::NotClaimable));
    assert_eq!(finalize_cancel(&x), Err(AdErr::NotClaimed));
    assert_eq!(finalize_refund(&x), Err(OpErr::NotClaimed));

    assert_eq!(ad_finalize_dispute(&x), Ok(()));
    assert_eq!(order_finalize_dispute(&x), Ok(()));
    assert_eq!(refunded(&x), amount(&x));
    assert_eq!(ad_locked(&x.s), 0);
    assert_eq!(
        x.bond.balance(&x.stranger),
        2 * BOND,
        "no ruling: back to the objector"
    );
    assert_eq!(
        x.bond.balance(&x.dm.address) + x.bond.balance(&x.dmo.address),
        0
    );
}

// =============================================================================
// The shared fixtures: T-24 (one leg's objection endings) and T-25 (joint outcomes)
// =============================================================================
//
// Both chains' drivers interpret the same files and assert the same normalized terminal records.
// The driver configures every parameter from the fixture's header and computes every warp from the
// header and the times it recorded itself; it never reads a time back from the contract under test.
// A negative step must fail for the reason the fixture names, not for whichever guard fired first.

struct Header {
    challenge: u64,
    buffer: u64,
    extension: u64,
    bond: i128,
    amount: i128,
}

fn fixture_header(v: &serde_json::Value) -> Header {
    let h = &v["header"];
    let scale: i128 = 10i128.pow(h["sorobanScaleExp"].as_u64().unwrap() as u32);
    let units = |k: &str| h[k].as_str().unwrap().parse::<i128>().unwrap() * scale;
    assert_eq!(
        units("bondFloorUnits"),
        units("bondUnits"),
        "the fixture's bond is the route's floor"
    );
    let hd = Header {
        challenge: h["challengePeriodS"].as_u64().unwrap(),
        buffer: h["bufferS"].as_u64().unwrap(),
        extension: h["extensionS"].as_u64().unwrap(),
        bond: units("bondUnits"),
        amount: units("orderAmountUnits"),
    };
    assert_eq!(
        hd.buffer, SUITE_BUFFER,
        "bufferS is the buffer the suite's routes carry"
    );
    assert_eq!(
        hd.extension,
        proofbridge_core::dispute::EXTENSION_PERIOD,
        "extensionS is the contracts' fixed extension"
    );
    hd
}

#[derive(Default)]
struct LegClock {
    requested_at: Option<u64>,
    objected_at: Option<u64>,
    answered_at: Option<u64>,
    objector: Option<Address>,
}

struct World {
    x: X,
    hd: Header,
    name: std::string::String,
    /// The ad leg's clock, then the order leg's.
    legs: [LegClock; 2],
    locked0: u128,
    bonds0: std::vec::Vec<i128>,
    total0: i128,
    leaves0: (u128, u128),
}

fn ad_reason(e: AdErr) -> &'static str {
    match e {
        AdErr::TooEarly => "tooEarly",
        AdErr::OrderExpired => "expired",
        AdErr::NotClaimable => "notClaimable",
        AdErr::NotClaimed => "notClaimed",
        AdErr::OrderNotOpen => "orderNotOpen",
        AdErr::NullifierUsed => "nullifierUsed",
        AdErr::NotDisputable => "notDisputable",
        AdErr::DisputeNotResolved => "disputeNotResolved",
        AdErr::DisputeWindowClosed => "disputeWindowClosed",
        _ => "an error the fixture has no name for",
    }
}

fn order_reason(e: OpErr) -> &'static str {
    match e {
        OpErr::TooEarly => "tooEarly",
        OpErr::OrderExpired => "expired",
        OpErr::NotClaimable => "notClaimable",
        OpErr::NotClaimed => "notClaimed",
        OpErr::OrderNotOpen => "orderNotOpen",
        OpErr::NullifierUsed => "nullifierUsed",
        OpErr::NotDisputable => "notDisputable",
        OpErr::DisputeNotResolved => "disputeNotResolved",
        OpErr::DisputeWindowClosed => "disputeWindowClosed",
        _ => "an error the fixture has no name for",
    }
}

impl World {
    fn parties(&self) -> [Address; 5] {
        let x = &self.x;
        [
            x.maker.clone(),
            x.bridger.clone(),
            x.ad_recipient.clone(),
            x.recipient.clone(),
            x.stranger.clone(),
        ]
    }

    /// Every token every door holds: the conservation epilogue's sum.
    fn total(&self) -> i128 {
        let x = &self.x;
        let mut holders = self.parties().to_vec();
        holders.extend([
            x.s.ad_manager.address.clone(),
            x.s.order_portal.address.clone(),
            x.dm.address.clone(),
            x.dmo.address.clone(),
        ]);
        let mut seen: std::vec::Vec<Address> = std::vec![];
        let mut t = 0;
        for a in holders {
            if seen.contains(&a) {
                continue;
            }
            t += order_tokens(x, &a) + ad_tokens(x, &a) + x.bond.balance(&a);
            t += (x.dm.claimable(&a) + x.dmo.claimable(&a)) as i128;
            seen.push(a);
        }
        t
    }

    fn open(v: &serde_json::Value, name: &str) -> World {
        let hd = fixture_header(v);
        let x = open_cfg(hd.challenge, hd.bond as u128);
        assert_eq!(
            amount(&x),
            hd.amount,
            "{name}: orderAmountUnits is the legs' amount"
        );
        x.bond.mint(&x.stranger, &(10 * hd.bond));
        let mut w = World {
            locked0: ad_locked(&x.s),
            leaves0: (ad_leaves(&x.s), portal_leaves(&x.s)),
            x,
            hd,
            name: name.into(),
            legs: [LegClock::default(), LegClock::default()],
            bonds0: std::vec![],
            total0: 0,
        };
        w.bonds0 = w.parties().iter().map(|a| w.x.bond.balance(a)).collect();
        w.total0 = w.total();
        w
    }

    fn step(&mut self, k: usize, step: &serde_json::Value) {
        let x = &self.x;
        let name = &self.name;
        let ad = match step["leg"].as_str() {
            Some("ad") => true,
            Some("order") => false,
            other => panic!("{name} step {k}: leg {other:?}"),
        };
        let i = if ad { 0 } else { 1 };
        let m = if ad { &x.dm } else { &x.dmo };
        let action = step["action"].as_str().unwrap();
        let want = step["expectRevert"].as_str();
        let t0 = now(x);
        let got: Result<(), &'static str> = match action {
            "warp" => {
                let leg = &self.legs[i];
                let period_end = || leg.objected_at.expect("no objection yet") + self.hd.challenge;
                let answer = || leg.answered_at.expect("no answer yet");
                let base = match step["to"].as_str().unwrap() {
                    "deadline" => x.a.deadline,
                    "requestEnd" => leg.requested_at.expect("no request yet") + self.hd.buffer,
                    "periodEnd" => period_end(),
                    "answer" => answer(),
                    "extensionEnd" => answer() + self.hd.extension,
                    other => panic!("{name} step {k}: warp to {other}"),
                };
                let t = (base as i64 + step["offsetS"].as_i64().unwrap_or(0)) as u64;
                assert!(t >= t0, "{name} step {k}: the clock only moves forward");
                at(x, t);
                Ok(())
            }
            "unlock" => {
                if ad {
                    unlock_ad(x).map_err(ad_reason)
                } else {
                    unlock_order(x).map_err(order_reason)
                }
            }
            "request" => {
                let r = if ad {
                    claim_cancel(x).map_err(ad_reason)
                } else {
                    claim_refund(x).map_err(order_reason)
                };
                if r.is_ok() {
                    self.legs[i].requested_at = Some(t0);
                }
                r
            }
            "finalizeRequest" => {
                if ad {
                    finalize_cancel(x).map_err(ad_reason)
                } else {
                    finalize_refund(x).map_err(order_reason)
                }
            }
            "object" => {
                let who = match (step["by"].as_str().unwrap(), ad) {
                    ("COUNTERPARTY", true) => x.recipient.clone(),
                    ("COUNTERPARTY", false) => x.ad_recipient.clone(),
                    ("STRANGER", _) => x.stranger.clone(),
                    (other, _) => panic!("{name} step {k}: object by {other}"),
                };
                let unrequested = if ad {
                    ad_st(x) == AdSt::Open
                } else {
                    order_st(x) == OpSt::Open
                };
                let r = if ad {
                    ad_dispute(x, &x.a, &who).map_err(ad_reason)
                } else {
                    order_dispute(x, &x.o, &who).map_err(order_reason)
                };
                match r {
                    Ok(bond) => {
                        assert_eq!(
                            bond as i128, self.hd.bond,
                            "{name} step {k}: the bond posted"
                        );
                        // mock_all_auths must not hide a missing require_auth
                        assert!(
                            x.s.env.auths().iter().any(|(addr, _)| *addr == who),
                            "{name} step {k}: the objection carries the objector's authorization"
                        );
                        let leg = &mut self.legs[i];
                        leg.objected_at = Some(t0);
                        leg.objector = Some(who);
                        if unrequested {
                            leg.requested_at = Some(t0);
                        }
                        Ok(())
                    }
                    Err(e) => Err(e),
                }
            }
            "rule" => {
                let outcome = match step["outcome"].as_str().unwrap() {
                    "MutualRefund" => Out::MutualRefund,
                    "TradeProceeds" => Out::TradeProceeds,
                    other => panic!("{name} step {k}: outcome {other}"),
                };
                m.resolve_dispute(&x.h, &outcome);
                self.legs[i].answered_at = Some(t0);
                if outcome == Out::TradeProceeds {
                    assert_eq!(
                        m.extension_window(&x.h),
                        (t0, t0 + self.hd.extension),
                        "{name} step {k}: the extension runs from the answer"
                    );
                }
                Ok(())
            }
            "suspendArbiter" => {
                m.suspend_arbiter();
                Ok(())
            }
            "finalizeDispute" => {
                if ad {
                    ad_finalize_dispute(x).map_err(ad_reason)
                } else {
                    order_finalize_dispute(x).map_err(order_reason)
                }
            }
            other => panic!("{name} step {k}: unknown action {other}"),
        };
        assert_eq!(
            got.err(),
            want,
            "{name} step {k}: {action} on the {} leg",
            if ad { "ad" } else { "order" }
        );
    }

    /// One leg's normalized terminal record, against what the fixture expects.
    fn assert_leg(&self, ad: bool, status: &str, nullifier: bool, funds_to: &str) {
        let (x, name) = (&self.x, &self.name);
        let leg = if ad { "ad" } else { "order" };
        let got = if ad {
            format!("{:?}", ad_st(x))
        } else {
            format!("{:?}", order_st(x))
        };
        assert_eq!(got, status, "{name}: the {leg} leg's status");
        let (escrow, nf) = if ad {
            (&x.s.ad_manager.address, &x.s.tp.bridger_nullifier)
        } else {
            (&x.s.order_portal.address, &x.s.tp.ad_creator_nullifier)
        };
        assert_eq!(
            t25_nullifier_used(&x.s, escrow, &bytes32_to_bytesn(&x.s.env, nf)),
            nullifier,
            "{name}: the {leg} leg's nullifier"
        );
        // (paid to the recipient, back to the owner, still in the escrow), in chain units
        let (paid, back, held) = if ad {
            let locked = ad_locked(&x.s) as i128;
            let l0 = self.locked0 as i128;
            (bridger_paid(x), l0 - locked - bridger_paid(x), locked)
        } else {
            let held = order_tokens(x, &x.s.order_portal.address) - x.portal0;
            (maker_paid(x), refunded(x), held)
        };
        let whole = if ad {
            self.locked0 as i128
        } else {
            self.hd.amount
        };
        let want = match funds_to {
            "recipient" => (whole, 0, 0),
            "owner" => (0, whole, 0),
            "escrow" => (0, 0, whole),
            other => panic!("{name}: fundsTo {other}"),
        };
        assert_eq!(
            (paid, back, held),
            want,
            "{name}: the {leg} leg's funds go to the {funds_to}"
        );
    }

    /// The bonds, the conservation epilogue, and no leaf appended at a termination.
    fn assert_bonds_and_epilogue(&self, ad_bond: Option<&str>, order_bond: Option<&str>) {
        let (x, name) = (&self.x, &self.name);
        let parties = self.parties();
        let mut want = std::vec![0i128; parties.len()];
        let mut add = |who: &Address, d: i128| {
            // one address may play two parts: every part it plays is credited
            let first = parties.iter().position(|p| p == who).unwrap();
            want[first] += d;
        };
        for (ad, bond) in [(true, ad_bond), (false, order_bond)] {
            let leg = &self.legs[if ad { 0 } else { 1 }];
            let Some(bond) = bond else { continue };
            let beneficiary = if ad { &x.maker } else { &x.bridger };
            match bond {
                "none" => assert!(
                    leg.objector.is_none(),
                    "{name}: bond none, yet an objection"
                ),
                "objector" => assert!(leg.objector.is_some(), "{name}: no objection was made"),
                "beneficiary" => {
                    add(
                        leg.objector.as_ref().expect("no objection was made"),
                        -self.hd.bond,
                    );
                    add(beneficiary, self.hd.bond);
                }
                other => panic!("{name}: bond {other}"),
            }
        }
        for (k, who) in parties.iter().enumerate() {
            let first = parties.iter().position(|p| p == who).unwrap();
            if first != k {
                continue;
            }
            assert_eq!(
                x.bond.balance(who) - self.bonds0[k],
                want[k],
                "{name}: the bond, party {k} (maker, bridger, maker's recipient, bridger's recipient, stranger)"
            );
        }
        if ad_bond.is_some() {
            assert_eq!(
                x.bond.balance(&x.dm.address),
                0,
                "{name}: the ad module holds no bond"
            );
        }
        if order_bond.is_some() {
            assert_eq!(
                x.bond.balance(&x.dmo.address),
                0,
                "{name}: the order module holds none"
            );
        }
        assert_eq!(self.total(), self.total0, "{name}: conservation");
        assert_eq!(
            (ad_leaves(&x.s), portal_leaves(&x.s)),
            self.leaves0,
            "{name}: a termination appended a leaf"
        );
    }
}

/// T-24: the five objection endings on each escrow. The other leg is opened and left alone.
#[test]
fn test_t24_differential_scenarios() {
    let v: serde_json::Value = serde_json::from_str(DISPUTE_SCENARIOS_JSON).unwrap();
    let scenarios = v["scenarios"].as_array().unwrap();
    assert_eq!(
        scenarios.len() as u64,
        v["counts"]["scenarios"].as_u64().unwrap()
    );
    for sc in scenarios {
        let name = sc["name"].as_str().unwrap();
        let mut w = World::open(&v, name);
        let ad = match sc["leg"].as_str().unwrap() {
            "ad" => true,
            "order" => false,
            other => panic!("{name}: leg {other}"),
        };
        for (k, step) in sc["steps"].as_array().unwrap().iter().enumerate() {
            assert_eq!(step["leg"], sc["leg"], "{name} step {k}: one leg only");
            w.step(k, step);
        }
        let e = &sc["expect"];
        w.assert_leg(
            ad,
            e["status"].as_str().unwrap(),
            e["nullifierConsumed"].as_bool().unwrap(),
            e["fundsTo"].as_str().unwrap(),
        );
        let m = if ad { &w.x.dm } else { &w.x.dmo };
        assert_eq!(
            m.is_disputed(&w.x.h),
            e["disputed"].as_bool().unwrap(),
            "{name}: disputed"
        );
        // The leg left alone is still open and still holds its funds.
        w.assert_leg(!ad, "Open", false, "escrow");
        let bond = e["bond"].as_str();
        if ad {
            w.assert_bonds_and_epilogue(bond, Some("none"));
        } else {
            w.assert_bonds_and_epilogue(Some("none"), bond);
        }
    }
}

/// T-25: both legs of one trade in one world, one joint terminal record per scenario.
#[test]
fn test_t25_joint_outcome_sweep() {
    let v: serde_json::Value = serde_json::from_str(JOINT_OUTCOMES_JSON).unwrap();
    let scenarios = v["scenarios"].as_array().unwrap();
    assert_eq!(
        scenarios.len() as u64,
        v["counts"]["scenarios"].as_u64().unwrap()
    );
    for sc in scenarios {
        let name = sc["name"].as_str().unwrap();
        let mut w = World::open(&v, name);
        assert_ne!(
            w.x.s.ad_merkle_addr, w.x.s.order_merkle_addr,
            "{name}: leg isolation"
        );
        for (k, step) in sc["steps"].as_array().unwrap().iter().enumerate() {
            w.step(k, step);
        }
        let e = &sc["expect"];
        w.assert_leg(
            true,
            e["adStatus"].as_str().unwrap(),
            e["adUnlockNullifierConsumed"].as_bool().unwrap(),
            e["adFundsTo"].as_str().unwrap(),
        );
        w.assert_leg(
            false,
            e["orderStatus"].as_str().unwrap(),
            e["orderUnlockNullifierConsumed"].as_bool().unwrap(),
            e["orderFundsTo"].as_str().unwrap(),
        );
        w.assert_bonds_and_epilogue(e["adBond"].as_str(), e["orderBond"].as_str());
    }
}

// =============================================================================
// Metering: the objection's doors on the real stack
// =============================================================================

/// The order chain's objection (the request and the objection in one call), its finalize after an
/// unused yes (the refund plus the bond to the bridger), and both unlocks inside an extension (the
/// plain unlock plus two module calls). Each is held to mainnet's limits and its own ceiling.
#[test]
fn test_c28_meter_the_objection_doors() {
    let x = open();
    at(&x, x.o.deadline);
    x.s.order_portal.dispute(&x.o, &x.ad_recipient, &ev(&x));
    meter_door(
        &x.s,
        "order_portal.dispute (request + objection)",
        OP_DISPUTE,
    );
    x.dmo.resolve_dispute(&x.h, &Out::TradeProceeds);
    let (_, until) = x.dmo.extension_window(&x.h);
    at(&x, until);
    x.s.order_portal.finalize_dispute(&x.o);
    meter_door(&x.s, "order_portal.finalize_dispute", OP_FINALIZE_DISPUTE);

    let x = open();
    at(&x, x.o.deadline);
    assert_eq!(maker_objects(&x), Ok(DISPUTE_BOND_FLOOR));
    assert_eq!(bridger_objects(&x), Ok(DISPUTE_BOND_FLOOR));
    x.dmo.resolve_dispute(&x.h, &Out::TradeProceeds);
    x.dm.resolve_dispute(&x.h, &Out::TradeProceeds);
    let (from, _) = x.dmo.extension_window(&x.h);
    at(&x, from);
    assert_eq!(unlock_ad(&x), Ok(()));
    meter_door(
        &x.s,
        "ad_manager.unlock (extension, ZK + BLS)",
        AD_UNLOCK_EXTENDED,
    );
    assert_eq!(unlock_order(&x), Ok(()));
    meter_door(
        &x.s,
        "order_portal.unlock (extension, ZK + BLS)",
        OP_UNLOCK_EXTENDED,
    );
}

// =============================================================================
// The route pause: an unwired route freezes its refunds until a verifier is back, plus a day
// =============================================================================

fn zero_sample(x: &X) -> (BytesN<32>, Bytes) {
    (
        BytesN::from_array(&x.s.env, &[0u8; 32]),
        Bytes::new(&x.s.env),
    )
}

/// Both escrows' routes lose their verifier.
fn unwire_both(x: &X) -> Address {
    let module =
        x.s.ad_manager
            .root_verifier(&x.s.tp.order_chain_id)
            .unwrap();
    x.s.ad_manager.unset_root_verifier(&x.s.tp.order_chain_id);
    x.s.order_portal.unset_root_verifier(&x.s.tp.ad_chain_id);
    assert!(x.s.ad_manager.route_paused(&x.s.tp.order_chain_id));
    assert!(x.s.order_portal.route_paused(&x.s.tp.ad_chain_id));
    module
}

/// Both routes get `module` back, now (no timelock in the way, or a ripe proposal).
fn rewire_both(x: &X, module: &Address) {
    let (root, envelope) = zero_sample(x);
    x.s.ad_manager
        .set_root_verifier(&x.s.tp.order_chain_id, module, &root, &envelope);
    x.s.order_portal
        .set_root_verifier(&x.s.tp.ad_chain_id, module, &root, &envelope);
    assert!(!x.s.ad_manager.route_paused(&x.s.tp.order_chain_id));
    assert!(!x.s.order_portal.route_paused(&x.s.tp.ad_chain_id));
}

fn held_until(x: &X) -> (u64, u64) {
    (
        x.s.ad_manager.route_held_until(&x.s.tp.order_chain_id),
        x.s.order_portal.route_held_until(&x.s.tp.ad_chain_id),
    )
}

/// The brake is pulled on both chains while a "yes" stands. The route's refunds freeze. No sample
/// is given, so the verifier is back only after the long delay; both packages pay in the fresh day
/// after that, the order chain's too, and no lock goes back.
#[test]
fn test_route_pause_a_yes_is_paid_in_the_day_after_the_verifier_is_back_both_chains() {
    let x = open();
    let (am, op) = (&x.s.ad_manager, &x.s.order_portal);
    let (oc, ac) = (x.s.tp.order_chain_id, x.s.tp.ad_chain_id);
    am.activate_timelock();
    op.activate_timelock();
    at(&x, now(&x) + 10);
    let module = unwire_both(&x);
    assert_eq!(held_until(&x), (u64::MAX, u64::MAX));
    assert_eq!(
        op.refund_opens_at(&x.o),
        u64::MAX,
        "an open order's refund too"
    );
    assert_eq!(unlock_ad(&x), Err(AdErr::RootVerifierNotSet));
    assert_eq!(unlock_order(&x), Err(OpErr::RootVerifierNotSet));

    at(&x, x.a.deadline);
    assert_eq!(claim_refund(&x), Ok(()));
    assert_eq!(claim_cancel(&x), Ok(()));
    assert_eq!(maker_objects(&x), Ok(DISPUTE_BOND_FLOOR));
    assert_eq!(bridger_objects(&x), Ok(DISPUTE_BOND_FLOOR));
    x.dmo.resolve_dispute(&x.h, &Out::TradeProceeds);
    x.dm.resolve_dispute(&x.h, &Out::TradeProceeds);
    let (from, until) = x.dm.extension_window(&x.h);
    assert_eq!(x.dmo.extension_window(&x.h), (from, until));

    // The re-wire, proposed an hour into the extension with no sample: the long delay.
    at(&x, from + 3_600);
    let verifier = tl_sym(&x.s.env, "set_root_verifier");
    let ad_id = am.propose_action(
        &verifier,
        &tl_xdr(&x.s.env, &rv_args(&x.s.env, oc, &module)),
    );
    let op_id = op.propose_action(
        &verifier,
        &tl_xdr(&x.s.env, &rv_args(&x.s.env, ac, &module)),
    );
    let back = from + 3_600 + TL_TRUST_DELAY;
    assert_eq!(am.timelock_eta(&ad_id), back);
    assert_eq!(op.timelock_eta(&op_id), back);

    // Past the extension's own end, still paused: nothing finalizes, nothing unlocks.
    at(&x, until + 1);
    assert_eq!(ad_finalize_dispute(&x), Err(AdErr::RoutePaused));
    assert_eq!(order_finalize_dispute(&x), Err(OpErr::RoutePaused));
    assert_eq!(am.dispute_finalizes_at(&x.a), u64::MAX);
    assert_eq!(op.refund_opens_at(&x.o), u64::MAX);
    assert_eq!(unlock_ad(&x), Err(AdErr::RootVerifierNotSet));
    assert_eq!(unlock_order(&x), Err(OpErr::RootVerifierNotSet));

    // The verifier is back: a fresh day.
    at(&x, back);
    rewire_both(&x, &module);
    let fresh_end = back + EXT;
    assert_eq!(held_until(&x), (fresh_end, fresh_end));
    assert_eq!(am.dispute_finalizes_at(&x.a), fresh_end);
    assert_eq!(op.refund_opens_at(&x.o), fresh_end);
    assert_eq!(ad_finalize_dispute(&x), Err(AdErr::TooEarly));
    assert_eq!(order_finalize_dispute(&x), Err(OpErr::TooEarly));
    at(&x, fresh_end - 1);
    assert_eq!(ad_finalize_dispute(&x), Err(AdErr::TooEarly));
    assert_eq!(order_finalize_dispute(&x), Err(OpErr::TooEarly));
    let bonds = (
        x.bond.balance(&x.recipient),
        x.bond.balance(&x.ad_recipient),
    );
    assert_eq!(unlock_order(&x), Ok(()));
    assert_eq!(unlock_ad(&x), Ok(()));
    assert_eq!(maker_paid(&x), amount(&x));
    assert_eq!(bridger_paid(&x), amount(&x));
    assert_eq!(refunded(&x), 0);
    assert_eq!(x.bond.balance(&x.recipient), bonds.0 + BOND);
    assert_eq!(x.bond.balance(&x.ad_recipient), bonds.1 + BOND);
    assert_eq!((ad_st(&x), order_st(&x)), (AdSt::Filled, OpSt::Filled));
}

/// The same pause with the packages never used: at the fresh day's end the unlocks close and both
/// refunds go ahead.
#[test]
fn test_route_pause_an_unused_yes_ends_with_the_fresh_day_both_chains() {
    let x = open();
    at(&x, x.a.deadline);
    assert_eq!(maker_objects(&x), Ok(DISPUTE_BOND_FLOOR));
    assert_eq!(bridger_objects(&x), Ok(DISPUTE_BOND_FLOOR));
    x.dmo.resolve_dispute(&x.h, &Out::TradeProceeds);
    x.dm.resolve_dispute(&x.h, &Out::TradeProceeds);
    let (_, until) = x.dm.extension_window(&x.h);
    let module = unwire_both(&x);
    at(&x, until + 5 * EXT);
    rewire_both(&x, &module);
    let fresh_end = until + 6 * EXT;
    assert_eq!(held_until(&x), (fresh_end, fresh_end));
    at(&x, fresh_end);
    assert_eq!(unlock_ad(&x), Err(AdErr::OrderExpired));
    assert_eq!(unlock_order(&x), Err(OpErr::OrderExpired));
    assert_eq!(ad_finalize_dispute(&x), Ok(()));
    assert_eq!(order_finalize_dispute(&x), Ok(()));
    assert_eq!(refunded(&x), amount(&x));
    assert_eq!(ad_locked(&x.s), 0);
    assert_eq!(maker_paid(&x) + bridger_paid(&x), 0);
}

/// A plain request on a paused route: its refund is frozen while the route has no verifier and
/// for a day after one is back, and an objection is accepted all that time and not after it.
#[test]
fn test_route_pause_a_request_waits_and_can_be_objected_to_until_the_fresh_day_ends_both_chains() {
    // Nobody objects: the refunds go ahead at the fresh day's end, not before.
    let x = open();
    let (am, op) = (&x.s.ad_manager, &x.s.order_portal);
    at(&x, x.a.deadline);
    assert_eq!(claim_refund(&x), Ok(()));
    assert_eq!(claim_cancel(&x), Ok(()));
    let module = unwire_both(&x);
    assert_eq!(am.cancel_finalizes_at(&x.a), u64::MAX);
    assert_eq!(op.refund_opens_at(&x.o), u64::MAX);
    at(&x, end(&x) + 3 * EXT);
    assert_eq!(finalize_cancel(&x), Err(AdErr::RoutePaused));
    assert_eq!(finalize_refund(&x), Err(OpErr::RoutePaused));
    rewire_both(&x, &module);
    let fresh_end = now(&x) + EXT;
    assert_eq!(am.cancel_finalizes_at(&x.a), fresh_end);
    assert_eq!(op.refund_opens_at(&x.o), fresh_end);
    at(&x, fresh_end - 1);
    assert_eq!(finalize_cancel(&x), Err(AdErr::TooEarly));
    assert_eq!(finalize_refund(&x), Err(OpErr::TooEarly));
    at(&x, fresh_end);
    assert_eq!(bridger_objects(&x), Err(AdErr::DisputeWindowClosed));
    assert_eq!(maker_objects(&x), Err(OpErr::DisputeWindowClosed));
    assert_eq!(finalize_cancel(&x), Ok(()));
    assert_eq!(finalize_refund(&x), Ok(()));
    assert_eq!(refunded(&x), amount(&x));

    // Long past the request's own wait, paused: the objection is still taken.
    let x = open();
    at(&x, x.a.deadline);
    assert_eq!(claim_refund(&x), Ok(()));
    assert_eq!(claim_cancel(&x), Ok(()));
    let module = unwire_both(&x);
    at(&x, end(&x) + 3 * EXT);
    assert_eq!(bridger_objects(&x), Ok(DISPUTE_BOND_FLOOR));
    assert_eq!(maker_objects(&x), Ok(DISPUTE_BOND_FLOOR));
    drop(module);

    // And in the fresh day's last second.
    let x = open();
    at(&x, x.a.deadline);
    assert_eq!(claim_refund(&x), Ok(()));
    assert_eq!(claim_cancel(&x), Ok(()));
    let module = unwire_both(&x);
    at(&x, end(&x) + 3 * EXT);
    rewire_both(&x, &module);
    at(&x, now(&x) + EXT - 1);
    assert_eq!(bridger_objects(&x), Ok(DISPUTE_BOND_FLOOR));
    assert_eq!(maker_objects(&x), Ok(DISPUTE_BOND_FLOOR));
    // A yes given then still gets its own full day, with the verifier in place.
    x.dm.resolve_dispute(&x.h, &Out::TradeProceeds);
    x.dmo.resolve_dispute(&x.h, &Out::TradeProceeds);
    at(&x, now(&x) + EXT - 1);
    assert_eq!(unlock_ad(&x), Ok(()));
    assert_eq!(unlock_order(&x), Ok(()));
}

/// The hold stretches a standing "yes" only. A dispute with no answer, or answered "no", does not
/// become unlockable while the route is held; it finalizes when the hold ends.
#[test]
fn test_route_pause_a_dispute_with_no_yes_does_not_unlock_in_the_hold_both_chains() {
    for answer in [None, Some(Out::MutualRefund)] {
        let x = open();
        at(&x, x.a.deadline);
        assert_eq!(maker_objects(&x), Ok(DISPUTE_BOND_FLOOR));
        assert_eq!(bridger_objects(&x), Ok(DISPUTE_BOND_FLOOR));
        if let Some(out) = &answer {
            x.dmo.resolve_dispute(&x.h, out);
            x.dm.resolve_dispute(&x.h, out);
        }
        let module = unwire_both(&x);
        at(&x, now(&x) + CHALLENGE + 2 * EXT);
        rewire_both(&x, &module);
        let fresh_end = now(&x) + EXT;
        for t in [now(&x), now(&x) + 1, fresh_end - 1] {
            at(&x, t);
            assert_eq!(unlock_ad(&x), Err(AdErr::OrderExpired), "{answer:?} at {t}");
            assert_eq!(unlock_order(&x), Err(OpErr::OrderExpired));
            assert_eq!(ad_finalize_dispute(&x), Err(AdErr::TooEarly));
            assert_eq!(order_finalize_dispute(&x), Err(OpErr::TooEarly));
        }
        at(&x, fresh_end);
        assert_eq!(ad_finalize_dispute(&x), Ok(()));
        assert_eq!(order_finalize_dispute(&x), Ok(()));
        assert_eq!(refunded(&x), amount(&x));
        assert_eq!(maker_paid(&x) + bridger_paid(&x), 0);
    }
}

/// A paused route takes no new money: a new order and a new lock are both refused, on the route's own
/// error. Once a verifier is back, both go through at once, inside the fresh day.
#[test]
fn test_route_pause_refuses_a_new_order_and_a_new_lock_until_a_verifier_is_back() {
    let x = open();
    let (am, op) = (&x.s.ad_manager, &x.s.order_portal);
    let salt = soroban_sdk::U256::from_u128(&x.s.env, 910_001);
    let mut a = ad_manager_order_params(&x.s.env, &x.s.tp);
    a.salt = salt.clone();
    let mut o = order_portal_order_params(&x.s.env, &x.s.tp);
    o.salt = salt;
    am.fund_ad(&x.s.maker_addr, &ad_id(&x.s), &x.s.tp.amount);
    let held = order_tokens(&x, &x.bridger);

    let module = unwire_both(&x);
    assert_eq!(flat(op.try_create_order(&o)), Err(OpErr::RoutePaused));
    assert_eq!(
        flat(am.try_lock_for_order(&x.s.maker_addr, &a, &0)),
        Err(AdErr::RoutePaused)
    );
    assert_eq!(order_tokens(&x, &x.bridger), held, "no deposit was taken");

    rewire_both(&x, &module);
    assert!(held_until(&x).0 > now(&x), "still in the fresh day");
    let h = am.lock_for_order(&x.s.maker_addr, &a, &0);
    assert_eq!(op.create_order(&o), h);
}

/// The ad chain's route is paused after the bridger's deposit: the lock is refused and the bridger
/// takes the deposit back by the refund they already have.
#[test]
fn test_route_pause_a_deposit_left_without_a_lock_is_refunded() {
    let x = open();
    let (am, op) = (&x.s.ad_manager, &x.s.order_portal);
    let salt = soroban_sdk::U256::from_u128(&x.s.env, 910_002);
    let mut a = ad_manager_order_params(&x.s.env, &x.s.tp);
    a.salt = salt.clone();
    let mut o = order_portal_order_params(&x.s.env, &x.s.tp);
    o.salt = salt;
    am.fund_ad(&x.s.maker_addr, &ad_id(&x.s), &x.s.tp.amount);
    let before = order_tokens(&x, &x.bridger);
    op.create_order(&o);
    am.unset_root_verifier(&x.s.tp.order_chain_id);
    assert_eq!(
        flat(am.try_lock_for_order(&x.s.maker_addr, &a, &0)),
        Err(AdErr::RoutePaused)
    );
    at(&x, o.deadline);
    assert_eq!(flat(op.try_claim_refund(&o)), Ok(()));
    at(&x, op.refund_opens_at(&o));
    assert_eq!(flat(op.try_finalize_refund(&o)), Ok(()));
    assert_eq!(order_tokens(&x, &x.bridger), before);
}

/// A pause holds its own route: an order to another chain on the same escrow finalizes on time.
#[test]
fn test_route_pause_holds_its_own_route_only() {
    let x = open();
    let am = &x.s.ad_manager;
    at(&x, x.a.deadline);
    assert_eq!(claim_cancel(&x), Ok(()));
    assert_eq!(claim_refund(&x), Ok(()));
    // Another chain's route is braked on each escrow: these orders' routes are untouched.
    am.unset_root_verifier(&(x.s.tp.order_chain_id + 77));
    x.s.order_portal
        .unset_root_verifier(&(x.s.tp.ad_chain_id + 77));
    assert!(am.route_paused(&(x.s.tp.order_chain_id + 77)));
    assert_eq!(held_until(&x), (0, 0));
    at(&x, end(&x));
    assert_eq!(finalize_cancel(&x), Ok(()));
    assert_eq!(finalize_refund(&x), Ok(()));
}

/// A bond token that delivers less than asked: both escrows name the module's short-transfer fault.
#[test]
fn test_a_short_paying_bond_token_is_named_on_both_escrows() {
    let x = open();
    at(&x, x.a.deadline);
    x.bond.set_transfer_fee(&1);
    assert_eq!(bridger_objects(&x), Err(AdErr::DisputeBondTransferShort));
    assert_eq!(maker_objects(&x), Err(OpErr::DisputeBondTransferShort));
    assert_eq!((ad_st(&x), order_st(&x)), (AdSt::Open, OpSt::Open));
}

// The objection fund's flows reuse this file's trade and its helpers.
#[path = "objection_fund.rs"]
mod objection_fund;
