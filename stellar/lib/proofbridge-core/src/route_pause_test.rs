//! The shared escrow rules at unit level: the three clock boundaries of a refund request, and the
//! route pause (the unwire brake, the re-wire delay, the sample check and the hold after it).

extern crate std;

use soroban_sdk::{
    contract, contractimpl, symbol_short,
    testutils::{Address as _, Ledger},
    xdr::ToXdr,
    Address, Bytes, BytesN, Env, IntoVal, Symbol, Val, Vec,
};

use crate::dispute::EXTENSION_PERIOD as EXT;
use crate::escrow_ops::{self as ops, Fault, UnlockGate};
use crate::escrow_storage as storage;
use crate::timelock::{self, DELAY, TRUST_DELAY};
use crate::types::{DisputeOutcome, RouteTiming, Status};

const T0: u64 = 1_800_000_000;
const CHAIN: u128 = 1_000_002;
const OTHER_CHAIN: u128 = 777;
const BUFFER: u64 = 3_600;

/// An empty contract: the escrow whose storage the shared code reads and writes.
#[contract]
struct Host;

#[contractimpl]
impl Host {}

/// A dispute module that answers what the test stored.
#[contract]
struct Module;

#[contractimpl]
impl Module {
    pub fn set_window(env: Env, from: u64, until: u64) {
        env.storage()
            .instance()
            .set(&symbol_short!("win"), &(from, until));
    }

    pub fn set_outcome(env: Env, outcome: DisputeOutcome, over: bool) {
        env.storage()
            .instance()
            .set(&symbol_short!("out"), &(outcome, over));
    }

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

    pub fn extension_window(env: Env, _order_hash: BytesN<32>) -> (u64, u64) {
        env.storage()
            .instance()
            .get(&symbol_short!("win"))
            .unwrap_or((0, 0))
    }

    pub fn outcome_of(
        env: Env,
        _order_hash: BytesN<32>,
    ) -> (DisputeOutcome, bool, Option<Address>) {
        let (outcome, over) = env
            .storage()
            .instance()
            .get(&symbol_short!("out"))
            .unwrap_or((DisputeOutcome::None, false));
        (outcome, over, None)
    }

    pub fn challenge_deadline_of(_env: Env, _order_hash: BytesN<32>) -> u64 {
        0
    }
}

/// A root verifier that answers what the test stored (no by default).
#[contract]
struct SampleVerifier;

#[contractimpl]
impl SampleVerifier {
    pub fn set_ok(env: Env, ok: bool) {
        env.storage().instance().set(&symbol_short!("ok"), &ok);
    }

    pub fn is_root_valid(env: Env, _chain: u128, _root: BytesN<32>, _metadata: Bytes) -> bool {
        env.storage()
            .instance()
            .get(&symbol_short!("ok"))
            .unwrap_or(false)
    }
}

struct World {
    env: Env,
    host: Address,
    admin: Address,
    module: Address,
}

fn world() -> World {
    let env = Env::default();
    env.mock_all_auths();
    env.ledger().set_timestamp(T0);
    let host = env.register(Host, ());
    let module = env.register(Module, ());
    let admin = Address::generate(&env);
    let w = World {
        env,
        host,
        admin,
        module,
    };
    w.run(|e| {
        ops::set_route_timing(
            e,
            CHAIN,
            RouteTiming {
                min_window: 0,
                buffer: BUFFER,
            },
        )
        .unwrap();
        storage::set_dispute_manager(e, &w.module);
    });
    w
}

impl World {
    fn run<T>(&self, f: impl FnOnce(&Env) -> T) -> T {
        self.env.as_contract(&self.host, || f(&self.env))
    }

    fn at(&self, t: u64) {
        self.env.ledger().set_timestamp(t);
    }

    fn hash(&self, n: u8) -> BytesN<32> {
        BytesN::from_array(&self.env, &[n; 32])
    }

    /// An `Open` order on `CHAIN`, opened now.
    fn open(&self, n: u8) -> BytesN<32> {
        let h = self.hash(n);
        self.run(|e| storage::open_order(e, &h, 1, 0, 0));
        h
    }

    /// A refund request opened now (its wait ends at `now + BUFFER`).
    fn request(&self, h: &BytesN<32>, deadline: u64) {
        self.run(|e| ops::request_refund(e, h, CHAIN, deadline))
            .unwrap();
    }

    fn object(&self, h: &BytesN<32>) -> Result<u128, Fault> {
        let filer = Address::generate(&self.env);
        self.run(|e| {
            ops::open_dispute(e, &self.host, h, CHAIN, &filer, &self.hash(0xEE), &filer, 1)
        })
    }

    fn module(&self) -> ModuleClient<'_> {
        ModuleClient::new(&self.env, &self.module)
    }

    fn verifier(&self, ok: bool) -> Address {
        let v = self.env.register(SampleVerifier, ());
        SampleVerifierClient::new(&self.env, &v).set_ok(&ok);
        v
    }

    fn no_root(&self) -> BytesN<32> {
        BytesN::from_array(&self.env, &[0u8; 32])
    }

    fn wire(&self, chain: u128, module: &Address) -> Result<(), Fault> {
        self.wire_with(chain, module, &self.no_root(), &Bytes::new(&self.env))
    }

    fn wire_with(
        &self,
        chain: u128,
        module: &Address,
        root: &BytesN<32>,
        envelope: &Bytes,
    ) -> Result<(), Fault> {
        self.run(|e| {
            ops::set_root_verifier_gated(
                e,
                &self.admin,
                chain,
                module.clone(),
                root.clone(),
                envelope.clone(),
            )
        })
    }

    fn unwire(&self, chain: u128) {
        self.run(|e| ops::unset_root_verifier(e, &self.admin, chain))
            .unwrap();
    }

    fn propose_with(
        &self,
        chain: u128,
        module: &Address,
        root: &BytesN<32>,
        envelope: &Bytes,
    ) -> BytesN<32> {
        let args: Vec<Val> =
            (chain, module.clone(), root.clone(), envelope.clone()).into_val(&self.env);
        self.run(|e| ops::propose_action(e, Symbol::new(e, "set_root_verifier"), args.to_xdr(e)))
            .unwrap()
    }

    fn propose(&self, chain: u128, module: &Address) -> BytesN<32> {
        self.propose_with(chain, module, &self.no_root(), &Bytes::new(&self.env))
    }

    fn eta(&self, id: &BytesN<32>) -> u64 {
        self.run(|e| timelock::eta(e, id))
    }

    fn activate(&self) {
        self.run(|e| timelock::activate(e)).unwrap();
    }

    fn held(&self) -> u64 {
        self.run(|e| ops::route_held_until(e, CHAIN))
    }

    fn gate(&self, h: &BytesN<32>, deadline: u64) -> UnlockGate {
        self.run(|e| ops::unlock_gate(e, h, deadline, CHAIN))
            .unwrap()
    }

    /// A route wired at setup, then paused by the brake one second before `T0`: a re-wire proposed
    /// in the brake's own second would be voided by it.
    fn paused() -> (World, Address) {
        let w = world();
        let v = w.verifier(true);
        w.at(T0 - 1);
        w.wire(CHAIN, &v).unwrap();
        w.unwire(CHAIN);
        w.at(T0);
        (w, v)
    }
}

// ── the three clock boundaries ───────────────────────────────────────────────

#[test]
fn an_unlock_at_the_deadline_second_is_refused() {
    let w = world();
    let h = w.open(1);
    let deadline = T0 + 600;
    w.at(deadline - 1);
    assert_eq!(w.gate(&h, deadline), UnlockGate::Open);
    w.at(deadline);
    assert_eq!(w.gate(&h, deadline), UnlockGate::Expired);
}

#[test]
fn an_objection_after_the_wait_is_refused() {
    let w = world();
    let deadline = T0 + 600;
    let (early, late) = (w.open(1), w.open(2));
    w.at(deadline);
    w.request(&early, deadline);
    w.request(&late, deadline);
    w.at(deadline + BUFFER - 1);
    assert_eq!(w.object(&early), Ok(1), "the wait's last second");
    w.at(deadline + BUFFER);
    assert_eq!(w.object(&late), Err(Fault::DisputeWindowClosed));
}

#[test]
fn a_disputed_refund_before_the_wait_ends_is_refused() {
    let w = world();
    let deadline = T0 + 600;
    let h = w.open(1);
    w.at(deadline);
    w.request(&h, deadline);
    assert_eq!(w.object(&h), Ok(1));
    // The arbiter says no at once: the dispute is over, the request's own wait is not.
    w.module().set_outcome(&DisputeOutcome::MutualRefund, &true);
    let finalize = |w: &World| w.run(|e| ops::require_dispute_finalizable(e, &h, CHAIN));
    w.at(deadline + BUFFER - 1);
    assert_eq!(finalize(&w), Err(Fault::TooEarly));
    w.at(deadline + BUFFER);
    assert_eq!(finalize(&w), Ok(DisputeOutcome::MutualRefund));
}

// ── the re-wire delay ────────────────────────────────────────────────────────

#[test]
fn a_rewire_onto_a_paused_route_waits_a_day_and_a_change_on_a_live_route_the_long_delay() {
    let w = world();
    let (first, next) = (w.verifier(true), w.verifier(true));
    w.wire(CHAIN, &first).unwrap();
    w.wire(OTHER_CHAIN, &first).unwrap();
    w.activate();

    // Live: the long delay. A pause on another route does not shorten it.
    w.at(T0 - 1);
    w.unwire(OTHER_CHAIN);
    w.at(T0);
    let live = w.propose(CHAIN, &next);
    assert_eq!(w.eta(&live), T0 + TRUST_DELAY);
    // Paused: the ordinary delay.
    let paused = w.propose(OTHER_CHAIN, &next);
    assert_eq!(w.eta(&paused), T0 + DELAY);

    w.at(T0 + DELAY - 1);
    assert_eq!(w.wire(OTHER_CHAIN, &next), Err(Fault::TimelockTooEarly));
    w.at(T0 + DELAY);
    assert_eq!(w.wire(OTHER_CHAIN, &next), Ok(()));
    assert_eq!(w.wire(CHAIN, &next), Err(Fault::TimelockTooEarly));
    w.at(T0 + TRUST_DELAY);
    assert_eq!(w.wire(CHAIN, &next), Ok(()));
}

#[test]
fn a_first_wiring_after_activation_waits_the_long_delay() {
    let w = world();
    w.activate();
    let v = w.verifier(true);
    let id = w.propose(CHAIN, &v);
    assert_eq!(w.eta(&id), T0 + TRUST_DELAY);
}

/// Two proposals made on a paused route both get the 24-hour eta. Once the first lands the route
/// is live, so the second waits the long delay from when it was proposed.
#[test]
fn a_day_old_proposal_cannot_change_a_route_that_is_live_again() {
    let (w, _) = World::paused();
    w.activate();
    let (a, b) = (w.verifier(true), w.verifier(true));
    w.propose(CHAIN, &a);
    let second = w.propose(CHAIN, &b);
    assert_eq!(w.eta(&second), T0 + DELAY);

    w.at(T0 + DELAY);
    assert_eq!(w.wire(CHAIN, &a), Ok(()));
    assert_eq!(w.wire(CHAIN, &b), Err(Fault::TimelockTooEarly));
    w.at(T0 + TRUST_DELAY - 1);
    assert_eq!(w.wire(CHAIN, &b), Err(Fault::TimelockTooEarly));
    w.at(T0 + TRUST_DELAY);
    assert_eq!(w.wire(CHAIN, &b), Ok(()));
}

#[test]
fn a_brake_voids_a_waiting_rewire_whatever_its_delay() {
    // Proposed on a live route, then the brake.
    let w = world();
    let (first, next) = (w.verifier(true), w.verifier(true));
    w.wire(CHAIN, &first).unwrap();
    w.activate();
    w.propose(CHAIN, &next);
    w.at(T0 + 60);
    w.unwire(CHAIN);
    w.at(T0 + TRUST_DELAY);
    assert_eq!(w.wire(CHAIN, &next), Err(Fault::TimelockCancelledByBrake));

    // Proposed on a paused route, then the brake again.
    let (w, _) = World::paused();
    w.activate();
    let next = w.verifier(true);
    w.propose(CHAIN, &next);
    w.at(T0 + 60);
    w.unwire(CHAIN);
    w.at(T0 + DELAY);
    assert_eq!(w.wire(CHAIN, &next), Err(Fault::TimelockCancelledByBrake));
}

// ── the sample check ─────────────────────────────────────────────────────────

/// A paused route with one paid root, the timelock active, and a re-wire of `module` proposed
/// with `root` as its sample and ripe.
fn ripe_rewire(module_ok: bool, sample: impl FnOnce(&World) -> BytesN<32>) -> Result<(), Fault> {
    let (w, _) = World::paused();
    w.run(|e| ops::accept_root(e, CHAIN, &w.hash(0xAA)));
    w.activate();
    let module = w.verifier(module_ok);
    let root = sample(&w);
    let envelope = Bytes::from_array(&w.env, &[1, 2, 3]);
    w.propose_with(CHAIN, &module, &root, &envelope);
    w.at(T0 + DELAY);
    w.wire_with(CHAIN, &module, &root, &envelope)
}

#[test]
fn a_verifier_that_accepts_a_past_package_is_put_in() {
    assert_eq!(ripe_rewire(true, |w| w.hash(0xAA)), Ok(()));
}

#[test]
fn a_sample_root_no_trade_paid_under_is_refused() {
    assert_eq!(
        ripe_rewire(true, |w| w.hash(0xAB)),
        Err(Fault::RootNotAccepted)
    );
}

#[test]
fn the_genesis_root_is_not_a_sample() {
    let genesis = |w: &World| BytesN::from_array(&w.env, &crate::genesis::GENESIS_ROOT);
    assert_eq!(ripe_rewire(true, genesis), Err(Fault::RootNotAccepted));
}

#[test]
fn a_verifier_that_refuses_the_past_package_is_refused() {
    assert_eq!(
        ripe_rewire(false, |w| w.hash(0xAA)),
        Err(Fault::SampleRefused)
    );
}

#[test]
fn a_module_that_cannot_answer_is_refused() {
    let (w, _) = World::paused();
    w.run(|e| ops::accept_root(e, CHAIN, &w.hash(0xAA)));
    w.activate();
    let nothing = Address::generate(&w.env); // not a contract
    let (root, envelope) = (w.hash(0xAA), Bytes::new(&w.env));
    w.propose_with(CHAIN, &nothing, &root, &envelope);
    w.at(T0 + DELAY);
    assert_eq!(
        w.wire_with(CHAIN, &nothing, &root, &envelope),
        Err(Fault::SampleRefused)
    );
}

#[test]
fn the_sample_is_skipped_at_setup_and_while_only_the_genesis_root_is_in_the_book() {
    // Setup (the timelock not active): a verifier that says no, on a route with a paid root.
    let (w, _) = World::paused();
    w.run(|e| ops::accept_root(e, CHAIN, &w.hash(0xAA)));
    assert_eq!(w.wire(CHAIN, &w.verifier(false)), Ok(()));

    // Active, but nothing ever paid on the route: no sample to ask for.
    let (w, _) = World::paused();
    w.activate();
    let module = w.verifier(false);
    w.propose(CHAIN, &module);
    w.at(T0 + DELAY);
    assert_eq!(w.wire(CHAIN, &module), Ok(()));
}

/// A root paid on one route is no sample for another.
#[test]
fn a_paid_root_counts_for_its_own_route_only() {
    let w = world();
    w.run(|e| ops::accept_root(e, OTHER_CHAIN, &w.hash(0xAA)));
    assert!(w.run(|e| storage::has_paid_root(e, OTHER_CHAIN)));
    assert!(!w.run(|e| storage::has_paid_root(e, CHAIN)));
}

// ── the pause and the hold after it ──────────────────────────────────────────

#[test]
fn a_route_is_paused_only_by_the_brake_and_held_a_day_after_a_verifier_is_back() {
    let w = world();
    let v = w.verifier(true);
    assert_eq!(w.held(), 0, "never wired");
    w.wire(CHAIN, &v).unwrap();
    assert_eq!(w.held(), 0, "a first wiring starts no hold");
    assert!(!w.run(|e| storage::is_route_paused(e, CHAIN)));

    w.unwire(CHAIN);
    assert!(w.run(|e| storage::is_route_paused(e, CHAIN)));
    assert_eq!(w.held(), u64::MAX);
    assert_eq!(w.run(|e| ops::route_held_until(e, OTHER_CHAIN)), 0);

    w.at(T0 + 500);
    w.wire(CHAIN, &v).unwrap();
    assert!(!w.run(|e| storage::is_route_paused(e, CHAIN)));
    assert_eq!(w.held(), T0 + 500 + EXT);
    // A change on the live route moves nothing.
    w.at(T0 + 900);
    w.wire(CHAIN, &w.verifier(true)).unwrap();
    assert_eq!(w.held(), T0 + 500 + EXT);
}

#[test]
fn nothing_finalizes_while_paused_nor_in_the_day_after() {
    let (w, v) = World::paused();
    let deadline = T0 + 600;
    let (plain, disputed) = (w.open(1), w.open(2));
    w.at(deadline);
    w.request(&plain, deadline);
    w.request(&disputed, deadline);
    assert_eq!(w.object(&disputed), Ok(1));
    w.module().set_outcome(&DisputeOutcome::MutualRefund, &true);
    let plain_ok = |w: &World| w.run(|e| ops::require_finalizable(e, &plain, CHAIN));
    let disputed_ok =
        |w: &World| w.run(|e| ops::require_dispute_finalizable(e, &disputed, CHAIN).map(|_| ()));

    // Both waits are long over; the route is still paused.
    w.at(deadline + 10 * BUFFER);
    assert_eq!(plain_ok(&w), Err(Fault::RoutePaused));
    assert_eq!(disputed_ok(&w), Err(Fault::RoutePaused));

    let back = deadline + 11 * BUFFER;
    w.at(back);
    w.wire(CHAIN, &v).unwrap();
    w.at(back + EXT - 1);
    assert_eq!(plain_ok(&w), Err(Fault::TooEarly));
    assert_eq!(disputed_ok(&w), Err(Fault::TooEarly));
    assert_eq!(
        w.run(|e| ops::dispute_finalizes_at(e, &disputed, CHAIN)),
        Ok(back + EXT)
    );
    w.at(back + EXT);
    assert_eq!(plain_ok(&w), Ok(()));
    assert_eq!(disputed_ok(&w), Ok(()));
}

/// A route on another chain is not held by this one's pause.
#[test]
fn a_pause_holds_its_own_route_only() {
    let (w, _) = World::paused();
    let deadline = T0 + 600;
    let h = w.open(1);
    w.run(|e| {
        ops::set_route_timing(
            e,
            OTHER_CHAIN,
            RouteTiming {
                min_window: 0,
                buffer: BUFFER,
            },
        )
    })
    .unwrap();
    w.at(deadline);
    w.run(|e| ops::request_refund(e, &h, OTHER_CHAIN, deadline))
        .unwrap();
    w.at(deadline + BUFFER);
    assert_eq!(
        w.run(|e| ops::require_finalizable(e, &h, OTHER_CHAIN)),
        Ok(())
    );
}

#[test]
fn an_objection_is_accepted_while_paused_and_in_the_day_after_and_not_past_it() {
    let (w, v) = World::paused();
    let deadline = T0 + 600;
    let (a, b, c) = (w.open(1), w.open(2), w.open(3));
    w.at(deadline);
    for h in [&a, &b, &c] {
        w.request(h, deadline);
    }
    // The wait ended long ago, but the route is paused.
    w.at(deadline + 10 * BUFFER);
    assert_eq!(w.object(&a), Ok(1));
    let back = deadline + 11 * BUFFER;
    w.at(back);
    w.wire(CHAIN, &v).unwrap();
    w.at(back + EXT - 1);
    assert_eq!(w.object(&b), Ok(1), "the hold's last second");
    w.at(back + EXT);
    assert_eq!(w.object(&c), Err(Fault::DisputeWindowClosed));
}

#[test]
fn a_yes_can_still_unlock_through_the_pause_and_the_day_after() {
    let (w, v) = World::paused();
    let deadline = T0 + 600;
    let h = w.open(1);
    w.at(deadline);
    w.request(&h, deadline);
    assert_eq!(w.object(&h), Ok(1));
    let (from, until) = (deadline + 60, deadline + 60 + EXT);
    w.module().set_window(&from, &until);

    w.at(until - 1);
    assert_eq!(w.gate(&h, deadline), UnlockGate::Extended);
    // The extension's own end has passed, but the route was paused through it.
    w.at(until + 5);
    assert_eq!(w.gate(&h, deadline), UnlockGate::Extended, "paused");
    let back = until + 3_600;
    w.at(back);
    w.wire(CHAIN, &v).unwrap();
    w.at(back + EXT - 1);
    assert_eq!(w.gate(&h, deadline), UnlockGate::Extended, "the hold");
    w.at(back + EXT);
    assert_eq!(w.gate(&h, deadline), UnlockGate::Expired);
}

/// The hold stretches only a standing "yes": with no answer, or a "no", a disputed order does not
/// become unlockable by a pause.
#[test]
fn a_dispute_with_no_yes_does_not_unlock_in_the_hold() {
    let (w, v) = World::paused();
    let deadline = T0 + 600;
    let h = w.open(1);
    w.at(deadline);
    w.request(&h, deadline);
    assert_eq!(w.object(&h), Ok(1));
    assert_eq!(w.gate(&h, deadline), UnlockGate::Expired, "paused, no yes");
    w.at(deadline + 60);
    w.wire(CHAIN, &v).unwrap();
    assert_eq!(w.gate(&h, deadline), UnlockGate::Expired, "held, no yes");
    // A request with no objection gives nothing either.
    let plain = w.open(2);
    w.request(&plain, deadline);
    assert_eq!(w.gate(&plain, deadline), UnlockGate::Expired);
    assert_eq!(
        w.run(|e| storage::get_order_status(e, &h)),
        Status::Disputed
    );
}

/// Without a pause the extension ends where the module says.
#[test]
fn an_extension_on_a_route_never_paused_ends_at_its_own_end() {
    let w = world();
    let deadline = T0 + 600;
    let h = w.open(1);
    w.at(deadline);
    w.request(&h, deadline);
    assert_eq!(w.object(&h), Ok(1));
    let (from, until) = (deadline + 60, deadline + 60 + EXT);
    w.module().set_window(&from, &until);
    w.at(from - 1);
    assert_eq!(w.gate(&h, deadline), UnlockGate::Expired, "before the yes");
    w.at(until - 1);
    assert_eq!(w.gate(&h, deadline), UnlockGate::Extended);
    w.at(until);
    assert_eq!(w.gate(&h, deadline), UnlockGate::Expired);
}

/// An accepted root outlives its storage lifetime: left unread past it, the entry is restored on
/// the next read and still answers, so an old root can still be linked to and used as a sample.
#[test]
fn an_accepted_root_left_unread_past_its_lifetime_still_answers() {
    let w = world();
    let root = BytesN::from_array(&w.env, &[0x77; 32]);
    w.run(|e| ops::accept_root(e, CHAIN, &root));
    let max = w.env.storage().max_ttl();
    w.env.ledger().with_mut(|l| {
        l.sequence_number += max + 10;
        l.timestamp += u64::from(max + 10) * 5;
    });
    w.run(|e| {
        assert!(storage::is_root_accepted(e, CHAIN, &root));
        assert!(storage::has_paid_root(e, CHAIN));
        assert!(!storage::is_root_accepted(e, OTHER_CHAIN, &root));
    });
}
