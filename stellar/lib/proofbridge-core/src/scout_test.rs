//! Scout does not scan this library, so these tests ask its questions here: every sum, difference
//! and product the escrows lean on, at its largest value. A sum either stays exact or stops the call
//! with nothing written.

extern crate std;

use std::panic::{catch_unwind, AssertUnwindSafe};

use soroban_sdk::{
    contract, contractimpl, symbol_short,
    testutils::{Address as _, Ledger},
    Address, BytesN, Env,
};

use crate::eip712::address_to_bytes32;
use crate::escrow_ops::{self as ops, Fault};
use crate::escrow_storage as storage;
use crate::fees::bps_of;
use crate::timelock::{self, DELAY};
use crate::timing::MAX_ORDER_WINDOW;
use crate::token::transfer_from_user_bytes32;
use crate::types::RouteTiming;

const CHAIN: u128 = 1_000_002;

/// An empty contract: the escrow whose storage the shared code reads and writes.
#[contract]
struct Host;

#[contractimpl]
impl Host {}

/// A token with no functions: every transfer to it fails, so a payout becomes a credit.
#[contract]
struct DeadToken;

#[contractimpl]
impl DeadToken {}

/// A token that moves nothing and reports whatever balances the test queued.
#[contract]
struct LyingToken;

#[contractimpl]
impl LyingToken {
    pub fn queue(env: Env, first: i128, second: i128) {
        env.storage()
            .instance()
            .set(&symbol_short!("q"), &(first, second, 0u32));
    }

    pub fn balance(env: Env, _of: Address) -> i128 {
        let (first, second, asked): (i128, i128, u32) =
            env.storage().instance().get(&symbol_short!("q")).unwrap();
        env.storage()
            .instance()
            .set(&symbol_short!("q"), &(first, second, asked + 1));
        if asked == 0 {
            first
        } else {
            second
        }
    }

    pub fn transfer(_env: Env, _from: Address, _to: Address, _amount: i128) {}
}

fn host(env: &Env) -> Address {
    env.mock_all_auths();
    env.register(Host, ())
}

/// True when `f` stops the call. Use it last: the environment is not reused after a trap.
fn traps<T>(f: impl FnOnce() -> T) -> bool {
    catch_unwind(AssertUnwindSafe(f)).is_err()
}

/// `floor(amount × bps / 10,000)` by long division over two 64-bit halves, with no shared code.
fn bps_model(amount: u128, bps: u32) -> u128 {
    let (hi, lo) = (amount >> 64, amount & u64::MAX as u128);
    let (p_hi, p_lo) = (hi * bps as u128, lo * bps as u128);
    let rest = ((p_hi % 10_000) << 64) + p_lo;
    ((p_hi / 10_000) << 64) + rest / 10_000
}

/// fees.rs: the fee and bond multiply is exact for every amount, the largest included, at every
/// rate a setter allows and up to 100%.
#[test]
fn scout_core_bps_of_is_exact_to_the_largest_amount() {
    let amounts = [
        0,
        1,
        9_999,
        10_000,
        10_001,
        u64::MAX as u128,
        i128::MAX as u128,
        u128::MAX - 9_999,
        u128::MAX - 1,
        u128::MAX,
    ];
    for bps in [0, 1, 99, 100, 500, 9_999, 10_000] {
        for amount in amounts {
            assert_eq!(
                bps_of(amount, bps),
                bps_model(amount, bps),
                "{amount} at {bps}"
            );
        }
    }
    assert_eq!(bps_of(u128::MAX, 10_000), u128::MAX);
}

/// escrow_storage.rs: a route's timing version counts up by one and stops at the largest u32.
#[test]
fn scout_core_timing_version_stops_at_the_maximum() {
    let env = Env::default();
    let host = host(&env);
    let timing = RouteTiming {
        min_window: 600,
        buffer: 3_600,
    };
    let seed = |v: u32| {
        env.storage()
            .persistent()
            .set(&(symbol_short!("timingv"), CHAIN), &v)
    };
    env.as_contract(&host, || {
        assert_eq!(storage::push_route_timing(&env, CHAIN, &timing), 1);
        assert_eq!(storage::push_route_timing(&env, CHAIN, &timing), 2);
        seed(u32::MAX - 1);
        assert_eq!(storage::get_timing_version(&env, CHAIN), u32::MAX - 1);
        assert_eq!(storage::push_route_timing(&env, CHAIN, &timing), u32::MAX);
    });
    assert!(traps(|| env.as_contract(&host, || {
        storage::push_route_timing(&env, CHAIN, &timing)
    })));
}

/// escrow_ops.rs: the deadline window is exact at both ends at an ordinary time, and at the top
/// of the clock the check stops the call; it never wraps into accepting a deadline.
#[test]
fn scout_core_deadline_window_is_exact_and_stops_at_the_end_of_time() {
    let env = Env::default();
    let host = host(&env);
    let min_window = 600;
    let window = |now: u64, deadline: u64| {
        env.ledger().set_timestamp(now);
        env.as_contract(&host, || ops::require_min_window(&env, CHAIN, deadline))
    };
    env.as_contract(&host, || {
        storage::push_route_timing(
            &env,
            CHAIN,
            &RouteTiming {
                min_window,
                buffer: 3_600,
            },
        )
    });
    let now = 1_800_000_000;
    assert_eq!(
        window(now, now + min_window - 1),
        Err(Fault::DeadlineTooSoon)
    );
    assert_eq!(window(now, now + min_window), Ok(1));
    assert_eq!(window(now, now + MAX_ORDER_WINDOW), Ok(1));
    assert_eq!(
        window(now, now + MAX_ORDER_WINDOW + 1),
        Err(Fault::DeadlineTooFar)
    );
    // The last second whose window still fits in the clock.
    let last = u64::MAX - MAX_ORDER_WINDOW;
    assert_eq!(window(last, u64::MAX), Ok(1));
    assert_eq!(
        window(last, last + min_window - 1),
        Err(Fault::DeadlineTooSoon)
    );
    assert!(traps(|| window(last + 1, u64::MAX)));
}

/// timelock.rs: a nomination's clock is `now + DELAY` exactly, and stops the call when that does
/// not fit.
#[test]
fn scout_core_handover_clock_is_exact_and_stops_at_the_end_of_time() {
    let env = Env::default();
    let host = host(&env);
    let (admin, to) = (Address::generate(&env), Address::generate(&env));
    let nominate = |now: u64| {
        env.ledger().set_timestamp(now);
        env.as_contract(&host, || {
            timelock::nominate(&env, &admin, None, to.clone());
            env.storage()
                .instance()
                .get::<_, u64>(&symbol_short!("tlhandov"))
                .unwrap()
        })
    };
    assert_eq!(nominate(1_800_000_000), 1_800_000_000 + DELAY);
    assert_eq!(nominate(u64::MAX - DELAY), u64::MAX);
    assert!(traps(|| nominate(u64::MAX - DELAY + 1)));
}

/// timelock.rs: each accepted handover moves the epoch by one, and the largest u32 stops it.
#[test]
fn scout_core_handover_epoch_stops_at_the_maximum() {
    let env = Env::default();
    let host = host(&env);
    let epoch = || -> u32 {
        env.storage()
            .instance()
            .get(&symbol_short!("tlepoch"))
            .unwrap_or(0)
    };
    env.as_contract(&host, || {
        assert_eq!(timelock::accept_handover(&env), Ok(()));
        assert_eq!(epoch(), 1);
        env.storage()
            .instance()
            .set(&symbol_short!("tlepoch"), &(u32::MAX - 1));
        assert_eq!(timelock::accept_handover(&env), Ok(()));
        assert_eq!(epoch(), u32::MAX);
    });
    assert!(traps(
        || env.as_contract(&host, || { timelock::accept_handover(&env) })
    ));
}

/// escrow_ops.rs: payouts that cannot be sent add up exactly as credits, and a credit that would
/// pass the largest u128 stops the call with the credit unchanged.
#[test]
fn scout_core_credits_add_exactly_and_stop_at_the_maximum() {
    let env = Env::default();
    let host = host(&env);
    let token = address_to_bytes32(&env, &env.register(DeadToken, ()));
    let w_native = Address::generate(&env);
    let recipient = BytesN::from_array(&env, &[0x11; 32]);
    let owed = || env.as_contract(&host, || storage::get_claimable(&env, &recipient, &token));
    let credit = |amount: u128| {
        env.as_contract(&host, || {
            ops::pay_or_credit(&env, &w_native, &recipient, &token, amount)
        })
    };
    credit(7);
    credit(35);
    assert_eq!(owed(), 42);
    env.as_contract(&host, || {
        storage::set_claimable(&env, &recipient, &token, u128::MAX - 5)
    });
    credit(5);
    assert_eq!(owed(), u128::MAX);
    assert!(traps(|| credit(1)));
    assert_eq!(owed(), u128::MAX);
}

/// token.rs: a deposit counts only when this escrow's balance rose by exactly the amount. A token
/// that reports less, more, or balances whose difference does not fit never gets a deposit through.
#[test]
fn scout_core_exact_pull_refuses_every_wrong_balance() {
    let env = Env::default();
    let host = host(&env);
    let token_addr = env.register(LyingToken, ());
    let token = address_to_bytes32(&env, &token_addr);
    let lying = LyingTokenClient::new(&env, &token_addr);
    let w_native = Address::generate(&env);
    let from = Address::generate(&env);
    let pull = |before: i128, after: i128, amount: u128| {
        lying.queue(&before, &after);
        env.as_contract(&host, || {
            transfer_from_user_bytes32(&env, &token, &w_native, &from, amount)
        })
    };
    assert_eq!(pull(50, 150, 100), Ok(()));
    assert_eq!(pull(50, 149, 100), Err(Fault::TransferShort));
    assert_eq!(pull(50, 151, 100), Err(Fault::TransferShort));
    assert_eq!(pull(50, 50, 100), Err(Fault::TransferShort));
    assert_eq!(pull(0, i128::MAX, i128::MAX as u128), Ok(()));
    assert_eq!(
        pull(0, 0, i128::MAX as u128 + 1),
        Err(Fault::DecimalOverflow)
    );
    assert!(traps(|| pull(-1, i128::MAX, 100)));
}
