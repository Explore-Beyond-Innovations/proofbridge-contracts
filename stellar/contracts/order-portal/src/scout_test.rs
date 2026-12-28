//! Scout findings on the OrderPortal: row OP-1 of `stellar/tests/scout/README.md`.
//! The portal runs for real against a plain test token and a tree stand-in that always agrees.

#![cfg(test)]

extern crate std;

use soroban_sdk::{
    contract, contractimpl, symbol_short,
    testutils::{Address as _, Ledger as _},
    Address, BytesN, Env, String, U256,
};

use proofbridge_core::types::RouteTiming;

use crate::errors::OrderPortalError;
use crate::storage;
use crate::types::{OrderParams, Status};
use crate::{OrderPortalContract, OrderPortalContractClient};

#[contract]
pub struct YesTree;
#[contractimpl]
impl YesTree {
    pub fn append_order_hash(_env: Env, _manager: Address, _hash: BytesN<32>, _side: u32) -> bool {
        true
    }
}

/// The least a token must do for the portal: exact balances, 7 decimals.
#[contract]
pub struct PlainToken;
#[contractimpl]
impl PlainToken {
    pub fn mint(env: Env, to: Address, amount: i128) {
        let key = (symbol_short!("bal"), to);
        let old: i128 = env.storage().persistent().get(&key).unwrap_or(0);
        env.storage().persistent().set(&key, &(old + amount));
    }
    pub fn balance(env: Env, id: Address) -> i128 {
        env.storage()
            .persistent()
            .get(&(symbol_short!("bal"), id))
            .unwrap_or(0)
    }
    pub fn transfer(env: Env, from: Address, to: Address, amount: i128) {
        from.require_auth();
        let have = Self::balance(env.clone(), from.clone());
        assert!(amount >= 0 && have >= amount, "balance too low");
        env.storage()
            .persistent()
            .set(&(symbol_short!("bal"), from), &(have - amount));
        Self::mint(env, to, amount);
    }
    pub fn decimals(_env: Env) -> u32 {
        7
    }
}

const AD_CHAIN: u128 = 1;
const T0: u64 = 1_800_000_000;
const BUFFER: u64 = 3_600;

struct World {
    env: Env,
    client: OrderPortalContractClient<'static>,
    token: PlainTokenClient<'static>,
    salt: u32,
}

fn world() -> World {
    let env = Env::default();
    env.mock_all_auths();
    env.ledger().set_timestamp(T0);
    env.cost_estimate().budget().reset_unlimited();
    let admin = Address::generate(&env);
    let tree = env.register(YesTree, ());
    let token_addr = env.register(PlainToken, ());
    let id = env.register(
        OrderPortalContract,
        (
            admin,
            Address::generate(&env),
            tree,
            Address::generate(&env),
            2_000_000_002u128,
        ),
    );
    let client = OrderPortalContractClient::new(&env, &id);
    let token_id = proofbridge_core::eip712::address_to_bytes32(&env, &token_addr);
    client.set_chain(&AD_CHAIN, &BytesN::from_array(&env, &[0xCC; 32]));
    client.set_token_route(&token_id, &AD_CHAIN, &BytesN::from_array(&env, &[0xBB; 32]));
    client.set_route_timing(
        &AD_CHAIN,
        &RouteTiming {
            min_window: 0,
            buffer: BUFFER,
        },
    );
    World {
        env: env.clone(),
        client,
        token: PlainTokenClient::new(&env, &token_addr),
        salt: 0,
    }
}

impl World {
    /// An order of 100 units from the bridger whose key is `fill` repeated; mints the deposit.
    fn order(&mut self, fill: u8) -> OrderParams {
        self.salt += 1;
        let bridger = BytesN::from_array(&self.env, &[fill; 32]);
        self.token.mint(&self.account(&bridger), &100);
        OrderParams {
            order_chain_token: proofbridge_core::eip712::address_to_bytes32(
                &self.env,
                &self.token.address,
            ),
            ad_chain_token: BytesN::from_array(&self.env, &[0xBB; 32]),
            amount: 100,
            bridger,
            order_recipient: BytesN::from_array(&self.env, &[0xE1; 32]),
            ad_chain_id: AD_CHAIN,
            ad_manager: BytesN::from_array(&self.env, &[0xCC; 32]),
            ad_id: String::from_str(&self.env, "ad"),
            ad_creator: BytesN::from_array(&self.env, &[0x77; 32]),
            ad_recipient: BytesN::from_array(&self.env, &[0xF1; 32]),
            salt: U256::from_u32(&self.env, self.salt),
            order_decimals: 7,
            ad_decimals: 7,
            deadline: self.env.ledger().timestamp() + 1_000,
            ad_settlement_signer: BytesN::from_array(&self.env, &[0x77; 32]),
            lp_fee_bps: 0,
            protocol_fee_bps: 0,
        }
    }

    fn account(&self, key: &BytesN<32>) -> Address {
        proofbridge_core::token::bytes32_to_account_address(&self.env, key).unwrap()
    }

    fn pass(&self, seconds: u64) {
        self.env
            .ledger()
            .set_timestamp(self.env.ledger().timestamp() + seconds);
    }
}

/// OP-1: the bridger's open-order counter at its maximum. The create traps, the deposit is not
/// taken and no order is recorded. Reaching it needs 2^64 orders open at once for one bridger.
#[test]
fn scout_op1_open_order_counter_at_the_maximum_traps() {
    let mut w = world();
    let p = w.order(0xD1);
    let bridger = w.account(&p.bridger);
    w.env.as_contract(&w.client.address, || {
        storage::set_in_flight(&w.env, &p.bridger, u64::MAX)
    });
    assert!(matches!(w.client.try_create_order(&p), Err(Err(_))));
    assert_eq!(
        w.token.balance(&bridger),
        100,
        "the deposit stayed with the bridger"
    );
    assert_eq!(w.token.balance(&w.client.address), 0);
    assert_eq!(
        w.client.get_order_status(&w.client.hash_order(&p)),
        Status::None
    );
    assert_eq!(w.client.in_flight_of(&p.bridger), u64::MAX);

    // One below the maximum still opens, and another bridger is not affected.
    w.env.as_contract(&w.client.address, || {
        storage::set_in_flight(&w.env, &p.bridger, u64::MAX - 1)
    });
    w.client.create_order(&p);
    assert_eq!(w.client.in_flight_of(&p.bridger), u64::MAX);
    let q = w.order(0xD2);
    w.client.create_order(&q);
    assert_eq!(w.client.in_flight_of(&q.bridger), 1);
}

/// OP-1: the counter goes up by one per order and down by one per refund; a refund cannot be
/// finalized twice, so it never goes below zero.
#[test]
fn scout_op1_open_order_counter_follows_orders_and_refunds() {
    let mut w = world();
    let (a, b) = (w.order(0xD1), w.order(0xD1));
    w.client.create_order(&a);
    w.client.create_order(&b);
    assert_eq!(
        w.client.try_create_order(&a),
        Err(Ok(OrderPortalError::OrderExists))
    );
    assert_eq!(w.client.in_flight_of(&a.bridger), 2);
    assert_eq!(w.token.balance(&w.client.address), 200);

    w.pass(1_000);
    w.client.claim_refund(&a);
    w.pass(BUFFER);
    w.client.finalize_refund(&a);
    assert_eq!(w.client.in_flight_of(&a.bridger), 1);
    assert_eq!(
        w.client.try_finalize_refund(&a),
        Err(Ok(OrderPortalError::NotClaimed))
    );
    assert_eq!(
        w.client.try_claim_refund(&a),
        Err(Ok(OrderPortalError::NotClaimable))
    );
    assert_eq!(w.client.in_flight_of(&a.bridger), 1);

    w.client.claim_refund(&b);
    w.pass(BUFFER);
    w.client.finalize_refund(&b);
    assert_eq!(w.client.in_flight_of(&a.bridger), 0);
    assert!(!w.client.has_open_positions(&a.bridger));
    assert_eq!(
        w.token.balance(&w.account(&a.bridger)),
        200,
        "both deposits came back"
    );
    assert_eq!(w.token.balance(&w.client.address), 0);
}
