//! Scout findings on the AgentAccount: rows AA-1 to AA-6 of `stellar/tests/scout/README.md`.
//! Every list the account takes comes from its owner; the agent's only input is the lock it signs.

#![cfg(test)]

extern crate std;

use super::*;
use ed25519_dalek::{Signer, SigningKey};
use proofbridge_core::eip712::address_to_bytes32;
use soroban_sdk::{
    auth::{ContractContext, SubContractInvocation},
    testutils::{Address as _, Ledger as _},
    vec, Address, BytesN, Env, IntoVal, InvokeError, Map, String, Symbol, TryFromVal, Val, Vec,
};

const T0: u64 = 1_700_000_000;
/// Nesting used by the deep-approval case. From 32 levels the SDK's test host fails in its own
/// record of the call, after the account has already refused; 30 stays clear of that.
const DEPTH: u32 = 30;

/// The escrow the account points at, reduced to two calls that do nothing.
#[contract]
pub struct Target;
#[contractimpl]
impl Target {
    pub fn noop(_env: Env) {}
    pub fn lock_for_order(_env: Env, _caller: Address, _params: Map<Symbol, Val>, _slot: u32) {}
}

struct F {
    env: Env,
    owner: Address,
    target: Address,
    account: Address,
    client: AgentAccountClient<'static>,
    key: SigningKey,
}

fn b32(env: &Env, fill: u8) -> BytesN<32> {
    BytesN::from_array(env, &[fill; 32])
}

fn limit(token: &BytesN<32>) -> TokenLimit {
    TokenLimit {
        token: token.clone(),
        max_per_order: 1_000,
        rate: Limit {
            capacity: 1_000_000,
            refill_per_second: 1,
        },
    }
}

/// An account with one target and a ceiling on tokens 1..=20, and no policy yet.
fn fixture() -> F {
    let env = Env::default();
    env.ledger().set_timestamp(T0);
    env.mock_all_auths();
    let owner = Address::generate(&env);
    let target = env.register(Target, ());
    let account = env.register(AgentAccount, (owner.clone(), vec![&env, target.clone()]));
    let client = AgentAccountClient::new(&env, &account);
    for t in 1..=20u8 {
        client.set_account_limit(
            &b32(&env, t),
            &Limit {
                capacity: 1_000_000,
                refill_per_second: 1,
            },
        );
    }
    F {
        env,
        owner,
        target,
        account,
        client,
        key: SigningKey::from_bytes(&[7u8; 32]),
    }
}

impl F {
    fn agent(&self) -> BytesN<32> {
        BytesN::from_array(&self.env, &self.key.verifying_key().to_bytes())
    }

    /// Install a policy for the agent with these lists; everything else is well formed.
    fn install(
        &self,
        ad_tokens: &Vec<TokenLimit>,
        order_tokens: &Vec<BytesN<32>>,
        ad_scope: &Option<Vec<String>>,
    ) -> Result<(), Option<AccountError>> {
        let r = self.client.try_set_policy(
            &self.agent(),
            &lock_for_order(&self.env),
            ad_tokens,
            order_tokens,
            &0,
            &b32(&self.env, 0x5A),
            ad_scope,
        );
        match r {
            Ok(_) => Ok(()),
            Err(Ok(e)) => Err(Some(e)),
            Err(Err(_)) => Err(None),
        }
    }

    fn ad_tokens(&self, n: u8) -> Vec<TokenLimit> {
        let mut v = Vec::new(&self.env);
        for t in 1..=n {
            v.push_back(limit(&b32(&self.env, t)));
        }
        v
    }

    fn order_tokens(&self, n: u8) -> Vec<BytesN<32>> {
        let mut v = Vec::new(&self.env);
        for t in 1..=n {
            v.push_back(b32(&self.env, 0x80 + t));
        }
        v
    }

    fn ad_ids(&self, n: u32, bytes: usize) -> Vec<String> {
        let mut v = Vec::new(&self.env);
        for i in 0..n {
            let mut s = std::format!("ad-{i:02}-");
            while s.len() < bytes {
                s.push('x');
            }
            v.push_back(String::from_str(&self.env, &s));
        }
        v
    }

    /// The lock as the account reads it: the eight fields it decodes.
    fn lock(&self, ad_token: u8, amount: u128) -> Map<Symbol, Val> {
        let e = &self.env;
        let mut m: Map<Symbol, Val> = Map::new(e);
        let mut set = |k: &str, v: Val| m.set(Symbol::new(e, k), v);
        set("ad_creator", address_to_bytes32(e, &self.owner).into_val(e));
        set("ad_settlement_signer", b32(e, 0x5A).into_val(e));
        set("ad_chain_token", b32(e, ad_token).into_val(e));
        set("order_chain_token", b32(e, 0x81).into_val(e));
        set("ad_id", String::from_str(e, "ad-1").into_val(e));
        set("amount", amount.into_val(e));
        set("order_decimals", 7u32.into_val(e));
        set("ad_decimals", 7u32.into_val(e));
        m
    }

    /// Run `__check_auth` for the agent on one lock.
    fn agent_locks(
        &self,
        lock: &Map<Symbol, Val>,
    ) -> Result<(), Result<AccountError, InvokeError>> {
        let e = &self.env;
        let payload = b32(e, 0x01);
        let sig = AccountSig::Agent(Ed25519Sig {
            pubkey: self.agent(),
            sig: BytesN::from_array(e, &self.key.sign(&payload.to_array()).to_bytes()),
        });
        let args: Vec<Val> = vec![e, self.account.to_val(), lock.to_val(), 0u32.into_val(e)];
        let ctxs = vec![
            e,
            Context::Contract(ContractContext {
                contract: self.target.clone(),
                fn_name: lock_for_order(e),
                args,
            }),
        ];
        e.try_invoke_contract_check_auth::<AccountError>(
            &self.account,
            &payload,
            sig.into_val(e),
            &ctxs,
        )
    }
}

/// A list of numbers passed off as a list of `T`: the host does not check entries at the boundary.
fn forged<T>(env: &Env, n: u32) -> Vec<T>
where
    Vec<T>: TryFromVal<Env, Val>,
{
    let mut raw: Vec<u32> = Vec::new(env);
    for i in 0..n {
        raw.push_back(i);
    }
    Vec::<T>::try_from_val(env, raw.as_val()).ok().unwrap()
}

// ── AA-4, AA-1: the targets list ─────────────────────────────────────────

/// AA-4: the list written to instance storage holds one or two targets. Zero, three, a thousand, or
/// the account itself are refused by name and the stored list does not change.
#[test]
fn scout_aa4_targets_list_holds_one_or_two() {
    let f = fixture();
    let e = &f.env;
    let (a, b, c) = (
        e.register(Target, ()),
        e.register(Target, ()),
        e.register(Target, ()),
    );
    f.client.set_targets(&vec![e, a.clone()]);
    f.client.set_targets(&vec![e, a.clone(), b.clone()]);
    let kept = vec![e, a.clone(), b.clone()];
    let mut thousand = Vec::new(e);
    for _ in 0..1_000 {
        thousand.push_back(Address::generate(e));
    }
    for bad in [
        Vec::new(e),
        vec![e, a.clone(), b.clone(), c.clone()],
        thousand,
        vec![e, f.account.clone()],
        vec![e, a.clone(), f.account.clone()],
    ] {
        assert_eq!(
            f.client.try_set_targets(&bad),
            Err(Ok(AccountError::BadTargets))
        );
        assert_eq!(f.client.targets(), kept);
    }
    // The constructor applies the same rule.
    let deploys = |targets: Vec<Address>| {
        let args = (f.owner.clone(), targets);
        std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            e.register(AgentAccount, args)
        }))
        .is_ok()
    };
    assert!(deploys(vec![e, a.clone(), b.clone()]));
    assert!(!deploys(vec![e, a.clone(), b, c]));
    assert!(!deploys(Vec::new(e)));
}

/// AA-1: a targets list is checked entry by entry. An entry that is not an address, an address with
/// no contract behind it, and a token (an asset contract, which is not deployed code) are each
/// refused, and the list in place keeps working.
#[test]
fn scout_aa1_targets_that_are_not_contracts_are_refused() {
    let f = fixture();
    let e = &f.env;
    f.install(&f.ad_tokens(1), &f.order_tokens(1), &None)
        .unwrap();
    assert_eq!(f.agent_locks(&f.lock(1, 10)), Ok(()));
    let empty: Vec<Val> = Vec::new(e);

    let mut mixed: Vec<Val> = Vec::new(e);
    mixed.push_back(f.target.to_val());
    mixed.push_back(7u32.into());
    for bad in [
        forged::<Address>(e, 2),
        Vec::try_from_val(e, mixed.as_val()).unwrap(),
        vec![e, f.target.clone(), Address::generate(e)],
        vec![
            e,
            f.target.clone(),
            e.register_stellar_asset_contract_v2(Address::generate(e))
                .address(),
        ],
    ] {
        assert_eq!(
            f.client.try_set_targets(&bad),
            Err(Ok(AccountError::BadTargets))
        );
        assert_eq!(f.client.targets(), vec![e, f.target.clone()]);
    }
    assert_eq!(f.agent_locks(&f.lock(1, 10)), Ok(()));
    // Three junk entries are still one too many.
    assert_eq!(
        f.client.try_set_targets(&forged::<Address>(e, 3)),
        Err(Ok(AccountError::BadTargets))
    );

    f.client.set_targets(&vec![e, f.target.clone()]);
    assert_eq!(f.agent_locks(&f.lock(1, 10)), Ok(()));
    assert!(f
        .client
        .try_call(
            &f.target,
            &Symbol::new(e, "noop"),
            &empty,
            &None,
            &Vec::new(e)
        )
        .is_ok());
}

// ── AA-1, AA-2: the policy lists ─────────────────────────────────────────

/// AA-1, AA-2: the largest policy the account accepts (16 ad tokens, 16 order tokens, 16 ads of 512
/// bytes) installs inside the network's limits. One more of anything, a repeat at the far end of a
/// list, or an over-long ad id is refused by name and no policy is stored.
#[test]
fn scout_aa2_policy_lists_stop_at_their_caps() {
    let f = fixture();
    let e = &f.env;
    let full_scope = Some(f.ad_ids(16, 512));
    let refused =
        |ad: &Vec<TokenLimit>, ord: &Vec<BytesN<32>>, scope: &Option<Vec<String>>, why: &str| {
            assert_eq!(
                f.install(ad, ord, scope),
                Err(Some(AccountError::BadPolicy)),
                "{why}"
            );
            assert!(f.client.policy(&f.agent()).is_none(), "{why}: stored");
        };
    refused(&f.ad_tokens(17), &f.order_tokens(1), &None, "17 ad tokens");
    refused(&f.ad_tokens(0), &f.order_tokens(1), &None, "no ad token");
    refused(
        &f.ad_tokens(1),
        &f.order_tokens(17),
        &None,
        "17 order tokens",
    );
    refused(&f.ad_tokens(1), &f.order_tokens(0), &None, "no order token");
    refused(
        &f.ad_tokens(1),
        &f.order_tokens(1),
        &Some(f.ad_ids(17, 8)),
        "17 ads",
    );
    refused(
        &f.ad_tokens(1),
        &f.order_tokens(1),
        &Some(Vec::new(e)),
        "empty scope",
    );
    refused(
        &f.ad_tokens(1),
        &f.order_tokens(1),
        &Some(f.ad_ids(1, 513)),
        "513-byte ad id",
    );

    // A repeat in the last place of a full list: the check walks the whole list.
    let mut ad = f.ad_tokens(16);
    ad.set(15, limit(&b32(e, 1)));
    refused(&ad, &f.order_tokens(1), &None, "repeated ad token");
    let mut ord = f.order_tokens(16);
    ord.set(15, b32(e, 0x81));
    refused(&f.ad_tokens(1), &ord, &None, "repeated order token");
    let mut ads = f.ad_ids(16, 512);
    ads.set(15, ads.get(0).unwrap());
    refused(
        &f.ad_tokens(1),
        &f.order_tokens(1),
        &Some(ads),
        "repeated ad id",
    );

    // The full policy, held to the network's own limits for one transaction.
    e.cost_estimate().budget().reset_default();
    assert_eq!(
        f.install(&f.ad_tokens(16), &f.order_tokens(16), &full_scope),
        Ok(())
    );
    let cpu = e.cost_estimate().budget().cpu_instruction_cost();
    std::println!("AA-2 full policy install: {cpu} cpu instructions");
    assert!(cpu < 100_000_000, "full policy install cost {cpu}");
    let p = f.client.policy(&f.agent()).unwrap();
    assert_eq!(
        (
            p.ad_tokens.len(),
            p.order_tokens.len(),
            p.ad_scope.unwrap().len()
        ),
        (16, 16, 16)
    );
}

/// AA-1: policy lists whose entries are not what they claim. The install fails (a trap while
/// reading the first entry) and no policy is stored.
#[test]
fn scout_aa1_wrong_typed_policy_lists_install_nothing() {
    let f = fixture();
    let e = &f.env;
    let cases: [(Vec<TokenLimit>, Vec<BytesN<32>>, Option<Vec<String>>); 3] = [
        (forged(e, 2), f.order_tokens(1), None),
        (f.ad_tokens(1), forged(e, 2), None),
        (f.ad_tokens(1), f.order_tokens(1), Some(forged(e, 2))),
    ];
    for (i, (ad, ord, scope)) in cases.iter().enumerate() {
        assert_eq!(f.install(ad, ord, scope), Err(None), "case {i}");
        assert!(f.client.policy(&f.agent()).is_none(), "case {i}: stored");
    }
    assert_eq!(
        f.install(&f.ad_tokens(1), &f.order_tokens(1), &None),
        Ok(())
    );
}

// ── AA-1: batch ──────────────────────────────────────────────────────────

/// AA-1: a batch holds one to eight actions. Empty, nine, or a list of things that are not actions
/// is refused and nothing in it is applied.
#[test]
fn scout_aa1_batch_holds_one_to_eight_actions() {
    let f = fixture();
    let e = &f.env;
    let actions = |n: u8| {
        let mut v: Vec<OwnerAction> = Vec::new(e);
        for t in 0..n {
            let l = Limit {
                capacity: 5,
                refill_per_second: 1,
            };
            v.push_back(OwnerAction::SetAccountLimit(b32(e, 0x40 + t % 16), l));
        }
        v
    };
    assert_eq!(
        f.client.try_batch(&actions(0)),
        Err(Ok(AccountError::BadArgs))
    );
    assert_eq!(
        f.client.try_batch(&actions(9)),
        Err(Ok(AccountError::BadArgs))
    );
    assert_eq!(
        f.client.try_batch(&actions(200)),
        Err(Ok(AccountError::BadArgs))
    );
    assert!(f.client.try_batch(&forged::<OwnerAction>(e, 2)).is_err());
    for t in 0..9u8 {
        assert!(
            f.client.account_volume(&b32(e, 0x40 + t)).is_none(),
            "nothing was applied"
        );
    }
    f.client.batch(&actions(8));
    for t in 0..8u8 {
        assert_eq!(
            f.client
                .account_volume(&b32(e, 0x40 + t))
                .unwrap()
                .limit
                .capacity,
            5
        );
    }
    // One bad action anywhere undoes the whole batch.
    let mut mixed = actions(3);
    mixed.set(
        0,
        OwnerAction::SetAccountLimit(
            b32(e, 0x60),
            Limit {
                capacity: 5,
                refill_per_second: 1,
            },
        ),
    );
    mixed.set(2, OwnerAction::RevokeAgent(b32(e, 0x99)));
    assert_eq!(
        f.client.try_batch(&mixed),
        Err(Ok(AccountError::NoPolicyForAgent))
    );
    assert!(f.client.account_volume(&b32(e, 0x60)).is_none());
}

// ── AA-1, AA-5: call and its approvals ───────────────────────────────────

fn approval(
    env: &Env,
    contract: &Address,
    fn_name: &str,
    args: Vec<Val>,
    subs: Vec<InvokerContractAuthEntry>,
) -> InvokerContractAuthEntry {
    InvokerContractAuthEntry::Contract(SubContractInvocation {
        context: ContractContext {
            contract: contract.clone(),
            fn_name: Symbol::new(env, fn_name),
            args,
        },
        sub_invocations: subs,
    })
}

/// AA-5, AA-1: the approvals the owner hands `call` are walked two levels and no further: an
/// `open_dispute` at the root with plain transfers under it. Anything nested deeper, however deep,
/// is refused by name before the target is called. Junk in the list fails the call.
#[test]
fn scout_aa5_approvals_nest_two_levels_and_no_deeper() {
    let f = fixture();
    let e = &f.env;
    let token = e.register(
        test_token::TokenContract,
        (
            f.owner.clone(),
            0i128,
            7u32,
            String::from_str(e, "T"),
            String::from_str(e, "T"),
        ),
    );
    let module = Address::generate(e);
    let me = f.account.clone();
    let transfer = |subs: Vec<InvokerContractAuthEntry>| {
        let args: Vec<Val> = vec![e, me.to_val(), module.to_val(), 5i128.into_val(e)];
        approval(e, &token, "transfer", args, subs)
    };
    let open = |subs: Vec<InvokerContractAuthEntry>| {
        let args: Vec<Val> = vec![
            e,
            f.target.to_val(),
            b32(e, 1).to_val(),
            1u128.into_val(e),
            me.to_val(),
        ];
        approval(e, &module, "open_dispute", args, subs)
    };
    let call = |approvals: Vec<InvokerContractAuthEntry>| {
        let empty: Vec<Val> = Vec::new(e);
        match f.client.try_call(
            &f.target,
            &Symbol::new(e, "noop"),
            &empty,
            &None,
            &approvals,
        ) {
            Ok(_) => Ok(()),
            Err(Ok(err)) => Err(Some(err)),
            Err(Err(_)) => Err(None),
        }
    };
    let bad = Err(Some(AccountError::BadApproval));

    // The two shapes the account accepts.
    assert_eq!(call(vec![e, transfer(Vec::new(e))]), Ok(()));
    assert_eq!(
        call(vec![
            e,
            open(vec![e, transfer(Vec::new(e)), transfer(Vec::new(e))])
        ]),
        Ok(())
    );

    // Three deep, in each way it can be built.
    assert_eq!(
        call(vec![e, open(vec![e, open(vec![e, transfer(Vec::new(e))])])]),
        bad
    );
    assert_eq!(
        call(vec![
            e,
            open(vec![e, transfer(vec![e, transfer(Vec::new(e))])])
        ]),
        bad
    );
    assert_eq!(call(vec![e, transfer(vec![e, transfer(Vec::new(e))])]), bad);
    // Thirty deep: refused at the second level, for the cost of three deep.
    e.cost_estimate().budget().reset_unlimited();
    assert_eq!(
        call(vec![e, open(vec![e, open(vec![e, transfer(Vec::new(e))])])]),
        bad
    );
    let three_deep = e.cost_estimate().budget().cpu_instruction_cost();
    let mut chain = open(vec![e, transfer(Vec::new(e))]);
    for _ in 0..DEPTH {
        chain = open(vec![e, chain]);
    }
    e.cost_estimate().budget().reset_unlimited();
    assert_eq!(call(vec![e, chain]), bad);
    let deep_cost = e.cost_estimate().budget().cpu_instruction_cost();
    std::println!("AA-5 refusal cost: three deep {three_deep}, {DEPTH} deep {deep_cost}");
    assert!(
        deep_cost < three_deep + 10_000,
        "a deep refusal cost {deep_cost}, three deep {three_deep}"
    );

    // Other shapes: an unknown function, a dispute against another escrow or for another filer, a
    // transfer out of someone else, and a list of things that are not approvals.
    let noop_args: Vec<Val> = Vec::new(e);
    assert_eq!(
        call(vec![
            e,
            approval(e, &module, "settle_bond", noop_args, Vec::new(e))
        ]),
        bad
    );
    let other_escrow: Vec<Val> = vec![
        e,
        module.to_val(),
        b32(e, 1).to_val(),
        1u128.into_val(e),
        me.to_val(),
    ];
    assert_eq!(
        call(vec![
            e,
            approval(e, &module, "open_dispute", other_escrow, Vec::new(e))
        ]),
        bad
    );
    let other_filer: Vec<Val> = vec![
        e,
        f.target.to_val(),
        b32(e, 1).to_val(),
        1u128.into_val(e),
        f.owner.to_val(),
    ];
    assert_eq!(
        call(vec![
            e,
            approval(e, &module, "open_dispute", other_filer, Vec::new(e))
        ]),
        bad
    );
    let from_owner: Vec<Val> = vec![e, f.owner.to_val(), module.to_val(), 5i128.into_val(e)];
    assert_eq!(
        call(vec![
            e,
            approval(e, &token, "transfer", from_owner, Vec::new(e))
        ]),
        bad
    );
    assert_eq!(call(forged::<InvokerContractAuthEntry>(e, 2)), Err(None));
}

// ── AA-6: the lock's fields ──────────────────────────────────────────────

/// AA-6: every field the account reads from the lock. With the field missing, or holding the wrong
/// type, the agent's lock is refused as `BadArgs`; it never panics and never spends allowance.
#[test]
fn scout_aa6_a_lock_missing_a_field_or_with_a_wrong_type_is_bad_args() {
    let f = fixture();
    let e = &f.env;
    f.install(&f.ad_tokens(1), &f.order_tokens(1), &None)
        .unwrap();
    let good = f.lock(1, 10);
    let fields = [
        "ad_creator",
        "ad_settlement_signer",
        "ad_chain_token",
        "order_chain_token",
        "ad_id",
        "amount",
        "order_decimals",
        "ad_decimals",
    ];
    assert_eq!(good.len(), fields.len() as u32);
    for name in fields {
        let key = Symbol::new(e, name);
        let mut missing = good.clone();
        missing.remove(key.clone());
        assert_eq!(
            f.agent_locks(&missing),
            Err(Ok(AccountError::BadArgs)),
            "{name} missing"
        );
        // A map is the wrong type for every one of them; `()` is what a missing value reads as.
        for wrong in [good.to_val(), ().into_val(e), true.into_val(e)] {
            let mut m = good.clone();
            m.set(key.clone(), wrong);
            assert_eq!(
                f.agent_locks(&m),
                Err(Ok(AccountError::BadArgs)),
                "{name} wrong type"
            );
        }
    }
    assert_eq!(f.agent_locks(&Map::new(e)), Err(Ok(AccountError::BadArgs)));
    assert!(
        f.client.policy(&f.agent()).unwrap().buckets.is_empty(),
        "no refusal spent anything"
    );
    assert_eq!(f.agent_locks(&good), Ok(()));
    assert_eq!(f.client.policy(&f.agent()).unwrap().buckets.len(), 1);
}

// ── AA-3: the agent's bucket list ────────────────────────────────────────

/// AA-3: the one list an agent's own calls grow. It holds one row per ad token the agent has
/// locked, so it can never be longer than the owner's token list, however many locks are made.
#[test]
fn scout_aa3_bucket_list_never_outgrows_the_token_list() {
    let f = fixture();
    f.install(&f.ad_tokens(3), &f.order_tokens(1), &None)
        .unwrap();
    for i in 0..60u32 {
        let token = 1 + (i * 7 % 3) as u8;
        assert_eq!(f.agent_locks(&f.lock(token, 10)), Ok(()), "lock {i}");
        let rows = f.client.policy(&f.agent()).unwrap().buckets.len();
        assert!(rows <= 3, "lock {i}: {rows} rows");
        // A token the owner did not list adds no row.
        assert_eq!(
            f.agent_locks(&f.lock(9, 10)),
            Err(Ok(AccountError::TokenNotAllowed))
        );
    }
    let p = f.client.policy(&f.agent()).unwrap();
    assert_eq!(p.buckets.len(), 3);
    for b in p.buckets.iter() {
        assert_eq!(
            b.bucket.level,
            1_000_000 - 200,
            "20 locks of 10 on each token"
        );
    }
}
