//! The objection fund on the real escrows and the real dispute module, all from their built WASMs.
//!
//! The fund objects for a party who is offline. Every objection here runs with auth enforced and
//! only the operator's signature on the fund call, so the bond moves only because the fund itself
//! approved the module's two nested calls.

use super::*;
use objection_fund_contract::{Client as Fund, ObjectionFundError as FundErr};
use soroban_sdk::testutils::{MockAuth, MockAuthInvoke};
use soroban_sdk::{IntoVal, Map, Symbol, TryFromVal, Val};

const DAY: u64 = 86_400;

struct W {
    x: X,
    fund: Fund<'static>,
    operator: Address,
}

/// What the operator states about one order's bond, read from the module's own view.
#[derive(Clone)]
struct Quote {
    bond_token: Address,
    bond: u128,
    token: Address,
    amount: u128,
}

#[derive(Clone, Copy, PartialEq)]
enum Answer {
    Yes,
    No,
    Silent,
}

fn tok<'a>(w: &'a W, token: &Address) -> TokenContractClient<'a> {
    TokenContractClient::new(&w.x.s.env, token)
}

/// The fixture trade with a funded fund beside it. `token_bond`: each route asks for 5% of the
/// order in its own token; otherwise the flat bond in the module's wrapped-native token.
fn world(token_bond: bool) -> W {
    let x = open();
    let s = &x.s;
    let operator = Address::generate(&s.env);
    let id = s.env.register(
        OBJECTION_FUND_WASM,
        (
            s.admin_addr.clone(),
            Some(operator.clone()),
            s.ad_manager.address.clone(),
            s.order_portal.address.clone(),
        ),
    );
    let fund = Fund::new(&s.env, &id);
    if token_bond {
        let cfg = dispute_manager_contract::BondConfig {
            min_bond: 1,
            bond_bps: 500,
        };
        x.dm.set_bond_config(&s.ad_token_addr, &s.tp.order_chain_id, &cfg);
        x.dmo
            .set_bond_config(&s.order_token_addr, &s.tp.ad_chain_id, &cfg);
    }
    let w = W { x, fund, operator };
    for ad_leg in [true, false] {
        let q = quote(&w, ad_leg);
        w.fund.set_caps(&q.bond_token, &q.bond, &(3 * q.bond));
        if tok(&w, &q.bond_token).balance(&w.fund.address) == 0 {
            tok(&w, &q.bond_token).mint(&w.fund.address, &(10 * q.bond as i128));
        }
    }
    w
}

/// The bond the module will ask for on this leg, with the token and amount the escrow prices it in.
fn quote(w: &W, ad_leg: bool) -> Quote {
    let s = &w.x.s;
    let (module, peer, token, amount) = if ad_leg {
        (&w.x.dm, s.tp.order_chain_id, &s.ad_token_addr, s.tp.amount)
    } else {
        (
            &w.x.dmo,
            s.tp.ad_chain_id,
            &s.order_token_addr,
            w.x.o.amount,
        )
    };
    let (bond_token, bond) = module.route_bond(&peer, token, &amount);
    Quote {
        bond_token,
        bond,
        token: token.clone(),
        amount,
    }
}

fn as_map<T: IntoVal<Env, Val>>(e: &Env, params: &T) -> Map<Symbol, Val> {
    Map::try_from_val(e, &params.into_val(e)).unwrap()
}

/// `who` signs the fund call and nothing else. `None` is a host failure, such as no signature.
fn object_with(
    w: &W,
    ad_leg: bool,
    params: Map<Symbol, Val>,
    h: &BytesN<32>,
    q: &Quote,
    who: &Address,
) -> Result<(), Option<FundErr>> {
    let e = &w.x.s.env;
    let evd = ev(&w.x);
    let args = (
        params.clone(),
        evd.clone(),
        q.bond_token.clone(),
        q.bond,
        h.clone(),
        q.token.clone(),
        q.amount,
    );
    e.mock_auths(&[MockAuth {
        address: who,
        invoke: &MockAuthInvoke {
            contract: &w.fund.address,
            fn_name: if ad_leg { "object_ad" } else { "object_order" },
            args: args.into_val(e),
            sub_invokes: &[],
        },
    }]);
    let r = if ad_leg {
        w.fund.try_object_ad(
            &params,
            &evd,
            &q.bond_token,
            &q.bond,
            h,
            &q.token,
            &q.amount,
        )
    } else {
        w.fund.try_object_order(
            &params,
            &evd,
            &q.bond_token,
            &q.bond,
            h,
            &q.token,
            &q.amount,
        )
    };
    e.mock_all_auths_allowing_non_root_auth();
    match r {
        Ok(v) => Ok(v.unwrap()),
        Err(Ok(err)) => Err(Some(err)),
        Err(Err(_)) => Err(None),
    }
}

/// The operator objects on the fixture order.
fn object(w: &W, ad_leg: bool, q: &Quote) -> Result<(), Option<FundErr>> {
    let e = &w.x.s.env;
    let params = if ad_leg {
        as_map(e, &w.x.a)
    } else {
        as_map(e, &w.x.o)
    };
    object_with(w, ad_leg, params, &w.x.h, q, &w.operator)
}

fn held(w: &W, q: &Quote) -> i128 {
    tok(w, &q.bond_token).balance(&w.fund.address)
}

/// One leg, one bond kind, one answer, from the request to the bond's last move.
fn flow(ad_leg: bool, token_bond: bool, answer: Answer) {
    let w = world(token_bond);
    let x = &w.x;
    let q = quote(&w, ad_leg);
    let module = if ad_leg { &x.dm } else { &x.dmo };
    let bond = q.bond as i128;
    assert_eq!(
        q.bond_token == x.bond.address,
        !token_bond,
        "the bond kind under test"
    );

    // The other side asks for its own side back. Before a yes it has also collected, one second
    // before the limit: the left-behind party is offline.
    if ad_leg {
        if answer == Answer::Yes {
            at(x, x.o.deadline - 1);
            assert_eq!(unlock_order(x), Ok(()));
        }
        at(x, x.a.deadline);
        assert_eq!(claim_cancel(x), Ok(()));
    } else {
        if answer == Answer::Yes {
            at(x, x.a.deadline - 1);
            assert_eq!(unlock_ad(x), Ok(()));
        }
        at(x, x.o.deadline);
        assert_eq!(claim_refund(x), Ok(()));
    }

    let before = held(&w, &q);
    let module_before = tok(&w, &q.bond_token).balance(&module.address);
    assert_eq!(object(&w, ad_leg, &q), Ok(()));
    assert_eq!(held(&w, &q), before - bond, "the bond left the fund");
    assert_eq!(
        tok(&w, &q.bond_token).balance(&module.address),
        module_before + bond
    );
    assert_eq!(module.initiator_of(&x.h), Some(w.fund.address.clone()));
    assert_eq!(w.fund.spent_today(&q.bond_token), q.bond);
    assert_eq!(w.fund.balance(&q.bond_token), before - bond);
    if ad_leg {
        assert_eq!(ad_st(x), AdSt::Disputed);
    } else {
        assert_eq!(order_st(x), OpSt::Disputed);
    }

    let requester = if ad_leg { &x.maker } else { &x.bridger };
    let requester_before = tok(&w, &q.bond_token).balance(requester);
    match answer {
        Answer::Yes => {
            module.resolve_dispute(&x.h, &Out::TradeProceeds);
            assert_eq!(
                held(&w, &q),
                before - bond,
                "the answer alone moves nothing"
            );
            // The left-behind party collects with the package it already holds.
            if ad_leg {
                assert_eq!(unlock_ad(x), Ok(()));
                assert!(bridger_paid(x) > 0, "the bridger collected");
            } else {
                assert_eq!(unlock_order(x), Ok(()));
                assert!(maker_paid(x) > 0, "the maker collected");
            }
            assert_eq!(held(&w, &q), before, "the bond is back in the fund");
        }
        Answer::No => {
            module.resolve_dispute(&x.h, &Out::MutualRefund);
            at(x, end(x));
            // The refund itself, when it is paid in the bond's token to the requester's wallet.
            let refund = if !ad_leg && token_bond { amount(x) } else { 0 };
            if ad_leg {
                assert_eq!(ad_finalize_dispute(x), Ok(()));
            } else {
                assert_eq!(order_finalize_dispute(x), Ok(()));
            }
            assert_eq!(
                held(&w, &q),
                before - bond,
                "a wrong objection loses the bond"
            );
            assert_eq!(
                tok(&w, &q.bond_token).balance(requester),
                requester_before + bond + refund,
                "to the requester"
            );
        }
        Answer::Silent => {
            at(x, now(x) + CHALLENGE);
            if ad_leg {
                assert_eq!(ad_finalize_dispute(x), Ok(()));
            } else {
                assert_eq!(order_finalize_dispute(x), Ok(()));
            }
            assert_eq!(held(&w, &q), before, "no answer: the bond is back");
        }
    }
    assert_eq!(
        tok(&w, &q.bond_token).balance(&module.address),
        module_before,
        "the module keeps nothing"
    );
    assert_eq!(module.claimable(&w.fund.address), 0, "paid, not credited");
    assert_eq!(tok(&w, &q.bond_token).balance(&w.operator), 0);
    assert_eq!(
        w.fund.spent_today(&q.bond_token),
        if now(x) / DAY == x.a.deadline / DAY {
            q.bond
        } else {
            0
        },
        "a returned bond gives no cap back within its day"
    );
}

#[test]
fn test_fund_ad_leg_yes_the_bridger_collects_bond_back_flat_and_token() {
    flow(true, false, Answer::Yes);
    flow(true, true, Answer::Yes);
}

#[test]
fn test_fund_ad_leg_no_bond_to_the_maker_flat_and_token() {
    flow(true, false, Answer::No);
    flow(true, true, Answer::No);
}

#[test]
fn test_fund_ad_leg_no_answer_bond_back_flat_and_token() {
    flow(true, false, Answer::Silent);
    flow(true, true, Answer::Silent);
}

#[test]
fn test_fund_order_leg_yes_the_maker_collects_bond_back_flat_and_token() {
    flow(false, false, Answer::Yes);
    flow(false, true, Answer::Yes);
}

#[test]
fn test_fund_order_leg_no_bond_to_the_bridger_flat_and_token() {
    flow(false, false, Answer::No);
    flow(false, true, Answer::No);
}

#[test]
fn test_fund_order_leg_no_answer_bond_back_flat_and_token() {
    flow(false, false, Answer::Silent);
    flow(false, true, Answer::Silent);
}

/// Nobody asked for a refund: the fund's one call opens the request and objects to it, on each leg.
#[test]
fn test_fund_one_call_requests_and_objects_both_legs() {
    let w = world(false);
    let x = &w.x;
    at(x, x.a.deadline);
    for ad_leg in [true, false] {
        let q = quote(&w, ad_leg);
        assert_eq!(object(&w, ad_leg, &q), Ok(()));
    }
    assert_eq!((ad_st(x), order_st(x)), (AdSt::Disputed, OpSt::Disputed));
    assert_eq!(x.dm.initiator_of(&x.h), Some(w.fund.address.clone()));
    assert_eq!(x.dmo.initiator_of(&x.h), Some(w.fund.address.clone()));
}

/// Only the operator's signature works, and only with the values the real module asks for.
#[test]
fn test_fund_only_the_operator_and_only_the_modules_own_numbers() {
    for token_bond in [false, true] {
        let w = world(token_bond);
        let x = &w.x;
        let e = &x.s.env;
        at(x, x.a.deadline);
        assert_eq!(claim_cancel(x), Ok(()));
        assert_eq!(claim_refund(x), Ok(()));
        for ad_leg in [true, false] {
            let q = quote(&w, ad_leg);
            let before = held(&w, &q);
            let spent = w.fund.spent_today(&q.bond_token);
            let params = if ad_leg {
                as_map(e, &x.a)
            } else {
                as_map(e, &x.o)
            };
            for who in [&x.stranger, &Address::generate(e)] {
                assert_eq!(
                    object_with(&w, ad_leg, params.clone(), &x.h, &q, who),
                    Err(None)
                );
            }
            let mut wrong: std::vec::Vec<Quote> = std::vec![];
            let mut v = q.clone();
            v.amount += 1;
            wrong.push(v);
            let mut v = q.clone();
            v.token = x.bond.address.clone();
            wrong.push(v);
            let mut v = q.clone();
            v.bond -= 1;
            wrong.push(v);
            for v in wrong.iter() {
                assert_eq!(
                    object_with(&w, ad_leg, params.clone(), &x.h, v, &w.operator),
                    Err(Some(FundErr::EscrowRefused))
                );
            }
            let other = BytesN::from_array(e, &[7; 32]);
            assert_eq!(
                object_with(&w, ad_leg, params.clone(), &other, &q, &w.operator),
                Err(Some(FundErr::EscrowRefused))
            );
            assert_eq!(held(&w, &q), before, "nothing left the fund");
            assert_eq!(w.fund.spent_today(&q.bond_token), spent);
            assert_eq!(object(&w, ad_leg, &q), Ok(()));
            assert_eq!(held(&w, &q), before - q.bond as i128);
        }
    }
}

/// The daily cap on the real escrow: two bonds' room, a third order is refused until midnight UTC.
#[test]
fn test_fund_daily_cap_on_the_real_escrow_across_midnight() {
    let w = world(false);
    let x = &w.x;
    let e = &x.s.env;
    let q = quote(&w, true);
    w.fund.set_caps(&q.bond_token, &q.bond, &(2 * q.bond));
    let (a1, _, h1) = extra(x, 1);
    let (a2, _, h2) = extra(x, 2);
    at(x, x.a.deadline);
    let before = held(&w, &q);
    assert_eq!(object(&w, true, &q), Ok(()));
    let op = &w.operator;
    assert_eq!(object_with(&w, true, as_map(e, &a1), &h1, &q, op), Ok(()));
    assert_eq!(
        object_with(&w, true, as_map(e, &a2), &h2, &q, op),
        Err(Some(FundErr::OverDailyCap))
    );
    assert_eq!(held(&w, &q), before - 2 * q.bond as i128);
    assert!(!x.dm.is_disputed(&h2));

    let midnight = (x.a.deadline / DAY + 1) * DAY;
    at(x, midnight - 1);
    assert_eq!(
        object_with(&w, true, as_map(e, &a2), &h2, &q, op),
        Err(Some(FundErr::OverDailyCap))
    );
    at(x, midnight);
    assert_eq!(object_with(&w, true, as_map(e, &a2), &h2, &q, op), Ok(()));
    assert_eq!(w.fund.spent_today(&q.bond_token), q.bond);
    assert_eq!(held(&w, &q), before - 3 * q.bond as i128);
}

/// A pause, and a replaced operator, while an objection is open: the open one's bond still comes
/// back to the fund, and never to either operator key.
#[test]
fn test_fund_paused_and_operator_replaced_mid_flight_the_bond_still_returns() {
    let mut w = world(false);
    let q = quote(&w, true);
    let (a1, _, h1) = extra(&w.x, 1);
    at(&w.x, w.x.o.deadline - 1);
    assert_eq!(unlock_order(&w.x), Ok(()));
    at(&w.x, w.x.a.deadline);
    assert_eq!(claim_cancel(&w.x), Ok(()));
    let before = held(&w, &q);
    assert_eq!(object(&w, true, &q), Ok(()));

    let old = w.operator.clone();
    let params = as_map(&w.x.s.env, &a1);
    w.fund.pause();
    assert_eq!(
        object_with(&w, true, params.clone(), &h1, &q, &old),
        Err(Some(FundErr::Paused))
    );
    w.fund.unpause();
    let next = Address::generate(&w.x.s.env);
    w.fund.set_operator(&Some(next.clone()));
    assert_eq!(
        object_with(&w, true, params.clone(), &h1, &q, &old),
        Err(None)
    );
    w.operator = next.clone();
    assert_eq!(object_with(&w, true, params, &h1, &q, &next), Ok(()));

    w.x.dm.resolve_dispute(&w.x.h, &Out::TradeProceeds);
    assert_eq!(unlock_ad(&w.x), Ok(()));
    assert_eq!(
        held(&w, &q),
        before - q.bond as i128,
        "the first bond is back"
    );
    assert_eq!(w.x.bond.balance(&old), 0);
    assert_eq!(w.x.bond.balance(&next), 0);
}

/// A real order on either escrow is exactly the fund's field count. One entry more or one fewer is
/// refused by the fund itself, before the escrow is asked and with nothing spent.
#[test]
fn test_fund_refuses_a_map_that_is_not_exactly_an_order() {
    let w = world(false);
    let x = &w.x;
    let e = &x.s.env;
    at(x, x.a.deadline);
    assert_eq!(claim_cancel(x), Ok(()));
    assert_eq!(claim_refund(x), Ok(()));
    for ad_leg in [true, false] {
        let q = quote(&w, ad_leg);
        let real = if ad_leg {
            as_map(e, &x.a)
        } else {
            as_map(e, &x.o)
        };
        assert_eq!(
            real.len(),
            17,
            "an order's fields; keep ORDER_FIELDS in the fund equal"
        );
        let mut extra = real.clone();
        extra.set(Symbol::new(e, "junk"), 1u32.into_val(e));
        let mut short = real.clone();
        short.remove(Symbol::new(e, "salt"));
        for m in [extra, short] {
            assert_eq!(
                object_with(&w, ad_leg, m, &x.h, &q, &w.operator),
                Err(Some(FundErr::BadParams))
            );
            assert_eq!(w.fund.spent_today(&q.bond_token), 0);
        }
    }
}
