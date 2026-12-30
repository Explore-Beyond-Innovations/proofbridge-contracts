//! Scout findings on the MerkleManager: rows MM-1 to MM-11 of `stellar/tests/scout/README.md`.
//! Each test tries the bad outcome Scout warns about and records what really happens.

#![cfg(test)]

extern crate std;

use std::panic::{catch_unwind, AssertUnwindSafe};
use std::string::{String, ToString};
use std::vec::Vec as StdVec;

use soroban_sdk::{testutils::Address as _, Address, BytesN, Env, IntoVal, TryFromVal, Val, Vec};

use crate::{
    mmr, storage, ProofBridgeMerkleManagerContract, ProofBridgeMerkleManagerContractClient,
};

// =============================================================================
// Helpers
// =============================================================================

/// The largest leaf count the tree can ever hold: appending leaf 2^126 traps (see MM-3).
const MAX_WIDTH: u128 = (1u128 << 126) - 1;

fn setup<'a>(env: &'a Env) -> (ProofBridgeMerkleManagerContractClient<'a>, Address) {
    env.mock_all_auths();
    let admin = Address::generate(env);
    let manager = Address::generate(env);
    let id = env.register(ProofBridgeMerkleManagerContract, (admin,));
    let client = ProofBridgeMerkleManagerContractClient::new(env, &id);
    client.set_manager(&manager, &true);
    (client, manager)
}

fn b32(env: &Env, n: u128) -> BytesN<32> {
    let mut a = [0u8; 32];
    a[16..].copy_from_slice(&n.to_be_bytes());
    BytesN::from_array(env, &a)
}

/// Run `f` and return its panic text, or `None` if it returned.
fn panic_text<R>(f: impl FnOnce() -> R) -> Option<String> {
    match catch_unwind(AssertUnwindSafe(f)) {
        Ok(_) => None,
        Err(e) => Some(
            e.downcast_ref::<&str>()
                .map(|s| s.to_string())
                .or_else(|| e.downcast_ref::<String>().cloned())
                .unwrap_or_default(),
        ),
    }
}

/// A small deterministic generator, so a failure names the same input every run.
struct Rng(u64);
impl Rng {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0
    }
    fn u128(&mut self) -> u128 {
        ((self.next() as u128) << 64) | self.next() as u128
    }
    /// A width with exactly `bits` significant bits.
    fn width(&mut self, bits: u32) -> u128 {
        let top = 1u128 << (bits - 1);
        top | (self.u128() & (top - 1))
    }
}

/// Model: nodes in a tree of `w` leaves. Valid below 2^127.
fn model_size(w: u128) -> u128 {
    2 * w - w.count_ones() as u128
}

/// Model: a peak's index is the size of the tree made of that mountain and every taller one.
fn model_peaks(w: u128) -> StdVec<u128> {
    let mut out = StdVec::new();
    for b in (0..127u32).rev() {
        if (w >> b) & 1 == 1 {
            out.push(model_size(w & !((1u128 << b) - 1)));
        }
    }
    out
}

/// Seed the contract as a tree of `w0` leaves: width, size, every peak and every fold an append reads.
/// Written in small batches: the test host holds each `as_contract` to mainnet's entry limits.
fn seed(env: &Env, client: &ProofBridgeMerkleManagerContractClient, w0: u128) {
    env.as_contract(&client.address, || {
        storage::set_width(env, w0);
        storage::set_size(env, model_size(w0));
    });
    for chunk in model_peaks(w0).chunks(50) {
        env.as_contract(&client.address, || {
            for p in chunk {
                storage::set_node_hash(env, *p, &b32(env, *p | 1));
            }
        });
    }
    let bits: StdVec<u32> = (0..128u32).filter(|b| (w0 >> b) != 0).collect();
    for chunk in bits.chunks(50) {
        env.as_contract(&client.address, || {
            for b in chunk {
                storage::set_fold(env, *b, &b32(env, *b as u128 + 1));
            }
        });
    }
}

/// Mainnet's per-transaction CPU limit, as the SDK's test host records it.
const MAINNET_CPU: i64 = 400_000_000;

fn state(client: &ProofBridgeMerkleManagerContractClient) -> (BytesN<32>, u128, u128) {
    (client.get_root(), client.get_width(), client.get_size())
}

/// A real tree of `n` leaves on top of the genesis entry; returns the leaf values in order.
fn grow(env: &Env, client: &ProofBridgeMerkleManagerContractClient, manager: &Address, n: u128) {
    env.cost_estimate().budget().reset_unlimited();
    for i in 0..n {
        client.append_order_hash(manager, &b32(env, 1000 + i), &((i % 2) as u32));
    }
}

/// A valid proof for the leaf at `index`: (root, width, value, peaks, siblings).
#[allow(clippy::type_complexity)]
fn proof_of(
    env: &Env,
    client: &ProofBridgeMerkleManagerContractClient,
    index: u128,
) -> (
    BytesN<32>,
    u128,
    BytesN<32>,
    Vec<BytesN<32>>,
    Vec<BytesN<32>>,
) {
    let (root, width, peaks, siblings) = client.get_merkle_proof(&index);
    // The leaf node is H(index, value); the tree stores only the node, so re-derive the value.
    let value = leaf_value(env, client, index);
    (root, width, value, peaks, siblings)
}

/// The value behind leaf `index` of a `grow`n tree (genesis is leaf 1).
fn leaf_value(
    env: &Env,
    client: &ProofBridgeMerkleManagerContractClient,
    index: u128,
) -> BytesN<32> {
    // Find which leaf number sits at `index`, then rebuild the value appended for it.
    let width = client.get_width();
    let mut n = 1u128;
    while n <= width && mmr::get_leaf_index(n) != index {
        n += 1;
    }
    assert!(n <= width, "not a leaf index");
    let h = &mut mmr::Hasher::new(env);
    let (order_hash, side) = if n == 1 {
        (
            BytesN::from_array(env, &proofbridge_core::genesis::GENESIS_ORDER_HASH),
            proofbridge_core::genesis::GENESIS_SIDE,
        )
    } else {
        (b32(env, 1000 + (n - 2)), ((n - 2) % 2) as u32)
    };
    mmr::field_mod(env, &mmr::encode_leaf(env, h, &order_hash, side))
}

// =============================================================================
// MM-1: size and peak math
// =============================================================================

/// MM-1: `calc_size`, `num_of_peaks`, `get_peak_indexes` and `get_leaf_index` equal the model for every
/// bit length up to the largest width, and never trap there.
#[test]
fn scout_mm1_size_and_peak_math_matches_the_model_to_the_largest_width() {
    let env = Env::default();
    let mut rng = Rng(0x5c0u64 << 32 | 0x7711);
    let mut widths: StdVec<u128> = StdVec::new();
    for bits in 1..=127u32 {
        widths.push(1u128 << (bits - 1)); // one peak
        widths.push((1u128 << bits) - 1); // every bit set: the most peaks
        for _ in 0..24 {
            widths.push(rng.width(bits));
        }
    }
    for w in widths {
        assert_eq!(mmr::num_of_peaks(w), w.count_ones(), "popcount at {w}");
        assert_eq!(mmr::calc_size(w), model_size(w), "size at {w}");
        let got = mmr::get_peak_indexes(&env, w);
        let want = model_peaks(w);
        assert_eq!(got.len() as usize, want.len(), "peak count at {w}");
        for (i, p) in want.iter().enumerate() {
            assert_eq!(got.get(i as u32).unwrap(), *p, "peak {i} at {w}");
        }
        assert_eq!(
            mmr::get_leaf_index(w),
            model_size(w - 1) + 1,
            "leaf index at {w}"
        );
    }
    assert_eq!(mmr::calc_size(0), 0);
    assert_eq!(mmr::get_peak_indexes(&env, 0).len(), 0);
}

/// MM-1: the first widths the math cannot represent. 2^127 leaves would need 2^128 nodes: the size
/// subtraction traps, and the peak loop's shift traps. Neither returns a wrong number.
#[test]
fn scout_mm1_size_math_traps_at_two_to_the_127_and_not_before() {
    let top = 1u128 << 127;
    assert_eq!(mmr::calc_size(top - 1), u128::MAX - 1 - 127);
    let t = panic_text(|| mmr::calc_size(top)).expect("2^127 leaves must trap");
    assert!(t.contains("overflow"), "{t}");
    let env = Env::default();
    let t = panic_text(|| mmr::get_peak_indexes(&env, top)).expect("peak loop must trap");
    assert!(t.contains("overflow"), "{t}");
    // Above 2^127 the left shift drops the top bit without a trap, so the size alone is wrong...
    assert_eq!(mmr::calc_size(top + 1), 0);
    // ...and the peak walk is what stops every caller that got that far.
    let env = Env::default();
    assert!(panic_text(|| mmr::get_peak_indexes(&env, top + 1)).is_some());
}

// =============================================================================
// MM-2: height math
// =============================================================================

/// MM-2: `height_at`, `is_leaf` and `get_children` equal a tree built node by node.
#[test]
fn scout_mm2_height_math_matches_a_tree_built_node_by_node() {
    // Build 4,096 leaves: record each node's height and children as the merges happen.
    let mut height: StdVec<u8> = std::vec![0]; // 1-based
    let mut kids: StdVec<(u128, u128)> = std::vec![(0, 0)];
    let mut peaks: StdVec<u128> = StdVec::new();
    for _ in 0..4096 {
        height.push(1);
        kids.push((0, 0));
        peaks.push(height.len() as u128 - 1);
        while peaks.len() >= 2
            && height[peaks[peaks.len() - 1] as usize] == height[peaks[peaks.len() - 2] as usize]
        {
            let r = peaks.pop().unwrap();
            let l = peaks.pop().unwrap();
            height.push(height[r as usize] + 1);
            kids.push((l, r));
            peaks.push(height.len() as u128 - 1);
        }
    }
    for i in 1..height.len() as u128 {
        let h = height[i as usize];
        assert_eq!(mmr::height_at(i), h, "height at {i}");
        assert_eq!(mmr::is_leaf(i), h == 1, "leaf at {i}");
        if h > 1 {
            assert_eq!(mmr::get_children(i), kids[i as usize], "children at {i}");
        }
    }
}

/// MM-2: the same functions on indexes far past any real tree, up to the largest the tree can hold.
#[test]
fn scout_mm2_height_math_holds_at_the_largest_indexes() {
    let mut rng = Rng(0xfeed_beef_0123_4567);
    for bits in 1..=126u32 {
        for w in [
            (1u128 << bits) - 1,
            1u128 << (bits - 1),
            rng.width(bits),
            rng.width(bits),
        ] {
            // Each peak of `w` is the top of a mountain of 2^b leaves: height b + 1.
            let mut peaks = model_peaks(w).into_iter();
            for b in (0..127u32).rev() {
                if (w >> b) & 1 == 1 {
                    let p = peaks.next().unwrap();
                    assert_eq!(mmr::height_at(p), b as u8 + 1, "peak height, w={w} b={b}");
                    if b > 0 {
                        let (l, r) = mmr::get_children(p);
                        assert_eq!((l, r), (p - (1u128 << b), p - 1));
                        assert_eq!(mmr::height_at(l), b as u8);
                        assert_eq!(mmr::height_at(r), b as u8);
                    }
                }
            }
            assert!(
                mmr::is_leaf(mmr::get_leaf_index(w)),
                "leaf index of {w} is a leaf"
            );
        }
    }
}

/// MM-2: where the height math stops. It traps for a node index of 2^127 - 127 or more, which is
/// what caps the tree at 2^126 - 1 leaves. It never returns a wrong height.
#[test]
fn scout_mm2_height_math_traps_only_past_the_largest_tree() {
    let first_bad = (1u128 << 127) - 127;
    assert_eq!(mmr::height_at(first_bad - 1), 1);
    assert!(
        model_size(MAX_WIDTH) < first_bad,
        "the largest tree is below the trap"
    );
    for i in [first_bad, 1u128 << 127, u128::MAX - 128, u128::MAX] {
        let t = panic_text(|| mmr::height_at(i)).expect("must trap");
        assert!(t.contains("overflow"), "{i}: {t}");
    }
    // A leaf has no children: asking is an assert, not an underflow.
    let t = panic_text(|| mmr::get_children(1)).unwrap();
    assert!(t.contains("Not a parent node"), "{t}");
    // Index 0 is not a node: height 0, and its children underflow.
    assert_eq!(mmr::height_at(0), 0);
    assert!(panic_text(|| mmr::get_children(0))
        .unwrap()
        .contains("overflow"));
}

// =============================================================================
// MM-3, MM-9, MM-11: append at the limits
// =============================================================================

/// MM-3: the last leaf the tree can take is number 2^126 - 1. The next append traps and writes nothing.
/// One append adds one leaf and only an escrow can append, so this needs 2^126 escrow transactions.
#[test]
fn scout_mm3_append_works_to_the_last_leaf_and_traps_on_the_next() {
    let env = Env::default();
    let (client, manager) = setup(&env);
    env.cost_estimate().budget().reset_unlimited();

    seed(&env, &client, MAX_WIDTH - 1);
    client.append_order_hash(&manager, &b32(&env, 7), &0);
    assert_eq!(client.get_width(), MAX_WIDTH);
    assert_eq!(client.get_size(), model_size(MAX_WIDTH));

    // Leaf 2^126: the merge's height math is past what a u128 shift can hold.
    let before = state(&client);
    assert!(client
        .try_append_order_hash(&manager, &b32(&env, 8), &0)
        .is_err());
    assert_eq!(state(&client), before, "a trapped append changes nothing");
    // It stays that way: the counter did not move, so every later append traps the same.
    assert!(client
        .try_append_order_hash(&manager, &b32(&env, 9), &1)
        .is_err());
}

/// MM-3: a realistic ceiling. At one append per second for 100 years the width is under 2^32, where
/// every flagged line is nowhere near a limit. Checked on each side of a power of two.
#[test]
fn scout_mm3_append_at_a_century_of_traffic() {
    for w0 in [(1u128 << 32) - 2, (1u128 << 32) - 1, 1u128 << 32] {
        let env = Env::default();
        let (client, manager) = setup(&env);
        env.cost_estimate().budget().reset_unlimited();
        seed(&env, &client, w0);
        client.append_order_hash(&manager, &b32(&env, 7), &0);
        assert_eq!(client.get_width(), w0 + 1);
        assert_eq!(client.get_size(), model_size(w0 + 1));
        assert_eq!(client.get_root_at_index(&(w0 + 1)), client.get_root());
    }
}

/// CPU instructions the host charges for one append on a tree seeded at `w0`.
fn append_cost(w0: u128) -> i64 {
    let env = Env::default();
    let (client, manager) = setup(&env);
    seed(&env, &client, w0);
    env.cost_estimate().budget().reset_unlimited();
    client.append_order_hash(&manager, &b32(&env, 7), &0);
    env.cost_estimate().resources().instructions
}

/// MM-9: the loops in `append` run once per peak, and a width has at most 126 set bits. The widest
/// tree possible costs a small multiple of an ordinary append, far below the network limit. The test
/// host also holds the call to mainnet's entry limits (400 in the footprint, 200 written).
#[test]
fn scout_mm9_the_widest_append_stays_cheap() {
    let ordinary = append_cost(1 << 20);
    let widest = append_cost(MAX_WIDTH - 1); // 125 peaks before, 126 after
    std::println!("append cpu: ordinary {ordinary}, widest possible {widest}");
    assert!(
        widest < MAINNET_CPU / 10,
        "a small part of the network's per-transaction limit"
    );
    assert!(widest < ordinary * 4, "126 peaks cost under 4x one peak");
}

/// MM-11: `get_or_create_node` recurses once per level of the mountain being closed, so its depth is
/// the number of trailing zero bits of the new width: at most 125. It hashes once per level. A
/// stored branch is never recomputed, which is what stops the depth being the tree's whole height
/// times its width.
#[test]
fn scout_mm11_recursion_depth_is_one_per_level_and_never_recomputes() {
    // The deepest merge possible: 2^125 - 1 leaves, then one more closes a mountain 126 levels tall.
    let env = Env::default();
    let (client, manager) = setup(&env);
    let w0 = (1u128 << 125) - 1;
    seed(&env, &client, w0);
    env.cost_estimate().budget().reset_unlimited();
    client.append_order_hash(&manager, &b32(&env, 7), &0);
    let deepest = env.cost_estimate().resources().instructions;
    assert_eq!(client.get_width(), 1u128 << 125);
    // Every level's branch was written: one node per level above the new leaf.
    let size = client.get_size();
    let zero = BytesN::from_array(&env, &[0u8; 32]);
    let mut node = size;
    for _ in 0..125 {
        assert_ne!(client.get_node(&node), zero, "branch at {node} stored");
        node -= 1; // the right child of a node is the index before it
    }
    assert!(
        deepest < MAINNET_CPU,
        "125 levels fit the network limit: {deepest}"
    );

    // A real tree, no seeding: closing a 256-leaf mountain costs about 9 hashes, not 256.
    let env = Env::default();
    let (client, manager) = setup(&env);
    env.cost_estimate().budget().reset_unlimited();
    let mut cost = [0i64; 2];
    for i in 2..=256u128 {
        env.cost_estimate().budget().reset_unlimited();
        client.append_order_hash(&manager, &b32(&env, i), &0);
        if i == 255 {
            cost[0] = env.cost_estimate().resources().instructions; // no merge
        }
        if i == 256 {
            cost[1] = env.cost_estimate().resources().instructions; // 8 merges
        }
    }
    std::println!(
        "append cpu: deepest possible {deepest}, width 255 {}, width 256 {}",
        cost[0],
        cost[1]
    );
    assert!(
        cost[1] < cost[0] * 12,
        "8 merges cost under 12x a plain append"
    );
}

// =============================================================================
// MM-4: get_merkle_proof
// =============================================================================

/// MM-4, MM-7: on a real tree every index either yields a proof that verifies or is refused by an
/// assert. No index underflows a counter, and a refused call changes nothing.
#[test]
fn scout_mm4_proof_view_handles_every_index_of_a_real_tree() {
    let env = Env::default();
    let (client, manager) = setup(&env);
    grow(&env, &client, &manager, 70); // 71 leaves with genesis: peaks of 64, 4, 2, 1
    let before = state(&client);
    let size = client.get_size();
    let mut leaves = 0u32;
    for index in 0..=size + 3 {
        match client.try_get_merkle_proof(&index) {
            Ok(Ok((root, width, peaks, siblings))) => {
                assert!(
                    index >= 1 && index <= size && mmr::is_leaf(index),
                    "only leaves: {index}"
                );
                let value = leaf_value(&env, &client, index);
                assert!(client.verify_inclusion(&root, &width, &index, &value, &peaks, &siblings));
                leaves += 1;
            }
            _ => assert!(
                index == 0 || index > size || !mmr::is_leaf(index),
                "refused a leaf: {index}"
            ),
        }
    }
    assert_eq!(leaves as u128, client.get_width());
    assert_eq!(state(&client), before);
    // The tree still takes appends after the refused calls.
    client.append_order_hash(&manager, &b32(&env, 5), &0);
}

/// MM-7: which assert stops each bad index.
#[test]
fn scout_mm7_proof_view_asserts_name_the_fault() {
    for (index, want) in [
        (0u128, "MMR: not a leaf"),
        (3, "MMR: not a leaf"),
        (9, "MMR: index out of range"),
        (u128::MAX, "MMR: index out of range"),
    ] {
        let env = Env::default();
        let (client, manager) = setup(&env);
        grow(&env, &client, &manager, 4); // 5 leaves, size 8
        let t =
            panic_text(|| env.as_contract(&client.address, || mmr::get_merkle_proof(&env, index)));
        assert!(
            t.as_deref().is_some_and(|t| t.contains(want)),
            "{index}: {t:?}"
        );
    }
}

// =============================================================================
// MM-5, MM-6, MM-8: verify_inclusion against hostile input
// =============================================================================

/// MM-5: a valid proof verifies; every way of bending it fails, and none returns true.
#[test]
fn scout_mm5_verify_inclusion_never_accepts_a_bent_proof() {
    let env = Env::default();
    let (client, manager) = setup(&env);
    grow(&env, &client, &manager, 70);
    let before = state(&client);
    let zero = BytesN::from_array(&env, &[0u8; 32]);

    for n in [1u128, 2, 33, 64, 65, 68, 70, 71] {
        let index = mmr::get_leaf_index(n);
        let (root, width, value, peaks, siblings) = proof_of(&env, &client, index);
        assert!(client.verify_inclusion(&root, &width, &index, &value, &peaks, &siblings));

        let bad = |r: &BytesN<32>,
                   w: u128,
                   i: u128,
                   v: &BytesN<32>,
                   p: &Vec<BytesN<32>>,
                   s: &Vec<BytesN<32>>,
                   why: &str| {
            let got = client.try_verify_inclusion(r, &w, &i, v, p, s);
            assert!(got.is_err(), "leaf {n}: {why} was accepted: {got:?}");
        };

        // A sibling list one short: the walk-down counter underflows and traps.
        if !siblings.is_empty() {
            let mut short = siblings.clone();
            short.pop_back();
            bad(
                &root,
                width,
                index,
                &value,
                &peaks,
                &short,
                "one sibling short",
            );
            bad(
                &root,
                width,
                index,
                &value,
                &peaks,
                &Vec::new(&env),
                "no siblings",
            );
        }
        // One extra sibling: the leaf would be hashed as a branch; the peak check refuses it.
        let mut long = siblings.clone();
        long.push_back(zero.clone());
        bad(
            &root,
            width,
            index,
            &value,
            &peaks,
            &long,
            "one sibling extra",
        );
        let mut longer = long.clone();
        longer.push_front(zero.clone());
        bad(
            &root,
            width,
            index,
            &value,
            &peaks,
            &longer,
            "two siblings extra",
        );
        // The other fields.
        bad(&zero, width, index, &value, &peaks, &siblings, "wrong root");
        bad(&root, width, index, &zero, &peaks, &siblings, "wrong value");
        bad(
            &root,
            width + 1,
            index,
            &value,
            &peaks,
            &siblings,
            "wrong width",
        );
        bad(
            &root,
            width,
            index + 1,
            &value,
            &peaks,
            &siblings,
            "wrong index",
        );
        bad(&root, width, 0, &value, &peaks, &siblings, "index 0");
        bad(
            &root,
            width,
            u128::MAX,
            &value,
            &peaks,
            &siblings,
            "index max",
        );
        bad(&root, 0, index, &value, &peaks, &siblings, "width 0");
        bad(
            &root,
            u128::MAX,
            index,
            &value,
            &peaks,
            &siblings,
            "width max",
        );
        bad(
            &root,
            1u128 << 127,
            index,
            &value,
            &peaks,
            &siblings,
            "width 2^127",
        );
        bad(
            &root,
            width,
            index,
            &value,
            &Vec::new(&env),
            &siblings,
            "no peaks",
        );
        let mut more = peaks.clone();
        more.push_back(zero.clone());
        bad(
            &root,
            width,
            index,
            &value,
            &more,
            &siblings,
            "one peak extra",
        );
    }
    assert_eq!(state(&client), before);
}

/// MM-5: width 0 with the empty tree's zero root passes the root check and is still refused.
#[test]
fn scout_mm5_verify_inclusion_refuses_the_empty_tree() {
    let env = Env::default();
    let zero = BytesN::from_array(&env, &[0u8; 32]);
    let none: Vec<BytesN<32>> = Vec::new(&env);
    let t = panic_text(|| mmr::verify_inclusion(&env, &zero, 0, 0, &zero, &none, &none));
    assert!(
        t.as_deref()
            .is_some_and(|t| t.contains("MMR: no peak for index")),
        "{t:?}"
    );
}

/// MM-5: a width past 2^127 whose wrapped size passes the first checks. The caller supplies a root
/// that matches its own peaks, so the root check passes too. The peak walk then traps.
#[test]
fn scout_mm5_verify_inclusion_traps_on_a_width_that_wraps() {
    let env = Env::default();
    let width = (1u128 << 127) + 1;
    assert_eq!(mmr::calc_size(width), 0, "the wrapped size");
    let mut peaks: Vec<BytesN<32>> = Vec::new(&env);
    peaks.push_back(b32(&env, 11));
    peaks.push_back(b32(&env, 12));
    let root = mmr::peak_bagging(&env, &mut mmr::Hasher::new(&env), width, &peaks);
    let none: Vec<BytesN<32>> = Vec::new(&env);
    let t =
        panic_text(|| mmr::verify_inclusion(&env, &root, width, 0, &b32(&env, 1), &peaks, &none));
    assert!(
        t.as_deref().is_some_and(|t| t.contains("overflow")),
        "{t:?}"
    );
}

/// MM-6: a peak list of the wrong length is stopped by the count assert, before any `unwrap` on it.
#[test]
fn scout_mm6_wrong_peak_count_is_refused_before_any_unwrap() {
    for extra in [0u32, 1, 3, 200] {
        let env = Env::default();
        let mut peaks: Vec<BytesN<32>> = Vec::new(&env);
        for i in 0..extra {
            peaks.push_back(b32(&env, i as u128 + 1));
        }
        // Width 6 has two peaks; none of these lists has two.
        let none: Vec<BytesN<32>> = Vec::new(&env);
        let t = panic_text(|| {
            mmr::verify_inclusion(&env, &b32(&env, 9), 6, 1, &b32(&env, 1), &peaks, &none)
        });
        assert!(
            t.as_deref()
                .is_some_and(|t| t.contains("MMR: bad peak count")),
            "{extra}: {t:?}"
        );
    }
}

/// MM-8: lists far larger than any proof, and a list holding a value of the wrong type. Each call
/// fails, nothing is stored, and an honest proof still verifies afterwards.
#[test]
fn scout_mm8_oversized_and_wrong_typed_lists_fail_cleanly() {
    let env = Env::default();
    let (client, manager) = setup(&env);
    grow(&env, &client, &manager, 70);
    let before = state(&client);
    let index = mmr::get_leaf_index(33);
    let (root, width, value, peaks, siblings) = proof_of(&env, &client, index);

    // 200 extra siblings on a valid proof: refused.
    let mut big = siblings.clone();
    for i in 0..200u128 {
        big.push_back(b32(&env, i));
    }
    assert!(client
        .try_verify_inclusion(&root, &width, &index, &value, &peaks, &big)
        .is_err());

    // 5,000 extra peaks: refused by the peak count.
    let mut many = peaks.clone();
    for i in 0..5000u128 {
        many.push_back(b32(&env, i));
    }
    assert!(client
        .try_verify_inclusion(&root, &width, &index, &value, &many, &siblings)
        .is_err());

    // A list typed as hashes that holds a number: the host does not check entries at the boundary.
    let mut raw: Vec<Val> = Vec::new(&env);
    for _ in 0..peaks.len() {
        raw.push_back(7u32.into_val(&env));
    }
    let junk: Vec<BytesN<32>> = Vec::try_from_val(&env, raw.as_val()).unwrap();
    assert!(client
        .try_verify_inclusion(&root, &width, &index, &value, &junk, &siblings)
        .is_err());
    let mut raw: Vec<Val> = Vec::new(&env);
    for _ in 0..siblings.len() {
        raw.push_back(7u32.into_val(&env));
    }
    let junk: Vec<BytesN<32>> = Vec::try_from_val(&env, raw.as_val()).unwrap();
    assert!(client
        .try_verify_inclusion(&root, &width, &index, &value, &peaks, &junk)
        .is_err());

    assert_eq!(state(&client), before);
    assert!(client.verify_inclusion(&root, &width, &index, &value, &peaks, &siblings));
    client.append_order_hash(&manager, &b32(&env, 5), &0);
}

/// What `verify_inclusion` says to a valid proof whose sibling list is padded to `len` entries.
fn padded_proof_fault(len: u32) -> Option<String> {
    let env = Env::default();
    let (client, manager) = setup(&env);
    grow(&env, &client, &manager, 70);
    let index = mmr::get_leaf_index(33);
    let (root, width, value, peaks, mut siblings) = proof_of(&env, &client, index);
    for i in siblings.len()..len {
        siblings.push_back(b32(&env, i as u128));
    }
    panic_text(|| {
        env.as_contract(&client.address, || {
            mmr::verify_inclusion(&env, &root, width, index, &value, &peaks, &siblings)
        })
    })
}

/// MM-8: the sibling list is capped. A list at the cap is still walked, and refused for what it
/// holds. One entry more, or thousands more, is refused by name before any walk.
#[test]
fn scout_mm8_a_sibling_list_over_the_cap_is_refused_by_name() {
    let cap = mmr::MAX_PROOF_SIBLINGS;
    let at_cap = padded_proof_fault(cap);
    assert!(
        at_cap
            .as_deref()
            .is_some_and(|t| t.contains("MMR:") && !t.contains("too many siblings")),
        "{at_cap:?}"
    );
    for len in [cap + 1, 5_000] {
        let t = padded_proof_fault(len);
        assert!(
            t.as_deref()
                .is_some_and(|t| t.contains("MMR: too many siblings")),
            "{len}: {t:?}"
        );
    }
}

/// A valid proof for leaf 1 of a single mountain of 2^k leaves: k siblings, each on the right.
fn tallest_proof(
    env: &Env,
    k: u32,
) -> (
    BytesN<32>,
    u128,
    BytesN<32>,
    Vec<BytesN<32>>,
    Vec<BytesN<32>>,
) {
    let h = &mut mmr::Hasher::new(env);
    let value = b32(env, 77);
    let mut node = mmr::hash_leaf(env, h, 1, &value);
    let mut siblings = Vec::new(env);
    for level in 1..=k {
        let sibling = b32(env, 1000 + level as u128);
        node = mmr::hash_branch(env, h, (1u128 << (level + 1)) - 1, &node, &sibling);
        siblings.push_back(sibling);
    }
    let width = 1u128 << k;
    let peaks = soroban_sdk::vec![env, node];
    let root = mmr::peak_bagging(env, h, width, &peaks);
    (root, width, value, peaks, siblings)
}

/// MM-8: the cap is the real maximum, by number. The longest proof the tree can hold, 125 siblings
/// under a mountain of 2^125 leaves, verifies; so the cap refuses no real proof however far the
/// tree grows. One sibling more on that proof is refused by name.
#[test]
fn scout_mm8_the_cap_is_125_and_the_longest_real_proof_verifies() {
    assert_eq!(mmr::MAX_PROOF_SIBLINGS, 125);
    for k in [20u32, 124, 125] {
        let env = Env::default();
        let (client, _) = setup(&env);
        env.cost_estimate().budget().reset_unlimited();
        let (root, width, value, peaks, mut siblings) = tallest_proof(&env, k);
        assert_eq!(siblings.len(), k);
        let ok = env.as_contract(&client.address, || {
            mmr::verify_inclusion(&env, &root, width, 1, &value, &peaks, &siblings)
        });
        assert!(ok, "a valid proof of {k} siblings");
        if k == 125 {
            siblings.push_back(b32(&env, 5));
            let t = panic_text(|| {
                env.as_contract(&client.address, || {
                    mmr::verify_inclusion(&env, &root, width, 1, &value, &peaks, &siblings)
                })
            });
            assert!(
                t.as_deref()
                    .is_some_and(|t| t.contains("MMR: too many siblings")),
                "{t:?}"
            );
        }
    }
}
