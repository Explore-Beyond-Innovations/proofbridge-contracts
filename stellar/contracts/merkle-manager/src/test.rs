#![cfg(test)]

extern crate std;

use soroban_sdk::{testutils::Address as _, Address, BytesN, Env};

use crate::{
    mmr, storage, ProofBridgeMerkleManagerContract, ProofBridgeMerkleManagerContractClient,
};

// =============================================================================
// Helper Functions
// =============================================================================

fn setup_contract<'a>(
    env: &'a Env,
) -> (ProofBridgeMerkleManagerContractClient<'a>, Address, Address) {
    let admin = Address::generate(env);
    let manager = Address::generate(env);

    // The constructor stores the admin and appends the genesis entry.
    let contract_id = env.register(ProofBridgeMerkleManagerContract, (admin.clone(),));
    let client = ProofBridgeMerkleManagerContractClient::new(env, &contract_id);

    (client, admin, manager)
}

/// A tree with no genesis entry: what the shared vectors (gnark, proofbridge-mmr) are built on.
/// Takes back every row the constructor's genesis append wrote, so the same append and proof code
/// is compared from width 0.
fn init_empty(client: &ProofBridgeMerkleManagerContractClient) {
    use soroban_sdk::symbol_short;
    let env = &client.env;
    env.as_contract(&client.address, || {
        for key in ["root", "size", "width"] {
            env.storage()
                .instance()
                .remove(&soroban_sdk::Symbol::new(env, key));
        }
        let rows = env.storage().persistent();
        rows.remove(&(symbol_short!("hashes"), 1u128));
        rows.remove(&(symbol_short!("folds"), 0u32));
        rows.remove(&(symbol_short!("history"), 1u128));
    });
    assert_eq!((client.get_width(), client.get_size()), (0, 0));
    assert_eq!(client.get_root().to_array(), [0u8; 32]);
}

// =============================================================================
// Pure Function Tests
// =============================================================================

#[test]
fn test_calc_size() {
    // Test calc_size matches EVM implementation
    // size = (width << 1) - popcount(width)
    assert_eq!(mmr::calc_size(0), 0);
    assert_eq!(mmr::calc_size(1), 1); // 2 - 1 = 1
    assert_eq!(mmr::calc_size(2), 3); // 4 - 1 = 3
    assert_eq!(mmr::calc_size(3), 4); // 6 - 2 = 4
    assert_eq!(mmr::calc_size(4), 7); // 8 - 1 = 7
    assert_eq!(mmr::calc_size(5), 8); // 10 - 2 = 8
    assert_eq!(mmr::calc_size(6), 10); // 12 - 2 = 10
    assert_eq!(mmr::calc_size(7), 11); // 14 - 3 = 11
    assert_eq!(mmr::calc_size(8), 15); // 16 - 1 = 15
}

#[test]
fn test_num_of_peaks() {
    // Popcount of width
    assert_eq!(mmr::num_of_peaks(0), 0);
    assert_eq!(mmr::num_of_peaks(1), 1); // 0b0001
    assert_eq!(mmr::num_of_peaks(2), 1); // 0b0010
    assert_eq!(mmr::num_of_peaks(3), 2); // 0b0011
    assert_eq!(mmr::num_of_peaks(4), 1); // 0b0100
    assert_eq!(mmr::num_of_peaks(5), 2); // 0b0101
    assert_eq!(mmr::num_of_peaks(6), 2); // 0b0110
    assert_eq!(mmr::num_of_peaks(7), 3); // 0b0111
    assert_eq!(mmr::num_of_peaks(8), 1); // 0b1000
}

#[test]
fn test_get_leaf_index() {
    // Leaf index for given width
    assert_eq!(mmr::get_leaf_index(1), 1);
    assert_eq!(mmr::get_leaf_index(2), 2);
    assert_eq!(mmr::get_leaf_index(3), 4);
    assert_eq!(mmr::get_leaf_index(4), 5);
    assert_eq!(mmr::get_leaf_index(5), 8);
    assert_eq!(mmr::get_leaf_index(6), 9);
    assert_eq!(mmr::get_leaf_index(7), 11);
    assert_eq!(mmr::get_leaf_index(8), 12);
}

#[test]
fn test_get_peak_indexes() {
    let env = Env::default();

    // Width 1: peak at 1
    let peaks1 = mmr::get_peak_indexes(&env, 1);
    assert_eq!(peaks1.len(), 1);
    assert_eq!(peaks1.get(0).unwrap(), 1);

    // Width 2: peak at 3
    let peaks2 = mmr::get_peak_indexes(&env, 2);
    assert_eq!(peaks2.len(), 1);
    assert_eq!(peaks2.get(0).unwrap(), 3);

    // Width 3: peaks at 3, 4
    let peaks3 = mmr::get_peak_indexes(&env, 3);
    assert_eq!(peaks3.len(), 2);
    assert_eq!(peaks3.get(0).unwrap(), 3);
    assert_eq!(peaks3.get(1).unwrap(), 4);

    // Width 4: peak at 7
    let peaks4 = mmr::get_peak_indexes(&env, 4);
    assert_eq!(peaks4.len(), 1);
    assert_eq!(peaks4.get(0).unwrap(), 7);

    // Width 5: peaks at 7, 8
    let peaks5 = mmr::get_peak_indexes(&env, 5);
    assert_eq!(peaks5.len(), 2);
    assert_eq!(peaks5.get(0).unwrap(), 7);
    assert_eq!(peaks5.get(1).unwrap(), 8);
}

#[test]
fn test_height_at() {
    // Height of node at index (1 = leaf)
    assert_eq!(mmr::height_at(1), 1); // leaf
    assert_eq!(mmr::height_at(2), 1); // leaf
    assert_eq!(mmr::height_at(3), 2); // parent of 1,2
    assert_eq!(mmr::height_at(4), 1); // leaf
    assert_eq!(mmr::height_at(5), 1); // leaf
    assert_eq!(mmr::height_at(6), 2); // parent of 4,5
    assert_eq!(mmr::height_at(7), 3); // parent of 3,6
}

#[test]
fn test_is_leaf() {
    assert!(mmr::is_leaf(1));
    assert!(mmr::is_leaf(2));
    assert!(!mmr::is_leaf(3)); // branch
    assert!(mmr::is_leaf(4));
    assert!(mmr::is_leaf(5));
    assert!(!mmr::is_leaf(6)); // branch
    assert!(!mmr::is_leaf(7)); // branch
}

// =============================================================================
// Contract Tests
// =============================================================================

#[test]
fn test_constructor_sets_state() {
    let env = Env::default();
    let (client, admin, _) = setup_contract(&env);

    // Check state
    assert!(client.is_initialized());
    assert_eq!(client.get_admin(), Some(admin));
    // The genesis entry.
    assert_eq!(client.get_width(), 1);
    assert_eq!(client.get_size(), 1);
}

/// Setup runs once, in the constructor: there is no `initialize` left to call a second time.
#[test]
fn test_there_is_no_initialize_to_call() {
    let env = Env::default();
    let (client, admin, _) = setup_contract(&env);
    let again = env.try_invoke_contract::<(), soroban_sdk::Error>(
        &client.address,
        &soroban_sdk::Symbol::new(&env, "initialize"),
        soroban_sdk::vec![
            &env,
            soroban_sdk::IntoVal::into_val(&Address::generate(&env), &env)
        ],
    );
    assert!(again.is_err());
    assert_eq!(client.get_admin(), Some(admin));
}

#[test]
fn test_set_manager() {
    let env = Env::default();
    env.mock_all_auths();

    let (client, _, manager) = setup_contract(&env);

    // Set manager
    client.set_manager(&manager, &true);

    // Check
    assert!(client.is_manager(&manager));

    // Unset manager
    client.set_manager(&manager, &false);
    assert!(!client.is_manager(&manager));
}

#[test]
fn test_field_mod() {
    let env = Env::default();
    let (client, _, _) = setup_contract(&env);

    // Test with a hash that's smaller than the prime (should stay the same)
    let small_hash = BytesN::from_array(&env, &[0u8; 32]);
    let result = client.field_mod(&small_hash);
    assert_eq!(result, small_hash);

    // Test with max hash (all 0xFF) - should be reduced
    let max_hash = BytesN::from_array(&env, &[0xFF; 32]);
    let reduced = client.field_mod(&max_hash);
    // Result should be different from input since it's reduced
    assert_ne!(reduced, max_hash);
}

#[test]
fn test_append_order_hash() {
    let env = Env::default();
    env.mock_all_auths();

    let (client, _, manager) = setup_contract(&env);

    // Initialize and set manager
    init_empty(&client);
    client.set_manager(&manager, &true);

    // Initial state
    assert_eq!(client.get_width(), 0);
    assert_eq!(client.get_size(), 0);

    // Append first order hash
    let hash1 = BytesN::from_array(&env, &[1u8; 32]);
    let result = client.append_order_hash(&manager, &hash1, &0);
    assert!(result);

    // Check state after first append
    assert_eq!(client.get_width(), 1);
    assert_eq!(client.get_size(), 1);

    // Root should not be zero
    let root1 = client.get_root();
    assert_ne!(root1, BytesN::from_array(&env, &[0u8; 32]));

    // Root should be stored in history
    let historical_root = client.get_root_at_index(&1);
    assert_eq!(historical_root, root1);

    // Append second order hash
    let hash2 = BytesN::from_array(&env, &[2u8; 32]);
    client.append_order_hash(&manager, &hash2, &0);

    // Check state after second append
    assert_eq!(client.get_width(), 2);
    assert_eq!(client.get_size(), 3); // MMR size for 2 leaves is 3

    // Root should change
    let root2 = client.get_root();
    assert_ne!(root2, root1);
}

#[test]
fn test_append_not_manager_fails() {
    let env = Env::default();
    env.mock_all_auths();

    let (client, _, manager) = setup_contract(&env);

    // Don't set manager

    let hash = BytesN::from_array(&env, &[1u8; 32]);
    let result = client.try_append_order_hash(&manager, &hash, &0);
    assert_eq!(result, Err(Ok(crate::errors::MerkleError::NotManager)));
}

// =============================================================================
// Cross-Chain Verification Tests
// =============================================================================

/// Helper to create BytesN<32> from hex string (without 0x prefix)
fn hex_to_bytes32(env: &Env, hex_str: &str) -> BytesN<32> {
    let bytes = hex::decode(hex_str).expect("Invalid hex");
    let mut arr = [0u8; 32];
    arr.copy_from_slice(&bytes);
    BytesN::from_array(env, &arr)
}

/// Helper to create a zero-padded u256 from an integer (matching EVM zeroPadValue)
fn padded_int_to_bytes32(env: &Env, n: u64) -> BytesN<32> {
    let mut arr = [0u8; 32];
    // Big-endian: value goes in the last bytes
    arr[24..32].copy_from_slice(&n.to_be_bytes());
    BytesN::from_array(env, &arr)
}

/// The leaf data is reduced mod the BLS12-381 scalar field order r, not BN254's.
#[test]
fn test_bls12_381_field_reduction() {
    // r = 0x73eda753299d7d483339d80809a1d80553bda402fffe5bfeffffffff00000001
    let env = Env::default();
    let prime = hex_to_bytes32(
        &env,
        "73eda753299d7d483339d80809a1d80553bda402fffe5bfeffffffff00000001",
    );
    let reduced = mmr::field_mod(&env, &prime);
    assert_eq!(
        reduced,
        BytesN::from_array(&env, &[0u8; 32]),
        "Prime should reduce to 0"
    );
    // BN254's modulus is below r, so it is already canonical here.
    let bn254 = hex_to_bytes32(
        &env,
        "30644e72e131a029b85045b68181585d2833e84879b9709143e1f593f0000001",
    );
    assert_eq!(mmr::field_mod(&env, &bn254), bn254);
}

/// Test field_mod with known EVM values
#[test]
fn test_field_mod_cross_chain() {
    let env = Env::default();
    let (client, _, _) = setup_contract(&env);

    // Test 1: Value less than prime should stay the same
    let small = hex_to_bytes32(
        &env,
        "0000000000000000000000000000000000000000000000000000000000000001",
    );
    let result1 = client.field_mod(&small);
    assert_eq!(result1, small, "Small value should not change");

    // Test 2: Value equal to prime should become 0
    let prime = hex_to_bytes32(
        &env,
        "73eda753299d7d483339d80809a1d80553bda402fffe5bfeffffffff00000001",
    );
    let result2 = client.field_mod(&prime);
    let zero = BytesN::from_array(&env, &[0u8; 32]);
    assert_eq!(result2, zero, "Prime should reduce to 0");

    // Test 3: Value = prime + 1 should become 1
    let prime_plus_1 = hex_to_bytes32(
        &env,
        "73eda753299d7d483339d80809a1d80553bda402fffe5bfeffffffff00000002",
    );
    let result3 = client.field_mod(&prime_plus_1);
    let one = hex_to_bytes32(
        &env,
        "0000000000000000000000000000000000000000000000000000000000000001",
    );
    assert_eq!(result3, one, "Prime + 1 should reduce to 1");

    // Test 4: Max value (all 0xFF) should be reduced
    let max = BytesN::from_array(&env, &[0xFF; 32]);
    let result4 = client.field_mod(&max);
    assert_ne!(result4, max, "Max value should be reduced");
}

/// Roots after N appends equal the gnark native MMR (the events circuit's) and the EVM library's: the
/// shared `test-vectors/groth16/parity.json` `appendRoots`, 64 appends of `(keccak256("order-k"), k % 6)`.
#[test]
fn test_append_roots_match_gnark_mmr() {
    let env = Env::default();
    env.mock_all_auths();
    env.cost_estimate().budget().reset_unlimited();

    let (client, _, manager) = setup_contract(&env);
    init_empty(&client);
    client.set_manager(&manager, &true);

    let v: serde_json::Value = serde_json::from_str(T2_MMR).unwrap();
    let rows = v["appendRoots"].as_array().unwrap();
    assert_eq!(rows.len(), 64);
    for row in rows {
        let h = hex_to_bytes32(
            &env,
            row["orderHash"].as_str().unwrap().trim_start_matches("0x"),
        );
        let side = row["side"].as_u64().unwrap() as u32;
        let width = row["width"].as_u64().unwrap() as u128;
        let leaf = hex_to_bytes32(&env, row["leaf"].as_str().unwrap().trim_start_matches("0x"));
        assert_eq!(
            mmr::encode_leaf(&env, &mut mmr::Hasher::new(&env), &h, side),
            leaf,
            "leaf at width {}",
            width
        );
        assert!(client.append_order_hash(&manager, &h, &side));
        let root = hex_to_bytes32(&env, row["root"].as_str().unwrap().trim_start_matches("0x"));
        assert_eq!(client.get_root(), root, "root at width {}", width);
    }
    assert_eq!(client.get_width(), 64);
}

/// Every leaf vector (each order-hash-v2 digest at each domain) equals the contract's `encode_leaf`.
#[test]
fn test_leaf_vectors_match_gnark() {
    let env = Env::default();
    env.cost_estimate().budget().reset_unlimited();
    let v: serde_json::Value = serde_json::from_str(T2_MMR).unwrap();
    let domains = v["_meta"]["domains"].as_object().unwrap();
    for lv in v["leafVectors"].as_array().unwrap() {
        let h = hex_to_bytes32(
            &env,
            lv["orderHash"].as_str().unwrap().trim_start_matches("0x"),
        );
        for (name, d) in domains {
            let want = hex_to_bytes32(
                &env,
                lv["leaves"][name]
                    .as_str()
                    .unwrap()
                    .trim_start_matches("0x"),
            );
            assert_eq!(
                mmr::encode_leaf(
                    &env,
                    &mut mmr::Hasher::new(&env),
                    &h,
                    d.as_u64().unwrap() as u32
                ),
                want,
                "{} {}",
                lv["name"],
                name
            );
        }
    }
}

// =============================================================================
// Proof Verification Tests
// =============================================================================

/// Test proof generation and verification round-trip.
/// Mirrors the EVM TestMMRPoseidon.sol pattern: append items, get proof, verify.
#[test]
fn test_merkle_proof_round_trip() {
    let env = Env::default();
    env.mock_all_auths();

    let (client, _, manager) = setup_contract(&env);
    init_empty(&client);
    client.set_manager(&manager, &true);

    // Append 10 items (matching EVM TestMMRPoseidon structure)
    //              15
    //       7             14
    //    3      6     10       13       18
    //  1  2   4  5   8  9    11  12   16  17
    let hashes: std::vec::Vec<BytesN<32>> =
        (0..10u64).map(|i| padded_int_to_bytes32(&env, i)).collect();

    for hash in &hashes {
        client.append_order_hash(&manager, hash, &0);
    }

    assert_eq!(client.get_width(), 10);

    // Verify proof for every leaf
    let leaf_indexes: [u128; 10] = [1, 2, 4, 5, 8, 9, 11, 12, 16, 17];
    for (i, &leaf_idx) in leaf_indexes.iter().enumerate() {
        let (root, width, peak_bag, siblings) = client.get_merkle_proof(&leaf_idx);

        // The leaf value is the side-bound encoding poseidon2(orderHash, side)
        let value_hash = mmr::encode_leaf(&env, &mut mmr::Hasher::new(&env), &hashes[i], 0);

        let valid =
            client.verify_inclusion(&root, &width, &leaf_idx, &value_hash, &peak_bag, &siblings);
        assert!(
            valid,
            "Proof verification failed for leaf index {}",
            leaf_idx
        );
    }
}

/// Test proof verification fails with wrong value hash.
#[test]
#[should_panic(expected = "MMR: bad peak hash")]
fn test_proof_fails_with_wrong_value() {
    let env = Env::default();
    env.mock_all_auths();

    let (client, _, manager) = setup_contract(&env);
    client.set_manager(&manager, &true);

    let hash = padded_int_to_bytes32(&env, 42);
    client.append_order_hash(&manager, &hash, &0);

    let (root, width, peak_bag, siblings) = client.get_merkle_proof(&1);

    // Use wrong value (must be a valid field element, i.e. < r)
    let wrong_value = padded_int_to_bytes32(&env, 999);
    client.verify_inclusion(&root, &width, &1, &wrong_value, &peak_bag, &siblings);
}

/// The debugging helpers, pinned to `proofbridge-mmr`: append `t2-mmr.json` `proofParity`'s leaves,
/// and for every leaf `get_merkle_proof` returns exactly the package's proof and `verify_inclusion`
/// accepts it.
const T2_MMR: &str = include_str!("../../../../test-vectors/groth16/parity.json");

fn parity_tree<'a>(
    env: &'a Env,
) -> (
    ProofBridgeMerkleManagerContractClient<'a>,
    serde_json::Value,
) {
    let v: serde_json::Value = serde_json::from_str(T2_MMR).unwrap();
    let pp = v["proofParity"].clone();
    let (client, _, manager) = setup_contract(env);
    init_empty(&client);
    client.set_manager(&manager, &true);
    for l in pp["leaves"].as_array().unwrap() {
        let h = hex_to_bytes32(
            env,
            l["orderHash"].as_str().unwrap().trim_start_matches("0x"),
        );
        let side = l["side"].as_u64().unwrap() as u32;
        assert!(client.append_order_hash(&manager, &h, &side));
    }
    (client, pp)
}

fn b32_vec(env: &Env, a: &serde_json::Value) -> soroban_sdk::Vec<BytesN<32>> {
    let mut out = soroban_sdk::Vec::new(env);
    for x in a.as_array().unwrap() {
        out.push_back(hex_to_bytes32(
            env,
            x.as_str().unwrap().trim_start_matches("0x"),
        ));
    }
    out
}

#[test]
fn test_proof_view_equals_proofbridge_mmr_and_verifies() {
    let env = Env::default();
    env.mock_all_auths();
    env.cost_estimate().budget().reset_unlimited();
    let (client, pp) = parity_tree(&env);
    let root = hex_to_bytes32(&env, pp["root"].as_str().unwrap().trim_start_matches("0x"));
    let width = pp["width"].as_u64().unwrap() as u128;
    assert_eq!(client.get_root(), root);
    assert_eq!(client.get_width(), width);
    let proofs = pp["proofs"].as_array().unwrap();
    assert_eq!(proofs.len() as u128, width, "a proof for every leaf");
    for p in proofs {
        let index = p["elementIndex"].as_u64().unwrap() as u128;
        let (r, w, peaks, siblings) = client.get_merkle_proof(&index);
        assert_eq!(r, root, "root at {}", index);
        assert_eq!(w, width, "width at {}", index);
        assert_eq!(peaks, b32_vec(&env, &p["peaks"]), "peaks at {}", index);
        assert_eq!(
            siblings,
            b32_vec(&env, &p["siblings"]),
            "siblings at {}",
            index
        );
        let leaf = hex_to_bytes32(&env, p["leaf"].as_str().unwrap().trim_start_matches("0x"));
        assert!(client.verify_inclusion(&r, &w, &index, &leaf, &peaks, &siblings));
    }
}

/// The vector's proof with one sibling changed is refused by the kept verifier.
#[test]
#[should_panic(expected = "MMR: bad peak hash")]
fn test_parity_proof_with_a_wrong_sibling_fails() {
    let env = Env::default();
    env.mock_all_auths();
    env.cost_estimate().budget().reset_unlimited();
    let (client, pp) = parity_tree(&env);
    let p = &pp["proofs"][0];
    let index = p["elementIndex"].as_u64().unwrap() as u128;
    let (r, w, peaks, mut siblings) = client.get_merkle_proof(&index);
    siblings.set(0, r.clone());
    let leaf = hex_to_bytes32(&env, p["leaf"].as_str().unwrap().trim_start_matches("0x"));
    client.verify_inclusion(&r, &w, &index, &leaf, &peaks, &siblings);
}

// Append metering snapshot (CPU instructions + memory bytes) for the Yul-equivalent Poseidon2 path.
// Mirrors the EVM AppendGas probe. Run: cargo test -p merkle-manager test_append_metering -- --nocapture
#[test]
fn test_append_metering() {
    let env = Env::default();
    env.mock_all_auths();

    let (client, _, manager) = setup_contract(&env);
    client.set_manager(&manager, &true);

    for i in 1..=64u64 {
        let hash = padded_int_to_bytes32(&env, i);
        env.cost_estimate().budget().reset_unlimited();
        client.append_order_hash(&manager, &hash, &0);
        if i == 1 || i == 8 || i == 32 || i == 64 {
            let b = env.cost_estimate().budget();
            std::println!(
                "width {} append: cpu {} insns, mem {} bytes",
                i,
                b.cpu_instruction_cost(),
                b.memory_bytes_cost()
            );
        }
    }
}

/// C-13: node hashes and root history are written once and then only read, by later appends and by
/// every unlock's root lookup, so each write extends the entry. Asserted on the TTL itself: the test
/// environment does not evict, so a read after aging would pass either way.
#[test]
fn test_append_extends_node_and_root_history_ttl() {
    use proofbridge_core::ttl::PERSISTENT_BUMP_AMOUNT;
    use soroban_sdk::testutils::storage::Persistent as _;
    use soroban_sdk::{symbol_short, IntoVal, Val};

    let env = Env::default();
    env.mock_all_auths();
    let (client, _, manager) = setup_contract(&env);
    init_empty(&client);
    client.set_manager(&manager, &true);
    client.append_order_hash(&manager, &BytesN::from_array(&env, &[1u8; 32]), &0);
    client.append_order_hash(&manager, &BytesN::from_array(&env, &[2u8; 32]), &0);

    let ttl_of = |key: Val| {
        env.as_contract(&client.address, || {
            if env.storage().persistent().has(&key) {
                Some(env.storage().persistent().get_ttl(&key))
            } else {
                None
            }
        })
    };
    let mut nodes = 0;
    for i in 0..=client.get_size() {
        if let Some(ttl) = ttl_of((symbol_short!("hashes"), i).into_val(&env)) {
            assert!(
                ttl >= PERSISTENT_BUMP_AMOUNT,
                "node {i} not extended: {ttl}"
            );
            nodes += 1;
        }
    }
    assert_eq!(nodes, 3, "two leaves and their branch");
    for w in 1..=2u128 {
        let ttl = ttl_of((symbol_short!("history"), w).into_val(&env)).expect("root recorded");
        assert!(
            ttl >= PERSISTENT_BUMP_AMOUNT,
            "root at width {w} not extended: {ttl}"
        );
    }
    let ttl = ttl_of((symbol_short!("mgrs"), manager.clone()).into_val(&env)).unwrap();
    assert!(
        ttl >= PERSISTENT_BUMP_AMOUNT,
        "manager row not extended: {ttl}"
    );
}

/// 49S-2: an append re-extends the rows it only reads — the manager row and the peaks it merges —
/// so an escrow that keeps appending never meets an archived one. Aged below the bump threshold
/// first, where only a read-time extend can lift them again.
#[test]
fn test_append_reads_extend_the_manager_and_peak_rows() {
    use proofbridge_core::ttl::{PERSISTENT_BUMP_AMOUNT, PERSISTENT_LIFETIME_THRESHOLD};
    use soroban_sdk::testutils::storage::Persistent as _;
    use soroban_sdk::testutils::Ledger as _;
    use soroban_sdk::{symbol_short, IntoVal, Val};

    let env = Env::default();
    env.mock_all_auths();
    let (client, _, manager) = setup_contract(&env);
    client.set_manager(&manager, &true);
    client.append_order_hash(&manager, &BytesN::from_array(&env, &[1u8; 32]), &0);
    client.append_order_hash(&manager, &BytesN::from_array(&env, &[2u8; 32]), &0);

    let ttl_of =
        |key: Val| env.as_contract(&client.address, || env.storage().persistent().get_ttl(&key));
    let mgr = || (symbol_short!("mgrs"), manager.clone()).into_val(&env);
    // Node 3 is the two-leaf peak; the next append writes nothing to it and, with the fold, no longer reads it.
    let peak = || (symbol_short!("hashes"), 3u128).into_val(&env);
    let age = PERSISTENT_BUMP_AMOUNT - PERSISTENT_LIFETIME_THRESHOLD / 2;
    env.as_contract(&client.address, || {
        env.storage().instance().extend_ttl(age + 10, age + 10)
    });
    env.ledger().with_mut(|l| l.sequence_number += age);
    assert!(ttl_of(mgr()) < PERSISTENT_LIFETIME_THRESHOLD, "aged");
    assert!(ttl_of(peak()) < PERSISTENT_LIFETIME_THRESHOLD, "aged");

    client.append_order_hash(&manager, &BytesN::from_array(&env, &[3u8; 32]), &0);
    assert!(
        ttl_of(mgr()) >= PERSISTENT_BUMP_AMOUNT,
        "manager row not extended on read"
    );
    assert!(
        ttl_of(peak()) >= PERSISTENT_BUMP_AMOUNT,
        "peak not extended on read"
    );

    // A historical root is read only through the view; calling it extends the row.
    let root1 = || (symbol_short!("history"), 1u128).into_val(&env);
    assert!(ttl_of(root1()) < PERSISTENT_LIFETIME_THRESHOLD, "aged");
    client.get_root_at_index(&1);
    assert!(
        ttl_of(root1()) >= PERSISTENT_BUMP_AMOUNT,
        "root not extended on read"
    );
}

// =============================================================================
// Soak batch D (C-19): every reachable error, named
// =============================================================================

use crate::errors::MerkleError;

/// The contract's own address cannot be its admin (nobody could sign for it).
#[test]
#[should_panic(expected = "Error(Contract, #4)")]
fn test_constructor_with_self_as_admin_is_zero_address() {
    let env = Env::default();
    let at = Address::generate(&env);
    env.register_at(&at, ProofBridgeMerkleManagerContract, (at.clone(),));
}

// "Use before setup" has no test any more: the constructor runs in the creating transaction, so a
// contract without its admin cannot exist.

/// `accept_admin` with no transfer in progress has nobody to hand to.
#[test]
fn test_accept_admin_without_a_transfer_is_not_pending_admin() {
    let env = Env::default();
    env.mock_all_auths();
    let (client, admin, _) = setup_contract(&env);
    assert_eq!(
        client.try_accept_admin(),
        Err(Ok(MerkleError::NotPendingAdmin))
    );
    assert_eq!(client.get_admin(), Some(admin));
}

/// Append cost at seeded tree sizes: cheapest (width n -> n + 1), most peaks without a merge (n - 2 -> n - 1) and
/// power of two (n - 1 -> n). The seed writes only what an append reads: width, size, the peaks and the folds.
/// Run: cargo test -p merkle-manager test_append_cost_at_sizes -- --nocapture
#[test]
fn test_append_cost_at_sizes() {
    for n in [4u128, 1024, 32768, 1048576] {
        for (label, w0) in [
            ("cheapest", n),
            ("most-peaks", n - 2),
            ("power-of-two", n - 1),
        ] {
            let env = Env::default();
            env.mock_all_auths();
            let (client, _, manager) = setup_contract(&env);
            client.set_manager(&manager, &true);
            env.as_contract(&client.address, || {
                storage::set_width(&env, w0);
                storage::set_size(&env, mmr::calc_size(w0));
                let peaks = mmr::get_peak_indexes(&env, w0);
                for i in 0..peaks.len() {
                    let p = peaks.get(i).unwrap();
                    storage::set_node_hash(&env, p, &padded_int_to_bytes32(&env, p as u64));
                }
                // every fold position up to the top bit: a live tree has written each on some earlier append
                let mut b = 0u32;
                while (w0 >> b) != 0 {
                    storage::set_fold(&env, b, &padded_int_to_bytes32(&env, b as u64 + 1));
                    b += 1;
                }
            });
            env.cost_estimate().budget().reset_unlimited();
            client.append_order_hash(&manager, &padded_int_to_bytes32(&env, 7), &0);
            let r = env.cost_estimate().resources();
            let f = env.cost_estimate().fee();
            std::println!(
                "soroban append {label} n={n}: cpu {} insns, mem {} bytes, reads {}+{}, writes {}, fee {} stroops (cpu part {})",
                r.instructions, r.mem_bytes, r.disk_read_entries, r.memory_read_entries, r.write_entries,
                f.total, f.instructions
            );
        }
    }
}

/// With the remembered peak fold, every root of a 1,100-leaf run equals the fold over every peak (`peak_bagging`
/// of `get_peaks`), and the gnark roots at the 2^k - 1 / 2^k / 2^k + 1 checkpoints of the shared vector.
#[test]
fn test_folded_root_equals_unfolded_every_width() {
    let env = Env::default();
    env.mock_all_auths();
    env.cost_estimate().budget().reset_unlimited();
    let (client, _, manager) = setup_contract(&env);
    init_empty(&client);
    client.set_manager(&manager, &true);

    let v: serde_json::Value = serde_json::from_str(T2_MMR).unwrap();
    let rows = v["appendRoots"].as_array().unwrap();
    let marks = v["appendCheckpoints"].as_array().unwrap();
    let mut j = 0;
    for k in 0..1100u64 {
        let order_hash = if (k as usize) < rows.len() {
            hex_to_bytes32(
                &env,
                rows[k as usize]["orderHash"]
                    .as_str()
                    .unwrap()
                    .trim_start_matches("0x"),
            )
        } else {
            let h = env.crypto().keccak256(&soroban_sdk::Bytes::from_slice(
                &env,
                std::format!("order-{k}").as_bytes(),
            ));
            BytesN::from_array(&env, &h.to_array())
        };
        client.append_order_hash(&manager, &order_hash, &((k % 6) as u32));
        let w = (k + 1) as u128;
        let peaks = client.get_peaks();
        let unfolded = env.as_contract(&client.address, || {
            mmr::peak_bagging(&env, &mut mmr::Hasher::new(&env), w, &peaks)
        });
        assert_eq!(
            client.get_root(),
            unfolded,
            "folded != unfolded at width {w}"
        );
        if j < marks.len() && marks[j]["width"].as_u64().unwrap() as u128 == w {
            let want = hex_to_bytes32(
                &env,
                marks[j]["root"].as_str().unwrap().trim_start_matches("0x"),
            );
            assert_eq!(client.get_root(), want, "gnark root at width {w}");
            j += 1;
        }
    }
    assert_eq!(j, marks.len(), "every checkpoint seen");
}

/// The genesis entry: a fresh tree holds one entry, and its root is the constant every escrow's
/// book of accepted roots starts from.
#[test]
fn test_genesis_entry_and_root() {
    let env = Env::default();
    let (client, _, _) = setup_contract(&env);
    assert_eq!(client.get_width(), 1);
    assert_eq!(
        client.get_root().to_array(),
        proofbridge_core::genesis::GENESIS_ROOT
    );
    assert_eq!(client.get_root_at_index(&1), client.get_root());
}

/// Creating the tree announces the genesis entry, once: a mirror rebuilt from events starts there.
#[test]
fn test_constructor_emits_the_genesis_append() {
    use proofbridge_core::genesis::{GENESIS_ORDER_HASH, GENESIS_ROOT, GENESIS_SIDE};
    use soroban_sdk::{testutils::Events as _, Event as _};
    let env = Env::default();
    // `events().all()` holds the last invocation only, so read it before any other call.
    let id = env.register(ProofBridgeMerkleManagerContract, (Address::generate(&env),));
    assert_eq!(GENESIS_SIDE, 255);
    let want = crate::MmrAppend {
        leaf_index: 1,
        order_hash: BytesN::from_array(&env, &GENESIS_ORDER_HASH),
        side: GENESIS_SIDE,
        root: BytesN::from_array(&env, &GENESIS_ROOT),
    }
    .to_xdr(&env, &id);
    assert_eq!(env.events().all().events(), &[want]);
}
