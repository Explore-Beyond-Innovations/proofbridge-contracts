//! Retired from `stellar/tests/integration_test.rs` in the two-clock migration: the tests and
//! helpers whose subject was the root anchor, the evidence doors (`present_settled`,
//! `refund_by_cancel`, `pay_maker_by_forfeit`, `record_settled`, `cancel_never_locked`), event
//! leaves, the denial rule and its grace, the Registrar and proof-carried registration.
//! Kept for reference in the order they were removed; not part of the workspace, not compiled.

/// 2.3e: the new paths that verify a proof (`present_settled`, `refund_by_cancel`) sit at the
/// unlock's cost — the verify dominates — and the SETTLED append is its own transaction
/// (`record_settled`), because a verify plus a Poseidon2 append measured 105.8M.
///
/// Note on that 105.8M: it was judged "over budget" against the SDK harness default of 100M, not
/// against the network's 400M. So the CPU argument for splitting `record_settled` out no longer
/// holds on its own. The split still stands on its other reason — the EVM leg does the same, so the
/// relayer batches one shape across both chains — but anyone revisiting it should know the
/// measurement, not the old framing.
#[test]
fn test_termination_metering() {
    let s = setup();
    let anchor = wire_anchor(&s);
    let p = locked_ad_order(&s);
    let q = created_portal_order(&s);
    let (settled_root, settled) = settled_proof(&s);
    let (cancel_root, cancel) = cancel_proof(&s);
    notarize(&s, &anchor, s.tp.order_chain_id, &settled_root);
    notarize(&s, &anchor, s.tp.ad_chain_id, &cancel_root);

    let meter = |label: &str| {
        let b = s.env.cost_estimate().budget();
        let (cpu, mem) = (b.cpu_instruction_cost(), b.memory_bytes_cost());
        std::println!("{}: cpu {} insns, mem {} bytes", label, cpu, mem);
        assert!(cpu <= SOROBAN_TX_CPU_BUDGET, "{label} over the tx budget");
        assert!(mem <= AD_UNLOCK_MEM_CEILING, "{label} over the mem ceiling");
    };

    s.env.cost_estimate().budget().reset_unlimited();
    s.ad_manager.present_settled(&p, &settled_root, &settled);
    meter("ad_manager.present_settled");

    s.env.cost_estimate().budget().reset_unlimited();
    s.ad_manager.record_settled(&p);
    meter("ad_manager.record_settled");

    s.env.cost_estimate().budget().reset_unlimited();
    s.order_portal.refund_by_cancel(&q, &cancel_root, &cancel);
    meter("order_portal.refund_by_cancel");
}

const EVENT_CLAIMS: [(u32, &[u8]); 4] = [
    (
        LEAF_DOMAIN_CANCEL,
        include_bytes!("fixtures/event_claim_2.bin"),
    ),
    (
        LEAF_DOMAIN_SETTLED,
        include_bytes!("fixtures/event_claim_3.bin"),
    ),
    (
        LEAF_DOMAIN_REGISTERED,
        include_bytes!("fixtures/event_claim_4.bin"),
    ),
    (
        LEAF_DOMAIN_FORFEIT,
        include_bytes!("fixtures/event_claim_5.bin"),
    ),
];

fn event_root(s: &EventSetup, domain: u32) -> BytesN<32> {
    bytes32_to_bytesn(&s.env, &s.tp.event_roots[(domain - 2) as usize])
}

#[test]
fn test_event_claims_verify_for_every_event_domain() {
    let s = event_setup();
    let order_hash = bytes32_to_bytesn(&s.env, &s.tp.order_hash);
    for (domain, proof) in EVENT_CLAIMS {
        let inputs =
            build_event_public_inputs(&s.env, &event_root(&s, domain), &order_hash, domain);
        s.verifier
            .verify_proof(&inputs, &Bytes::from_slice(&s.env, proof));
    }
}

#[test]
fn test_event_claim_rejected_under_another_domain_or_as_a_deposit() {
    let s = event_setup();
    let order_hash = bytes32_to_bytesn(&s.env, &s.tp.order_hash);
    let root = event_root(&s, LEAF_DOMAIN_CANCEL);
    let proof = Bytes::from_slice(&s.env, EVENT_CLAIMS[0].1);

    let other_domain = build_event_public_inputs(&s.env, &root, &order_hash, LEAF_DOMAIN_SETTLED);
    assert!(s.verifier.try_verify_proof(&other_domain, &proof).is_err());

    let zero = BytesN::from_array(&s.env, &[0u8; 32]);
    let as_deposit =
        build_deposit_inputs(&s.env, &zero, &root, &order_hash, LEAF_DOMAIN_AD as u8).unwrap();
    assert!(s.verifier.try_verify_proof(&as_deposit, &proof).is_err());
}

#[test]
fn test_deposit_proof_rejected_as_an_event_claim() {
    let s = event_setup();
    let order_hash = bytes32_to_bytesn(&s.env, &s.tp.order_hash);
    let order_root = bytes32_to_bytesn(&s.env, &s.tp.order_root);
    let inputs = build_event_public_inputs(&s.env, &order_root, &order_hash, LEAF_DOMAIN_CANCEL);
    assert!(s
        .verifier
        .try_verify_proof(&inputs, &Bytes::from_slice(&s.env, PROOF_BRIDGER))
        .is_err());
}

mod registrar_contract {
    soroban_sdk::contractimport!(file = "target/wasm32v1-none/release/registrar.wasm");
}

mod root_anchor_contract {
    soroban_sdk::contractimport!(file = "target/wasm32v1-none/release/root_anchor.wasm");
}

const REGISTRATION_CLAIM: &[u8] = include_bytes!("fixtures/registration_claim.bin");

/// The leaf's home chain: the vectors' Sepolia. Never this registry's own chain (1_000_002).
const REGISTRATION_SOURCE_CHAIN: u128 = 11_155_111;

const OTHER_SOURCE_CHAIN: u128 = 1_000_003;

struct RegistrationFixture {
    dst_chain_id: u128,
    dst_registry_id: [u8; 32],
    account: [u8; 32],
    commitment: [u8; 32],
    subject: [u8; 32],
    root: [u8; 32],
}

/// The generator's registration leaf: the vector maker's account and key, epoch 0, minted for the
/// vectors' Stellar registry.
fn registration_fixture() -> RegistrationFixture {
    let v: serde_json::Value = serde_json::from_str(TEST_PARAMS_JSON).unwrap();
    let r = &v["registration"];
    let h = |k: &str| hex_to_array(r[k].as_str().unwrap());
    RegistrationFixture {
        dst_chain_id: r["dstChainId"].as_str().unwrap().parse().unwrap(),
        dst_registry_id: h("dstRegistryId"),
        account: h("account"),
        commitment: h("blsCommitment"),
        subject: h("subject"),
        root: h("root"),
    }
}

struct ProofWiring {
    anchor: Address,
    signer: Address,
    verifier: Address,
}

/// The real root-anchor (threshold 1, delay 0) and a verifier, wired into the registry with
/// `REGISTRATION_SOURCE_CHAIN` as the one allowed home chain and the flag as given.
fn wire_proof_registration(
    s: &TestSetup,
    client: &bls_key_registry_contract::Client,
    enabled: bool,
) -> ProofWiring {
    let signer = Address::generate(&s.env);
    let anchor = s.env.register(root_anchor_contract::WASM, ());
    root_anchor_contract::Client::new(&s.env, &anchor).initialize(
        &s.admin_addr,
        &soroban_sdk::vec![&s.env, signer.clone()],
        &1,
    );
    let verifier = deploy_groth16(&s.env);
    client.set_proof_registration(
        &anchor,
        &verifier,
        &soroban_sdk::vec![&s.env, REGISTRATION_SOURCE_CHAIN],
        &enabled,
    );
    ProofWiring {
        anchor,
        signer,
        verifier,
    }
}

/// The bridger's vector POP: a valid possession proof for the *other* key.
fn other_pop(s: &TestSetup) -> BytesN<192> {
    let vectors: serde_json::Value =
        serde_json::from_str(include_str!("../../test-vectors/bls-encodings.json")).unwrap();
    let pop = hex::decode(
        vectors["registration"]["bridgerOnStellarTestnet"]["pop"]
            .as_str()
            .unwrap()
            .trim_start_matches("0x"),
    )
    .unwrap();
    BytesN::from_array(&s.env, &pop.try_into().unwrap())
}

#[test]
fn test_t67_registrar_appends_domain4_leaf_after_own_auth() {
    let s = setup();
    let fx = registration_fixture();
    let merkle = s.env.register(MERKLE_WASM, ());
    let mc = merkle_contract::Client::new(&s.env, &merkle);
    mc.initialize(&s.admin_addr);
    let registrar = s.env.register(registrar_contract::WASM, ());
    let rc = registrar_contract::Client::new(&s.env, &registrar);
    rc.initialize(&merkle);
    mc.set_manager(&registrar, &true);

    // The vector maker's account is a G-address: address_to_bytes32 of it is the raw pubkey,
    // which is what the generator hashed.
    let account = Address::from_string(&SorobanString::from_str(
        &s.env,
        &stellar_strkey::ed25519::PublicKey(fx.account).to_string(),
    ));
    let subject = rc.register_leaf(
        &account,
        &BytesN::from_array(&s.env, &fx.commitment),
        &0,
        &fx.dst_chain_id,
        &BytesN::from_array(&s.env, &fx.dst_registry_id),
    );
    assert_eq!(
        subject,
        BytesN::from_array(&s.env, &fx.subject),
        "the on-chain subject is the generator's"
    );
    assert_eq!(mc.get_width(), 1, "one leaf appended");
    assert_eq!(
        rc.next_epoch(&BytesN::from_array(&s.env, &fx.account)),
        1,
        "the epoch is consumed"
    );
}

#[test]
fn test_t67_register_by_proof_flag_off_errors() {
    let s = setup();
    let fx = registration_fixture();
    let (client, account, pk, pop) = vector_registry(&s);
    wire_proof_registration(&s, &client, false);
    let res = client.try_register_by_proof(
        &account,
        &pk,
        &pop,
        &0,
        &REGISTRATION_SOURCE_CHAIN,
        &BytesN::from_array(&s.env, &fx.root),
        &Bytes::from_slice(&s.env, REGISTRATION_CLAIM),
    );
    assert_eq!(
        res,
        Err(Ok(
            bls_key_registry_contract::RegistryError::ProofRegistrationDisabled
        ))
    );
}

#[test]
fn test_t67_register_by_proof_against_anchored_root_registers() {
    let s = setup();
    let fx = registration_fixture();
    let (client, account, pk, pop) = vector_registry(&s);
    assert_eq!(
        account,
        BytesN::from_array(&s.env, &fx.account),
        "fixture and vectors name the same account"
    );
    let w = wire_proof_registration(&s, &client, true);
    let root = BytesN::from_array(&s.env, &fx.root);
    root_anchor_contract::Client::new(&s.env, &w.anchor).anchor(
        &w.signer,
        &REGISTRATION_SOURCE_CHAIN,
        &root,
        &1,
    );

    let slot = client.register_by_proof(
        &account,
        &pk,
        &pop,
        &0,
        &REGISTRATION_SOURCE_CHAIN,
        &root,
        &Bytes::from_slice(&s.env, REGISTRATION_CLAIM),
    );
    assert_eq!(slot, 0);
    assert_eq!(
        client.commitment_at(&account, &0),
        BytesN::from_array(&s.env, &fx.commitment)
    );
    assert!(client.has_usable_slot(&account));
    // The signature path's nonce is untouched: a proof registration is invisible to nonce-based
    // landing detection (plan §7).
    assert_eq!(client.nonce_of(&account), 0);
    // 2.6: a proof registration writes the commitment-to-slot map too, so `RetireKey` can find the slot.
    assert_eq!(client.slot_of_key(&account, &maker_fp(&s.env, 0)), Some(0));
}

#[test]
fn test_t67_register_by_proof_unanchored_root_errors() {
    let s = setup();
    let fx = registration_fixture();
    let (client, account, pk, pop) = vector_registry(&s);
    wire_proof_registration(&s, &client, true);
    let res = client.try_register_by_proof(
        &account,
        &pk,
        &pop,
        &0,
        &REGISTRATION_SOURCE_CHAIN,
        &BytesN::from_array(&s.env, &fx.root),
        &Bytes::from_slice(&s.env, REGISTRATION_CLAIM),
    );
    assert_eq!(
        res,
        Err(Ok(
            bls_key_registry_contract::RegistryError::RootNotAnchored
        ))
    );
}

#[test]
fn test_t67_register_by_proof_inside_anchor_delay_errors() {
    let s = setup();
    let fx = registration_fixture();
    let (client, account, pk, pop) = vector_registry(&s);
    let w = wire_proof_registration(&s, &client, true);
    let ac = root_anchor_contract::Client::new(&s.env, &w.anchor);
    ac.set_anchor_delay(&REGISTRATION_SOURCE_CHAIN, &3600);
    let root = BytesN::from_array(&s.env, &fx.root);
    ac.anchor(&w.signer, &REGISTRATION_SOURCE_CHAIN, &root, &1);
    let res = client.try_register_by_proof(
        &account,
        &pk,
        &pop,
        &0,
        &REGISTRATION_SOURCE_CHAIN,
        &root,
        &Bytes::from_slice(&s.env, REGISTRATION_CLAIM),
    );
    assert_eq!(
        res,
        Err(Ok(
            bls_key_registry_contract::RegistryError::RootNotAnchored
        ))
    );
}

#[test]
fn test_t67_register_by_proof_replay_errors() {
    let s = setup();
    let fx = registration_fixture();
    let (client, account, pk, pop) = vector_registry(&s);
    let w = wire_proof_registration(&s, &client, true);
    let root = BytesN::from_array(&s.env, &fx.root);
    root_anchor_contract::Client::new(&s.env, &w.anchor).anchor(
        &w.signer,
        &REGISTRATION_SOURCE_CHAIN,
        &root,
        &1,
    );
    let claim = Bytes::from_slice(&s.env, REGISTRATION_CLAIM);
    client.register_by_proof(
        &account,
        &pk,
        &pop,
        &0,
        &REGISTRATION_SOURCE_CHAIN,
        &root,
        &claim,
    );
    assert_eq!(
        client.try_register_by_proof(
            &account,
            &pk,
            &pop,
            &0,
            &REGISTRATION_SOURCE_CHAIN,
            &root,
            &claim
        ),
        Err(Ok(
            bls_key_registry_contract::RegistryError::KeyPreviouslyUsed
        ))
    );
}

#[test]
fn test_t67_enable_is_a_config_call_not_a_redeploy() {
    let s = setup();
    let fx = registration_fixture();
    let (client, account, pk, pop) = vector_registry(&s);
    let w = wire_proof_registration(&s, &client, false);
    let root = BytesN::from_array(&s.env, &fx.root);
    root_anchor_contract::Client::new(&s.env, &w.anchor).anchor(
        &w.signer,
        &REGISTRATION_SOURCE_CHAIN,
        &root,
        &1,
    );
    let claim = Bytes::from_slice(&s.env, REGISTRATION_CLAIM);
    assert_eq!(
        client.try_register_by_proof(
            &account,
            &pk,
            &pop,
            &0,
            &REGISTRATION_SOURCE_CHAIN,
            &root,
            &claim
        ),
        Err(Ok(
            bls_key_registry_contract::RegistryError::ProofRegistrationDisabled
        ))
    );

    client.set_proof_registration(
        &w.anchor,
        &w.verifier,
        &soroban_sdk::vec![&s.env, REGISTRATION_SOURCE_CHAIN],
        &true,
    );
    client.register_by_proof(
        &account,
        &pk,
        &pop,
        &0,
        &REGISTRATION_SOURCE_CHAIN,
        &root,
        &claim,
    );
    assert!(client.has_usable_slot(&account));
}

#[test]
fn test_t67_enable_requires_a_source_and_never_this_chain() {
    let s = setup();
    let (client, _, _, _) = vector_registry(&s);
    let w = wire_proof_registration(&s, &client, false);
    assert_eq!(
        client.try_set_proof_registration(
            &w.anchor,
            &w.verifier,
            &soroban_sdk::vec![&s.env],
            &true
        ),
        Err(Ok(
            bls_key_registry_contract::RegistryError::ProofRegistrationRefsUnset
        ))
    );
    // This registry's own chain: its leaves belong to another registry.
    assert_eq!(
        client.try_set_proof_registration(
            &w.anchor,
            &w.verifier,
            &soroban_sdk::vec![&s.env, client.chain_id()],
            &false
        ),
        Err(Ok(
            bls_key_registry_contract::RegistryError::SourceNotAllowed
        ))
    );
}

#[test]
fn test_t67_register_by_proof_source_not_allowed_errors() {
    let s = setup();
    let fx = registration_fixture();
    let (client, account, pk, pop) = vector_registry(&s);
    let w = wire_proof_registration(&s, &client, true);
    // Anchored under a chain the registry was not told to accept leaves from.
    let root = BytesN::from_array(&s.env, &fx.root);
    root_anchor_contract::Client::new(&s.env, &w.anchor).anchor(
        &w.signer,
        &OTHER_SOURCE_CHAIN,
        &root,
        &1,
    );
    assert_eq!(
        client.try_register_by_proof(
            &account,
            &pk,
            &pop,
            &0,
            &OTHER_SOURCE_CHAIN,
            &root,
            &Bytes::from_slice(&s.env, REGISTRATION_CLAIM)
        ),
        Err(Ok(
            bls_key_registry_contract::RegistryError::SourceNotAllowed
        ))
    );
}

#[test]
fn test_t67_register_by_proof_bad_pop_errors() {
    let s = setup();
    let fx = registration_fixture();
    let (client, account, pk, _) = vector_registry(&s);
    let w = wire_proof_registration(&s, &client, true);
    let root = BytesN::from_array(&s.env, &fx.root);
    root_anchor_contract::Client::new(&s.env, &w.anchor).anchor(
        &w.signer,
        &REGISTRATION_SOURCE_CHAIN,
        &root,
        &1,
    );
    assert_eq!(
        client.try_register_by_proof(
            &account,
            &pk,
            &other_pop(&s),
            &0,
            &REGISTRATION_SOURCE_CHAIN,
            &root,
            &Bytes::from_slice(&s.env, REGISTRATION_CLAIM)
        ),
        Err(Ok(bls_key_registry_contract::RegistryError::InvalidPop))
    );
}

#[test]
fn test_t67_pop_binds_the_epoch() {
    let s = setup();
    let fx = registration_fixture();
    let (client, account, pk, pop) = vector_registry(&s);
    let w = wire_proof_registration(&s, &client, true);
    let root = BytesN::from_array(&s.env, &fx.root);
    root_anchor_contract::Client::new(&s.env, &w.anchor).anchor(
        &w.signer,
        &REGISTRATION_SOURCE_CHAIN,
        &root,
        &1,
    );
    // Epoch 1 with the key's epoch-0 possession proof: rejected at the POP, before any verify (D7).
    assert_eq!(
        client.try_register_by_proof(
            &account,
            &pk,
            &pop,
            &1,
            &REGISTRATION_SOURCE_CHAIN,
            &root,
            &Bytes::from_slice(&s.env, REGISTRATION_CLAIM)
        ),
        Err(Ok(bls_key_registry_contract::RegistryError::InvalidPop))
    );
}

#[test]
fn test_t67_cheap_checks_run_before_the_pairing() {
    let s = setup();
    let fx = registration_fixture();
    let (client, account, pk, pop) = vector_registry(&s);
    let w = wire_proof_registration(&s, &client, true);
    let root = BytesN::from_array(&s.env, &fx.root);
    let claim = Bytes::from_slice(&s.env, REGISTRATION_CLAIM);

    // Unanchored root *and* a bad POP: the anchor lookup rejects, not the pairing.
    assert_eq!(
        client.try_register_by_proof(
            &account,
            &pk,
            &other_pop(&s),
            &0,
            &REGISTRATION_SOURCE_CHAIN,
            &root,
            &claim
        ),
        Err(Ok(
            bls_key_registry_contract::RegistryError::RootNotAnchored
        ))
    );

    // Once registered, a replay with a stale root is "used" before the anchor is consulted.
    root_anchor_contract::Client::new(&s.env, &w.anchor).anchor(
        &w.signer,
        &REGISTRATION_SOURCE_CHAIN,
        &root,
        &1,
    );
    client.register_by_proof(
        &account,
        &pk,
        &pop,
        &0,
        &REGISTRATION_SOURCE_CHAIN,
        &root,
        &claim,
    );
    assert_eq!(
        client.try_register_by_proof(
            &account,
            &pk,
            &pop,
            &0,
            &REGISTRATION_SOURCE_CHAIN,
            &BytesN::from_array(&s.env, &[1u8; 32]),
            &claim
        ),
        Err(Ok(
            bls_key_registry_contract::RegistryError::KeyPreviouslyUsed
        ))
    );
}

#[test]
fn test_t67_mis_wired_anchor_is_a_typed_error() {
    let s = setup();
    let fx = registration_fixture();
    let (client, account, pk, pop) = vector_registry(&s);
    let w = wire_proof_registration(&s, &client, true);
    // A contract that is not an anchor in the anchor slot: the consumer read is a typed `false`,
    // never a trap, so the caller sees `RootNotAnchored` and no slot is added.
    client.set_proof_registration(
        &w.verifier,
        &w.verifier,
        &soroban_sdk::vec![&s.env, REGISTRATION_SOURCE_CHAIN],
        &true,
    );
    assert_eq!(
        client.try_register_by_proof(
            &account,
            &pk,
            &pop,
            &0,
            &REGISTRATION_SOURCE_CHAIN,
            &BytesN::from_array(&s.env, &fx.root),
            &Bytes::from_slice(&s.env, REGISTRATION_CLAIM)
        ),
        Err(Ok(
            bls_key_registry_contract::RegistryError::RootNotAnchored
        ))
    );
    assert!(!client.has_usable_slot(&account));
}

/// A real RootAnchor wired into both escrows; the admin is its one notary.
fn wire_anchor(s: &TestSetup) -> root_anchor_contract::Client<'static> {
    let id = s.env.register(root_anchor_contract::WASM, ());
    let anchor = root_anchor_contract::Client::new(&s.env, &id);
    anchor.initialize(
        &s.admin_addr,
        &soroban_sdk::vec![&s.env, s.admin_addr.clone()],
        &1u32,
    );
    s.ad_manager.set_root_anchor(&id);
    s.order_portal.set_root_anchor(&id);
    anchor
}

fn notarize(
    s: &TestSetup,
    anchor: &root_anchor_contract::Client,
    chain_id: u128,
    root: &BytesN<32>,
) {
    let seq = anchor.latest_seq(&chain_id) + 1;
    anchor.anchor(&s.admin_addr, &chain_id, root, &seq);
}

/// The order's AD leaf on the order chain (domain 1, what `create_order` appended there): the
/// fixture's bridger proof against its order root, and that proof's nullifier.
fn never_locked_proof(s: &TestSetup) -> (BytesN<32>, BytesN<32>, Bytes) {
    (
        bytes32_to_bytesn(&s.env, &s.tp.order_root),
        bytes32_to_bytesn(&s.env, &s.tp.bridger_nullifier),
        Bytes::from_slice(&s.env, PROOF_BRIDGER),
    )
}

/// A never-locked cancel with the fixture's AD-leaf proof; the caller has notarized its root.
fn try_never_locked(s: &TestSetup, p: &ad_manager_contract::OrderParams) -> Result<(), AdErr> {
    let (root, nullifier, proof) = never_locked_proof(s);
    match s
        .ad_manager
        .try_cancel_never_locked(p, &root, &nullifier, &proof)
    {
        Ok(_) => Ok(()),
        Err(Ok(e)) => Err(e),
        Err(Err(e)) => panic!("cancel_never_locked: {e:?}"),
    }
}

/// The anchor wired (if `anchor` is None) and the fixture order root notarized on the order chain.
fn notarize_never_locked_root(s: &TestSetup, anchor: Option<&root_anchor_contract::Client>) {
    let (root, _, _) = never_locked_proof(s);
    match anchor {
        Some(a) => notarize(s, a, s.tp.order_chain_id, &root),
        None => notarize(s, &wire_anchor(s), s.tp.order_chain_id, &root),
    }
}

fn cancel_never_locked(s: &TestSetup, p: &ad_manager_contract::OrderParams) {
    try_never_locked(s, p).unwrap();
}

fn cancel_proof(s: &TestSetup) -> (BytesN<32>, Bytes) {
    (
        bytes32_to_bytesn(&s.env, &s.tp.event_roots[0]),
        Bytes::from_slice(&s.env, EVENT_CLAIMS[0].1),
    )
}

fn settled_proof(s: &TestSetup) -> (BytesN<32>, Bytes) {
    (
        bytes32_to_bytesn(&s.env, &s.tp.event_roots[1]),
        Bytes::from_slice(&s.env, EVENT_CLAIMS[1].1),
    )
}

fn forfeit_proof(s: &TestSetup) -> (BytesN<32>, Bytes) {
    (
        bytes32_to_bytesn(&s.env, &s.tp.event_roots[3]),
        Bytes::from_slice(&s.env, EVENT_CLAIMS[3].1),
    )
}

/// An anchored root with a proof that is not the registration leaf's: `InvalidLeafProof`.
#[test]
fn test_c19_register_by_proof_with_the_wrong_proof_is_invalid_leaf_proof() {
    let s = setup();
    let fx = registration_fixture();
    let (client, account, pk, pop) = vector_registry(&s);
    let w = wire_proof_registration(&s, &client, true);
    let root = BytesN::from_array(&s.env, &fx.root);
    root_anchor_contract::Client::new(&s.env, &w.anchor).anchor(
        &w.signer,
        &REGISTRATION_SOURCE_CHAIN,
        &root,
        &1,
    );
    // A real event claim, for another leaf: it verifies against nothing here.
    assert_eq!(
        client.try_register_by_proof(
            &account,
            &pk,
            &pop,
            &0,
            &REGISTRATION_SOURCE_CHAIN,
            &root,
            &Bytes::from_slice(&s.env, EVENT_CLAIMS[0].1),
        ),
        Err(Ok(
            bls_key_registry_contract::RegistryError::InvalidLeafProof
        ))
    );
    assert!(!client.has_usable_slot(&account));
}

#[test]
fn test_t45_cancel_never_locked_only_none_at_deadline_appends_leaf() {
    let s = setup();
    let p = ad_manager_order_params(&s.env, &s.tp);
    assert_eq!(ad_leaves(&s), 0);

    warp(&s, p.deadline - 1);
    assert_eq!(try_never_locked(&s, &p), Err(AdErr::TooEarly));
    assert_eq!(ad_leaves(&s), 0, "no leaf before the deadline");

    warp(&s, p.deadline);
    notarize_never_locked_root(&s, None);
    cancel_never_locked(&s, &p);
    assert_eq!(ad_status(&s), ad_manager_contract::Status::Cancelled);
    assert_eq!(ad_leaves(&s), 1, "the cancel leaf");
    assert_eq!(signer_in_flight(&s), 0, "nothing was counted");

    // Single-shot, and a lock can never follow it.
    assert_eq!(try_never_locked(&s, &p), Err(AdErr::NotClaimable));
    assert_eq!(
        s.ad_manager.try_lock_for_order(&s.maker_addr, &p, &0),
        Err(Ok(AdErr::OrderExists))
    );
}

#[test]
fn test_t45_cancel_never_locked_refuses_open_and_unsupported_chain() {
    let s = setup();
    let p = locked_ad_order(&s);
    warp(&s, p.deadline);
    assert_eq!(try_never_locked(&s, &p), Err(AdErr::NotClaimable));

    let mut q = ad_manager_order_params(&s.env, &s.tp);
    q.order_chain_id = 999;
    assert_eq!(try_never_locked(&s, &q), Err(AdErr::ChainNotSupported));
}

/// Only the pinned slot counts in the denial rule: another slot dying inside the window denies
/// nothing.
#[test]
fn test_slot_pin_another_slot_expiring_inside_the_window_ordinary_timing() {
    let s = setup();
    let p = lock_pinned(&s, 0);
    MockKeyRegistryClient::new(&s.env, &s.key_registry).set_slot_expiry(
        &pin_signer(&s),
        &1,
        &(p.deadline - 600),
    );
    warp(&s, p.deadline);
    s.ad_manager.claim_cancel(&p);
    warp(&s, p.deadline + SUITE_BUFFER);
    s.ad_manager.finalize_cancel(&p);
}

/// A pin shortened to die inside the window, then moved away while still usable: the denial stays
/// with the order, not with the slot it left.
#[test]
fn test_slot_pin_shortened_pin_repinned_away_still_waits_the_grace() {
    let s = setup();
    let keys = MockKeyRegistryClient::new(&s.env, &s.key_registry);
    keys.set_slot_expiry(&pin_signer(&s), &1, &0);
    let p = lock_pinned(&s, 0);
    let h = s.ad_manager.hash_order(&p);
    keys.set_slot_expiry(&pin_signer(&s), &0, &(p.deadline - 10)); // a date inside the window
    keys.set_repin(&pin_signer(&s), &h, &0, &1);
    s.ad_manager.repin_order(&p); // slot 0 is still usable now
    assert_eq!(s.ad_manager.get_order(&h).pinned_slot, 1);
    warp(&s, p.deadline);
    s.ad_manager.claim_cancel(&p);
    assert_eq!(
        s.ad_manager.cancel_finalizes_at(&p),
        p.deadline + 2 * SUITE_BUFFER,
        "the shorten is not laundered"
    );
}

/// The proof is checked against a notarized order-chain root: no anchor wired, or a root the anchor
/// never notarized, refuses before any proof is read.
#[test]
fn test_never_locked_unanchored_root_refused() {
    let s = setup();
    let p = ad_manager_order_params(&s.env, &s.tp);
    warp(&s, p.deadline);
    assert_eq!(try_never_locked(&s, &p), Err(AdErr::NoRootAnchor));
    wire_anchor(&s);
    assert_eq!(try_never_locked(&s, &p), Err(AdErr::RootNotAnchored));
    assert_eq!(ad_status(&s), ad_manager_contract::Status::None);
    assert_eq!(ad_leaves(&s), 0);
}

/// Only a real order cancels: a made-up order hash (no leaf in the root) and the order's ORDER leaf
/// (domain 0) are refused; the order's AD leaf cancels it, and its nullifier stays unused.
#[test]
fn test_never_locked_needs_the_orders_ad_leaf() {
    let s = setup();
    let anchor = wire_anchor(&s);
    notarize_never_locked_root(&s, Some(&anchor));
    let ad_root = bytes32_to_bytesn(&s.env, &s.tp.ad_root);
    notarize(&s, &anchor, s.tp.order_chain_id, &ad_root);
    let p = ad_manager_order_params(&s.env, &s.tp);
    warp(&s, p.deadline);

    let mut made_up = ad_manager_order_params(&s.env, &s.tp);
    made_up.salt = soroban_sdk::U256::from_u128(&s.env, s.tp.salt + 7);
    assert_eq!(try_never_locked(&s, &made_up), Err(AdErr::InvalidProof));
    assert_eq!(
        s.ad_manager.try_cancel_never_locked(
            &p,
            &ad_root,
            &bytes32_to_bytesn(&s.env, &s.tp.ad_creator_nullifier),
            &Bytes::from_slice(&s.env, PROOF_AD_CREATOR),
        ),
        Err(Ok(AdErr::InvalidProof))
    );
    assert_eq!(ad_leaves(&s), 0, "nothing appended");

    cancel_never_locked(&s, &p);
    assert_eq!(ad_status(&s), ad_manager_contract::Status::Cancelled);
    assert_eq!(ad_leaves(&s), 1, "the cancel leaf");
    assert!(
        !s.ad_manager
            .nullifier_used(&bytes32_to_bytesn(&s.env, &s.tp.bridger_nullifier)),
        "the never-locked cancel consumed no nullifier"
    );
}

#[test]
fn test_t54_present_settled_settles_a_claimed_primary_no_nullifier() {
    let s = setup();
    let anchor = wire_anchor(&s);
    let p = locked_ad_order(&s);
    warp(&s, p.deadline);
    s.ad_manager.claim_cancel(&p);
    let (root, proof) = settled_proof(&s);
    notarize(&s, &anchor, s.tp.order_chain_id, &root);

    let recipient = account_addr(&s, &s.tp.order_recipient);
    let token = TokenContractClient::new(&s.env, &s.ad_token_addr);
    let before = token.balance(&recipient);

    warp(&s, p.deadline + SUITE_BUFFER - 60);
    s.ad_manager.present_settled(&p, &root, &proof);

    assert_eq!(ad_status(&s), ad_manager_contract::Status::Filled);
    assert_eq!(
        token.balance(&recipient),
        before + s.tp.amount as i128,
        "the bridger's recipient is paid"
    );
    assert_eq!(ad_locked(&s), 0);
    s.ad_manager.record_settled(&p);
    assert_eq!(ad_leaves(&s), 2, "T-59: SETTLED appended");
    assert_eq!(signer_in_flight(&s), 0, "T-44");

    warp(&s, p.deadline + SUITE_BUFFER);
    assert_eq!(
        s.ad_manager.try_finalize_cancel(&p),
        Err(Ok(AdErr::NotClaimed))
    );
    assert_eq!(
        s.ad_manager.try_present_settled(&p, &root, &proof),
        Err(Ok(AdErr::NotClaimable))
    );
}

/// Rule 2: a halted maker's counterparty is still paid on an anchored SETTLED leaf.
#[test]
fn test_422_present_settled_ignores_the_halt() {
    let s = setup();
    let anchor = wire_anchor(&s);
    let p = locked_ad_order(&s);
    s.ad_manager.halt_settlement(&maker_addr(&s));
    warp(&s, p.deadline);
    s.ad_manager.claim_cancel(&p);
    let (root, proof) = settled_proof(&s);
    notarize(&s, &anchor, s.tp.order_chain_id, &root);
    warp(&s, p.deadline + 600);
    s.ad_manager.present_settled(&p, &root, &proof);
    assert_eq!(ad_status(&s), ad_manager_contract::Status::Filled);
    assert_eq!(ad_locked(&s), 0);
}

/// Halted before the claim: the cancel waits the grace (the buffer, with no anchor wired).
#[test]
fn test_422_finalize_cancel_halted_since_before_the_claim_waits_the_grace() {
    let s = setup();
    let p = locked_ad_order(&s);
    s.ad_manager.halt_settlement(&maker_addr(&s));
    warp(&s, p.deadline);
    s.ad_manager.claim_cancel(&p);
    warp(&s, p.deadline + SUITE_BUFFER);
    assert_eq!(
        s.ad_manager.try_finalize_cancel(&p),
        Err(Ok(AdErr::TooEarly))
    );
    warp(&s, p.deadline + 2 * SUITE_BUFFER - 1);
    assert_eq!(
        s.ad_manager.try_finalize_cancel(&p),
        Err(Ok(AdErr::TooEarly))
    );
    warp(&s, p.deadline + 2 * SUITE_BUFFER);
    s.ad_manager.finalize_cancel(&p);
    assert_eq!(ad_locked(&s), 0, "the lock is released after the grace");
}

/// Halted after the deadline and resumed before the window ended: still denied.
#[test]
fn test_422_finalize_cancel_halted_then_resumed_after_the_deadline_still_waits() {
    let s = setup();
    let p = locked_ad_order(&s);
    let maker = maker_addr(&s);
    warp(&s, p.deadline);
    s.ad_manager.claim_cancel(&p);
    warp(&s, p.deadline + 600);
    s.ad_manager.halt_settlement(&maker);
    warp(&s, p.deadline + 1200);
    s.ad_manager.resume_settlement(&maker);
    warp(&s, p.deadline + SUITE_BUFFER);
    assert_eq!(
        s.ad_manager.try_finalize_cancel(&p),
        Err(Ok(AdErr::TooEarly))
    );
    warp(&s, p.deadline + 2 * SUITE_BUFFER);
    s.ad_manager.finalize_cancel(&p);
}

/// Halted from before the deadline and resumed only at the window's last second: the halt covered
/// the whole window, so the payout was denied and the cancel waits.
#[test]
fn test_422_finalize_cancel_halted_through_the_window_resumed_at_the_end_still_waits() {
    let s = setup();
    let p = locked_ad_order(&s);
    let maker = maker_addr(&s);
    s.ad_manager.halt_settlement(&maker);
    warp(&s, p.deadline);
    s.ad_manager.claim_cancel(&p);
    warp(&s, p.deadline + SUITE_BUFFER - 1);
    s.ad_manager.resume_settlement(&maker);
    warp(&s, p.deadline + SUITE_BUFFER);
    assert_eq!(
        s.ad_manager.try_finalize_cancel(&p),
        Err(Ok(AdErr::TooEarly))
    );
    warp(&s, p.deadline + 2 * SUITE_BUFFER);
    s.ad_manager.finalize_cancel(&p);
}

/// A halt during the order's life refused the co-signed unlock while it held, so it counts even
/// when lifted before the deadline: the cancel waits the grace.
#[test]
fn test_422_finalize_cancel_halt_during_the_order_resumed_before_the_deadline_waits() {
    let s = setup();
    let p = locked_ad_order(&s);
    let maker = maker_addr(&s);
    s.ad_manager.halt_settlement(&maker);
    warp(&s, p.deadline - 1);
    s.ad_manager.resume_settlement(&maker);
    warp(&s, p.deadline);
    s.ad_manager.claim_cancel(&p);
    warp(&s, p.deadline + SUITE_BUFFER);
    assert_eq!(
        s.ad_manager.try_finalize_cancel(&p),
        Err(Ok(AdErr::TooEarly))
    );
    warp(&s, p.deadline + 2 * SUITE_BUFFER);
    s.ad_manager.finalize_cancel(&p);
    assert_eq!(ad_locked(&s), 0);
}

/// The lock never reads the halt, so a halt from before the lock, resumed before the deadline, was
/// in force during the order's life: denied.
#[test]
fn test_422_finalize_cancel_halt_from_before_the_lock_resumed_before_the_deadline_waits() {
    let s = setup();
    let maker = maker_addr(&s);
    s.ad_manager.halt_settlement(&maker);
    let now = s.env.ledger().timestamp();
    warp(&s, now + 10);
    let p = locked_ad_order(&s);
    warp(&s, p.deadline - 1);
    s.ad_manager.resume_settlement(&maker);
    warp(&s, p.deadline);
    s.ad_manager.claim_cancel(&p);
    warp(&s, p.deadline + SUITE_BUFFER);
    assert_eq!(
        s.ad_manager.try_finalize_cancel(&p),
        Err(Ok(AdErr::TooEarly))
    );
    assert_eq!(
        s.ad_manager.cancel_finalizes_at(&p),
        p.deadline + 2 * SUITE_BUFFER
    );
}

/// A halt held and lifted entirely before the lock never touched this order: ordinary timing.
#[test]
fn test_422_finalize_cancel_halt_and_resume_both_before_the_lock_ordinary_timing() {
    let s = setup();
    let maker = maker_addr(&s);
    s.ad_manager.halt_settlement(&maker);
    let now = s.env.ledger().timestamp();
    warp(&s, now + 10);
    s.ad_manager.resume_settlement(&maker);
    warp(&s, now + 11);
    let p = locked_ad_order(&s);
    warp(&s, p.deadline);
    s.ad_manager.claim_cancel(&p);
    warp(&s, p.deadline + SUITE_BUFFER);
    s.ad_manager.finalize_cancel(&p);
    assert_eq!(ad_locked(&s), 0);
}

/// The boundary is the lock itself: a resume in the lock's second counts (`>=`).
#[test]
fn test_422_finalize_cancel_resume_in_the_locks_second_counts() {
    let s = setup();
    let maker = maker_addr(&s);
    s.ad_manager.halt_settlement(&maker);
    let now = s.env.ledger().timestamp();
    warp(&s, now + 10);
    s.ad_manager.resume_settlement(&maker);
    let p = locked_ad_order(&s);
    warp(&s, p.deadline);
    s.ad_manager.claim_cancel(&p);
    assert_eq!(
        s.ad_manager.cancel_finalizes_at(&p),
        p.deadline + 2 * SUITE_BUFFER
    );
}

/// An unset root verifier refuses every co-signed unlock, so it denies the payout like a halt: the
/// cancel waits the grace. Set after the lock, the gap it opened still counts: the grace stays. (A
/// Soroban verifier cannot be unset once set, so the order is locked on a route that never had one.)
#[test]
fn test_unset_root_verifier_denies_the_payout_set_again_still_waits() {
    let s = setup_with_verifiers(false);
    let p = locked_ad_order(&s);
    warp(&s, p.deadline);
    s.ad_manager.claim_cancel(&p);
    warp(&s, p.deadline + SUITE_BUFFER);
    assert_eq!(
        s.ad_manager.cancel_finalizes_at(&p),
        p.deadline + 2 * SUITE_BUFFER
    );
    assert_eq!(
        s.ad_manager.try_finalize_cancel(&p),
        Err(Ok(AdErr::TooEarly))
    );

    let mock = s.env.register(MockRootVerifier, ());
    MockRootVerifierClient::new(&s.env, &mock).set_ok(&true);
    s.ad_manager.set_root_verifier(&s.tp.order_chain_id, &mock);
    assert_eq!(
        s.ad_manager.cancel_finalizes_at(&p),
        p.deadline + 2 * SUITE_BUFFER,
        "wiring the verifier does not erase the gap"
    );
    assert_eq!(
        s.ad_manager.try_finalize_cancel(&p),
        Err(Ok(AdErr::TooEarly))
    );
    warp(&s, p.deadline + 2 * SUITE_BUFFER);
    s.ad_manager.finalize_cancel(&p);
    assert_eq!(ad_locked(&s), 0);
}

/// A verifier repointed after the lock is a change in the co-signed path too: the grace applies. A
/// verifier set in the lock's own second is the route's set-up, not a change after it.
#[test]
fn test_422_root_verifier_repointed_after_the_lock_waits_the_grace() {
    let s = setup();
    let p = locked_ad_order(&s);
    let mock = s.env.register(MockRootVerifier, ());
    MockRootVerifierClient::new(&s.env, &mock).set_ok(&true);
    warp(&s, s.env.ledger().timestamp() + 10);
    s.ad_manager.set_root_verifier(&s.tp.order_chain_id, &mock);
    warp(&s, p.deadline);
    s.ad_manager.claim_cancel(&p);
    assert_eq!(
        s.ad_manager.cancel_finalizes_at(&p),
        p.deadline + 2 * SUITE_BUFFER
    );

    let t = setup();
    let other = t.env.register(MockRootVerifier, ());
    MockRootVerifierClient::new(&t.env, &other).set_ok(&true);
    t.ad_manager.set_root_verifier(&t.tp.order_chain_id, &other);
    let q = locked_ad_order(&t); // the same second as the set
    warp(&t, q.deadline);
    t.ad_manager.claim_cancel(&q);
    assert_eq!(
        t.ad_manager.cancel_finalizes_at(&q),
        q.deadline + SUITE_BUFFER
    );
}

/// A resume at the deadline is after the lock, so it counts.
#[test]
fn test_422_finalize_cancel_resume_in_the_deadlines_second_counts() {
    let s = setup();
    let p = locked_ad_order(&s);
    let maker = maker_addr(&s);
    s.ad_manager.halt_settlement(&maker);
    warp(&s, p.deadline);
    s.ad_manager.resume_settlement(&maker);
    s.ad_manager.claim_cancel(&p);
    warp(&s, p.deadline + SUITE_BUFFER);
    assert_eq!(
        s.ad_manager.try_finalize_cancel(&p),
        Err(Ok(AdErr::TooEarly))
    );
}

/// Review F2: the claim's open time was the maker's to pick. A maker who halts through the cutoff,
/// resumes, and opens and finalizes the claim in the same ledger still waits.
#[test]
fn test_422_finalize_cancel_late_claim_cannot_skip_the_grace() {
    let s = setup();
    let p = locked_ad_order(&s);
    let maker = maker_addr(&s);
    s.ad_manager.halt_settlement(&maker);
    warp(&s, p.deadline + SUITE_BUFFER);
    s.ad_manager.resume_settlement(&maker);
    warp(&s, p.deadline + SUITE_BUFFER + 1);
    s.ad_manager.claim_cancel(&p);
    assert_eq!(
        s.ad_manager.try_finalize_cancel(&p),
        Err(Ok(AdErr::TooEarly))
    );
    warp(&s, p.deadline + 2 * SUITE_BUFFER);
    s.ad_manager.finalize_cancel(&p);
}

/// Review F3: a kill of the signer's slot since the lock is a denied payout even when a replacement
/// slot keeps `has_usable_slot` true.
#[test]
fn test_422_finalize_cancel_signer_killed_since_the_lock_waits_the_grace() {
    let s = setup();
    let p = locked_ad_order(&s);
    warp(&s, s.env.ledger().timestamp() + 10);
    MockKeyRegistryClient::new(&s.env, &s.key_registry)
        .add_slot_expiry(&p.ad_settlement_signer, &s.env.ledger().timestamp());
    warp(&s, p.deadline);
    s.ad_manager.claim_cancel(&p);
    warp(&s, p.deadline + SUITE_BUFFER);
    assert_eq!(
        s.ad_manager.try_finalize_cancel(&p),
        Err(Ok(AdErr::TooEarly))
    );
    warp(&s, p.deadline + 2 * SUITE_BUFFER);
    s.ad_manager.finalize_cancel(&p);
}

/// The boundary is the lock's own second: a shorten stamped then counts (`>=`).
#[test]
fn test_422_finalize_cancel_signer_killed_in_the_locks_second_counts() {
    let s = setup();
    warp(&s, s.env.ledger().timestamp() + 10);
    let p = locked_ad_order(&s);
    MockKeyRegistryClient::new(&s.env, &s.key_registry)
        .add_slot_expiry(&p.ad_settlement_signer, &s.env.ledger().timestamp());
    warp(&s, p.deadline);
    s.ad_manager.claim_cancel(&p);
    warp(&s, p.deadline + SUITE_BUFFER);
    assert_eq!(
        s.ad_manager.try_finalize_cancel(&p),
        Err(Ok(AdErr::TooEarly))
    );
}

/// Review F5: an anchor that cannot answer `anchor_delay` refuses the denied finalize outright.
#[test]
fn test_422_finalize_cancel_unreadable_anchor_refuses() {
    let s = setup();
    // The mock registry has no `anchor_delay`: wiring it as the anchor makes the read fail. The
    // lock refuses on it too, rather than snapshot a zero.
    s.ad_manager.set_root_anchor(&s.key_registry);
    let p = ad_manager_order_params(&s.env, &s.tp);
    assert_eq!(
        s.ad_manager.try_lock_for_order(&s.maker_addr, &p, &0),
        Err(Ok(AdErr::AnchorDelayUnreadable))
    );
    wire_anchor(&s);
    s.ad_manager.lock_for_order(&s.maker_addr, &p, &0);
    s.ad_manager.set_root_anchor(&s.key_registry);
    s.ad_manager.halt_settlement(&maker_addr(&s));
    warp(&s, p.deadline);
    s.ad_manager.claim_cancel(&p);
    warp(&s, p.deadline + 30 * SUITE_BUFFER);
    assert_eq!(
        s.ad_manager.try_finalize_cancel(&p),
        Err(Ok(AdErr::AnchorDelayUnreadable))
    );
}

/// MakerForfeit pays the counterparty anyway, so it is the one outcome the grace does not gate.
#[test]
fn test_422_finalize_dispute_maker_forfeit_ignores_the_grace() {
    let s = setup();
    let (dm, _arbiter, filer) = wire_dispute_manager(&s);
    let p = locked_ad_order(&s);
    let order_hash = s.ad_manager.hash_order(&p);
    s.ad_manager.halt_settlement(&maker_addr(&s));
    s.ad_manager
        .dispute(&p, &filer, &bytes32_to_bytesn(&s.env, &[0xEE; 32]));
    dm.resolve_dispute(
        &order_hash,
        &dispute_manager_contract::DisputeOutcome::MakerForfeit,
    );
    warp_past_dispute_window(&s, &dm, &order_hash);
    let recipient = account_addr(&s, &s.tp.order_recipient);
    let token = TokenContractClient::new(&s.env, &s.ad_token_addr);
    let before = token.balance(&recipient);
    s.ad_manager.finalize_dispute(&p);
    assert_eq!(ad_status(&s), ad_manager_contract::Status::Resolved);
    assert_eq!(
        token.balance(&recipient),
        before + s.tp.amount as i128,
        "the counterparty is paid, grace or no grace"
    );
}

/// An expiry anywhere inside `[locked_at, deadline]` is an expiry during the order's life.
#[test]
fn test_422_finalize_cancel_expiry_inside_the_interval_waits_the_grace() {
    let s = setup();
    let p = locked_ad_order(&s);
    MockKeyRegistryClient::new(&s.env, &s.key_registry)
        .add_slot_expiry(&p.ad_settlement_signer, &(p.deadline - 600));
    warp(&s, p.deadline);
    s.ad_manager.claim_cancel(&p);
    warp(&s, p.deadline + SUITE_BUFFER);
    assert_eq!(
        s.ad_manager.try_finalize_cancel(&p),
        Err(Ok(AdErr::TooEarly))
    );
}

/// A rotation whose old slot outlives the deadline puts no expiry in the order's life: ordinary.
#[test]
fn test_422_finalize_cancel_rotation_outliving_the_cancel_ordinary_timing() {
    let s = setup();
    let p = locked_ad_order(&s);
    MockKeyRegistryClient::new(&s.env, &s.key_registry)
        .add_slot_expiry(&p.ad_settlement_signer, &(p.deadline + 30 * SUITE_BUFFER));
    warp(&s, p.deadline);
    s.ad_manager.claim_cancel(&p);
    warp(&s, p.deadline + SUITE_BUFFER);
    s.ad_manager.finalize_cancel(&p);
}

/// Pass 4 (c41-F3): the standard kill after the lock, a second slot still live. The stored expiry
/// says 1970; the slot died at the kill, inside the order's life.
#[test]
fn test_422_real_registry_kill_after_the_lock_waits_the_grace() {
    let s = setup();
    let (client, account, auth) = real_registry_signer(&s);
    let p = lock_signed_by(&s, &account);
    warp(&s, s.env.ledger().timestamp() + 10);
    client.set_valid_until(&account, &auth, &maker_fp(&s.env, 0), &1);
    assert!(
        client.has_usable_slot(&account),
        "the second slot keeps the identity usable"
    );
    warp(&s, p.deadline);
    s.ad_manager.claim_cancel(&p);
    warp(&s, p.deadline + SUITE_BUFFER);
    assert_eq!(
        s.ad_manager.try_finalize_cancel(&p),
        Err(Ok(AdErr::TooEarly))
    );
    warp(&s, p.deadline + 2 * SUITE_BUFFER);
    s.ad_manager.finalize_cancel(&p);
}

/// Plan 12 C: a pin killed on the real registry is moved by the consent (kill, then re-pin), and
/// the re-pin stamp keeps the cancel on the grace, so the kill is not laundered by the move.
#[test]
fn test_422_real_registry_a_killed_pin_is_repinned_away_the_stamp_still_denies() {
    let s = setup();
    let (client, account, auth) = real_registry_signer(&s);
    let p = lock_signed_by(&s, &account);
    let h = s.ad_manager.hash_order(&p);
    warp(&s, s.env.ledger().timestamp() + 10);
    client.set_valid_until(&account, &auth, &maker_fp(&s.env, 0), &1);
    client.approve_repin(&account, &h, &0, &1, &auth, &0);
    s.ad_manager.repin_order(&p);
    let rec = s.ad_manager.get_order(&h);
    assert_eq!(rec.pinned_slot, 1, "the dead pin moved to the live slot");
    assert!(rec.repinned, "and the order is stamped re-pinned");
    warp(&s, p.deadline);
    s.ad_manager.claim_cancel(&p);
    assert_eq!(
        s.ad_manager.cancel_finalizes_at(&p),
        p.deadline + 2 * SUITE_BUFFER,
        "the re-pin still denies"
    );
    warp(&s, p.deadline + SUITE_BUFFER);
    assert_eq!(
        s.ad_manager.try_finalize_cancel(&p),
        Err(Ok(AdErr::TooEarly))
    );
    warp(&s, p.deadline + 2 * SUITE_BUFFER);
    s.ad_manager.finalize_cancel(&p);
}

/// Plan 12 C (#436): a kill of a slot the order is not pinned to denies nothing, even inside the
/// window: no other slot can co-sign the ad leg.
#[test]
fn test_422_real_registry_kill_of_another_slot_inside_the_window_ordinary_timing() {
    let s = setup();
    let (client, account, auth) = real_registry_signer(&s);
    let p = lock_signed_by(&s, &account); // pinned to slot 0
    warp(&s, s.env.ledger().timestamp() + 10);
    client.set_valid_until(&account, &auth, &maker_fp(&s.env, 1), &1);
    warp(&s, p.deadline);
    s.ad_manager.claim_cancel(&p);
    warp(&s, p.deadline + SUITE_BUFFER);
    s.ad_manager.finalize_cancel(&p);
}

/// A shorten made before the lock, naming a date inside the window: the slot dies at the date.
#[test]
fn test_422_real_registry_shorten_before_the_lock_naming_a_date_inside_waits_the_grace() {
    let s = setup();
    let (client, account, auth) = real_registry_signer(&s);
    let p_preview = ad_manager_order_params(&s.env, &s.tp);
    client.set_valid_until(
        &account,
        &auth,
        &maker_fp(&s.env, 0),
        &(p_preview.deadline - 600),
    );
    warp(&s, s.env.ledger().timestamp() + 10);
    let p = lock_signed_by(&s, &account);
    warp(&s, p.deadline);
    s.ad_manager.claim_cancel(&p);
    warp(&s, p.deadline + SUITE_BUFFER);
    assert_eq!(
        s.ad_manager.try_finalize_cancel(&p),
        Err(Ok(AdErr::TooEarly))
    );
}

/// D15 at the boundary: a kill in the deadline's own second counts; one second later it does not.
#[test]
fn test_422_real_registry_kill_at_the_deadline_counts() {
    let s = setup();
    let (client, account, auth) = real_registry_signer(&s);
    let p = lock_signed_by(&s, &account);
    warp(&s, p.deadline);
    client.set_valid_until(&account, &auth, &maker_fp(&s.env, 0), &1);
    s.ad_manager.claim_cancel(&p);
    warp(&s, p.deadline + SUITE_BUFFER);
    assert_eq!(
        s.ad_manager.try_finalize_cancel(&p),
        Err(Ok(AdErr::TooEarly))
    );
}

/// D16: past the presentation cutoff (window end − margin; margin 0 here) the co-signed payout
/// could not land, so a kill there denies nothing.
#[test]
fn test_422_real_registry_kill_after_the_cutoff_ordinary_timing() {
    let s = setup();
    let (client, account, auth) = real_registry_signer(&s);
    let p = lock_signed_by(&s, &account);
    warp(&s, p.deadline);
    s.ad_manager.claim_cancel(&p);
    warp(&s, p.deadline + SUITE_BUFFER + 1);
    client.set_valid_until(&account, &auth, &maker_fp(&s.env, 0), &1);
    s.ad_manager.finalize_cancel(&p);
}

/// Pass 5 (PoC e): the co-signed unlock is accepted until the cutoff, not the deadline. A kill in
/// the gap blocks the payout, so the cancel waits.
#[test]
fn test_422_real_registry_kill_between_the_deadline_and_the_cutoff_waits_the_grace() {
    let s = setup();
    let (client, account, auth) = real_registry_signer(&s);
    let p = lock_signed_by(&s, &account);
    warp(&s, p.deadline);
    s.ad_manager.claim_cancel(&p);
    warp(&s, p.deadline + 600);
    client.set_valid_until(&account, &auth, &maker_fp(&s.env, 0), &1);
    warp(&s, p.deadline + SUITE_BUFFER);
    assert_eq!(
        s.ad_manager.try_finalize_cancel(&p),
        Err(Ok(AdErr::TooEarly))
    );
    warp(&s, p.deadline + 2 * SUITE_BUFFER);
    s.ad_manager.finalize_cancel(&p);
}

/// Pass 5 (PoC f): a shorten naming a date in the gap is the same denial by another route.
#[test]
fn test_422_real_registry_shorten_naming_a_date_in_the_gap_waits_the_grace() {
    let s = setup();
    let (client, account, auth) = real_registry_signer(&s);
    let p = lock_signed_by(&s, &account);
    client.set_valid_until(&account, &auth, &maker_fp(&s.env, 0), &(p.deadline + 600));
    warp(&s, p.deadline);
    s.ad_manager.claim_cancel(&p);
    warp(&s, p.deadline + SUITE_BUFFER);
    assert_eq!(
        s.ad_manager.try_finalize_cancel(&p),
        Err(Ok(AdErr::TooEarly))
    );
}

/// Pass 5 (PoC h/h2): a slot that died inside the window, re-killed to `1` after it, still reads
/// as dying inside it (D14b).
#[test]
fn test_422_real_registry_re_kill_after_the_window_keeps_the_in_window_expiry() {
    let s = setup();
    let (client, account, auth) = real_registry_signer(&s);
    let p = lock_signed_by(&s, &account);
    client.set_valid_until(&account, &auth, &maker_fp(&s.env, 0), &(p.deadline - 600));
    warp(&s, p.deadline);
    s.ad_manager.claim_cancel(&p);
    warp(&s, p.deadline + SUITE_BUFFER + 1);
    client.set_valid_until(&account, &auth, &maker_fp(&s.env, 0), &1);
    assert_eq!(
        s.ad_manager.try_finalize_cancel(&p),
        Err(Ok(AdErr::TooEarly))
    );
}

/// D16 at the boundary, under a margin so the cutoff and the window end differ: a kill in the
/// cutoff's own second counts, the next second does not.
#[test]
fn test_422_real_registry_kill_at_the_cutoff_counts() {
    let s = setup();
    s.ad_manager.set_route_timing(
        &s.tp.order_chain_id,
        &ad_timing(3_600, SUITE_BUFFER, 300, 0),
    );
    let (client, account, auth) = real_registry_signer(&s);
    let p = lock_signed_by(&s, &account);
    warp(&s, p.deadline);
    s.ad_manager.claim_cancel(&p);
    warp(&s, p.deadline + SUITE_BUFFER - 300);
    client.set_valid_until(&account, &auth, &maker_fp(&s.env, 0), &1);
    warp(&s, p.deadline + SUITE_BUFFER);
    assert_eq!(
        s.ad_manager.try_finalize_cancel(&p),
        Err(Ok(AdErr::TooEarly))
    );
}

/// The view the relayer's janitor plans around must carry the same bound as the door.
#[test]
fn test_422_real_registry_cancel_finalizes_at_reads_the_grace_for_a_kill_in_the_gap() {
    let s = setup();
    let (client, account, auth) = real_registry_signer(&s);
    let p = lock_signed_by(&s, &account);
    warp(&s, p.deadline);
    s.ad_manager.claim_cancel(&p);
    warp(&s, p.deadline + 600);
    client.set_valid_until(&account, &auth, &maker_fp(&s.env, 0), &1);
    assert_eq!(
        s.ad_manager.cancel_finalizes_at(&p),
        p.deadline + 2 * SUITE_BUFFER,
        "window end + grace"
    );
}

/// #461: killing every slot after the cutoff denies nothing, and the view does not move.
#[test]
fn test_461_real_registry_kill_every_slot_after_the_cutoff_ordinary_timing() {
    let s = setup();
    let (client, account, auth) = real_registry_signer(&s);
    let p = lock_signed_by(&s, &account);
    warp(&s, p.deadline);
    s.ad_manager.claim_cancel(&p);
    let before = s.ad_manager.cancel_finalizes_at(&p);
    assert_eq!(before, p.deadline + SUITE_BUFFER, "plain window end");
    warp(&s, p.deadline + SUITE_BUFFER + 1);
    client.set_valid_until(&account, &auth, &maker_fp(&s.env, 0), &1);
    client.set_valid_until(&account, &auth, &maker_fp(&s.env, 1), &1);
    assert!(!client.has_usable_slot(&account), "no usable slot left");
    assert_eq!(
        s.ad_manager.cancel_finalizes_at(&p),
        before,
        "the view does not move after the window"
    );
    s.ad_manager.finalize_cancel(&p);
}

/// #465: an escrow-only swap after the lock leaves the order on the registry it locked under, which
/// is still the verifier's; a kill there is read and waits the grace.
#[test]
fn test_465_escrow_only_swap_the_order_keeps_its_registry_a_kill_waits_the_grace() {
    let s = setup();
    let (client, account, auth) = real_registry_signer(&s);
    verifier_on(&s, &client.address);
    let p = lock_signed_by(&s, &account);
    s.ad_manager.set_key_registry(&s.key_registry); // live: the mock, no kill on record
    warp(&s, s.env.ledger().timestamp() + 10);
    client.set_valid_until(&account, &auth, &maker_fp(&s.env, 0), &1); // killed in the order's own registry
    warp(&s, p.deadline);
    s.ad_manager.claim_cancel(&p);
    assert_eq!(
        s.ad_manager.cancel_finalizes_at(&p),
        p.deadline + 2 * SUITE_BUFFER,
        "the view waits the grace"
    );
    warp(&s, p.deadline + SUITE_BUFFER);
    assert_eq!(
        s.ad_manager.try_finalize_cancel(&p),
        Err(Ok(AdErr::TooEarly))
    );
    warp(&s, p.deadline + 2 * SUITE_BUFFER);
    s.ad_manager.finalize_cancel(&p);
}

/// #465: an escrow-only swap and no kill: the order's registry is still the verifier's, so no split
/// and ordinary timing (under #464 alone this was a forced grace).
#[test]
fn test_465_escrow_only_swap_no_kill_ordinary_timing() {
    let s = setup();
    let (client, account, _auth) = real_registry_signer(&s);
    verifier_on(&s, &client.address);
    let p = lock_signed_by(&s, &account);
    s.ad_manager.set_key_registry(&s.key_registry);
    warp(&s, p.deadline);
    s.ad_manager.claim_cancel(&p);
    assert_eq!(
        s.ad_manager.cancel_finalizes_at(&p),
        p.deadline + SUITE_BUFFER,
        "the order's registry still matches"
    );
    warp(&s, p.deadline + SUITE_BUFFER);
    s.ad_manager.finalize_cancel(&p);
}

/// #465 (review 46-1): a full migration mid-order, the escrow AND the verifier moved to another
/// registry, cannot erase a kill in the registry the order locked under.
#[test]
fn test_465_full_migration_cannot_erase_the_kill() {
    let s = setup();
    let (client, account, auth) = real_registry_signer(&s);
    verifier_on(&s, &client.address);
    let p = lock_signed_by(&s, &account);
    warp(&s, s.env.ledger().timestamp() + 10);
    client.set_valid_until(&account, &auth, &maker_fp(&s.env, 0), &1); // the kill, in the order's registry
    s.ad_manager.set_key_registry(&s.key_registry);
    verifier_on(&s, &s.key_registry); // both now agree on the mock, which never saw the kill
    warp(&s, p.deadline);
    s.ad_manager.claim_cancel(&p);
    warp(&s, p.deadline + SUITE_BUFFER + 60); // past the window
    assert_eq!(
        s.ad_manager.cancel_finalizes_at(&p),
        p.deadline + 2 * SUITE_BUFFER,
        "the kill is not erased"
    );
    assert_eq!(
        s.ad_manager.try_finalize_cancel(&p),
        Err(Ok(AdErr::TooEarly))
    );
    warp(&s, p.deadline + 2 * SUITE_BUFFER);
    s.ad_manager.finalize_cancel(&p);
}

/// #464/#465: a verifier-only swap after the lock co-signs against keys the order's registry never
/// sees: a split against the order's snapshot, so the cancel waits the grace.
#[test]
fn test_465_verifier_only_swap_waits_the_grace() {
    let s = setup();
    let (client, account, _auth) = real_registry_signer(&s);
    verifier_on(&s, &client.address);
    let p = lock_signed_by(&s, &account);
    verifier_on(&s, &s.key_registry);
    warp(&s, p.deadline);
    s.ad_manager.claim_cancel(&p);
    assert_eq!(
        s.ad_manager.cancel_finalizes_at(&p),
        p.deadline + 2 * SUITE_BUFFER,
        "a split denies"
    );
    warp(&s, p.deadline + SUITE_BUFFER);
    assert_eq!(
        s.ad_manager.try_finalize_cancel(&p),
        Err(Ok(AdErr::TooEarly))
    );
}

/// #461: killing the only slot inside the window still waits the grace, through the expiry alone.
#[test]
fn test_461_real_registry_kill_the_only_slot_inside_the_window_waits_the_grace() {
    let s = setup();
    let (client, account, auth) = real_registry_signer(&s);
    client.set_valid_until(&account, &auth, &maker_fp(&s.env, 1), &1);
    warp(&s, s.env.ledger().timestamp() + 10);
    let p = lock_signed_by(&s, &account);
    warp(&s, s.env.ledger().timestamp() + 10);
    client.set_valid_until(&account, &auth, &maker_fp(&s.env, 0), &1);
    assert!(!client.has_usable_slot(&account), "the only slot is gone");
    warp(&s, p.deadline);
    s.ad_manager.claim_cancel(&p);
    warp(&s, p.deadline + SUITE_BUFFER);
    assert_eq!(
        s.ad_manager.try_finalize_cancel(&p),
        Err(Ok(AdErr::TooEarly))
    );
    warp(&s, p.deadline + 2 * SUITE_BUFFER);
    s.ad_manager.finalize_cancel(&p);
}

#[test]
fn test_422_real_registry_kill_just_past_the_cutoff_ordinary_timing() {
    let s = setup();
    s.ad_manager.set_route_timing(
        &s.tp.order_chain_id,
        &ad_timing(3_600, SUITE_BUFFER, 300, 0),
    );
    let (client, account, auth) = real_registry_signer(&s);
    let p = lock_signed_by(&s, &account);
    warp(&s, p.deadline);
    s.ad_manager.claim_cancel(&p);
    warp(&s, p.deadline + SUITE_BUFFER - 300 + 1);
    client.set_valid_until(&account, &auth, &maker_fp(&s.env, 0), &1);
    warp(&s, p.deadline + SUITE_BUFFER);
    s.ad_manager.finalize_cancel(&p);
}

/// Pass 5 (PoC g): the dispute door runs to the effective challenge deadline, past the cancel's
/// cutoff. A kill in between blocks the payout the module still accepts, so the fallback waits.
#[test]
fn test_422_real_registry_kill_before_the_challenge_deadline_fallback_waits_the_grace() {
    let s = setup();
    let (dm, _arbiter, filer) = wire_dispute_manager(&s);
    let (client, account, auth) = real_registry_signer(&s);
    let p = lock_signed_by(&s, &account);
    let order_hash = s.ad_manager.hash_order(&p);
    // Filed late enough that the challenge period outruns the cancel window.
    warp(&s, p.deadline - 3_600);
    s.ad_manager
        .dispute(&p, &filer, &bytes32_to_bytesn(&s.env, &[0xEE; 32]));
    let until = dm.effective_challenge_deadline(&order_hash);
    assert!(
        until > p.deadline + SUITE_BUFFER,
        "the dispute door outlives the cancel cutoff"
    );
    warp(&s, p.deadline + SUITE_BUFFER + 1);
    client.set_valid_until(&account, &auth, &maker_fp(&s.env, 0), &1);
    warp(&s, until + 1);
    assert_eq!(
        s.ad_manager.try_finalize_dispute(&p),
        Err(Ok(AdErr::TooEarly))
    );
    warp(&s, until + SUITE_BUFFER);
    s.ad_manager.finalize_dispute(&p);
    assert_eq!(
        s.ad_manager.get_order_status(&order_hash),
        ad_manager_contract::Status::Resolved
    );
}

/// #465 (review 46-5): the dispute door runs the same rule: a verifier swapped off the order's
/// registry mid-dispute is a split, and the fallback waits the grace.
#[test]
fn test_465_dispute_door_split_waits_the_grace() {
    let s = setup();
    let (dm, _arbiter, filer) = wire_dispute_manager(&s);
    let (client, account, _auth) = real_registry_signer(&s);
    verifier_on(&s, &client.address);
    let p = lock_signed_by(&s, &account);
    let order_hash = s.ad_manager.hash_order(&p);
    warp(&s, p.deadline - 3_600);
    s.ad_manager
        .dispute(&p, &filer, &bytes32_to_bytesn(&s.env, &[0xEE; 32]));
    let until = dm.effective_challenge_deadline(&order_hash);
    verifier_on(&s, &s.key_registry);
    warp(&s, until + 1);
    assert_eq!(
        s.ad_manager.try_finalize_dispute(&p),
        Err(Ok(AdErr::TooEarly))
    );
    warp(&s, until + SUITE_BUFFER);
    s.ad_manager.finalize_dispute(&p);
}

#[test]
fn test_422_real_registry_kill_after_the_challenge_deadline_fallback_ordinary_timing() {
    let s = setup();
    let (dm, _arbiter, filer) = wire_dispute_manager(&s);
    let (client, account, auth) = real_registry_signer(&s);
    let p = lock_signed_by(&s, &account);
    let order_hash = s.ad_manager.hash_order(&p);
    warp(&s, p.deadline - 3_600);
    s.ad_manager
        .dispute(&p, &filer, &bytes32_to_bytesn(&s.env, &[0xEE; 32]));
    let until = dm.effective_challenge_deadline(&order_hash);
    warp(&s, until + 1);
    client.set_valid_until(&account, &auth, &maker_fp(&s.env, 0), &1);
    s.ad_manager.finalize_dispute(&p);
    assert_eq!(
        s.ad_manager.get_order_status(&order_hash),
        ad_manager_contract::Status::Resolved
    );
}

/// The view the relayer's janitor asks: 0 before a claim, the window end after, plus the grace once
/// the payout is denied.
#[test]
fn test_422_cancel_finalizes_at_reports_the_grace() {
    let s = setup();
    let p = locked_ad_order(&s);
    assert_eq!(s.ad_manager.cancel_finalizes_at(&p), 0);
    warp(&s, p.deadline);
    s.ad_manager.claim_cancel(&p);
    assert_eq!(
        s.ad_manager.cancel_finalizes_at(&p),
        p.deadline + SUITE_BUFFER
    );
    s.ad_manager.halt_settlement(&maker_addr(&s));
    assert_eq!(
        s.ad_manager.cancel_finalizes_at(&p),
        p.deadline + 2 * SUITE_BUFFER
    );
    warp(&s, p.deadline + 2 * SUITE_BUFFER);
    s.ad_manager.finalize_cancel(&p);
    assert_eq!(s.ad_manager.cancel_finalizes_at(&p), 0, "terminal");
}

/// Review F1: the dispute fallback is a door too. Every outcome but MakerForfeit hands the lock back
/// to the maker, so a denied payout waits the grace past the challenge deadline.
#[test]
fn test_422_finalize_dispute_fallback_waits_the_grace_when_halted() {
    let s = setup();
    let (dm, _arbiter, filer) = wire_dispute_manager(&s);
    let p = locked_ad_order(&s);
    let order_hash = s.ad_manager.hash_order(&p);
    s.ad_manager.halt_settlement(&maker_addr(&s));
    s.ad_manager
        .dispute(&p, &filer, &bytes32_to_bytesn(&s.env, &[0xEE; 32]));
    let until = dm.effective_challenge_deadline(&order_hash);
    warp(&s, until + 1);
    // No anchor wired here: the grace is the buffer.
    assert_eq!(
        s.ad_manager.try_finalize_dispute(&p),
        Err(Ok(AdErr::TooEarly))
    );
    warp(&s, until + SUITE_BUFFER);
    s.ad_manager.finalize_dispute(&p);
    assert_eq!(ad_status(&s), ad_manager_contract::Status::Resolved);
}

/// With an anchor wired the grace is its delay for the order chain plus the buffer.
#[test]
fn test_422_finalize_cancel_grace_is_anchor_delay_plus_buffer() {
    let s = setup();
    let anchor = wire_anchor(&s);
    anchor.set_anchor_delay(&s.tp.order_chain_id, &7_200u64);
    let p = locked_ad_order(&s);
    s.ad_manager.halt_settlement(&maker_addr(&s));
    warp(&s, p.deadline);
    s.ad_manager.claim_cancel(&p);
    warp(&s, p.deadline + SUITE_BUFFER + 7_200);
    assert_eq!(
        s.ad_manager.try_finalize_cancel(&p),
        Err(Ok(AdErr::TooEarly))
    );
    warp(&s, p.deadline + SUITE_BUFFER + 7_200 + SUITE_BUFFER);
    s.ad_manager.finalize_cancel(&p);
}

/// A pause moves no grace: the denied cancel's end is the plain `deadline + 2 * buffer`, and it
/// finalizes while still paused.
#[test]
fn test_422_finalize_cancel_grace_ignores_a_pause() {
    let s = setup();
    let p = locked_ad_order(&s);
    s.ad_manager.halt_settlement(&maker_addr(&s));
    warp(&s, p.deadline);
    s.ad_manager.claim_cancel(&p);
    s.ad_manager.pause();
    warp(&s, p.deadline + 2 * SUITE_BUFFER - 1);
    assert_eq!(
        s.ad_manager.try_finalize_cancel(&p),
        Err(Ok(AdErr::TooEarly))
    );
    warp(&s, p.deadline + 2 * SUITE_BUFFER);
    s.ad_manager.finalize_cancel(&p);
}

/// Raising the anchor delay after the lock lengthens a denied order's grace at once.
#[test]
fn test_anchor_delay_raised_after_the_lock_lengthens_the_grace() {
    let s = setup();
    let anchor = wire_anchor(&s);
    let p = locked_ad_order(&s);
    s.ad_manager.halt_settlement(&maker_addr(&s));
    warp(&s, p.deadline);
    s.ad_manager.claim_cancel(&p);
    anchor.set_anchor_delay(&s.tp.order_chain_id, &3_600);
    let end = p.deadline + 2 * SUITE_BUFFER + 3_600;
    assert_eq!(s.ad_manager.cancel_finalizes_at(&p), end);
    warp(&s, end - 1);
    assert_eq!(
        s.ad_manager.try_finalize_cancel(&p),
        Err(Ok(AdErr::TooEarly))
    );
    warp(&s, end);
    s.ad_manager.finalize_cancel(&p);
}

/// Lowering the anchor delay after the lock shortens nothing: the grace keeps the lock's snapshot.
#[test]
fn test_anchor_delay_lowered_after_the_lock_shortens_nothing() {
    let s = setup();
    let anchor = wire_anchor(&s);
    anchor.set_anchor_delay(&s.tp.order_chain_id, &3_600);
    let p = locked_ad_order(&s);
    assert_eq!(
        s.ad_manager
            .get_order(&s.ad_manager.hash_order(&p))
            .anchor_delay,
        3_600
    );
    s.ad_manager.halt_settlement(&maker_addr(&s));
    warp(&s, p.deadline);
    s.ad_manager.claim_cancel(&p);
    anchor.set_anchor_delay(&s.tp.order_chain_id, &0);
    let end = p.deadline + 2 * SUITE_BUFFER + 3_600;
    assert_eq!(s.ad_manager.cancel_finalizes_at(&p), end);
    warp(&s, end - 1);
    assert_eq!(
        s.ad_manager.try_finalize_cancel(&p),
        Err(Ok(AdErr::TooEarly))
    );
    warp(&s, end);
    s.ad_manager.finalize_cancel(&p);
}

/// D3: not window-gated — accepted on an Open order before the deadline.
#[test]
fn test_present_settled_on_open_before_deadline() {
    let s = setup();
    let anchor = wire_anchor(&s);
    let p = locked_ad_order(&s);
    let (root, proof) = settled_proof(&s);
    notarize(&s, &anchor, s.tp.order_chain_id, &root);
    s.ad_manager.present_settled(&p, &root, &proof);
    assert_eq!(ad_status(&s), ad_manager_contract::Status::Filled);
}

/// The evidence exits run while paused: both legs' SETTLED presentation and the follower's forfeit
/// payout, each followed by its SETTLED record.
#[test]
fn test_pause_evidence_exits_run_while_paused() {
    let s = setup();
    let anchor = wire_anchor(&s);
    let p = locked_ad_order(&s);
    let q = created_portal_order(&s);
    let (root, proof) = settled_proof(&s);
    notarize(&s, &anchor, s.tp.order_chain_id, &root);
    notarize(&s, &anchor, s.tp.ad_chain_id, &root);
    s.ad_manager.pause();
    s.order_portal.pause();
    s.ad_manager.present_settled(&p, &root, &proof);
    s.ad_manager.record_settled(&p);
    s.order_portal.present_settled(&q, &root, &proof);
    s.order_portal.record_settled(&q);
    assert_eq!(ad_status(&s), ad_manager_contract::Status::Filled);
    assert_eq!(portal_status(&s), order_portal_contract::Status::Filled);

    let t = setup();
    let anchor = wire_anchor(&t);
    let r = created_portal_order(&t);
    let (root, proof) = forfeit_proof(&t);
    notarize(&t, &anchor, t.tp.ad_chain_id, &root);
    t.order_portal.pause();
    t.order_portal.pay_maker_by_forfeit(&r, &root, &proof);
    assert_eq!(portal_status(&t), order_portal_contract::Status::Filled);
}

#[test]
fn test_present_settled_gates_anchor_delay_and_domain() {
    let s = setup();
    let p = locked_ad_order(&s);
    let (root, proof) = settled_proof(&s);

    // No anchor wired: fail closed. The co-signed unlock does not care (checked last).
    assert_eq!(
        s.ad_manager.try_present_settled(&p, &root, &proof),
        Err(Ok(AdErr::NoRootAnchor))
    );

    let anchor = wire_anchor(&s);
    assert_eq!(
        s.ad_manager.try_present_settled(&p, &root, &proof),
        Err(Ok(AdErr::RootNotAnchored))
    );

    // Inside the delay.
    anchor.set_anchor_delay(&s.tp.order_chain_id, &3_600);
    notarize(&s, &anchor, s.tp.order_chain_id, &root);
    assert_eq!(
        s.ad_manager.try_present_settled(&p, &root, &proof),
        Err(Ok(AdErr::RootNotAnchored))
    );

    // A cancel leaf is not a settled leaf: the domain is a contract constant.
    warp(&s, s.env.ledger().timestamp() + 3_600);
    anchor.set_anchor_delay(&s.tp.order_chain_id, &0);
    let (cancel_root, cancel_proof) = cancel_proof(&s);
    notarize(&s, &anchor, s.tp.order_chain_id, &cancel_root);
    assert_eq!(
        s.ad_manager
            .try_present_settled(&p, &cancel_root, &cancel_proof),
        Err(Ok(AdErr::InvalidProof))
    );
    assert_eq!(
        ad_status(&s),
        ad_manager_contract::Status::Open,
        "the unwind stands"
    );

    s.ad_manager.present_settled(&p, &root, &proof);
    assert_eq!(ad_status(&s), ad_manager_contract::Status::Filled);
}

/// A `BridgerForfeit` ruled on the ad chain arrives here as a proof of the primary's FORFEIT leaf
/// and pays the maker. The follower has no dispute, no arbiter and no clock of its own — the
/// ad-manager is the head, this is the follower, and the follower never originates a termination.
#[test]
fn test_2_3g_follower_pays_the_maker_on_a_forfeit_proof() {
    let s = setup();
    let anchor = wire_anchor(&s);
    let p = created_portal_order(&s);
    let (root, proof) = forfeit_proof(&s);
    notarize(&s, &anchor, s.tp.ad_chain_id, &root);
    let maker_side = account_addr(&s, &s.tp.ad_recipient);
    let token = TokenContractClient::new(&s.env, &s.order_token_addr);
    let before = token.balance(&maker_side);

    s.order_portal.pay_maker_by_forfeit(&p, &root, &proof);

    assert_eq!(portal_status(&s), order_portal_contract::Status::Filled);
    assert_eq!(
        token.balance(&maker_side),
        before + s.tp.amount as i128,
        "the deposit went to the maker"
    );

    // No trade settled, so no SETTLED leaf can follow the forfeit fill: the fill marked the order
    // recorded without appending, and `record_settled` refuses a recorded order.
    let h = bytes32_to_bytesn(&s.env, &s.tp.order_hash);
    assert!(
        s.order_portal.is_settled_recorded(&h),
        "the forfeit fill marks the order recorded"
    );
    let leaves = s.order_portal.get_merkle_leaf_count();
    assert_eq!(
        s.order_portal.try_record_settled(&p),
        Err(Ok(OpErr::SettledRecorded))
    );
    assert_eq!(
        s.order_portal.get_merkle_leaf_count(),
        leaves,
        "no SETTLED leaf"
    );
}

/// The domains are not interchangeable. A CANCEL leaf means "refund the bridger" and must never be
/// replayable to pay the maker instead — that separation is what the whole revision rests on.
#[test]
fn test_2_3g_a_cancel_proof_cannot_pay_the_maker() {
    let s = setup();
    let anchor = wire_anchor(&s);
    let p = created_portal_order(&s);
    let (root, proof) = cancel_proof(&s);
    notarize(&s, &anchor, s.tp.ad_chain_id, &root);

    assert!(
        s.order_portal
            .try_pay_maker_by_forfeit(&p, &root, &proof)
            .is_err(),
        "a cancel proof must not reach the forfeit path"
    );
}

/// ...and the converse: a FORFEIT leaf cannot be replayed to refund the bridger.
#[test]
fn test_2_3g_a_forfeit_proof_cannot_refund_the_bridger() {
    let s = setup();
    let anchor = wire_anchor(&s);
    let p = created_portal_order(&s);
    let (root, proof) = forfeit_proof(&s);
    notarize(&s, &anchor, s.tp.ad_chain_id, &root);

    assert!(
        s.order_portal
            .try_refund_by_cancel(&p, &root, &proof)
            .is_err(),
        "a forfeit proof must not reach the refund path"
    );
}

fn refund_reads_no_clock_at(t: u64) {
    let s = setup();
    let anchor = wire_anchor(&s);
    let p = created_portal_order(&s);
    let (root, proof) = cancel_proof(&s);
    notarize(&s, &anchor, s.tp.ad_chain_id, &root);
    let bridger = account_addr(&s, &s.tp.bridger);
    let token = TokenContractClient::new(&s.env, &s.order_token_addr);
    let before = token.balance(&bridger);

    warp(&s, t);
    s.order_portal.refund_by_cancel(&p, &root, &proof);
    assert_eq!(portal_status(&s), order_portal_contract::Status::Cancelled);
    assert_eq!(
        token.balance(&bridger),
        before + s.tp.amount as i128,
        "deposit back"
    );
    assert_eq!(bridger_in_flight(&s), 0, "T-44");
    assert_eq!(
        portal_leaves(&s),
        1,
        "the follower appends no leaf of its own on cancel"
    );

    // Terminal.
    assert_eq!(
        s.order_portal.try_refund_by_cancel(&p, &root, &proof),
        Err(Ok(OpErr::NotClaimable))
    );
    assert_eq!(portal_unlock(&s, &p), Err(OpErr::OrderNotOpen));
    assert_eq!(
        s.order_portal.try_present_settled(&p, &root, &proof),
        Err(Ok(OpErr::NotClaimable))
    );
}

#[test]
fn test_t41_refund_by_cancel_long_before_the_deadline() {
    let tp = load_test_params();
    refund_reads_no_clock_at(tp.deadline - 20 * 3_600);
}

#[test]
fn test_t41_refund_by_cancel_long_after_the_deadline() {
    let tp = load_test_params();
    refund_reads_no_clock_at(tp.deadline + 30 * 86_400);
}

#[test]
fn test_t40_refund_by_cancel_gates_anchor_delay_and_domain() {
    let s = setup();
    let p = created_portal_order(&s);
    let (root, proof) = cancel_proof(&s);

    assert_eq!(
        s.order_portal.try_refund_by_cancel(&p, &root, &proof),
        Err(Ok(OpErr::NoRootAnchor))
    );
    let anchor = wire_anchor(&s);
    assert_eq!(
        s.order_portal.try_refund_by_cancel(&p, &root, &proof),
        Err(Ok(OpErr::RootNotAnchored))
    );
    anchor.set_anchor_delay(&s.tp.ad_chain_id, &600);
    notarize(&s, &anchor, s.tp.ad_chain_id, &root);
    assert_eq!(
        s.order_portal.try_refund_by_cancel(&p, &root, &proof),
        Err(Ok(OpErr::RootNotAnchored))
    );

    // A settled leaf cannot refund…
    warp(&s, s.env.ledger().timestamp() + 600);
    anchor.set_anchor_delay(&s.tp.ad_chain_id, &0);
    let (settled_root, settled) = settled_proof(&s);
    notarize(&s, &anchor, s.tp.ad_chain_id, &settled_root);
    assert_eq!(
        s.order_portal
            .try_refund_by_cancel(&p, &settled_root, &settled),
        Err(Ok(OpErr::InvalidProof))
    );
    assert_eq!(portal_status(&s), order_portal_contract::Status::Open);

    // …and the cancel leaf does, once the delay has passed.
    s.order_portal.refund_by_cancel(&p, &root, &proof);
    assert_eq!(portal_status(&s), order_portal_contract::Status::Cancelled);
}

/// Far past the deadline, with the leader silent, nothing on the follower refunds: the order stays
/// open with the bridger counted, the co-signed unlock is long closed, and the one refund door wants
/// the leader's CANCEL leaf under an anchored root. A late anchor still settles it.
#[test]
fn test_follower_has_no_clock_a_silent_leader_refunds_nothing() {
    let s = setup();
    let p = created_portal_order(&s);
    warp(&s, p.deadline + FAR_PAST_DEADLINE);
    assert_eq!(portal_unlock(&s, &p), Err(OpErr::OrderExpired));
    let (root, proof) = cancel_proof(&s);
    assert_eq!(
        s.order_portal.try_refund_by_cancel(&p, &root, &proof),
        Err(Ok(OpErr::NoRootAnchor)),
        "no refund without the leader's anchored CANCEL leaf"
    );
    assert_eq!(portal_status(&s), order_portal_contract::Status::Open);
    assert_eq!(bridger_in_flight(&s), 1);
    assert!(s
        .order_portal
        .get_claim(&bytes32_to_bytesn(&s.env, &s.tp.order_hash))
        .is_none());

    // The leader's SETTLED leaf, anchored late, still pays the maker.
    let anchor = wire_anchor(&s);
    let (root, proof) = settled_proof(&s);
    notarize(&s, &anchor, s.tp.ad_chain_id, &root);
    s.order_portal.present_settled(&p, &root, &proof);
    assert_eq!(portal_status(&s), order_portal_contract::Status::Filled);
}

/// T-59 on Soroban: the SETTLED leaf is recordable exactly once, only for `Filled`, never on a cancel.
#[test]
fn test_t59_record_settled_single_shot_only_when_filled() {
    let s = setup();
    let p = locked_ad_order(&s);
    assert_eq!(
        s.ad_manager.try_record_settled(&p),
        Err(Ok(AdErr::NotFilled))
    );
    assert!(ad_unlock(&s, &p, &Bytes::new(&s.env)));
    assert!(!s
        .ad_manager
        .is_settled_recorded(&bytes32_to_bytesn(&s.env, &s.tp.order_hash)));
    s.ad_manager.record_settled(&p);
    assert!(s
        .ad_manager
        .is_settled_recorded(&bytes32_to_bytesn(&s.env, &s.tp.order_hash)));
    assert_eq!(ad_leaves(&s), 2);
    assert_eq!(
        s.ad_manager.try_record_settled(&p),
        Err(Ok(AdErr::SettledRecorded))
    );
    assert_eq!(ad_leaves(&s), 2);

    // A cancelled order never gets one.
    let t = setup();
    let q = ad_manager_order_params(&t.env, &t.tp);
    warp(&t, q.deadline);
    notarize_never_locked_root(&t, None);
    cancel_never_locked(&t, &q);
    assert_eq!(
        t.ad_manager.try_record_settled(&q),
        Err(Ok(AdErr::NotFilled))
    );
    assert_eq!(ad_leaves(&t), 1, "the CANCEL leaf only");
}

/// A bridger who filed while the maker halted, then won by evidence, had reason to file: the bond
/// comes back to it with the payout, and the fee pool takes nothing.
#[test]
fn test_evidence_close_bridger_filed_halted_maker_bond_back_to_the_bridger() {
    let s = setup();
    let anchor = wire_anchor(&s);
    let (dm, _arbiter, maker) = wire_dispute_manager(&s);
    let pool = dm.get_protocol_fee_pool().unwrap();
    let token = TokenContractClient::new(&s.env, &s.ad_token_addr);
    let bridger = recipient_party(&s);
    token.mint(&bridger, &1_000_000);
    let p = locked_ad_order(&s);
    s.ad_manager.halt_settlement(&maker);
    s.ad_manager.dispute(&p, &bridger, &evidence(&s, 0xEE));
    let payout = ad_locked(&s) as i128;
    let (bridger_before, pool_before) = (token.balance(&bridger), token.balance(&pool));
    let (root, proof) = settled_proof(&s);
    notarize(&s, &anchor, s.tp.order_chain_id, &root);
    s.ad_manager.present_settled(&p, &root, &proof);
    assert_eq!(
        token.balance(&bridger) - bridger_before,
        payout + DISPUTE_BOND_FLOOR as i128,
        "the payout and the bond"
    );
    assert_eq!(
        token.balance(&pool),
        pool_before,
        "the fee pool took nothing"
    );
}

/// The third denial lever: a slot of the signer expiring between the lock and the presentation
/// cutoff (a kill, a shorten) denied the payout, so a bridger filer gets its bond back. The expiry
/// sits strictly after the lock, so a close that reads only the lock's second misses it.
#[test]
fn test_evidence_close_bridger_filed_signer_expired_since_the_lock_bond_back() {
    let s = setup();
    let anchor = wire_anchor(&s);
    let (dm, _arbiter, _maker) = wire_dispute_manager(&s);
    let pool = dm.get_protocol_fee_pool().unwrap();
    let token = TokenContractClient::new(&s.env, &s.ad_token_addr);
    let bridger = recipient_party(&s);
    token.mint(&bridger, &1_000_000);
    let p = locked_ad_order(&s);
    warp(&s, s.env.ledger().timestamp() + 10);
    MockKeyRegistryClient::new(&s.env, &s.key_registry)
        .add_slot_expiry(&p.ad_settlement_signer, &s.env.ledger().timestamp());
    s.ad_manager.dispute(&p, &bridger, &evidence(&s, 0xEE));
    let payout = ad_locked(&s) as i128;
    let (bridger_before, pool_before) = (token.balance(&bridger), token.balance(&pool));
    let (root, proof) = settled_proof(&s);
    notarize(&s, &anchor, s.tp.order_chain_id, &root);
    s.ad_manager.present_settled(&p, &root, &proof);
    assert_eq!(
        token.balance(&bridger) - bridger_before,
        payout + DISPUTE_BOND_FLOOR as i128,
        "the payout and the bond"
    );
    assert_eq!(
        token.balance(&pool),
        pool_before,
        "the fee pool took nothing"
    );
}

/// A verifier repointed after the lock and in place when the proof lands: the change is stamped
/// (`root_verifier_changed_at`), so the rule is still read as denied at close time and the bridger's
/// bond comes back although a working verifier is wired. Soroban has no unset, so the gap is a
/// repoint; without the stamp the fee pool would take the bond.
#[test]
fn test_evidence_close_bridger_filed_verifier_repointed_since_the_lock_bond_back() {
    let s = setup();
    let anchor = wire_anchor(&s);
    let (dm, _arbiter, _maker) = wire_dispute_manager(&s);
    let pool = dm.get_protocol_fee_pool().unwrap();
    let token = TokenContractClient::new(&s.env, &s.ad_token_addr);
    let bridger = recipient_party(&s);
    token.mint(&bridger, &1_000_000);
    let p = locked_ad_order(&s);
    s.ad_manager.dispute(&p, &bridger, &evidence(&s, 0xEF));
    warp(&s, s.env.ledger().timestamp() + 10);
    let rewired = s.env.register(MockRootVerifier, ());
    MockRootVerifierClient::new(&s.env, &rewired).set_ok(&true);
    s.ad_manager
        .set_root_verifier(&s.tp.order_chain_id, &rewired);
    assert_eq!(
        s.ad_manager.root_verifier(&s.tp.order_chain_id),
        Some(rewired),
        "a working verifier is wired when the proof lands"
    );
    let payout = ad_locked(&s) as i128;
    let (bridger_before, pool_before) = (token.balance(&bridger), token.balance(&pool));
    let (root, proof) = settled_proof(&s);
    notarize(&s, &anchor, s.tp.order_chain_id, &root);
    s.ad_manager.present_settled(&p, &root, &proof);
    assert_eq!(
        token.balance(&bridger) - bridger_before,
        payout + DISPUTE_BOND_FLOOR as i128,
        "the payout and the bond"
    );
    assert_eq!(
        token.balance(&pool),
        pool_before,
        "the fee pool took nothing"
    );
}

/// A rotation whose old slot outlives the presentation cutoff put no expiry in the payout's life:
/// nothing was denied, so the fee pool takes the bond as for any other needless filing.
#[test]
fn test_evidence_close_bridger_filed_slot_outliving_the_cutoff_bond_to_the_fee_pool() {
    let s = setup();
    let anchor = wire_anchor(&s);
    let (dm, _arbiter, _maker) = wire_dispute_manager(&s);
    let pool = dm.get_protocol_fee_pool().unwrap();
    let token = TokenContractClient::new(&s.env, &s.ad_token_addr);
    let bridger = recipient_party(&s);
    token.mint(&bridger, &1_000_000);
    let p = locked_ad_order(&s);
    MockKeyRegistryClient::new(&s.env, &s.key_registry)
        .add_slot_expiry(&p.ad_settlement_signer, &(p.deadline + 30 * SUITE_BUFFER));
    s.ad_manager.dispute(&p, &bridger, &evidence(&s, 0xEE));
    let payout = ad_locked(&s) as i128;
    let (bridger_before, pool_before) = (token.balance(&bridger), token.balance(&pool));
    let (root, proof) = settled_proof(&s);
    notarize(&s, &anchor, s.tp.order_chain_id, &root);
    s.ad_manager.present_settled(&p, &root, &proof);
    assert_eq!(
        token.balance(&bridger) - bridger_before,
        payout,
        "the payout alone: the bond is not returned"
    );
    assert_eq!(
        token.balance(&pool) - pool_before,
        DISPUTE_BOND_FLOOR as i128,
        "the fee pool took it"
    );
}

/// The maker filed against its own halted order: unchanged, the fee pool takes the bond.
#[test]
fn test_evidence_close_maker_filed_halted_maker_bond_still_to_the_fee_pool() {
    let s = setup();
    let anchor = wire_anchor(&s);
    let (dm, _arbiter, maker) = wire_dispute_manager(&s);
    let pool = dm.get_protocol_fee_pool().unwrap();
    let token = TokenContractClient::new(&s.env, &s.ad_token_addr);
    let p = locked_ad_order(&s);
    s.ad_manager.halt_settlement(&maker);
    s.ad_manager.dispute(&p, &maker, &evidence(&s, 0xEE));
    let (maker_before, pool_before) = (token.balance(&maker), token.balance(&pool));
    let (root, proof) = settled_proof(&s);
    notarize(&s, &anchor, s.tp.order_chain_id, &root);
    s.ad_manager.present_settled(&p, &root, &proof);
    assert_eq!(
        token.balance(&maker),
        maker_before,
        "the maker's bond is not returned"
    );
    assert_eq!(
        token.balance(&pool) - pool_before,
        DISPUTE_BOND_FLOOR as i128,
        "the fee pool took it"
    );
}

#[test]
fn test_c14_forfeit_payout_publishes_order_forfeited() {
    let s = setup();
    let anchor = wire_anchor(&s);
    let p = created_portal_order(&s);
    let (root, proof) = forfeit_proof(&s);
    notarize(&s, &anchor, s.tp.ad_chain_id, &root);
    s.order_portal.pay_maker_by_forfeit(&p, &root, &proof);
    // Read before any other call: the events are the last invocation's only.
    let got = events_named(&s, &s.order_portal.address, "ord_forf");
    let settled = events_named(&s, &s.order_portal.address, "ord_setl");

    let h = s.order_portal.hash_order(&p);
    assert_eq!(got.len(), 1, "one OrderForfeited");
    assert_eq!(got[0].0[1], scval(&s.env, &h));
    assert_eq!(settled.len(), 1, "the settle event is still there");
}

#[test]
fn test_decimals_changed_after_the_lock_still_settle_present_settled() {
    let s = setup();
    let anchor = wire_anchor(&s);
    let p = locked_ad_order(&s);
    change_decimals(&s, &s.ad_token_addr, s.tp.ad_decimals + 1);
    let (root, proof) = settled_proof(&s);
    notarize(&s, &anchor, s.tp.order_chain_id, &root);
    let recipient = account_addr(&s, &s.tp.order_recipient);
    let token = TokenContractClient::new(&s.env, &s.ad_token_addr);
    let before = token.balance(&recipient);

    s.ad_manager.present_settled(&p, &root, &proof);
    assert_eq!(ad_status(&s), ad_manager_contract::Status::Filled);
    assert_eq!(token.balance(&recipient), before + s.tp.amount as i128);
}

/// The order leg records SETTLED only for a filled order.
#[test]
fn test_c19_order_portal_record_settled_on_an_open_order_is_not_filled() {
    let s = setup();
    let q = created_portal_order(&s);
    assert_eq!(
        s.order_portal.try_record_settled(&q),
        Err(Ok(OpErr::NotFilled))
    );
}

/// The evidence doors, each with its real event proof under a notarized root.
#[test]
fn test_c28_meter_the_evidence_doors() {
    // Primary: SETTLED evidence from the order chain.
    let s = setup();
    wire_real_stack(&s);
    let anchor = wire_anchor(&s);
    let p = locked_ad_order(&s);
    let (root, proof) = settled_proof(&s);
    notarize(&s, &anchor, s.tp.order_chain_id, &root);
    s.ad_manager.present_settled(&p, &root, &proof);
    meter_door(&s, "ad_manager.present_settled", AD_PRESENT_SETTLED);
    assert_eq!(ad_status(&s), ad_manager_contract::Status::Filled);

    // Follower: SETTLED, CANCEL and FORFEIT evidence from the ad chain, one fresh order each.
    let (settled_root, settled) = settled_proof(&s);
    let (cancel_root, cancel) = cancel_proof(&s);
    let (forfeit_root, forfeit) = forfeit_proof(&s);
    type Door<'a> = fn(&TestSetup<'a>, &order_portal_contract::OrderParams, &BytesN<32>, &Bytes);
    let doors: [(&str, BytesN<32>, Bytes, Door, Ceil); 3] = [
        (
            "order_portal.present_settled",
            settled_root,
            settled,
            |s, q, r, pr| s.order_portal.present_settled(q, r, pr),
            OP_PRESENT_SETTLED,
        ),
        (
            "order_portal.refund_by_cancel",
            cancel_root,
            cancel,
            |s, q, r, pr| s.order_portal.refund_by_cancel(q, r, pr),
            REFUND_BY_CANCEL,
        ),
        (
            "order_portal.pay_maker_by_forfeit",
            forfeit_root,
            forfeit,
            |s, q, r, pr| s.order_portal.pay_maker_by_forfeit(q, r, pr),
            PAY_MAKER_BY_FORFEIT,
        ),
    ];
    for (door, root, proof, call, ceiling) in doors {
        let t = setup();
        wire_real_stack(&t);
        let anchor = wire_anchor(&t);
        let q = created_portal_order(&t);
        let root = BytesN::from_array(&t.env, &root.to_array());
        let proof = Bytes::from_slice(&t.env, &proof.to_alloc_vec());
        notarize(&t, &anchor, t.tp.ad_chain_id, &root);
        call(&t, &q, &root, &proof);
        meter_door(&t, door, ceiling);
        assert_ne!(portal_status(&t), order_portal_contract::Status::Open);
    }
}

/// D4: a halt adds the grace (anchor delay + buffer) to every non-forfeit outcome, ruled or not.
#[test]
fn test_d4_dispute_finalizes_at_halted_adds_the_grace() {
    let s = setup();
    let anchor = wire_anchor(&s);
    anchor.set_anchor_delay(&s.tp.order_chain_id, &3_600u64);
    let (dm, _arbiter, filer) = wire_dispute_manager(&s);
    let p = locked_ad_order(&s);
    let h = s.ad_manager.hash_order(&p);
    s.ad_manager.dispute(&p, &filer, &evidence(&s, 0xEE));
    let until = dm.effective_challenge_deadline(&h);
    s.ad_manager.halt_settlement(&maker_addr(&s));
    assert_eq!(
        s.ad_manager.dispute_finalizes_at(&p),
        until + 3_600 + SUITE_BUFFER
    );
    dm.resolve_dispute(
        &h,
        &dispute_manager_contract::DisputeOutcome::BridgerForfeit,
    );
    assert_eq!(
        s.ad_manager.dispute_finalizes_at(&p),
        dm.effective_challenge_deadline(&h) + 3_600 + SUITE_BUFFER
    );
    finalizes_exactly_at(&s, &p, AdErr::TooEarly);
}

/// Evidence settlement takes the same fee.
#[test]
fn test_586_present_settled_takes_the_fee() {
    let (s, pool) = fee_setup();
    let anchor = wire_anchor(&s);
    let p = locked_ad_order(&s);
    let root = bytes32_to_bytesn(&s.env, &s.tp.event_roots[1]);
    notarize(&s, &anchor, s.tp.order_chain_id, &root);
    let token = TokenContractClient::new(&s.env, &s.ad_token_addr);
    let recipient = account_addr(&s, &s.tp.order_recipient);
    let before = token.balance(&recipient);
    let balance = ad_balance(&s);
    s.ad_manager
        .present_settled(&p, &root, &Bytes::from_slice(&s.env, SETTLED_CLAIM_FEES));
    let amount = s.tp.amount;
    let (lp, protocol) = (fee_of(amount, 30), fee_of(amount, 20));
    assert_eq!(
        token.balance(&recipient) - before,
        (amount - lp - protocol) as i128
    );
    assert_eq!(token.balance(&pool), protocol as i128);
    assert_eq!(balance - ad_balance(&s), amount - lp);
}

/// D5: the root anchor's trust grants wait the delay; its revocations and tightenings are instant
/// and void a pending loosening.
#[test]
fn test_586_root_anchor_grants_are_delayed_and_revocations_instant() {
    use root_anchor_contract::RootAnchorError as RaErr;
    let s = setup();
    let e = &s.env;
    let anchor = wire_anchor(&s);
    let chain = s.tp.order_chain_id;
    anchor.activate_timelock();
    let signers = soroban_sdk::vec![e, Address::generate(e)];
    assert_eq!(
        anchor.try_set_signers(&signers, &1u32),
        Err(Ok(RaErr::TimelockNotProposed))
    );
    assert_eq!(
        anchor.try_set_monotonic(&false),
        Err(Ok(RaErr::TimelockNotProposed))
    );
    anchor.set_monotonic(&true);
    anchor.set_anchor_delay(&chain, &3_600u64);
    assert_eq!(
        anchor.try_set_anchor_delay(&chain, &0u64),
        Err(Ok(RaErr::TimelockNotProposed))
    );
    anchor.reset_latest_seq(&chain, &5u64);
    assert_eq!(
        anchor.try_reset_latest_seq(&chain, &1u64),
        Err(Ok(RaErr::TimelockNotProposed))
    );
    let root = BytesN::from_array(e, &[0x44; 32]);
    anchor.anchor(&s.admin_addr, &chain, &root, &6u64);
    anchor.revoke_anchor(&chain, &root);

    let now = e.ledger().timestamp();
    anchor.propose_action(
        &tl_sym(e, "set_anchor_delay"),
        &tl_xdr(e, &tl_args(e, (chain, 0u64))),
    );
    anchor.propose_action(
        &tl_sym(e, "set_signers"),
        &tl_xdr(e, &tl_args(e, (signers.clone(), 1u32))),
    );
    anchor.set_anchor_delay(&chain, &7_200u64);
    warp(&s, now + TL_DELAY);
    assert_eq!(
        anchor.try_set_anchor_delay(&chain, &0u64),
        Err(Ok(RaErr::TimelockCancelledByBrake))
    );
    anchor.set_signers(&signers, &1u32);
    assert_eq!(anchor.signers(), signers);
}

/// The LAST MmrAppend for this order across the env's recorded events: data_format = "vec",
/// topics [Symbol("mmr_add"), leaf_index], value [order_hash, side, root]. Filtering by topic +
/// order hash avoids needing the merkle manager's address.
fn t24_last_leaf_domain(s: &TestSetup, order_hash: &BytesN<32>) -> Option<u32> {
    use soroban_sdk::testutils::Events as _;
    use soroban_sdk::xdr::{ContractEventBody, ScVal};
    let want = order_hash.to_array();
    let mut found: Option<u32> = None;
    for ev in s.env.events().all().events() {
        let ContractEventBody::V0(body) = &ev.body;
        let Some(ScVal::Symbol(sym)) = body.topics.first() else {
            continue;
        };
        if sym.to_utf8_string_lossy() != "mmr_add" {
            continue;
        }
        let ScVal::Vec(Some(vec)) = &body.data else {
            continue;
        };
        if vec.len() < 2 {
            continue;
        }
        let ScVal::Bytes(h) = &vec[0] else { continue };
        if h.as_slice() != want.as_slice() {
            continue;
        }
        if let ScVal::U32(side) = &vec[1] {
            found = Some(*side);
        }
    }
    found
}

