// Scout findings on the Groth16 verifier: rows GV-1 to GV-3 of `stellar/tests/scout/README.md`.
// Run on the real host functions with the gnark fixtures the events tests use.
use groth16_verifier::{Groth16Verifier, Groth16VerifierClient, VerificationKey, VerifierError};
use serde_json::Value;
use soroban_sdk::{
    crypto::bls12_381::{Bls12381G1Affine, Bls12381G2Affine},
    Bytes, Env, Vec,
};

fn fixture() -> Value {
    let p = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../../test-vectors/groth16/parity.json"
    );
    serde_json::from_str(&std::fs::read_to_string(p).unwrap()).unwrap()
}
fn raw(h: &Value) -> std::vec::Vec<u8> {
    let s = h.as_str().unwrap();
    hex::decode(s.strip_prefix("0x").unwrap_or(s)).unwrap()
}
fn g1(env: &Env, h: &Value) -> Bls12381G1Affine {
    Bls12381G1Affine::from_array(env, &raw(h).try_into().unwrap())
}
fn g2(env: &Env, h: &Value) -> Bls12381G2Affine {
    Bls12381G2Affine::from_array(env, &raw(h).try_into().unwrap())
}

/// The fixture's key, keeping only the first `ic_points` input points.
fn vk(env: &Env, f: &Value, ic_points: usize) -> VerificationKey {
    let v = &f["vk_soroban"];
    let mut ic = Vec::new(env);
    for p in v["ic"].as_array().unwrap().iter().take(ic_points) {
        ic.push_back(g1(env, p));
    }
    VerificationKey {
        alpha: g1(env, &v["alpha"]),
        beta: g2(env, &v["beta"]),
        gamma: g2(env, &v["gamma"]),
        delta: g2(env, &v["delta"]),
        ic,
    }
}

/// The first valid proof: its 160 bytes of public inputs and its 384 proof bytes.
fn valid(f: &Value) -> (std::vec::Vec<u8>, std::vec::Vec<u8>) {
    let c = &f["proofs"][0];
    let mut pubs = std::vec![];
    for p in c["public_inputs"].as_array().unwrap() {
        pubs.extend(raw(p));
    }
    (pubs, raw(&c["proof"]))
}

struct World {
    env: Env,
    client: Groth16VerifierClient<'static>,
    pubs: std::vec::Vec<u8>,
    proof: std::vec::Vec<u8>,
}

fn world(ic_points: usize) -> World {
    let env = Env::default();
    env.cost_estimate().budget().reset_unlimited();
    let f = fixture();
    let id = env.register(Groth16Verifier, (vk(&env, &f, ic_points),));
    let client = Groth16VerifierClient::new(&env, &id);
    let (pubs, proof) = valid(&f);
    World {
        env,
        client,
        pubs,
        proof,
    }
}

impl World {
    /// Ok = accepted; `Some` = refused by name; `None` = the host trapped.
    fn verify(&self, pubs: &[u8], proof: &[u8]) -> Result<(), Option<VerifierError>> {
        let (p, q) = (
            Bytes::from_slice(&self.env, pubs),
            Bytes::from_slice(&self.env, proof),
        );
        match self.client.try_verify_proof(&p, &q) {
            Ok(Ok(())) => Ok(()),
            Err(Ok(e)) => Err(Some(e)),
            _ => Err(None),
        }
    }
}

/// GV-1: the input count is `ic.len() - 1`. A key with no input points cannot be deployed, so the
/// subtraction never runs on zero. A key with one point (no inputs) verifies without trapping.
#[test]
fn scout_gv1_a_key_with_no_input_points_cannot_be_deployed() {
    let env = Env::default();
    env.cost_estimate().budget().reset_unlimited();
    let f = fixture();
    let deploys = |n: usize| {
        let key = vk(&env, &f, n);
        std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            env.register(Groth16Verifier, (key,))
        }))
        .is_ok()
    };
    assert!(!deploys(0));
    assert!(deploys(1));
    assert!(deploys(6));

    let w = world(1);
    assert_eq!(
        w.verify(&[], &w.proof),
        Err(Some(VerifierError::VerificationFailed))
    );
    assert_eq!(
        w.verify(&w.pubs[..32], &w.proof),
        Err(Some(VerifierError::BadInputCount))
    );
    assert_eq!(
        w.verify(&w.pubs, &w.proof),
        Err(Some(VerifierError::BadInputCount))
    );
}

/// GV-1, GV-2: the proof slices (0..96, 96..288, 288..384) and their unwraps only run on a proof of
/// exactly 384 bytes. Every other length is refused by name before any slice is taken.
#[test]
fn scout_gv2_a_proof_of_any_other_length_is_refused_by_name() {
    let w = world(6);
    assert_eq!(w.verify(&w.pubs, &w.proof), Ok(()));
    let long = [w.proof.clone(), w.proof.clone()].concat();
    for len in (0..=768usize).chain([10_000, 60_000]) {
        if len == 384 {
            continue;
        }
        let mut p = long.clone();
        p.resize(len, 0);
        assert_eq!(
            w.verify(&w.pubs, &p),
            Err(Some(VerifierError::ProofParseError)),
            "proof of {len} bytes"
        );
    }
    // 384 bytes that are not three curve points: refused (a trap or an error), never accepted.
    for fill in [0x00u8, 0xFF, 0x17] {
        assert!(w.verify(&w.pubs, &[fill; 384]).is_err(), "fill {fill:#x}");
    }
    let mut swapped = w.proof.clone();
    swapped.rotate_left(96);
    assert!(w.verify(&w.pubs, &swapped).is_err());
}

/// GV-1, GV-3: the loop over the public inputs runs exactly `ic.len() - 1` times (five), a number
/// fixed when the key was deployed. Input bytes of any other length are refused by name before the
/// loop, so a caller cannot make it longer or make a slice run past the end.
#[test]
fn scout_gv3_the_input_loop_is_bounded_by_the_deployed_key() {
    let w = world(6);
    let long: std::vec::Vec<u8> = w.pubs.iter().cycle().take(70_000).cloned().collect();
    for len in (0..=400usize).chain([3_200, 64_000, 70_000]) {
        if len == 160 {
            continue;
        }
        assert_eq!(
            w.verify(&long[..len], &w.proof),
            Err(Some(VerifierError::BadInputCount)),
            "{len} input bytes"
        );
    }
    // An input at or above the field order is refused by name, in any of the five places.
    let r =
        hex::decode("73eda753299d7d483339d80809a1d80553bda402fffe5bfeffffffff00000001").unwrap();
    for i in 0..5 {
        for big in [r.clone(), std::vec![0xFF; 32]] {
            let mut p = w.pubs.clone();
            p[i * 32..(i + 1) * 32].copy_from_slice(&big);
            assert_eq!(
                w.verify(&p, &w.proof),
                Err(Some(VerifierError::NonCanonicalInput)),
                "input {i}"
            );
        }
    }
    // The whole check, loop included, measured against the network's per-transaction limit.
    w.env.cost_estimate().budget().reset_unlimited();
    assert_eq!(w.verify(&w.pubs, &w.proof), Ok(()));
    let cpu = w.env.cost_estimate().budget().cpu_instruction_cost();
    println!("GV-3 verify_proof with five inputs: {cpu} cpu instructions");
    assert!(cpu < 100_000_000, "verify cost {cpu}");
}
