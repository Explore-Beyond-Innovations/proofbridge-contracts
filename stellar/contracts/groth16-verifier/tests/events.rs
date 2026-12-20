// The gnark events-circuit fixtures on the real CAP-59 host functions, natively and as the built Wasm.
use groth16_verifier::{Groth16Verifier, Groth16VerifierClient, VerificationKey, VerifierError};
use serde_json::Value;
use soroban_poseidon::poseidon2_hash;
use soroban_sdk::{
    crypto::bls12_381::{Bls12381Fr, Bls12381G1Affine, Bls12381G2Affine},
    crypto::bn254::Bn254Fr,
    Address, Bytes, Env, Vec, U256,
};

const R_BE: &str = "73eda753299d7d483339d80809a1d80553bda402fffe5bfeffffffff00000001";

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
fn u256(env: &Env, h: &Value) -> U256 {
    U256::from_be_bytes(env, &Bytes::from_slice(env, &raw(h)))
}

fn vk(env: &Env, f: &Value) -> VerificationKey {
    let v = &f["vk_soroban"];
    let mut ic = Vec::new(env);
    for p in v["ic"].as_array().unwrap() {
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

// (public inputs as 5 × 32 bytes, proof bytes) for row i of `list` ("proofs" or "link_negatives").
fn row(f: &Value, list: &str, i: usize) -> ([[u8; 32]; 5], std::vec::Vec<u8>) {
    let c = &f[list][i];
    let mut pubs = [[0u8; 32]; 5];
    for (j, p) in c["public_inputs"].as_array().unwrap().iter().enumerate() {
        pubs[j] = raw(p).try_into().unwrap();
    }
    (pubs, raw(&c["proof"]))
}
fn case(f: &Value, i: usize) -> ([[u8; 32]; 5], std::vec::Vec<u8>) {
    row(f, "proofs", i)
}
fn pub_bytes(env: &Env, pubs: &[[u8; 32]; 5]) -> Bytes {
    Bytes::from_slice(env, &pubs.concat())
}

// Big-endian 256-bit add (no overflow for the values used here).
fn add_be(a: &[u8; 32], b: &[u8; 32]) -> [u8; 32] {
    let mut out = [0u8; 32];
    let mut carry = 0u16;
    for k in (0..32).rev() {
        let s = a[k] as u16 + b[k] as u16 + carry;
        out[k] = s as u8;
        carry = s >> 8;
    }
    out
}
fn one() -> [u8; 32] {
    let mut o = [0u8; 32];
    o[31] = 1;
    o
}

fn deploy<'a>(env: &'a Env, f: &Value, wasm: Option<&[u8]>) -> Groth16VerifierClient<'a> {
    let id: Address = match wasm {
        Some(w) => env.register(w, (vk(env, f),)),
        None => env.register(Groth16Verifier, (vk(env, f),)),
    };
    Groth16VerifierClient::new(env, &id)
}

// Ok = accepted; Err = refused (contract error or host trap).
fn verdict(
    c: &Groth16VerifierClient,
    env: &Env,
    pubs: &[[u8; 32]; 5],
    proof: &[u8],
) -> Result<(), Option<VerifierError>> {
    match c.try_verify_proof(&pub_bytes(env, pubs), &Bytes::from_slice(env, proof)) {
        Ok(Ok(())) => Ok(()),
        Err(Ok(e)) => Err(Some(e)),
        _ => Err(None),
    }
}

fn run(wasm: Option<&[u8]>) {
    let env = Env::default();
    env.cost_estimate().budget().reset_unlimited();
    let f = fixture();
    let c = deploy(&env, &f, wasm);
    let n = f["proofs"].as_array().unwrap().len();
    assert_eq!(n, 5);
    let r: [u8; 32] = hex::decode(R_BE).unwrap().try_into().unwrap();
    for i in 0..n {
        let (pubs, proof) = case(&f, i);
        env.cost_estimate().budget().reset_unlimited();
        assert_eq!(
            verdict(&c, &env, &pubs, &proof),
            Ok(()),
            "valid proof {i} refused"
        );
        let b = env.cost_estimate().budget();
        println!(
            "soroban {} verify {}: cpu_insns={} mem_bytes={}",
            if wasm.is_some() { "wasm" } else { "native" },
            f["proofs"][i]["name"],
            b.cpu_instruction_cost(),
            b.memory_bytes_cost()
        );

        let fails = |p: [[u8; 32]; 5], pr: std::vec::Vec<u8>| verdict(&c, &env, &p, &pr);
        let mut p = pubs;
        p[2] = add_be(&p[2], &one());
        assert_eq!(
            fails(p, proof.clone()),
            Err(Some(VerifierError::VerificationFailed)),
            "wrong root"
        );
        let mut p = pubs;
        p[3] = if p[3][31] == 1 { [0; 32] } else { one() };
        assert_eq!(
            fails(p, proof.clone()),
            Err(Some(VerifierError::VerificationFailed)),
            "other domain"
        );
        let mut p = pubs;
        p[0] = add_be(&p[0], &one());
        assert_eq!(
            fails(p, proof.clone()),
            Err(Some(VerifierError::VerificationFailed)),
            "wrong nullifier"
        );
        let mut p = pubs;
        p[4] = add_be(&p[4], &one());
        assert_eq!(
            fails(p, proof.clone()),
            Err(Some(VerifierError::VerificationFailed)),
            "wrong older root"
        );
        let mut p = pubs;
        p[1][31] ^= 1;
        assert_eq!(
            fails(p, proof.clone()),
            Err(Some(VerifierError::VerificationFailed)),
            "wrong order hash"
        );
        let mut p = pubs;
        p[1] = add_be(&p[1], &r);
        assert_eq!(
            fails(p, proof.clone()),
            Err(Some(VerifierError::NonCanonicalInput)),
            "non-canonical input"
        );
        let mut p = pubs;
        p[0] = r;
        assert_eq!(
            fails(p, proof.clone()),
            Err(Some(VerifierError::NonCanonicalInput)),
            "input == r"
        );
        // Points from another valid proof swapped in: refused by the pairing.
        let (_, other) = case(&f, (i + 1) % n);
        for (from, len) in [(0usize, 96usize), (96, 192), (288, 96)] {
            let mut pr = proof.clone();
            pr[from..from + len].copy_from_slice(&other[from..from + len]);
            assert_eq!(
                fails(pubs, pr),
                Err(Some(VerifierError::VerificationFailed)),
                "swapped point at {from}"
            );
        }
        // Points off the curve: the host refuses, the call fails.
        for at in [50usize, 200, 300] {
            let mut pr = proof.clone();
            pr[at] ^= 1;
            assert!(fails(pubs, pr).is_err(), "off-curve point at {at} accepted");
        }
        // A compressed / infinity flag on A.
        let mut pr = proof.clone();
        pr[0] |= 0x80;
        assert!(fails(pubs, pr).is_err(), "flagged encoding accepted");
        assert_eq!(
            fails(pubs, proof[..383].to_vec()),
            Err(Some(VerifierError::ProofParseError))
        );
    }
    // The prover's own negatives: each proof against an older root it was not made for.
    let negatives = f["link_negatives"].as_array().unwrap().len();
    assert_eq!(negatives, 2 * n);
    for i in 0..negatives {
        let (pubs, proof) = row(&f, "link_negatives", i);
        assert_eq!(
            verdict(&c, &env, &pubs, &proof),
            Err(Some(VerifierError::VerificationFailed)),
            "link negative {i} accepted"
        );
    }
    let (pubs, proof) = case(&f, 0);
    let short = Bytes::from_slice(&env, &pubs.concat()[..96]);
    assert_eq!(
        c.try_verify_proof(&short, &Bytes::from_slice(&env, &proof)),
        Err(Ok(VerifierError::BadInputCount))
    );
}

#[test]
fn verifies_events_proofs_native() {
    run(None);
}

#[test]
fn verifies_events_proofs_wasm() {
    let p = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../target/wasm32v1-none/release/groth16_verifier.wasm"
    );
    let w = std::fs::read(p).expect("build the wasm first: stellar contract build");
    println!("wasm size {} bytes", w.len());
    run(Some(&w));
}

#[test]
fn refuses_a_vk_without_ic() {
    let env = Env::default();
    let f = fixture();
    let mut v = vk(&env, &f);
    v.ic = Vec::new(&env);
    let r = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        env.register(Groth16Verifier, (v,))
    }));
    assert!(r.is_err());
}

fn h(env: &Env, xs: &[U256]) -> U256 {
    let mut v = Vec::new(env);
    for x in xs {
        v.push_back(x.clone());
    }
    poseidon2_hash::<4, Bls12381Fr>(env, &v)
}

// The nullifiers in the parity file, rebuilt on the host Poseidon2 from the secret's two halves:
// domain 1 = H(secret - lo, oh mod r), domain 0 = H(oh mod r, lo), lo = the secret's low 16 bytes.
#[test]
fn nullifier_parity() {
    let env = Env::default();
    env.cost_estimate().budget().reset_unlimited();
    let f = fixture();
    let r = U256::from_be_bytes(&env, &Bytes::from_slice(&env, &hex::decode(R_BE).unwrap()));
    let rows = f["nullifiers"].as_array().unwrap();
    assert!(!rows.is_empty());
    for n in rows {
        let secret = raw(&n["secret"]);
        let mut lo = [0u8; 32];
        lo[16..].copy_from_slice(&secret[16..]);
        let b = U256::from_be_bytes(&env, &Bytes::from_slice(&env, &lo));
        let a = u256(&env, &n["secret"]).sub(&b);
        let oh = u256(&env, &n["orderHash"]).rem_euclid(&r);
        assert_eq!(
            h(&env, &[oh.clone(), b]),
            u256(&env, &n["domain0"]),
            "domain 0 nullifier"
        );
        assert_eq!(
            h(&env, &[a, oh]),
            u256(&env, &n["domain1"]),
            "domain 1 nullifier"
        );
    }
}

// The CAP-75 host Poseidon2 (BLS12-381) equals gnark's on the shared vectors and on whole MMR roots.
#[test]
fn poseidon2_and_mmr_root_parity() {
    let env = Env::default();
    env.cost_estimate().budget().reset_unlimited();
    let f = fixture();
    for v in f["poseidon2_vectors"].as_array().unwrap() {
        let ins: std::vec::Vec<U256> = v["inputs"]
            .as_array()
            .unwrap()
            .iter()
            .map(|x| u256(&env, x))
            .collect();
        assert_eq!(
            h(&env, &ins),
            u256(&env, &v["out"]),
            "host poseidon2 != gnark"
        );
    }
    // Rebuild the MMR on the host: leaf H(i, H(oh, dom)), node H(i, l, r), bag, then H(tag, size, acc).
    let tag = u256(&env, &f["domain_tag"]);
    let r = U256::from_be_bytes(&env, &Bytes::from_slice(&env, &hex::decode(R_BE).unwrap()));
    let roots = f["appendRoots"].as_array().unwrap();
    let mut nodes: std::vec::Vec<U256> = std::vec::Vec::new(); // 1-indexed by node index
    nodes.push(U256::from_u32(&env, 0));
    let mut peaks: std::vec::Vec<(u64, u32)> = std::vec::Vec::new(); // (node index, height)
    let mut width = 0u64;
    let mut checked = 0;
    for k in 0..64u64 {
        let kk = sha3_keccak(format!("order-{k}").as_bytes());
        let oh = U256::from_be_bytes(&env, &Bytes::from_slice(&env, &kk)).rem_euclid(&r);
        let value = h(&env, &[oh, U256::from_u32(&env, (k % 6) as u32)]);
        let idx = nodes.len() as u64;
        nodes.push(h(&env, &[U256::from_u128(&env, idx as u128), value]));
        peaks.push((idx, 1));
        while peaks.len() >= 2 && peaks[peaks.len() - 1].1 == peaks[peaks.len() - 2].1 {
            let (ri, rh) = peaks.pop().unwrap();
            let (li, _) = peaks.pop().unwrap();
            let pi = nodes.len() as u64;
            let node = h(
                &env,
                &[
                    U256::from_u128(&env, pi as u128),
                    nodes[li as usize].clone(),
                    nodes[ri as usize].clone(),
                ],
            );
            nodes.push(node);
            peaks.push((pi, rh + 1));
        }
        width += 1;
        let size = nodes.len() as u64 - 1;
        let mut acc = nodes[peaks[0].0 as usize].clone();
        for p in &peaks[1..] {
            acc = h(&env, &[acc, nodes[p.0 as usize].clone()]);
        }
        let root = h(
            &env,
            &[tag.clone(), U256::from_u128(&env, size as u128), acc],
        );
        if let Some(want) = roots.iter().find(|x| x["width"].as_u64() == Some(width)) {
            assert_eq!(
                root,
                u256(&env, &want["root"]),
                "MMR root differs at width {width}"
            );
            checked += 1;
        }
    }
    assert_eq!(checked, roots.len());

    let ins = [
        U256::from_u32(&env, 1),
        U256::from_u32(&env, 2),
        U256::from_u32(&env, 3),
    ];
    env.cost_estimate().budget().reset_unlimited();
    h(&env, &ins);
    let bls = env.cost_estimate().budget().cpu_instruction_cost();
    env.cost_estimate().budget().reset_unlimited();
    let mut v = Vec::new(&env);
    for x in &ins {
        v.push_back(x.clone());
    }
    poseidon2_hash::<4, Bn254Fr>(&env, &v);
    let bn = env.cost_estimate().budget().cpu_instruction_cost();
    println!("soroban poseidon2 hash3 cpu_insns: bls12-381={bls} bn254={bn}");
}

fn sha3_keccak(data: &[u8]) -> [u8; 32] {
    let env = Env::default();
    env.crypto()
        .keccak256(&Bytes::from_slice(&env, data))
        .to_array()
}
