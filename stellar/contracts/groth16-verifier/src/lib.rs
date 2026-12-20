//! The `events` circuit's Groth16 verifier over BLS12-381, on the CAP-59 host functions.
//!
//! Same entry point as the UltraHonk verifier it replaces: `verify_proof(public_inputs, proof_bytes)`, an error on
//! any failure. The VK is data, stored once at deploy, so a new circuit needs no new Wasm.
//! - `public_inputs`: N big-endian 32-byte field elements, each strictly below r (a non-canonical input is refused,
//!   not reduced: the escrows key nullifiers by these bytes).
//! - `proof_bytes`: A (96) || B (192) || C (96), uncompressed points as CAP-59 takes them; the EVM verifier reads
//!   the same bytes.
//!
//! Checks e(-A, B) · e(α, β) · e(vk_x, γ) · e(C, δ) == 1. The host refuses (traps on) any point off the curve or
//! outside the subgroup, so a malformed proof fails the call; it never returns success.
#![no_std]

use soroban_sdk::{
    contract, contracterror, contractimpl, contracttype,
    crypto::bls12_381::{Bls12381Fr, Bls12381G1Affine, Bls12381G2Affine},
    symbol_short, Bytes, BytesN, Env, Symbol, Vec, U256,
};

soroban_sdk::contractmeta!(
    key = "Description",
    val = "ProofBridge Groth16 verifier for the events circuit"
);
soroban_sdk::contractmeta!(
    key = "source_repo",
    val = "github:Explore-Beyond-Innovations/proofbridge-contracts"
);

#[contracterror]
#[repr(u32)]
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub enum VerifierError {
    /// The VK at deploy is malformed (no IC, or a point outside the subgroup).
    VkParseError = 1,
    /// The proof is not 384 bytes.
    ProofParseError = 2,
    /// The pairing check failed.
    VerificationFailed = 3,
    /// No VK stored.
    VkNotSet = 4,
    /// The public inputs are not N × 32 bytes.
    BadInputCount = 5,
    /// A public input is not below r.
    NonCanonicalInput = 6,
}

#[derive(Clone)]
#[contracttype]
pub struct VerificationKey {
    pub alpha: Bls12381G1Affine,
    pub beta: Bls12381G2Affine,
    pub gamma: Bls12381G2Affine,
    pub delta: Bls12381G2Affine,
    pub ic: Vec<Bls12381G1Affine>,
}

const KEY_VK: Symbol = symbol_short!("vk");
const PROOF_BYTES: u32 = 384;

// The BLS12-381 scalar field order r, big-endian.
const R_BE: [u8; 32] = [
    0x73, 0xed, 0xa7, 0x53, 0x29, 0x9d, 0x7d, 0x48, 0x33, 0x39, 0xd8, 0x08, 0x09, 0xa1, 0xd8, 0x05,
    0x53, 0xbd, 0xa4, 0x02, 0xff, 0xfe, 0x5b, 0xfe, 0xff, 0xff, 0xff, 0xff, 0x00, 0x00, 0x00, 0x01,
];

fn g1(b: &Bytes, from: u32) -> Bls12381G1Affine {
    let raw: BytesN<96> = b.slice(from..from + 96).try_into().unwrap();
    Bls12381G1Affine::from_bytes(raw)
}

fn g2(b: &Bytes, from: u32) -> Bls12381G2Affine {
    let raw: BytesN<192> = b.slice(from..from + 192).try_into().unwrap();
    Bls12381G2Affine::from_bytes(raw)
}

#[contract]
pub struct Groth16Verifier;

#[contractimpl]
impl Groth16Verifier {
    /// Stores the VK; refuses one without IC or with a point outside its subgroup.
    pub fn __constructor(env: Env, vk: VerificationKey) -> Result<(), VerifierError> {
        let bls = env.crypto().bls12_381();
        if vk.ic.is_empty()
            || !bls.g1_is_in_subgroup(&vk.alpha)
            || !bls.g2_is_in_subgroup(&vk.beta)
            || !bls.g2_is_in_subgroup(&vk.gamma)
            || !bls.g2_is_in_subgroup(&vk.delta)
            || vk.ic.iter().any(|p| !bls.g1_is_in_subgroup(&p))
        {
            return Err(VerifierError::VkParseError);
        }
        env.storage().instance().set(&KEY_VK, &vk);
        proofbridge_core::ttl::extend_instance(&env);
        Ok(())
    }

    /// Verifies a proof against the stored VK; `Ok(())` only when the pairing check holds.
    pub fn verify_proof(
        env: Env,
        public_inputs: Bytes,
        proof_bytes: Bytes,
    ) -> Result<(), VerifierError> {
        proofbridge_core::ttl::extend_instance(&env);
        let vk: VerificationKey = env
            .storage()
            .instance()
            .get(&KEY_VK)
            .ok_or(VerifierError::VkNotSet)?;
        if proof_bytes.len() != PROOF_BYTES {
            return Err(VerifierError::ProofParseError);
        }
        let n = vk.ic.len() - 1;
        if public_inputs.len() != n * 32 {
            return Err(VerifierError::BadInputCount);
        }

        // vk_x = IC[0] + Σ IC[i+1]·input[i], one MSM.
        let r = U256::from_be_bytes(&env, &Bytes::from_array(&env, &R_BE));
        let mut scalars: Vec<Bls12381Fr> = Vec::new(&env);
        for i in 0..n {
            let v = U256::from_be_bytes(&env, &public_inputs.slice(i * 32..(i + 1) * 32));
            if v >= r {
                return Err(VerifierError::NonCanonicalInput);
            }
            scalars.push_back(Bls12381Fr::from_u256(v));
        }
        let bls = env.crypto().bls12_381();
        let mut points = vk.ic.clone();
        let ic0 = points.pop_front_unchecked();
        let vk_x = if n == 0 {
            ic0
        } else {
            bls.g1_add(&ic0, &bls.g1_msm(points, scalars))
        };

        let a = g1(&proof_bytes, 0);
        let b = g2(&proof_bytes, 96);
        let c = g1(&proof_bytes, 288);
        let lhs = soroban_sdk::vec![&env, -a, vk.alpha, vk_x, c];
        let rhs = soroban_sdk::vec![&env, b, vk.beta, vk.gamma, vk.delta];
        if bls.pairing_check(lhs, rhs) {
            Ok(())
        } else {
            Err(VerifierError::VerificationFailed)
        }
    }

    pub fn get_vk(env: Env) -> Option<VerificationKey> {
        env.storage().instance().get(&KEY_VK)
    }
}
