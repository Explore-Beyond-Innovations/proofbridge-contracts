//! Scout findings on the CounterpartyVerifier: rows CV-1 and CV-2 of `stellar/tests/scout/README.md`.

#![cfg(test)]

extern crate std;

use super::*;
use soroban_sdk::{testutils::Address as _, Address, Bytes, BytesN, Env};

const LEN: usize = METADATA_LEN as usize;

fn deploy(env: &Env) -> (CounterpartyVerifierClient<'static>, Address) {
    let registry = Address::generate(env);
    let id = env.register(CounterpartyVerifier, (registry.clone(),));
    (CounterpartyVerifierClient::new(env, &id), registry)
}

/// `len` bytes of `fill`, with both version bytes right wherever the envelope is long enough.
fn envelope(env: &Env, len: usize, fill: u8) -> Bytes {
    let mut b = std::vec![fill; len];
    if len > 0 {
        b[0] = ENVELOPE_VERSION;
    }
    if len > VERSION_OFFSET as usize {
        b[VERSION_OFFSET as usize] = METADATA_VERSION;
    }
    Bytes::from_slice(env, &b)
}

/// CV-1: the fixed slice offsets only run on an envelope of exactly 795 bytes. Every other length
/// from 0 to 1,600, and a far larger one, answers "not valid" without trapping, whatever it holds.
#[test]
fn scout_cv1_every_wrong_length_is_not_valid_and_never_traps() {
    let env = Env::default();
    env.cost_estimate().budget().reset_unlimited();
    let (verifier, _) = deploy(&env);
    let root = BytesN::from_array(&env, &[0u8; 32]);
    for len in (0..=1_600).chain([20_000, 64_000]) {
        if len == LEN {
            continue;
        }
        for fill in [0x00u8, 0xFF] {
            let got = verifier.try_is_root_valid(&0, &root, &envelope(&env, len, fill));
            assert_eq!(got, Ok(Ok(false)), "length {len} fill {fill:#x}");
        }
    }
}

/// CV-1: a 795-byte envelope of junk is read in full (every slice is in range) and is not valid.
/// It stops at a comparison, before any curve point is parsed.
#[test]
fn scout_cv1_a_full_length_envelope_of_junk_is_not_valid() {
    let env = Env::default();
    env.cost_estimate().budget().reset_unlimited();
    let (verifier, _) = deploy(&env);
    let mut seed = 0x5eed_c0deu64;
    for case in 0..200 {
        let mut b = std::vec![0u8; LEN];
        // Cases 0 and 1 are all zeros and all ones; the rest are pseudo-random bytes.
        for x in b.iter_mut() {
            seed ^= seed << 13;
            seed ^= seed >> 7;
            seed ^= seed << 17;
            *x = match case {
                0 => 0x00,
                1 => 0xFF,
                _ => seed as u8,
            };
        }
        b[0] = ENVELOPE_VERSION;
        b[VERSION_OFFSET as usize] = METADATA_VERSION;
        // Name the root and chain the junk itself carries, for either side, so those checks pass.
        for side in [SIDE_ORDER, SIDE_AD] {
            let mut e = b.clone();
            e[145] = side;
            let (chain_at, root_at) = if side == SIDE_AD {
                (179, 243)
            } else {
                (195, 275)
            };
            let chain = u128::from_be_bytes(e[chain_at..chain_at + 16].try_into().unwrap());
            let root: [u8; 32] = e[root_at..root_at + 32].try_into().unwrap();
            let got = verifier.try_is_root_valid(
                &chain,
                &BytesN::from_array(&env, &root),
                &Bytes::from_slice(&env, &e),
            );
            assert_eq!(got, Ok(Ok(false)), "case {case} side {side}");
        }
    }
}

/// CV-2: the registry address both unwraps read is written by the constructor, in the transaction
/// that creates the contract, so there is no moment at which it is missing.
#[test]
fn scout_cv2_the_registry_is_there_from_creation() {
    let env = Env::default();
    let (verifier, registry) = deploy(&env);
    assert_eq!(verifier.registry(), registry);
    // The read inside `is_root_valid` is past the length check: reached and harmless here.
    let root = BytesN::from_array(&env, &[0u8; 32]);
    assert_eq!(
        verifier.try_is_root_valid(&0, &root, &envelope(&env, LEN, 0)),
        Ok(Ok(false))
    );
}
