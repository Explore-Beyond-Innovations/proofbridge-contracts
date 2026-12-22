//! Retired from `proofbridge-core::cross_contract` with the Registrar (two-clock migration): the
//! registration leaf's subject. Kept for reference; not part of the workspace and not compiled.

/// keccak256("ProofBridge.BLSKeyRegistry.RegistrationLeaf.v1")
pub const REG_LEAF_TAG: [u8; 32] = [
    0x11, 0x4c, 0xb0, 0xbc, 0xa6, 0xcb, 0x0f, 0x15, 0xf0, 0x56, 0x60, 0xd6, 0x36, 0x69, 0xbc, 0x00,
    0xcb, 0xd1, 0xd4, 0x2f, 0xc7, 0xac, 0xe7, 0xdf, 0x9d, 0x09, 0x16, 0xb6, 0xff, 0x9a, 0x66, 0x86,
];

/// The subject of a `REGISTERED` leaf (2.1b): the registration an account consents to on its home
/// chain, shaped like the registry's `reg_digest` — it binds the destination chain and registry, so
/// one leaf is good for exactly one registry — with `epoch` in the nonce slot. Byte-identical to
/// `RegistrationSubject.subject` on EVM:
/// `keccak256(TAG ‖ dst_chain_id ‖ dst_registry_id ‖ account32 ‖ bls_commitment ‖ epoch)`, every
/// field 32 bytes big-endian.
pub fn registration_subject(
    env: &Env,
    dst_chain_id: u128,
    dst_registry_id: &BytesN<32>,
    account32: &BytesN<32>,
    bls_commitment: &BytesN<32>,
    epoch: u64,
) -> BytesN<32> {
    let mut chain = [0u8; 32];
    chain[16..].copy_from_slice(&dst_chain_id.to_be_bytes());
    let mut epoch_word = [0u8; 32];
    epoch_word[24..].copy_from_slice(&epoch.to_be_bytes());

    let mut data = Bytes::from_slice(env, &REG_LEAF_TAG);
    data.extend_from_slice(&chain);
    data.extend_from_slice(&dst_registry_id.to_array());
    data.extend_from_slice(&account32.to_array());
    data.extend_from_slice(&bls_commitment.to_array());
    data.extend_from_slice(&epoch_word);
    env.crypto().keccak256(&data).to_bytes()
}

