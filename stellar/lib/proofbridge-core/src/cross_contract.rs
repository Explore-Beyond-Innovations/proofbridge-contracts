//! Cross-contract client definitions and helpers for MerkleManager and Verifier.
//!
//! Defines typed `#[contractclient]` traits so contracts can call
//! MerkleManager and Verifier without raw `env.invoke_contract`.

use crate::escrow_ops::Fault;
use soroban_sdk::{contractclient, crypto::bls12_381::Bls12381Fr, Address, Bytes, BytesN, Env};

// =============================================================================
// Client Traits
// =============================================================================

/// Typed interface for cross-contract calls to the MerkleManager contract.
#[allow(dead_code)]
#[contractclient(name = "MerkleManagerClient")]
pub trait MerkleManagerInterface {
    fn append_order_hash(env: Env, manager: Address, order_hash: BytesN<32>, side: u32) -> bool;
    fn get_root(env: Env) -> BytesN<32>;
    fn get_root_at_index(env: Env, leaf_index: u128) -> BytesN<32>;
    fn get_width(env: Env) -> u128;
}

/// Typed interface for the DisputeManager module (2.3g).
///
/// The escrow's whole dependency on it, and the direction is one-way: the escrow calls in, the
/// module never calls back. `escrow` is passed so the module can `require_auth` it — the host then
/// proves the caller's identity, which is why there is no address to spoof.
#[allow(dead_code)]
#[contractclient(name = "DisputeManagerClient")]
pub trait DisputeManagerInterface {
    #[allow(clippy::too_many_arguments)]
    fn open_dispute(
        env: Env,
        escrow: Address,
        order_hash: BytesN<32>,
        peer_chain_id: u128,
        filer: Address,
        evidence: BytesN<32>,
        token: Address,
        amount: u128,
    ) -> u128;
    fn settle_bond(env: Env, escrow: Address, order_hash: BytesN<32>, to: Option<Address>);
    fn extension_window(env: Env, order_hash: BytesN<32>) -> (u64, u64);
    fn outcome_of(
        env: Env,
        order_hash: BytesN<32>,
    ) -> (crate::types::DisputeOutcome, bool, Option<Address>);
    fn initiator_of(env: Env, order_hash: BytesN<32>) -> Option<Address>;
    fn challenge_deadline_of(env: Env, order_hash: BytesN<32>) -> u64;
}

/// Typed interface for cross-contract calls to the Verifier contract.
#[allow(dead_code)]
#[contractclient(name = "VerifierClient")]
pub trait VerifierInterface {
    fn verify_proof(env: Env, public_inputs: Bytes, proof_bytes: Bytes);
}

/// Typed interface for the pluggable root-authentication seam.
#[allow(dead_code)]
#[contractclient(name = "RootVerifierClient")]
pub trait RootVerifierInterface {
    fn is_root_valid(env: Env, source_chain_id: u128, root: BytesN<32>, metadata: Bytes) -> bool;
}

/// The one registry read the escrows make (2.3c D2): a live, unexpired key slot.
#[allow(dead_code)]
#[contractclient(name = "KeyRegistryClient")]
pub trait KeyRegistryInterface {
    fn has_usable_slot(env: Env, account: BytesN<32>) -> bool;
    fn is_approved_maker(env: Env, account: BytesN<32>, maker: BytesN<32>) -> bool;
    fn commitment_at(env: Env, account: BytesN<32>, slot_id: u32) -> BytesN<32>;
    fn repin_approval(env: Env, account: BytesN<32>, order_hash: BytesN<32>) -> (u32, u32, u64);
}

// =============================================================================
// MerkleManager Helpers
// =============================================================================

/// Append an order hash to the MerkleManager.
pub fn append_to_merkle(
    env: &Env,
    merkle_manager: &Address,
    order_hash: &BytesN<32>,
    side: u32,
) -> Result<(), Fault> {
    let client = MerkleManagerClient::new(env, merkle_manager);
    client
        .try_append_order_hash(&env.current_contract_address(), order_hash, &side)
        .map_err(|_| Fault::MerkleAppendFailed)?
        .map_err(|_| Fault::MerkleAppendFailed)?;
    Ok(())
}

/// Get the current root from MerkleManager.
pub fn get_merkle_root(env: &Env, merkle_manager: &Address) -> BytesN<32> {
    MerkleManagerClient::new(env, merkle_manager).get_root()
}

/// Get a historical root from MerkleManager at a specific width.
pub fn get_merkle_root_at_index(env: &Env, merkle_manager: &Address, index: u128) -> BytesN<32> {
    MerkleManagerClient::new(env, merkle_manager).get_root_at_index(&index)
}

/// Get the current width (leaf count) from MerkleManager.
pub fn get_merkle_width(env: &Env, merkle_manager: &Address) -> u128 {
    MerkleManagerClient::new(env, merkle_manager).get_width()
}

// =============================================================================
// Verifier Helper
// =============================================================================

/// Verify a ZK proof via cross-contract call to the Verifier contract.
pub fn verify_proof(
    env: &Env,
    verifier: &Address,
    public_inputs: &Bytes,
    proof_bytes: &Bytes,
) -> Result<(), Fault> {
    let client = VerifierClient::new(env, verifier);
    client
        .try_verify_proof(public_inputs, proof_bytes)
        .map_err(|_| Fault::InvalidProof)?
        .map_err(|_| Fault::InvalidProof)?;
    Ok(())
}

// =============================================================================
// Proof Construction
// =============================================================================

/// Build public inputs for the ZK proof verification.
///
/// The public inputs are ordered as:
/// - nullifier_hash (32 bytes)
/// - order_hash_mod (32 bytes) - order hash reduced mod the BLS12-381 scalar field r
/// - target_root (32 bytes)
/// - chain_flag (32 bytes) - 0 for source/order chain, 1 for destination/ad chain
/// - prev_root (32 bytes) - an older root of the same tree that this escrow already accepted
///
/// Total: 160 bytes (5 x 32-byte field elements)
pub fn build_public_inputs(
    env: &Env,
    nullifier_hash: &BytesN<32>,
    target_root: &BytesN<32>,
    order_hash: &BytesN<32>,
    chain_flag_value: u8,
    prev_root: &BytesN<32>,
) -> Result<Bytes, Fault> {
    // The nullifier and only the nullifier, checked here rather than at each call site so a caller
    // cannot forget. The root is validated before this runs (the co-signed root). The nullifier has
    // no such comparison: it is a *write* key in the replay ledger, which is why it is the one
    // worth guarding.
    if !is_canonical(nullifier_hash) {
        return Err(Fault::NonCanonicalInput);
    }
    // Reduced here, not by a call to the MerkleManager: both are `Bls12381Fr::from_bytes(x).to_bytes()`.
    let order_hash_mod = field_mod(order_hash);

    // Chain flag as bytes32 (big-endian)
    let mut chain_flag = [0u8; 32];
    chain_flag[31] = chain_flag_value;

    let mut inputs = Bytes::new(env);
    inputs.append(&Bytes::from_slice(env, &nullifier_hash.to_array()));
    inputs.append(&Bytes::from_slice(env, &order_hash_mod.to_array()));
    inputs.append(&Bytes::from_slice(env, &target_root.to_array()));
    inputs.append(&Bytes::from_slice(env, &chain_flag));
    inputs.append(&Bytes::from_slice(env, &prev_root.to_array()));

    Ok(inputs)
}

/// What an MMR leaf records, and the proof's last public input: the side the deposit is unlocked
/// on. Always a contract constant, never an argument. Mirrors `Side` in proofbridge-mmr. Domains
/// 2-5 (CANCEL, SETTLED, REGISTERED, FORFEIT) were event leaves read through the notary; they are
/// retired and nothing appends or proves them.
pub const LEAF_DOMAIN_ORDER: u32 = 0;
pub const LEAF_DOMAIN_AD: u32 = 1;

/// `x mod r` for the BLS12-381 scalar field: what the MMR hashes as a leaf's data (the MerkleManager's
/// own `field_mod`). Local, so a consumer with no MerkleManager needs no reference to build inputs.
pub fn field_mod(data: &BytesN<32>) -> BytesN<32> {
    Bls12381Fr::from_bytes(data.clone()).to_bytes()
}

/// Whether `value` is the canonical representative of its field element (2.3h, residual 9).
///
/// Defined as "the reduction is a no-op", so the SDK's own arithmetic is the definition and there is
/// no second copy of the prime anywhere on this side. The EVM twin re-exports the MMR library's
/// constant for the same reason.
///
/// Refuses a malformed public input by name, before the verifier runs. It closes no hole: the
/// Groth16 verifiers on both chains refuse an input at or above r by name, and on the co-signed
/// unlock (metadata v4) the root verifier has already required the nullifier to equal the value
/// both parties signed for that leg, so an alias `n + r` fails there. What it keeps is every input
/// the escrows hand a verifier canonical, should one ever reduce instead of rejecting.
pub fn is_canonical(value: &BytesN<32>) -> bool {
    field_mod(value) == *value
}

/// The one key commitment on every chain: keccak256 of the key's EIP-2537 128-byte form, rebuilt
/// by padding each 48-byte coordinate of the 96-byte key with 16 zero bytes. The registry stores it,
/// owner messages name it, and the counterparty verifier compares both against it.
pub fn key_commitment(env: &Env, pk: &BytesN<96>) -> BytesN<32> {
    let raw = pk.to_array();
    let mut padded = [0u8; 128];
    padded[16..64].copy_from_slice(&raw[..48]);
    padded[80..128].copy_from_slice(&raw[48..]);
    env.crypto()
        .keccak256(&Bytes::from_slice(env, &padded))
        .to_bytes()
}

// =============================================================================
// RootVerifier Helpers
// =============================================================================

/// The escrow's leg in the root verifier's envelope: the order portal consumes the ORDER leaf's
/// nullifier, the ad manager the AD leaf's.
pub const ENVELOPE_SIDE_ORDER: u8 = 0;
pub const ENVELOPE_SIDE_AD: u8 = 1;
/// The order leg's envelope pin: no slot pinned there, the auth's named maker key binds it.
pub const UNPINNED: u32 = u32::MAX;

/// The version of the envelope the escrow builds for the root verifier. Its own number: the
/// co-signature blob the caller supplies carries a separate version, and neither is co-signed.
pub const ENVELOPE_VERSION: u8 = 1;

/// The root verifier's envelope: `version(1) || settlement_signer(32) || bridger(32) ||
/// order_hash(32) || pinned_slot(4) || alt_slot(4) || opened_at(8) || nullifier_hash(32) ||
/// side(1) || prev_root(32) || cosig_data`, what the escrow vouches for. `prev_root` is the older
/// root the unlock named; the parties do not co-sign it. Slot 0 is the account whose settlement key the verifier resolves
/// (the order's `ad_settlement_signer`); `order_hash` is the order being unlocked, which the
/// co-signed auth must name (#433); `nullifier_hash` and `side` are the nullifier the escrow is
/// about to consume and its leg, which the auth must have signed for that leg. `pinned_slot` is the
/// maker's co-signing slot on the ad-chain order and `alt_slot` the slot pinned at lock when a
/// re-pin moved the pin (equal to `pinned_slot` otherwise); the order leg passes `UNPINNED` for
/// both. `opened_at` is when the order opened on this chain: a key that had not expired by then
/// still settles it.
#[allow(clippy::too_many_arguments)]
pub fn is_root_valid(
    env: &Env,
    module: &Address,
    source_chain_id: u128,
    root: &BytesN<32>,
    settlement_signer: &BytesN<32>,
    bridger: &BytesN<32>,
    order_hash: &BytesN<32>,
    pinned_slot: u32,
    alt_slot: u32,
    opened_at: u64,
    nullifier_hash: &BytesN<32>,
    side: u8,
    prev_root: &BytesN<32>,
    cosig_data: &Bytes,
) -> bool {
    let mut metadata = Bytes::from_array(env, &[ENVELOPE_VERSION]);
    metadata.extend_from_slice(&settlement_signer.to_array());
    metadata.extend_from_slice(&bridger.to_array());
    metadata.extend_from_slice(&order_hash.to_array());
    metadata.extend_from_slice(&pinned_slot.to_be_bytes());
    metadata.extend_from_slice(&alt_slot.to_be_bytes());
    metadata.extend_from_slice(&opened_at.to_be_bytes());
    metadata.extend_from_slice(&nullifier_hash.to_array());
    metadata.push_back(side);
    metadata.extend_from_slice(&prev_root.to_array());
    metadata.append(cosig_data);
    RootVerifierClient::new(env, module).is_root_valid(&source_chain_id, root, &metadata)
}

// =============================================================================
// KeyRegistry Helpers
// =============================================================================

/// #464: the registry a root verifier checks co-signatures against, or `None` when it does not
/// answer `registry()` (not a BLS co-signature verifier, so there is nothing to split).
pub fn verifier_registry(env: &Env, verifier: &Address) -> Option<Address> {
    let r = env.try_invoke_contract::<Address, soroban_sdk::Error>(
        verifier,
        &soroban_sdk::Symbol::new(env, "registry"),
        soroban_sdk::Vec::new(env),
    );
    match r {
        Ok(Ok(a)) => Some(a),
        _ => None,
    }
}

/// True iff `account` holds at least one live, unexpired key slot in the registry.
pub fn has_usable_slot(env: &Env, registry: &Address, account: &BytesN<32>) -> bool {
    KeyRegistryClient::new(env, registry).has_usable_slot(account)
}

/// Did `account` approve `maker` to name it as an ad's settlement signer. A failed call (a registry
/// without the entry point, a trap) is a typed `false`, so the escrow's gate fails closed.
pub fn is_approved_maker(
    env: &Env,
    registry: &Address,
    account: &BytesN<32>,
    maker: &BytesN<32>,
) -> bool {
    matches!(
        KeyRegistryClient::new(env, registry).try_is_approved_maker(account, maker),
        Ok(Ok(true))
    )
}

/// Does `slot_id` exist, belong to `account` and stand usable now (`commitment_at` answers)? A
/// failed call is a typed `false`, so the lock and a re-pin fail closed (2.7 plan 12 D7).
pub fn slot_usable(env: &Env, registry: &Address, account: &BytesN<32>, slot_id: u32) -> bool {
    matches!(
        KeyRegistryClient::new(env, registry).try_commitment_at(account, &slot_id),
        Ok(Ok(_))
    )
}

/// The settlement signer's latest re-pin consent for an order: `(from_slot, to_slot, nonce)`.
pub fn repin_approval(
    env: &Env,
    registry: &Address,
    account: &BytesN<32>,
    order_hash: &BytesN<32>,
) -> (u32, u32, u64) {
    KeyRegistryClient::new(env, registry).repin_approval(account, order_hash)
}

/// The dispute's challenge deadline: the clock `finalize_dispute` waits on.
pub fn challenge_deadline_of(env: &Env, manager: &Address, order_hash: &BytesN<32>) -> u64 {
    DisputeManagerClient::new(env, manager).challenge_deadline_of(order_hash)
}
