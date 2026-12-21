//! MerkleManager Contract for Stellar/Soroban
//!
//! This contract manages order hashes for the ProofBridge protocol using a
//! Merkle Mountain Range (MMR) data structure with Poseidon2 hashing.
//!
//! ## Usage
//!
//! 1. Deploy and initialize the contract with an admin address
//! 2. Admin sets the AdManager and OrderPortal contracts as a managers
//! 3. AdManager contract And OrderPortal contracts call `append_order_hash` to add order hashes
//! 4. Anyone can query `get_root`, `get_width`, etc.

#![no_std]

mod errors;
mod mmr;
mod storage;

use errors::MerkleError;
use proofbridge_core::genesis::{GENESIS_ORDER_HASH, GENESIS_SIDE};
use soroban_sdk::{
    contract, contractevent, contractimpl, Address, Bytes, BytesN, Env, IntoVal, Symbol, Vec,
};

soroban_sdk::contractmeta!(
    key = "Description",
    val = "ProofBridge MerkleManager: the append-only tree of deposits and outcomes"
);
soroban_sdk::contractmeta!(
    key = "source_repo",
    val = "github:Explore-Beyond-Innovations/proofbridge-contracts"
);

// =============================================================================
// Events
// =============================================================================

#[contractevent(topics = ["adm_start"], data_format = "single-value")]
pub struct AdminTransferStarted {
    #[topic]
    pub from: Address,
    pub to: Address,
}

#[contractevent(topics = ["adm_done"], data_format = "single-value")]
pub struct AdminTransferred {
    #[topic]
    pub from: Address,
    pub to: Address,
}

#[contractevent(topics = ["mgr_upd"], data_format = "single-value")]
pub struct ManagerUpdated {
    #[topic]
    manager: Address,
    status: bool,
}

// Self-verifying core; width/size stay readable via the view functions.
#[contractevent(topics = ["mmr_add"], data_format = "vec")]
pub struct MmrAppend {
    #[topic]
    leaf_index: u128,
    order_hash: BytesN<32>,
    side: u32,
    root: BytesN<32>,
}

// =============================================================================
// Contract Definition
// =============================================================================

/// MerkleManager Contract
///
/// Manages order hashes using a Merkle Mountain Range (MMR) with Poseidon2.
#[contract]
pub struct ProofBridgeMerkleManagerContract;

#[contractimpl]
impl ProofBridgeMerkleManagerContract {
    // =========================================================================
    // Initialization
    // =========================================================================

    /// Initialize the contract with an admin address.
    ///
    /// Can only be called once. The admin can set managers who are
    /// authorized to append order hashes.
    pub fn initialize(env: Env, admin: Address) -> Result<(), MerkleError> {
        if storage::is_initialized(&env) {
            return Err(MerkleError::AlreadyInitialized);
        }

        // Validate admin address
        if admin == env.current_contract_address() {
            return Err(MerkleError::ZeroAddress);
        }

        // Store admin
        storage::set_admin(&env, &admin);

        // Mark as initialized
        storage::set_initialized(&env);

        // The genesis entry: the tree never starts empty, so the first real order has an older
        // root to link to. Through the normal append, so the event fires and a replay sees it.
        let order_hash = BytesN::from_array(&env, &GENESIS_ORDER_HASH);
        let hasher = &mut mmr::Hasher::new(&env);
        let leaf = mmr::encode_leaf(&env, hasher, &order_hash, GENESIS_SIDE);
        let leaf_index = mmr::append(&env, hasher, &leaf);
        MmrAppend {
            leaf_index,
            order_hash,
            side: GENESIS_SIDE,
            root: storage::get_root(&env),
        }
        .publish(&env);

        // Extend TTL
        storage::extend_instance_ttl(&env);

        Ok(())
    }

    // =========================================================================
    // Admin Functions
    // =========================================================================

    pub fn transfer_admin(env: Env, to: Address) -> Result<(), MerkleError> {
        let admin = storage::get_admin(&env).ok_or(MerkleError::NotInitialized)?;
        admin.require_auth();
        match proofbridge_core::timelock::nominate(
            &env,
            &admin,
            storage::get_pending_admin(&env),
            to.clone(),
        ) {
            Some(p) => storage::set_pending_admin(&env, &p),
            None => storage::clear_pending_admin(&env),
        }
        AdminTransferStarted { from: admin, to }.publish(&env);
        Ok(())
    }

    pub fn accept_admin(env: Env) -> Result<(), MerkleError> {
        let pending = storage::get_pending_admin(&env).ok_or(MerkleError::NotPendingAdmin)?;
        pending.require_auth();
        let old = storage::get_admin(&env).ok_or(MerkleError::NotInitialized)?;
        storage::set_admin(&env, &pending);
        storage::clear_pending_admin(&env);
        proofbridge_core::timelock::accept_handover(&env).map_err(timelock_error)?;
        AdminTransferred {
            from: old,
            to: pending,
        }
        .publish(&env);
        Ok(())
    }

    // ── the 24-hour delay (#586) ─────────────────────────────────────────

    /// Close the setup bypass for good. Admin only; not itself delayed.
    pub fn activate_timelock(env: Env) -> Result<(), MerkleError> {
        let admin = storage::get_admin(&env).ok_or(MerkleError::NotInitialized)?;
        admin.require_auth();
        proofbridge_core::timelock::activate(&env).map_err(timelock_error)?;
        storage::extend_instance_ttl(&env);
        Ok(())
    }

    /// Queue a timelocked call: its function name and its exact argument list. Admin only; closes
    /// the bypass if still open. Executable by anyone after its delay
    /// (`timelock::delay_of`) by calling the function itself.
    pub fn propose_action(
        env: Env,
        fn_name: Symbol,
        args: Bytes,
    ) -> Result<BytesN<32>, MerkleError> {
        let admin = storage::get_admin(&env).ok_or(MerkleError::NotInitialized)?;
        admin.require_auth();
        let id =
            proofbridge_core::timelock::propose(&env, fn_name, args).map_err(timelock_error)?;
        storage::extend_instance_ttl(&env);
        Ok(id)
    }

    /// Drop a pending proposal. Admin only.
    pub fn cancel_action(env: Env, id: BytesN<32>) -> Result<(), MerkleError> {
        let admin = storage::get_admin(&env).ok_or(MerkleError::NotInitialized)?;
        admin.require_auth();
        proofbridge_core::timelock::cancel(&env, id).map_err(timelock_error)
    }

    pub fn timelock_active(env: Env) -> bool {
        proofbridge_core::timelock::is_active(&env)
    }

    /// The earliest execution time of a pending proposal; 0 = none.
    pub fn timelock_eta(env: Env, id: BytesN<32>) -> u64 {
        proofbridge_core::timelock::eta(&env, &id)
    }

    /// Set or unset a manager.
    ///
    /// Only the admin can call this function. Managers are authorized
    /// to append order hashes to the MMR. No pause of its own: every escrow
    /// path that appends (a deposit, a lock) is gated by that escrow's pause.
    /// A non-escrow appender, if one is ever added, has
    /// `set_manager(appender, false)` as its brake.
    pub fn set_manager(env: Env, manager: Address, status: bool) -> Result<(), MerkleError> {
        if !storage::is_initialized(&env) {
            return Err(MerkleError::NotInitialized);
        }

        // #586: an escrow appender changes only through `set_escrow_appender`, under the delay.
        if storage::is_escrow_appender(&env, &manager) {
            return Err(MerkleError::EscrowAppender);
        }
        // Adding a (non-escrow) appender goes through the timelock; removing one is its brake, instant,
        // and voids any pending re-add.
        let admin = storage::get_admin(&env).ok_or(MerkleError::NotInitialized)?;
        proofbridge_core::timelock::gate_unless(
            &env,
            &admin,
            !status,
            "set_manager",
            (manager.clone(), status).into_val(&env),
            proofbridge_core::timelock::brake_key(
                &env,
                "set_manager",
                manager.clone().into_val(&env),
            ),
        )
        .map_err(timelock_error)?;

        // Set manager status
        storage::set_manager(&env, &manager, status);

        // Emit event
        ManagerUpdated {
            manager: manager.clone(),
            status,
        }
        .publish(&env);

        // Extend TTL
        storage::extend_instance_ttl(&env);

        Ok(())
    }

    /// #586: add or remove an escrow as an appender. Both ways go through the timelock: an escrow's
    /// exits append leaves, so an instant removal would be an instant freeze of its cancels, refunds
    /// and dispute finalizes.
    pub fn set_escrow_appender(
        env: Env,
        escrow: Address,
        enabled: bool,
    ) -> Result<(), MerkleError> {
        let admin = storage::get_admin(&env).ok_or(MerkleError::NotInitialized)?;
        if proofbridge_core::timelock::is_active(&env) {
            return Err(MerkleError::WiredAtDeploy);
        }
        admin.require_auth();
        storage::set_escrow_appender(&env, &escrow, enabled);
        storage::set_manager(&env, &escrow, enabled);
        ManagerUpdated {
            manager: escrow,
            status: enabled,
        }
        .publish(&env);
        storage::extend_instance_ttl(&env);
        Ok(())
    }

    /// #586: whether `addr` is an escrow appender (managed only under the delay).
    pub fn is_escrow_appender(env: Env, addr: Address) -> bool {
        storage::is_escrow_appender(&env, &addr)
    }

    // =========================================================================
    // Core Functions
    // =========================================================================

    /// Append an order hash to the MMR.
    ///
    /// Only authorized managers can call this function.
    /// Returns true on success.
    pub fn append_order_hash(
        env: Env,
        manager: Address,
        order_hash: BytesN<32>,
        side: u32,
    ) -> Result<bool, MerkleError> {
        if !storage::is_initialized(&env) {
            return Err(MerkleError::NotInitialized);
        }

        // Require manager auth
        manager.require_auth();

        // Check manager is authorized
        if !storage::is_manager(&env, &manager) {
            return Err(MerkleError::NotManager);
        }

        // Leaf-side binding: the appended value is poseidon2(orderHash, side); matches the circuit + SDK.
        // `side` is the side the leaf is unlocked on (1 = ad, 0 = order), not the appending contract.
        let hasher = &mut mmr::Hasher::new(&env);
        let leaf = mmr::encode_leaf(&env, hasher, &order_hash, side);
        let leaf_index = mmr::append(&env, hasher, &leaf);

        let root = storage::get_root(&env);

        // Emit event
        MmrAppend {
            leaf_index,
            order_hash,
            side,
            root,
        }
        .publish(&env);

        // Extend TTL
        storage::extend_instance_ttl(&env);

        Ok(true)
    }

    // =========================================================================
    // View Functions
    // =========================================================================

    /// Get the current MMR root.
    pub fn get_root(env: Env) -> BytesN<32> {
        storage::get_root(&env)
    }

    /// Get the root at a specific width (leaf count).
    ///
    /// This allows verification against historical roots.
    pub fn get_root_at_index(env: Env, leaf_index: u128) -> BytesN<32> {
        storage::get_root_at_width(&env, leaf_index).unwrap_or(BytesN::from_array(&env, &[0u8; 32]))
    }

    /// Get the current width (number of leaves).
    pub fn get_width(env: Env) -> u128 {
        storage::get_width(&env)
    }

    /// Get the current size (total number of nodes).
    pub fn get_size(env: Env) -> u128 {
        storage::get_size(&env)
    }

    /// Debugging helper: one stored node hash by MMR position. Not a settlement or recovery path.
    pub fn get_node(env: Env, index: u128) -> BytesN<32> {
        storage::get_node_hash(&env, index).unwrap_or(BytesN::from_array(&env, &[0u8; 32]))
    }

    /// Debugging helper: all current peak hashes (same order as in peak bagging).
    pub fn get_peaks(env: Env) -> Vec<BytesN<32>> {
        mmr::get_peaks(&env)
    }

    /// Reduce a hash mod the BLS12-381 scalar field order r.
    ///
    /// This is useful for ensuring hashes are within the Poseidon2 field.
    pub fn field_mod(env: Env, order_hash: BytesN<32>) -> BytesN<32> {
        mmr::field_mod(&env, &order_hash)
    }

    // =========================================================================
    // Proof Functions
    // =========================================================================

    /// Debugging helper: the inclusion proof for the leaf at MMR position `index`, equal to
    /// `proofbridge-mmr`'s proof for the same leaves. Not a settlement or recovery path: the
    /// relayer builds proofs from its mirror, rebuilt from `mmr_add` events.
    ///
    /// Returns (root, width, peak_bag, siblings).
    pub fn get_merkle_proof(
        env: Env,
        index: u128,
    ) -> (BytesN<32>, u128, Vec<BytesN<32>>, Vec<BytesN<32>>) {
        mmr::get_merkle_proof(&env, index)
    }

    /// Debugging helper: stateless inclusion proof verification. Nothing in the settlement path
    /// calls it; real inclusion is checked inside the circuit.
    ///
    /// Returns true if the proof is valid; panics on invalid proof.
    pub fn verify_inclusion(
        env: Env,
        root: BytesN<32>,
        width: u128,
        index: u128,
        value_hash: BytesN<32>,
        peak_bag: Vec<BytesN<32>>,
        siblings: Vec<BytesN<32>>,
    ) -> bool {
        mmr::verify_inclusion(&env, &root, width, index, &value_hash, &peak_bag, &siblings)
    }

    /// Check if an address is a manager.
    pub fn is_manager(env: Env, addr: Address) -> bool {
        storage::is_manager(&env, &addr)
    }

    /// Get the admin address.
    pub fn get_admin(env: Env) -> Option<Address> {
        storage::get_admin(&env)
    }

    /// Check if the contract is initialized.
    pub fn is_initialized(env: Env) -> bool {
        storage::is_initialized(&env)
    }
}

// =============================================================================
// Tests
// =============================================================================

#[cfg(test)]
mod test;

/// #586: the shared timelock's refusals as this contract's errors.
fn timelock_error(f: proofbridge_core::escrow_ops::Fault) -> MerkleError {
    use proofbridge_core::escrow_ops::Fault::*;
    match f {
        TimelockAlreadyActive => MerkleError::TimelockAlreadyActive,
        TimelockAlreadyProposed => MerkleError::TimelockAlreadyProposed,
        TimelockTooEarly => MerkleError::TimelockTooEarly,
        TimelockBadArgs => MerkleError::TimelockBadArgs,
        TimelockExpired => MerkleError::TimelockExpired,
        TimelockCancelledByBrake => MerkleError::TimelockCancelledByBrake,
        _ => MerkleError::TimelockNotProposed,
    }
}
