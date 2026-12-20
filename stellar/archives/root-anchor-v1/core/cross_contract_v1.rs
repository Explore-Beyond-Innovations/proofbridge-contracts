//! Retired from `proofbridge-core::cross_contract` with the root anchor (two-clock migration):
//! the escrows' anchor client, the event-leaf domains and the event-claim public inputs. Kept for
//! reference; not part of the workspace and not compiled.

/// The authenticator for unilateral-event proofs (2.3f): is this root of the source chain
/// notarized and past its delay? Consumers never learn who signs. `anchored_at` (0 when not
/// anchored) lets a consumer that needs a longer age than the route's delay apply its own.
#[allow(dead_code)]
#[contractclient(name = "RootAnchorClient")]
pub trait RootAnchorInterface {
    fn is_anchored(env: Env, source_chain_id: u128, root: BytesN<32>) -> bool;
    fn anchored_at(env: Env, source_chain_id: u128, root: BytesN<32>) -> u64;
    fn anchor_delay(env: Env, source_chain_id: u128) -> u64;
}

/// What an MMR leaf records, and the proof's last public input. ORDER/AD are deposits (the side
/// the leaf is unlocked on) and prove the trade secret; the rest are event claims and prove none.
/// Always a contract constant, never an argument. Mirrors `Side` in proofbridge-mmr.
pub const LEAF_DOMAIN_ORDER: u32 = 0;
pub const LEAF_DOMAIN_AD: u32 = 1;
pub const LEAF_DOMAIN_CANCEL: u32 = 2;
pub const LEAF_DOMAIN_SETTLED: u32 = 3;
pub const LEAF_DOMAIN_REGISTERED: u32 = 4;
/// The primary's ruling that the bridger forfeits (2.3g). Its own domain because the follower must
/// distinguish "refund the bridger" (CANCEL) from "pay the maker", and those are the only two
/// actions a dispute can ask of it.
pub const LEAF_DOMAIN_FORFEIT: u32 = 5;

/// Public inputs for an event claim: `[0, subject % r, target_root, domain]` (128 bytes). No secret,
/// so the nullifier is zero; `domain` is a `LEAF_DOMAIN_*` event constant fixed by the caller.
pub fn build_event_public_inputs(
    env: &Env,
    target_root: &BytesN<32>,
    subject: &BytesN<32>,
    domain: u32,
) -> Bytes {
    // Infallible, and typed that way: the event path's nullifier slot is a literal zero, its root is
    // anchored-checked by every caller before this runs, and the subject is reduced below. A
    // `Result` here would be one no caller could ever take, which is how a catch-all arm ends up
    // silently swallowing a fault added later.
    let subject_mod = field_mod(subject);

    let mut domain_word = [0u8; 32];
    domain_word[28..].copy_from_slice(&domain.to_be_bytes());

    let mut inputs = Bytes::new(env);
    inputs.append(&Bytes::from_slice(env, &[0u8; 32]));
    inputs.append(&Bytes::from_slice(env, &subject_mod.to_array()));
    inputs.append(&Bytes::from_slice(env, &target_root.to_array()));
    inputs.append(&Bytes::from_slice(env, &domain_word));
    inputs
}

/// The route's anchor delay for `source_chain_id`: the floor before a root from there is usable
/// here. Read by the primary's cancel grace (#422); `None` when the anchor cannot answer, which the
/// caller turns into a refusal — never a shorter wait.
pub fn anchor_delay(env: &Env, anchor: &Address, source_chain_id: u128) -> Option<u64> {
    RootAnchorClient::new(env, anchor)
        .try_anchor_delay(&source_chain_id)
        .ok()
        .and_then(|r| r.ok())
}

/// True iff the anchor module has notarized `root` for `source_chain_id` and its delay has passed.
/// A failed call (a mis-wired address, a trap) is a typed `false`, never a host error on the
/// consumer's refund path.
pub fn is_anchored(env: &Env, anchor: &Address, source_chain_id: u128, root: &BytesN<32>) -> bool {
    matches!(
        RootAnchorClient::new(env, anchor).try_is_anchored(&source_chain_id, root),
        Ok(Ok(true))
    )
}

