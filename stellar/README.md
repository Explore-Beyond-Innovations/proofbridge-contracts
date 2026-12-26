# ProofBridge Stellar contracts

The Soroban (Rust) implementation of ProofBridge for the Stellar network.

The protocol, the contract set and the shared rules (fees, timelock, route timing, disputes) are in
the [contracts README](../README.md). This page covers what is specific to Stellar.

## Stellar specifics

* **Authorization.** State-changing calls use Soroban `require_auth` on the acting address (the
  maker, the bridger, the admin). Calls that act for someone take that address as an argument,
  for example `create_ad(creator, …)`, `halt_settlement(maker)` and `dispute(params, filer, …)`.
  `unlock` is permissionless: the proof and the co-signature are the authorization.
* **Root verification.** `unlock` needs the route's root verifier (`counterparty-verifier`). Until
  one is set it fails with `RootVerifierNotSet`.
* **The linked root.** `unlock(params, nullifier_hash, target_root, prev_root, proof, cosig_data)`
  also takes an older root of the same tree. It must be in the escrow's book of accepted roots for
  that chain (`is_root_accepted(chain_id, root)`), else `RootNotAccepted`. The book holds the
  genesis root and every root a trade has paid under; the paid root joins it (`root_acc` event).
  Every tree starts with one fixed genesis entry, appended by `merkle-manager` in its constructor,
  so the first real order is the tree's second entry (`proofbridge_core::genesis`).
* **Clocks (RouteClock).** `lib/proofbridge-core/src/timing.rs` is generated from
  `route-clock/route-clock.json` by `scripts/gen-route-clock.mjs`; do not edit it. On Stellar the
  wait after a refund request (`buffer`) is at least 1 hour and at most 1 day, the same as on EVM.
  There is one limit to collect: `unlock` works strictly before the order's `deadline` on both
  escrows, and after it only inside an extension a dispute granted.
* **Setup.** Every contract is configured by its `__constructor`, inside the transaction that
  creates it, so no contract exists without its admin and there is no `initialize` to call. The
  escrows take `(admin, verifier, merkle_manager, w_native_token, chain_id)`; `merkle-manager`
  `(admin)`; `dispute-manager` `(admin, w_native)`; `bls-key-registry`
  `(admin, chain_id, deploy_env)`; `counterparty-verifier` `(registry)`; the proof verifier its
  verification key, which never changes.
* **Addresses.** Every cross-chain field is a 32-byte `BytesN<32>`: a `C...` contract id or a
  `G...` ed25519 account key, without the strkey encoding.
* **Chain ids.** Stellar has no numeric chain id, so ProofBridge assigns one: `1000001` for
  localnet and `1000002` for testnet (`deploy/src/deploy-env.ts`).

### Tokens

The escrows move every token through the standard Soroban token interface, so three kinds of
asset work the same way:

| Kind | What it is | How the escrow holds it |
| --- | --- | --- |
| `NATIVE` | XLM | Named by the all-`0xEE` sentinel in an order. The escrow pays through the native XLM Stellar Asset Contract, configured as `w_native_token`. |
| `SAC` | A classic issued asset | Through the asset's Stellar Asset Contract. |
| `SEP41` | A Soroban contract token | Through the token contract itself. |

Every non-native deposit checks that the escrow's balance rose by exactly the amount
(`TransferShort` otherwise), so a fee-on-transfer token cannot leave the escrow short.

## Structs

The order as each escrow takes it. From `contracts/order-portal/src/types.rs`:

```rust
pub struct OrderParams {
    pub order_chain_token: BytesN<32>,
    pub ad_chain_token: BytesN<32>,
    pub amount: u128,
    pub bridger: BytesN<32>,
    pub order_recipient: BytesN<32>,
    pub ad_chain_id: u128,
    pub ad_manager: BytesN<32>,
    pub ad_id: String,
    pub ad_creator: BytesN<32>,
    pub ad_recipient: BytesN<32>,
    pub salt: U256,
    pub order_decimals: u32,
    pub ad_decimals: u32,
    pub deadline: u64,
    pub ad_settlement_signer: BytesN<32>,
    pub lp_fee_bps: u32,
    pub protocol_fee_bps: u32,
}
```

From `contracts/ad-manager/src/types.rs`, which names the order chain and its portal instead:

```rust
pub struct OrderParams {
    pub order_chain_token: BytesN<32>,
    pub ad_chain_token: BytesN<32>,
    pub amount: u128,
    pub bridger: BytesN<32>,
    pub order_chain_id: u128,
    pub src_order_portal: BytesN<32>,
    pub order_recipient: BytesN<32>,
    pub ad_id: String,
    pub ad_creator: BytesN<32>,
    pub ad_recipient: BytesN<32>,
    pub salt: U256,
    pub order_decimals: u32,
    pub ad_decimals: u32,
    pub deadline: u64,
    pub ad_settlement_signer: BytesN<32>,
    pub lp_fee_bps: u32,
    pub protocol_fee_bps: u32,
}
```

The escrow adds its own chain id and address to make the canonical 19-field order, the one
`lib/proofbridge-core/src/eip712.rs` hashes:

```rust
pub struct Order {
    pub order_chain_token: [u8; 32],
    pub ad_chain_token: [u8; 32],
    pub amount: u128,
    pub bridger: [u8; 32],
    pub order_chain_id: u128,
    pub order_portal: [u8; 32],
    pub order_recipient: [u8; 32],
    pub ad_chain_id: u128,
    pub ad_manager: [u8; 32],
    pub ad_id_hash: [u8; 32],
    pub ad_creator: [u8; 32],
    pub ad_recipient: [u8; 32],
    pub salt: [u8; 32],
    pub order_decimals: u32,
    pub ad_decimals: u32,
    pub deadline: u64,
    pub ad_settlement_signer: [u8; 32],
    pub lp_fee_bps: u32,
    pub protocol_fee_bps: u32,
}
```

It produces the same EIP-712 hash as the EVM `OrderHash` library for the same values. CI checks
this against `test-vectors/order-hash-v2.json`.

## Contract surface

The functions match the EVM contracts in snake case (`lock_for_order`, `unlock`,
`claim_cancel`, `finalize_cancel`, `claim_refund`, `finalize_refund`, `dispute`,
`finalize_dispute` and so on). The differences:

| Stellar | EVM | Difference |
| --- | --- | --- |
| `set_chain(chain_id, peer)`, `remove_chain(chain_id)` | `setPeerEscrow(chainId, peer)` | Removal is its own call. |
| `set_token_route(ad_token, order_token, order_chain_id)` on ad-manager | `setTokenRoute(localToken, peerChainId, peerToken)` | Argument order. The order-portal takes `(order_token, ad_chain_id, ad_token)`. |
| `set_root_verifier(chain_id, module, sample_root, sample_envelope)`, `unset_root_verifier(chain_id)` | `setRootVerifier(chainId, verifier, sampleRoot, sampleEnvelope)` | Unwiring (the instant brake, which pauses the route) is its own call. |
| `route_paused(chain_id)`, `route_held_until(chain_id)`, `root_verifier_back_at(chain_id)` | `routePaused(chainId)`, `routeHeldUntil(chainId)`, `rootVerifierBackAt(chainId)` | `route_held_until` is `u64::MAX` while the route is paused. |
| `propose_action(fn_name, args)` | `proposeAction(bytes data)` | A proposal is the function name plus its argument list. |
| `claim(recipient, token)` | `claim`, `claimTo` | No `claim_to` on the escrows. |
| `claim_token_to(owner, token, to)` on the module | `claimTo(to)`, `claimTokenTo(token, to)` | The owner is an argument and signs. One call for both: the wrapped native token names the flat credit. The module's own address is refused as `to`. |
| `dispute(params, filer, evidence)` | `dispute(params, evidence)` payable | The objector is an argument and signs; the module pulls the bond from it in the bond's token. |
| `settle_bond(escrow, order_hash, to)` on the module | `settleBond(orderHash, to)` | The escrow passes itself. `to` is `None` to return the bond to the objector. |
| root verifier `is_root_valid(chain_id, root, metadata)` | `isRootValid(chainId, root, metadata)` | The escrow-built envelope is packed bytes: `version(1) ‖ settlement_signer ‖ bridger ‖ order_hash ‖ pinned_slot ‖ alt_slot ‖ opened_at ‖ nullifier ‖ side ‖ prev_root ‖ package`. Soroban has no read-only call: a module may write its own storage, never the escrow's. |
| `append_order_hash(manager, order_hash, side)` | `appendOrderHash(orderHash, side)` | The appender passes itself. |
| `verify_proof(public_inputs, proof_bytes)` | `verify(proof, publicInputs)` | The key is fixed at deploy, not compiled in. |

The timelock is the same on both chains: `activate_timelock`, `propose_action`, `cancel_action`,
`timelock_active` and `timelock_eta`, with a 24-hour delay (7 days for `set_root_verifier`,
`set_manager` and `set_key_registry`: the longest a trade can take to end) and a 14-day grace
(`lib/proofbridge-core/src/timelock.rs`).

Unwiring a route's root verifier pauses the route: no new order or lock is taken on it until a
verifier is back, its unlocks fail closed, and no cancel, refund or dispute on it finalizes until a
verifier is back and 24 hours more have passed. In that time an
objection is still accepted and a standing "yes" can still be collected. Putting a verifier onto a
paused route waits 7 days, or 24 hours with a sample the verifier accepts: a root from the escrow's
book and the envelope of the unlock that paid under it. A zero root means no sample. A sample that
fails is refused, never treated as none. A live route waits 7 days either way.

### Agent account

`agent-account` is a maker's Soroban custom account: an authorization gateway that holds no funds.
The maker makes the ad from their own wallet and names the account its operator
(`set_ad_operator`); the account is never an ad's maker (sandbox plan 03), and an agent's lock
names the owner's wallet as the ad's creator.

* The **owner** (any `G...` or `C...` address) calls the account's own functions: `call` (with an
  optional payment, so the account can object to a refund request and post the bond), `sweep`, `batch`,
  and the setters (`set_targets`, `set_policy`, `set_account_limit`, `revoke_agent`).
* An **agent** signs the Soroban auth payload. The account's `__check_auth` lets it make only calls
  that fit its policy: a pinned escrow, the allowed action, and lock arguments inside the policy's
  token lists, per-order cap and settlement identity. `revoke_agent` is instant.
* The v1 guard rail is retired to `stellar/archives/agent-account-v1`.
* The account is owner-upgradeable (`upgrade`).

## Project structure

```text
stellar/
├── contracts/
│   ├── ad-manager/             # The maker's leg: ads, locks, the bridger's unlock, cancel requests, objections
│   ├── order-portal/           # The bridger's leg: deposits, the maker's unlock, refund requests, objections
│   ├── merkle-manager/         # Poseidon2 MMR of order leaves
│   ├── verifier/               # UltraHonk verifier, key passed at deploy
│   ├── counterparty-verifier/  # Root verifier: the parties' BLS co-signature
│   ├── bls-key-registry/       # BLS key slots per account
│   ├── dispute-manager/        # Objections: the bond, the arbiter's yes or no, the extension
│   ├── objection-fund/         # The bond money for objections filed for an offline party, under caps
│   ├── agent-account/          # The maker's custody account and agent policy
│   └── test-token/             # SEP-41 token for tests and localnet
├── lib/
│   └── proofbridge-core/       # Shared code (below)
├── tests/
│   ├── integration_test.rs     # Cross-contract tests with real proofs
│   └── fixtures/
│       ├── generate_fixtures.ts
│       └── package.json
├── deploy/                     # Deploy CLI (runs from the ProofBridge monorepo)
├── src/lib.rs
└── Cargo.toml                  # Workspace
```

The generated fixtures (proofs, public inputs, `vk`, `test_params.json`) are written into
`tests/fixtures/` and are not committed.

### proofbridge-core

The library both escrows (and several other contracts) use:

| Module | What it holds |
| --- | --- |
| `escrow_ops` | What both escrows do the same way: admin, payouts, the termination core. Its `Fault` enum is the one error type the crate returns; each escrow maps it into its own error enum. |
| `escrow_storage`, `escrow_events` | The storage and events both escrows share. |
| `eip712` | The domain separator and the 19-field order hash. |
| `token` | `BytesN<32>` to `Address` conversion, the native sentinel, transfers with the exact-amount check. |
| `cross_contract` | Clients for the merkle-manager and the verifier. |
| `types` | Shared types: `Status`, `RouteTiming`, `DisputeParams`, `BondConfig`, order and claim records. |
| `timelock`, `timing`, `dispute`, `fees` | The admin delay, route-timing bounds, dispute bounds and bond rule, the fee split. Each mirrors its EVM library. |
| `decimal_scaling` | Scaling amounts between the two chains' decimals. |
| `rate_limit` | Token-bucket volume accounting for the agent account. |
| `secp` | secp256k1 recovery to an EVM address, shared by the key registry and the agent account. |
| `auth` | Small auth helpers. |
| `ttl` | Storage TTL policy. |

## Build

You need Rust with the `wasm32v1-none` target and the Stellar CLI. CI uses Stellar CLI `v28.0.0`.
Build each package from `stellar/`, as CI does (`.github/workflows/stellar-contracts.yml`):

```bash
cd stellar
rustup target add wasm32v1-none

for pkg in ad-manager order-portal merkle-manager verifier counterparty-verifier \
           agent-account bls-key-registry dispute-manager groth16-verifier objection-fund; do
  stellar contract build --optimize --package "$pkg"
done
```

The WASMs land in `target/wasm32v1-none/release/`. `--optimize` runs wasm-opt; the metering test
in the integration suite fails on unoptimized builds.

## Tests

Several tests load the built WASMs and circuit artifacts, so build first. The circuits come from
[proofbridge-circuits](https://github.com/Explore-Beyond-Innovations/proofbridge-circuits), checked
out at the commit in [`CIRCUITS_COMMIT`](../CIRCUITS_COMMIT), next to this repo as
`../proof_circuits`. From the repo root:

```bash
scripts/build_circuits.sh ../proof_circuits/events-noir           # the UltraHonk vk the fixture generator copies
scripts/build_circuits.sh stellar/contracts/verifier/tests --prove # the verifier's own test circuit
pnpm install --frozen-lockfile                                     # fixture generator dependencies
```

Then, from `stellar/`:

```bash
cargo fmt --all -- --check

# Unit tests, every contract and proofbridge-core
cargo test --workspace --exclude proofbridge-stellar

# Order-hash parity against the shared vectors
cargo test -p ad-manager -p order-portal order_hash_parity -- --nocapture

# Generate the proof fixtures, then run the integration suite
(cd tests/fixtures && npx tsx generate_fixtures.ts)
cargo test --test integration_test -- --nocapture

# The unlock compute-cost gate on its own
cargo test --test integration_test test_unlock_metering -- --nocapture
```

The integration suite deploys the contracts into the Soroban test environment and runs them with
real proofs. It covers the lock and unlock on both legs, nullifier replay, the co-signature gate,
pause rules, payouts and credits, slot pinning and re-pinning, the refund request and its wait on
both chains, the maker's halt, key-registry kills and migrations, route timing, objections and
bonds, and the metering ceilings. `tests/scenarios/dispute_extension.rs` holds one test for every
scenario in `evm/test/DisputeExtension.t.sol`, the drivers for the shared fixtures
(`test-vectors/dispute-scenarios.json`, `joint-outcomes-two-clock.json`, the `bondRouting` rows of
`dispute.json`), and the storage-lifetime checks for a dispute's records.

## Deploy

The deploy CLI is in [`deploy/`](./deploy/README.md). Like the EVM one, it depends on a manifest
schema package that lives in the ProofBridge monorepo, so deploys run from there. It writes the
chain's manifest to `stellar/deployments/<chainId>.json` (testnet:
`stellar/deployments/1000002.json`). Manifests are not committed.

## Dependencies

From `Cargo.toml`:

* **soroban-sdk** `28.0.0-rc.1`
* **soroban-poseidon**: Poseidon2 for the MMR (pinned git revision)
* **ultrahonk_soroban_verifier**: on-chain UltraHonk verification (pinned git revision)
* **stellar-tokens**: the fungible token base, used by `test-token` (pinned git revision)
* **stellar-strkey** `0.0.16`: strkey encoding and decoding
