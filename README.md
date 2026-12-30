# ProofBridge contracts

Smart contracts for the ProofBridge cross-chain settlement protocol. A maker and a bridger trade
directly: each side's funds sit in an escrow on its own chain, and a zero-knowledge proof plus both
parties' BLS co-signature release them. There is no pooled liquidity.

The protocol is built twice, with the same rules on both chains:

| Implementation | Language | Networks today | README |
| --- | --- | --- | --- |
| EVM | Solidity, Foundry | Ethereum Sepolia (chain id `11155111`) | [evm/README.md](./evm/README.md) |
| Stellar | Soroban, Rust | Stellar testnet (ProofBridge chain id `1000002`) | [stellar/README.md](./stellar/README.md) |

Deployed addresses are not listed here. The deploy CLIs write one manifest per chain, at
`evm/deployments/<chainId>.json` and `stellar/deployments/<chainId>.json` (for the networks above,
`evm/deployments/11155111.json` and `stellar/deployments/1000002.json`). The manifests are kept out
of git, so read them from the deploy that produced them.

## How a trade settles

1. The **maker** creates an ad on the `AdManager` of the ad chain and funds it.
2. The **bridger** opens an order on the `OrderPortal` of the order chain and deposits the order
   token (`createOrder`). The deposit appends a leaf to the order chain's MMR.
3. The maker locks the order amount from the ad (`lockForOrder`). The lock appends a leaf to the ad
   chain's MMR.
4. Both parties BLS co-sign one `SettlementAuth` naming both chains' MMR roots. With that
   signature and a ZK proof that the counterparty's leaf is in the counterparty chain's root, each
   side is paid by calling `unlock` on its own chain:
   * `AdManager.unlock` pays the ad token, less the fee, to the bridger's `orderRecipient`;
   * `OrderPortal.unlock` pays the deposit to the maker's `adRecipient`.

If the trade does not finish, each chain ends its own leg by its own clock (cancel on the ad chain,
refund on the order chain), or through a dispute. Both are described below. Neither chain waits for
a message from the other, and no third party attests one chain's state to the other.

## Contracts

Each chain runs the same set. Soroban crates live under `stellar/contracts/`.

| EVM (`evm/src`) | Soroban crate | What it does |
| --- | --- | --- |
| `AdManager` | `ad-manager` | The maker's leg: ads, locks, the bridger's unlock, the cancel clock, disputes. |
| `OrderPortal` | `order-portal` | The bridger's leg: deposits, the maker's unlock, the refund clock. |
| `escrow/EscrowBase` | `proofbridge-core` (`escrow_ops`) | What both escrows share: admin, the order ledger, payouts, the termination core. |
| `MerkleManager` | `merkle-manager` | The chain's Poseidon2 MMR of order leaves. It starts with one fixed genesis entry. |
| `verifiers/EventsGroth16Verifier` | `groth16-verifier` | Groth16 verifier (BLS12-381) for the deposit circuit. |
| `CounterpartyVerifier` | `counterparty-verifier` | The root verifier: checks the parties' aggregate BLS signature over the `SettlementAuth`. |
| `BLSKeyRegistry` | `bls-key-registry` | Maps a 32-byte account id to its BLS key slots. |
| `DisputeManager` | `dispute-manager` | Filing, bonds, the arbiter's ruling and the fallback. |
| `ObjectionFund` | `objection-fund` | Holds the bond money for objections filed for an offline party. An operator key can only tell it to object, inside a per-objection and a per-day cap for each bond token. |
| `wNativeToken` | the native XLM SAC | Wraps the native token so the escrows handle it as a token. |
| `agent/*` | `agent-account` | The maker's custody account and the scoped agent policy. |
| — | `test-token` | A SEP-41 token for tests and localnet. |

Shared Solidity libraries in `evm/src/libraries/` include `ProofBridgeUtils` (the one deployed
library both escrows link: order hashing, lock rules, fees, timelock rules), `AdminTimelock`,
`Timelock`, `TwoStepAdmin`, `RouteTiming`, `Genesis`, `Dispute` and `OrderHash`.

Retired contracts are kept, unbuilt, under `evm/archives/` and `stellar/archives/`: the `RootAnchor`
(a signer set that notarized the other chain's roots) and the `Registrar`. Nothing deployed uses them.

```text
             Ad chain                                  Order chain
  ┌──────────────────────────┐              ┌──────────────────────────┐
  │ AdManager                │   co-signed  │              OrderPortal │
  │  ├─ MerkleManager ───────┼─── roots ────┼─────── MerkleManager ─┤  │
  │  ├─ Verifier             │              │             Verifier ─┤  │
  │  ├─ CounterpartyVerifier │              │ CounterpartyVerifier ─┤  │
  │  │    └─ BLSKeyRegistry  │              │  BLSKeyRegistry ─┘    │  │
  │  └─ DisputeManager       │              │                          │
  └──────────────────────────┘              └──────────────────────────┘
```

Each escrow names its peer on the other chain (`setPeerEscrow`, or `set_chain` on Stellar), so it
only accepts orders and proofs that name that peer.

### AdManager

Ads and the maker's controls:

| Function | Notes |
| --- | --- |
| `createAd(bytes32 salt, address adToken, uint256 initialAmount, uint256 orderChainId, bytes32 adRecipient, bytes32 settlementSigner)` | Payable. Needs a token route to `orderChainId` and a settlement signer registered in the key registry. Returns the ad id: a UUID worked out from the maker and the salt, so nobody can take it first (`AdId.derive`). |
| `fundAd(string adId, uint256 amount)` | Payable. Adds liquidity. |
| `withdrawFromAd(string adId, uint256 amount, address to)` | Unlocked balance only. |
| `closeAd(string adId, address to)` | Refused while any amount is locked. |
| `setSettlementSigner(string adId, bytes32 identity)` | Re-points the ad's co-signing account. Open orders keep the signer in their own hash. |
| `haltSettlement()` / `resumeSettlement()` | The maker's halt: while set, no new order can be locked on the maker's ads. Orders already locked still pay. |

Order lifecycle:

| Function | Notes |
| --- | --- |
| `lockForOrder(OrderParams params, uint32 signerSlot) returns (bytes32 orderHash)` | Locks the amount, pins the settlement signer's key slot (which must be usable now) and appends the leaf. |
| `unlock(OrderParams params, bytes32 nullifierHash, bytes32 targetRoot, bytes32 prevRoot, bytes proof, bytes cosigData)` | Pays the bridger. Accepted strictly before `deadline`, or inside a granted extension. `prevRoot` is an older root the escrow already accepts (see the linked root). |
| `repinOrder(OrderParams params)` | Moves an open order's pinned slot, with the signer's consent recorded in the key registry. Once per order; the old slot keeps working for that order. |

Refund and objection:

| Function | Notes |
| --- | --- |
| `claimCancel(OrderParams params)` | From the deadline, anyone may open the refund request. The wait is `buffer` from the request. |
| `finalizeCancel(OrderParams params)` | Once the wait is over and nobody objected, releases the lock back to the ad. |
| `dispute(OrderParams params, bytes32 evidence)` | Payable (the bond). Anyone may object to an open request before its wait ends. With no request open yet, it opens one in the same call. |
| `finalizeDispute(OrderParams params)` | Once the dispute is over, releases the lock back to the ad and routes the bond. |

Admin, on the AdManager only: `setKeyRegistry`, `setProtocolFeePool`,
`setFeeBps(uint16 lpBps, uint16 protocolBps)` and `setDisputeManager`. Views include
`availableLiquidity`, `cancelFinalizesAt` and `disputeFinalizesAt`.

### OrderPortal

| Function | Notes |
| --- | --- |
| `createOrder(OrderParams params) returns (bytes32 orderHash)` | Payable. The caller must be `params.bridger`. Pulls the deposit and appends the leaf. |
| `unlock(OrderParams params, bytes32 nullifierHash, bytes32 targetRoot, bytes32 prevRoot, bytes proof, bytes cosigData)` | Pays the maker. Accepted strictly before `deadline`, or inside a granted extension. |
| `claimRefund(OrderParams params)` | From the deadline, anyone may open the refund request. The wait is `buffer` from the request. |
| `finalizeRefund(OrderParams params)` | Once the wait is over and nobody objected, refunds the deposit to the bridger. `refundOpensAt` gives the time. |
| `dispute(OrderParams params, bytes32 evidence)` | Payable (the bond). Anyone may object to an open request before its wait ends. With no request open yet, it opens one in the same call. |
| `finalizeDispute(OrderParams params)` | Once the dispute is over, refunds the deposit to the bridger and routes the bond. |

Admin, on the OrderPortal only: `setDisputeManager`.

The OrderPortal runs its own clock. It reads nothing from the AdManager.

### Shared by both escrows

From `EscrowBase`:

* Admin: `pause()` / `unpause()`, `setPeerEscrow(uint256 chainId, bytes32 peer)`,
  `setRootVerifier(uint256 chainId, address verifier)`,
  `setTokenRoute(address localToken, uint256 peerChainId, bytes32 peerToken)`,
  `removeTokenRoute(address localToken, uint256 peerChainId)`,
  and `setRouteTiming(uint256 chainId, RouteTiming.Timing timing)`.
* Payouts: a payout that fails is credited instead. The recipient takes it with
  `claim(address recipient, address token)` or `claimTo(address token, address to)`.
* The book of accepted roots: `isRootAccepted(uint256 chainId, bytes32 root)`.
* A pause stops entries only (`createAd`, `fundAd`, `lockForOrder`, `createOrder`). Every exit stays open.

Storage names:

| Name | Where | Holds |
| --- | --- | --- |
| `peerEscrow[chainId]` | both | The peer escrow's 32-byte id. Zero means the chain is not supported. |
| `tokenRoute[localToken][peerChainId]` | both | The peer chain's token id. |
| `orders(orderHash)` | both | `(status, timingVersion, registryEpoch, pinnedSlot)` |
| `orderLock(orderHash)` | both | `(lockedAt, pinnedSlot, prevSlot, repinned)`: the rest of the order record, as Stellar's `get_order` returns it. All 0 for no leg; the last three 0 on the OrderPortal. |
| `nullifierUsed[nullifierHash]` | both | Consumed nullifiers. |
| `inFlightOf[account]` | both | Open legs per account. The key registry reads it before a revoke. |
| `claimable[recipient][token]` | both | Credited payouts. |
| `timingVersion[chainId]`, `routeTimingAt[chainId][version]` | both | Versioned route timing. |
| `claims[orderHash]` | both | The open refund request and when its wait ends. |
| `ads[adId]` | AdManager | The `Ad` struct. |
| `feeConfig` | AdManager | `(pool, lpBps, protocolBps)` |
| `halted[maker]` | AdManager | The maker's settlement halt. |
| `keyRegistry`, `registryEpoch`, `registryAt[epoch]` | AdManager | The key registry, and the one each order was locked under. |
| `disputeManager`, `disputeModuleOf[orderHash]` | both | The dispute module, and the one each objection was filed under. |

Order status runs `None → Open → Claimed → Disputed`, and ends as `Filled` (an unlock paid the
recipient) or `Cancelled` (the funds went back to their owner). Both are terminal.

### MerkleManager

A Poseidon2 Merkle Mountain Range of order leaves. A leaf is `poseidon2(orderHash mod p, side)`,
where `side` is the leaf domain (below).

Every tree starts with the same **genesis entry**, appended when the MerkleManager is created:
order hash `keccak256("ProofBridge.genesis")`, side `255` (no escrow proves that side, so it can
never be claimed). The root of that one-entry tree is a constant on both chains
(`evm/src/libraries/Genesis.sol`, `stellar/lib/proofbridge-core/src/genesis.rs`).

* `appendOrderHash(bytes32 orderHash, uint256 side)`: managers only.
* `getRoot()`, `getRootAtIndex(uint256 leafIndex)`, `getWidth()`, `getSize()`.
* `setEscrowAppender(address escrow, bool enabled)`: adds or removes an escrow as an appender.
  Both directions go through the timelock, because an escrow's exits append leaves.
* `setManager(address account, bool enabled)`: non-escrow appenders (none ships today). Removing one
  is instant. Adding one goes through the timelock.

The EVM and Soroban trees produce the same roots for the same leaves.

### Verifier

Groth16 over BLS12-381. On EVM the verification key is compiled into
`evm/src/verifiers/EventsGroth16Vk.sol` (`scripts/gen-groth16-vk.sh` checks it against the circuit),
so a circuit change means regenerating it. The Soroban `groth16-verifier` takes its key as data at
deploy. A proof is 384 bytes, the same bytes on both chains.

### Root verifier and key registry

`CounterpartyVerifier` is the root verifier each escrow wires per peer chain (`setRootVerifier`).
It reads keys from `BLSKeyRegistry`. Registry limits (`evm/src/BLSKeyRegistry.sol`,
`stellar/contracts/bls-key-registry/src/lib.rs`):

| Constant | Value |
| --- | --- |
| `MAX_ACTIVE_SLOTS` | 5 live key slots per account |
| `GRACE_PERIOD` | 30 days |
| `MAX_REGISTER_TTL` | 7 days (a registration deadline further out is refused) |

Registry changes are authenticated by the owner's wallet signature plus a BLS proof of possession,
not by the caller, so anyone can relay them.

On EVM the owner can also be a contract wallet (`Scheme.Erc1271`): the account is the wallet's
address, and the registry asks it `isValidSignature(digest, sig)` (ERC-1271) over the same EIP-712
digest an EOA owner signs. The call is read-only with no gas cap, and only the exact magic value
`0x1626ba7e` counts as yes. The caller names the scheme; the registry never picks it from the
account's code. The wallet must be deployed first (ERC-6492 is not supported). On Stellar the owner
check already goes through the account, so a multi-signer account needs nothing extra.

## Order struct and EIP-712

The domain is `EIP712Domain(string name, string version)` with `name = "Proofbridge"` and
`version = "1"`. Chain ids and contract addresses are fields of the order instead of the domain.

The order has nineteen fields, hashed in this order (`OrderHash.ORDER_TYPEHASH`, the Soroban
`eip712` module):

```text
Order {
    orderChainToken     // token deposited on the order chain
    adChainToken        // token paid out on the ad chain
    amount              // amount, in the order chain's decimals
    bridger             // the bridger's account
    orderChainId        // order chain id
    orderPortal         // the OrderPortal on the order chain
    orderRecipient      // who the ad chain pays (the bridger's recipient)
    adChainId           // ad chain id
    adManager           // the AdManager on the ad chain
    adId                // the ad (string)
    adCreator           // the maker's custody account on the ad chain
    adRecipient         // who the order chain pays (the maker's recipient)
    salt                // caller-controlled nonce
    orderDecimals       // the order-chain token's decimals
    adDecimals          // the ad-chain token's decimals
    deadline            // unix seconds; the termination clocks run from it
    adSettlementSigner  // the account whose BLS key co-signs for the maker
    lpFeeBps            // the maker's fee, bps (uint16), kept in the ad
    protocolFeeBps      // the protocol's fee, bps (uint16), paid to the fee pool
}
```

Each escrow takes the fields it cannot know from its caller as `OrderParams` and fills in its own
chain id and address, so both legs hash the same order. The per-chain `OrderParams` structs are in
the EVM and Stellar READMEs.

Address-like fields are 32 bytes on both chains. An EVM address is left-padded with zeros; a
Stellar address is its full 32-byte key (`C...` contracts, `G...` accounts).

**Recipient rule.** `orderRecipient` must not be zero and must not equal `adCreator` or
`adSettlementSigner`. Both `createOrder` and `lockForOrder` refuse it (`RecipientIsMaker`), so a
deposit that no lock would accept cannot land.

**Key rule.** The bridger must have a usable settlement key. `createOrder` asks the key registry that
the ad chain's root verifier reads, and refuses the order if there is none (`BridgerNotRegistered`),
because a bridger with no key can never co-sign. A verifier that names no registry is not asked.

## Fees

The bridge fee is taken from the bridger's payout on the ad chain. `lpFeeBps` stays in the maker's
ad and `protocolFeeBps` goes to the fee pool.

* Each share is capped at `MAX_FEE_BPS = 100` (1%) (`evm/src/libraries/ProofBridgeUtils.sol`,
  `stellar/lib/proofbridge-core/src/fees.rs`). A protocol fee above zero needs a pool.
* The fee is in the order hash, so it is fixed at the deposit. `lockForOrder` refuses an order whose
  fees differ from the AdManager's live `feeConfig`.
* The launch split is 30 bps to the maker and 20 bps to the protocol. It is the deploy CLIs'
  default for local deploys (`LP_FEE_BPS` and `PROTOCOL_FEE_BPS` in `evm/deploy/src/deploy-core.ts`
  and `stellar/deploy/src/deploy-core.ts`). Other environments must set it explicitly.
* No refund and no dispute outcome charges a fee.

## Admin timelock

Every contract with admin setters has one two-step admin (`transferAdmin`, then `acceptAdmin`) and a
delay on its setters (`evm/src/libraries/Timelock.sol`,
`stellar/lib/proofbridge-core/src/timelock.rs`):

* Before `activateTimelock()`, the admin calls setters directly, so a fresh chain can be configured.
  Activation is one-way. The first `proposeAction` also activates it.
* After activation, the admin proposes the exact calldata (`proposeAction(bytes)`). Once the delay
  has passed, anyone may send it, for up to 14 days (`GRACE`). The admin can `cancelAction` before
  then. `timelockEta(id)` gives the time a proposal opens.
* Most setters wait `TIMELOCK_DELAY` (24 hours). Three wait `TRUST_DELAY` (7 days), because they
  replace what a payout trusts: `setRootVerifier` (both escrows), `setKeyRegistry` (AdManager) and
  `setManager` (MerkleManager). 7 days is the longest order window (2 days), plus the longest
  refund wait (1 day), plus the longest dispute period (3 days), plus one extension (24 hours): an
  order whose refund is requested at its deadline has ended by then. It is derived from those
  limits, so raising one raises it. A refund may be requested later, with no limit; an order left
  open past the delay is judged by the verifier in force when it settles.
* `pause`, `unpause` and the admin handover stay instant. A handover voids the old admin's proposals.
* Brakes stay instant: unwiring a root verifier, removing a non-escrow appender.
  A brake voids any pending proposal that would undo it.
* Unwiring a root verifier pauses that route on that escrow. No unlock from it is paid, no refund,
  cancel or dispute finalizes, and an open request stays open to objection. Putting a verifier back
  waits 7 days, or 24 hours with a sample (next point). For 24 hours after it is back, still nothing
  finalizes: a party with a "yes" can collect in that time, whenever its extension would have ended.
* A sample is the fast path, not the only one. It is one real past package: a root the escrow
  already paid a trade under and the envelope that unlock sent, supplied by the admin. A paused
  route whose new verifier accepts the sample gets it back in 24 hours. With no sample the wait is
  7 days on any route and nothing is checked, so a verifier reading a new key registry can still go
  in. A sample that is given and fails is refused. A live route waits 7 days either way. A passing
  sample shows the verifier accepts genuine packages; it cannot show it refuses fake ones.

## Route timing

Each escrow keeps a `RouteTiming.Timing` per peer chain (`setRouteTiming`). Every write is a new
version, and each order keeps the version it opened under. Unset timing fails closed.

```solidity
struct Timing {
    uint64 minWindow;
    uint64 buffer;
}
```

The rules and bounds come from one file, `route-clock/route-clock.json` (**RouteClock**).
`scripts/gen-route-clock.mjs` writes both `evm/src/libraries/RouteTiming.sol` and
`stellar/lib/proofbridge-core/src/timing.rs` from it, with shared test vectors, and CI fails if either
drifts (`--check`). RouteClock is a library both escrows compile in, not a deployed contract.

| Field | Meaning | Bound |
| --- | --- | --- |
| `buffer` | The wait: how long a refund request stays open to an objection before it can finalize | 1 hour to 1 day, on both chains |
| `minWindow` | The shortest `deadline − now` a lock or deposit accepts | at most 1 day (`MAX_ORDER_WINDOW / 2`) |

The wait's floor must cover each chain's worst-case time for a transaction to become final, with
room for an objection to land. A deadline more than `MAX_ORDER_WINDOW` (2 days) away is refused.

## Termination

Each chain has its own clock and reads nothing from the other. The two parties hold a co-signed
package that pays each of them on the other's chain. There is one limit for collecting it, the same
on both chains: an `unlock` must land strictly before the order's `deadline`.

| Step | Chain | Open |
| --- | --- | --- |
| Maker is paid (`OrderPortal.unlock`) | order | before `deadline` |
| Bridger is paid (`AdManager.unlock`) | ad | before `deadline` |
| Refund request (`claimCancel` / `claimRefund`), by anyone | each | from `deadline` |
| Objection (`dispute`), by anyone with the bond | each | while the request's wait runs |
| Refund finalized (`finalizeCancel` / `finalizeRefund`) | each | from the request plus `buffer`, if nobody objected |

* The wait runs from the request, not from the deadline: a late request still leaves the whole
  `buffer` to object in.
* A request, a maker's halt, a key rotation or a re-pin never voids the package of an order that is
  already open. Keys are judged as they stood when the order opened.
* If neither side unlocks, both get their own money back: the maker by `finalizeCancel`, the bridger
  by `finalizeRefund`.
* A side that was paid on one chain can still ask for its own money back on the other. The other
  side must object inside the wait (see Disputes); if it stays silent, the refund goes ahead.

## Disputes

A dispute is an objection to a refund request. It can only delay the refund and, if the arbiter
agrees, reopen the co-signed unlock for a fixed time. `DisputeManager` holds the bond and the
ruling; each escrow has its own module wiring and applies the result. No ruling moves the escrowed
funds.

* Anyone may object by posting the bond, only while a refund request is open and before its wait
  ends. One objection per order and leg.
* The arbiter (`resolveDispute`) answers once, inside the dispute period (`challengePeriod` from the
  objection): `MutualRefund` (no) or `TradeProceeds` (yes). It has no other power. The dispute
  period is only the arbiter's time to answer.
* **Yes** takes effect at once: the extension runs for `EXTENSION_PERIOD` (24 hours) from the
  answer, whenever in the dispute period the answer came. Inside it the escrow accepts the co-signed
  `unlock` from anyone, and pays the order's own recipient. The refund cannot finalize while an
  extension runs.
* **No** ends the dispute at once. The refund then finalizes as soon as the request's own wait is over.
* **No answer**: the refund finalizes when the dispute period ends.
* Suspending the arbiter stops new answers only. An extension a yes already granted runs its full
  24 hours, and the suspended address can never be named arbiter again. There is no second answer.
* Naming a new arbiter waits 24 hours, not the 7-day delay: a new arbiter can be in place while a
  trade is disputed.
* A wrong yes pays the counterparty twice: it reopens the unlock for the one party that holds the
  co-signed package, on a leg whose other side may already have been refunded.
* The refund always goes ahead in the end, by `finalizeDispute`, unless an unlock landed inside an
  extension. The arbiter cannot pay anyone, take anything, or hold a refund past the dispute period
  plus one extension.
* The arbiter is one address per chain, checked as the caller. A committee wallet (a Safe on EVM,
  a multi-signer account on Stellar) works as it is.

Where the bond goes:

| Answer | Bond | When it moves |
| --- | --- | --- |
| Yes, and the unlock lands in the extension | back to the objector | in that `unlock` |
| Yes, extension not used | back to the objector | in `finalizeDispute`, from the extension's end |
| No | to the refund's owner (the ad's maker, or the bridger) | in `finalizeDispute`, once the request's wait is over |
| No answer | back to the objector | in `finalizeDispute`, from the dispute period's end |

The bond never needs a call of its own: it moves in the call that ends the dispute.

With a silent arbiter an objection costs nothing and delays a refund by up to the dispute period.

Limits (`evm/src/libraries/Dispute.sol`, `stellar/lib/proofbridge-core/src/dispute.rs`):

| Setting | Bound |
| --- | --- |
| `challengePeriod` (per route) | 1 hour to 3 days |
| `bondFloor` (per route, in wrapped native) | above zero |
| `BondConfig.bondBps` (per token and route) | at most 500 (5%) |

A route with a `BondConfig` bonds `max(minBond, amount × bondBps / 10,000)` in the order's own
token. Otherwise the bond is the flat `bondFloor`.

## Zero-knowledge proofs

One gnark circuit (`events-groth16`) proves that a leaf `poseidon2(orderHash % p, leafDomain)` is in an
MMR root, and that this root grew out of a named older root. The circuit lives in
[Explore-Beyond-Innovations/proofbridge-circuits](https://github.com/Explore-Beyond-Innovations/proofbridge-circuits).
This repo pins the commit it builds against in [`CIRCUITS_COMMIT`](./CIRCUITS_COMMIT).

Leaf domains (`evm/src/libraries/LeafDomain.sol`):

| Domain | Name | Appended by |
| --- | --- | --- |
| 0 | ORDER | `AdManager.lockForOrder` (unlocked on the order chain) |
| 1 | AD | `OrderPortal.createOrder` (unlocked on the ad chain) |

Both are deposit proofs and also prove half of the trade secret. Domains 2 to 5 were the event
leaves of the earlier one-clock design (cancel, settled, registered, forfeit). Nothing appends or
reads them now, and the numbers are not reused. Side `255` is the genesis entry.

**Nullifiers.** The trade secret's 32 bytes split into `a` (high 16 bytes) and `b` (low 16 bytes):

* the ad leg (`AdManager.unlock`, leaf domain 1, pays the bridger): `poseidon2(a, orderHash % p)`;
* the order leg (`OrderPortal.unlock`, leaf domain 0, pays the maker): `poseidon2(orderHash % p, b)`.

Both values are part of the co-signed `SettlementAuth`, so an unlock can only consume the nullifier
the two parties signed for its leg.

### Verifier public inputs

Five 32-byte public inputs, always written by the contract, never taken from calldata:

| | `OrderPortal.unlock` | `AdManager.unlock` |
| --- | --- | --- |
| 0 | the order leg's nullifier | the ad leg's nullifier |
| 1 | `orderHash % p` | `orderHash % p` |
| 2 | the co-signed ad-chain root | the co-signed order-chain root |
| 3 | `0` (ORDER leaf) | `1` (AD leaf) |
| 4 | `prevRoot` | `prevRoot` |

### The linked root

The proof also shows that the co-signed root (input 2) is the older root `prevRoot` (input 4) with
more entries appended, so the two parties cannot sign a root made up from nothing.

Each escrow keeps a book of accepted roots per source chain. The genesis root is always in it. An
unlock is refused unless `prevRoot` is in the book (`RootNotAccepted`), and when an unlock succeeds
its co-signed root joins the book (`RootAccepted`). Roots are never removed.

### The co-signed root

The destination chain cannot read the source chain, so the root an unlock proves against is
authenticated by both parties. They BLS-sign one `SettlementAuth` (`evm/src/CounterpartyVerifier.sol`):

```solidity
struct SettlementAuth {
    uint256 orderChainId;
    uint256 adChainId;
    bytes32 orderHash;
    bytes32 orderChainRoot;
    bytes32 adChainRoot;
    bytes32 makerKeyCommitment;
    bytes32 adLegNullifier;
    bytes32 orderLegNullifier;
}
```

At unlock the escrow builds the envelope itself:
`(envelopeVersion, settlementSigner, bridger, orderHash, pinnedSlot, altSlot, openedAt, nullifierHash, side, prevRoot, cosigData)`.
`envelopeVersion` is the escrows' own number (`ENVELOPE_VERSION = 1`); it is not the version inside `cosigData`
(`METADATA_VERSION = 4`), which the caller builds and the parties' signature covers. `prevRoot` is the older root
the unlock named and the escrow already accepted. The parties do not sign it and today's verifier ignores it; it is
there so a later root verifier can check the co-signed root against it. The verifier is called read-only, with no
gas cap. It refuses an envelope whose version it does not know, and accepts only if:

* the auth names this order;
* `side` picks the leg: side 1 (AdManager) needs the order chain, its root and `adLegNullifier`;
  side 0 (OrderPortal) needs the ad chain, its root and `orderLegNullifier`;
* on the ad leg, the maker's slot is the one the lock pinned, or the slot it was re-pinned from
  (the order leg sends an unpinned sentinel);
* both keys were in registry slots of the settlement signer and the bridger when the order opened
  (`openedAt`), the maker key is the one the auth names, and the aggregate signature verifies.

## Security model

* **Order binding.** The EIP-712 order hash includes both chain ids and both escrow addresses, and
  each escrow only accepts orders that name its wired peer.
* **One payout per leg.** Each unlock consumes the nullifier both parties signed for it, once.
* **MMR integrity.** Only the escrows may append, after the genesis entry.
* **No third party between the chains.** Nobody attests one chain's state to the other. A payout
  needs both parties' signature and a proof; a refund needs only the local clock.
* **Two local clocks.** Every terminal step needs the co-signed package or an elapsed local window,
  and a pause never blocks an exit. Both parties must be able to reach both chains inside the windows.
* **Admin changes are delayed.** Setters wait 24 hours; the three that replace what a payout trusts
  wait 7 days. Brakes are instant; a root verifier removed by one is back after 24 hours at the earliest (7 days with no past package to show),
  and refunds on that route wait a further 24 hours.
* **Objections are bonded.** An objector posts a bond and loses it to the refund's owner only if
  the arbiter says no. The arbiter only grants extensions.

## Security scans

Before the audit we ran two scanners over the contracts, Slither on the Solidity side and Scout on the
Soroban side, and wrote a test for every warning they raised. Neither found a way for an outsider to take
funds or block another user. The three rough edges they pointed at are fixed.

| Report | What it covers |
| --- | --- |
| [Security scans overview](./docs/security/README.md) | Both scans in one page, what was fixed, and how to run the tests |
| [Slither report](./docs/security/slither-report.md) | Every Slither warning on `evm/src`, why it is safe, and the tests that check it |
| [Scout report](./docs/security/scout-report.md) | Every Scout finding on `stellar/contracts`, why it is safe, and the tests that check it |

## Licence

Apache-2.0. See [`LICENSE`](./LICENSE) and [`NOTICE`](./NOTICE).

Third-party code keeps its own licence: the libraries under `evm/lib/`, the generated verifiers
(`evm/src/Verifier.sol`, `evm/src/verifiers/EventsGroth16Vk.sol`,
`evm/test/groth16/GnarkEventsVerifier.sol`), and any file that carries its own licence header.
