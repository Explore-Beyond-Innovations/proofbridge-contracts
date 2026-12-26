# EVM per-chain deploy

Node/ethers CLI for deploying ProofBridge on one EVM chain. Emits a
[shared manifest](../../../packages/deployment-manifest/README.md) at
`contracts/evm/deployments/<chainId>.json`.

## Prerequisites

- `forge build` has produced artifacts under `contracts/evm/out/`
- `EVM_RPC_URL` and `EVM_ADMIN_PRIVATE_KEY` are set

## Commands

### `deploy`

Deploys (or reuses) Verifier, MerkleManager, wNativeToken, AdManager,
OrderPortal. Sets AdManager and OrderPortal as MerkleManager escrow appenders
(`setEscrowAppender`).
Writes/updates the manifest.

A rerun refuses, before sending anything, a manifest whose MerkleManager
predates the manager list (no `isManager`), or whose AdManager or OrderPortal
is bound to a different MerkleManager. Deploy fresh instead.
The Verifier is `EventsGroth16Verifier` (Groth16 over BLS12-381, its VK baked in). `EVENT_VK` names the
Groth16 VK (default `proof_circuits/events-groth16/target/vk.json`, from `scripts/gen-groth16-vk.sh` or the
bundle). The deploy checks the bundle's verifier bakes that VK, then records the sha256 of its points as
`meta.vkSha256`. A rerun also refuses a reused verifier or `poseidon2Yul` hasher whose code is not this
bundle's (an UltraHonk verifier, a BN254 hasher), and escrows bound to another verifier than the manifest's.
It also refuses (as does `link`) an AdManager and DisputeManager that do not
agree with this build on `settleBond`: the escrow calls the module by that
selector, and it changed when the bond-return flag was added, so the two must
come from one build. The check reads both contracts' code for the bundle's
selector (`PUSH4`); redeploy the one that differs, or run the bundle both came
from.

```bash
pnpm --filter @proofbridge/evm-deploy cli deploy
# or, with a custom output path
pnpm --filter @proofbridge/evm-deploy cli deploy --out /tmp/sepolia.json
```

Re-runs are idempotent: any address already in the manifest is reused.
Delete the manifest file (or pass a fresh `--out`) to force a clean deploy.

#### `deploy --fund`: the objection fund

The objection fund holds the money used to object to a refund for a party who is offline. It is
optional: `deploy --fund` creates it, after the two escrows it is bound to, and records it as
`contracts.objectionFund`. Without the flag and with no fund in the manifest nothing is created and
the run prints one `[skip]` line. A fund already in the manifest is always kept, with or without the flag.

- **Operator.** `OBJECTION_FUND_OPERATOR` is the one key that may make the fund object (the
  relayer's). `deploy` reads it only in the run that creates the fund. There, outside `local`, it
  must be set, must not be the admin (the key that objects must not be able to withdraw) and must
  not be the zero address; `local` falls back to the deployer. "The admin" is the deployer and, on a
  chain already handed over, the admin or nominee the other contracts have on chain or in the
  manifest: the new fund is handed to that address next. A deploy that reuses a fund never
  names an operator and does not need the setting: when the setting is there and differs from the
  chain it prints one `[note]` line and changes nothing.
- **Naming the operator later.** `fund set-operator --operator <address> [--in <manifest>]` is the
  one command that does it (instant; written as a Safe batch for the admin after a handover, exit
  2). It refuses, before anything is sent, a manifest with no fund, a value that is not an address,
  the zero address, and outside `local` the fund's own admin. Already the operator: `[skip]`.
- **A stolen operator key.** `brake remove-operator` first, then `fund set-operator` with the new
  key. A deploy rerun never puts a key back, whatever the setting says.
- **Bound for good.** A fund calls only the two escrows it was created with. A manifest whose fund
  names other escrows is refused by `deploy` and `link` before anything is sent. New escrows mean a
  new fund.
- **Caps and money.** Caps are set by `link` (below). No command sends the fund money: funding is
  a plain transfer to its address.
- **Admin tools.** The fund has an admin, carries the 24-hour delay and can be paused, so
  `handover`, `timelock` and `brake` include it whenever the manifest has one. `brake all-stop` is
  the exception: it leaves the fund running so it can still object (pause it by name). A fund added to a
  chain that is already activated is activated in the same run. Activate before funding: until
  then a withdrawal does not wait.

`scripts/fund-check.sh` rehearses all of it on two local chains with a real trade: a refund
request, the fund's objection, the arbiter's yes, and the bond coming back.

### `deploy-test-tokens`

Deploys the default dev/testnet token set (`WXLM`, `PB`, native ETH
sentinel). Merges them into the manifest under `tokens[]` with
`isTestToken=true`.

```bash
pnpm --filter @proofbridge/evm-deploy cli deploy-test-tokens
```

**Do not run this against production.** For prod deploys the token list
is hand-curated in the manifest.

### `link --peer <peer-manifest>`

Wires `setPeerEscrow` + `setTokenRoute` on this chain's AdManager +
OrderPortal so they accept proofs from the peer chain. Run this after
both chains have been deployed *and* have their test tokens registered.

```bash
pnpm --filter @proofbridge/evm-deploy cli link \
  --peer ../../stellar/deployments/1000001.json
```

When the manifest has an objection fund, `link` also sets its caps, per token a bond on this route
can be posted in: a routed token with a bond config posts in itself; one without, and the chain's
own coin, post in the coin (key `native`). `OBJECTION_FUND_CAPS` names them:

```
OBJECTION_FUND_CAPS='{"native": {"perObjection": "5000000000000000", "perDay": "50000000000000000"},
                      "usdc":   {"perObjection": "50000000",         "perDay": "500000000"}}'
```

Outside `local` every bond token of the route must be named, or `link` refuses before sending
anything. `local` falls back to one bond per objection and ten a day, and never replaces caps
already on chain. Per token `link` reads the chain, prints `[skip]` when it already holds the
values, and otherwise sets them: a lowering is instant, a raise waits 24 hours once the fund's
delay is on (proposed, then executed by the same command re-run). Caps are not written to the
manifest.

A raise that is waiting on the fund for other values than the wanted ones is cancelled by the same
run (`[cancel]`, then `cancelAction`): a mistyped raise would otherwise stay open to anyone for 14
days once its 24 hours are up. `link` finds the waiting ones in the fund's own logs of the last 21
days, the longest a proposal can live. A wanted raise that a later lowering has voided is said so
(`[void]`), cancelled and proposed again in the same run. Under a multisig admin both go into its
batch, the cancel first, and the command exits 2. The `local` default never cancels anything.

`link` also refuses a fund bound to other escrows, refuses outside `local` an operator
who is the fund's admin, warns when the fund has no operator, and prints the fund's balance per
bond token with a warning when it is under one bond.

### `handover --to <address>` / `handover --verify`

Every contract is deployed with the deployer as admin. `handover --to` nominates the real admin (a
multisig, in production) on every admin-bearing contract — `MerkleManager`, `AdManager`,
`OrderPortal`, `BLSKeyRegistry`, `DisputeManager`, and `ObjectionFund` when the manifest has one — over the two-step
`transferAdmin` / `acceptAdmin`. The nominee then calls `acceptAdmin()` on each, and
`handover --verify` reads the chain and records `current`.

The manifest gets `pending` once the chain shows the nomination: at the end of a run that sent every
nomination itself, or, if any went into a batch, on a re-run of the same `--to` after the batch has
executed. Every contract's admin must be the deployer or the manifest's `current` or `pending`;
anyone else's is refused with nothing sent or written. Both rules are the same on Stellar.

Outside `local`, `handover --to` refuses the address that is the objection fund's operator, read
from the chain, before anything is sent: one key must not both object and withdraw. Name another
operator first (`fund set-operator`), or hand over to another address.

`handover --verify` records as `current` any admin that every contract names, whatever nominee is on
record: a nominee may have accepted before the re-run, or the handover may have been re-pointed.

```
pnpm --filter @proofbridge/evm-deploy cli handover --to 0x…
# ...the nominee accepts on each...
pnpm --filter @proofbridge/evm-deploy cli handover --verify
```

After the handover, `deploy` and `link` read `admin()` on every contract they configure before the
first transaction. A call to a contract whose admin is no longer the signer is **described**
(target, function, arguments, calldata) for the admin to make, not sent, not recorded, and the
command exits 2. A contract deployed fresh after the handover has the deployer as admin, is wired
in that run, and needs its own `handover`.

### A Safe as admin: batch files, `handover --accept|--withdraw`, `brake`

Every admin command describes instead of sending when the signer is not the admin, and writes a
Safe Transaction Builder batch (format "1.0", checksummed) to `EVM_BATCH_DIR` (default: the
working directory) as `<tag>-<chainId>-<ms>.safe-batch.json`, one file per address that has to
act. Drag it into Safe{Wallet} → Transaction Builder: calls with simple arguments show decoded
fields; a tuple argument comes as raw `data`, with the decoded call printed beside it. The batch
runs as one MultiSendCallOnly transaction. The command exits 2.

A batch file does not say whether it was executed, so a new one for the same Safe and chain only
**warns** when an earlier one is in `EVM_BATCH_DIR`. Execute or delete the earlier one first: a call
made twice (a second `proposeAction`, say) reverts, and takes its whole batch with it. Delete a file
once it has executed and the warning goes away.

| Command | Batch |
|---|---|
| `deploy`, `link` | wiring setters, or `proposeAction` once the delay is on |
| `timelock activate --confirm` / `propose` / `cancel` | `activateTimelock` / `proposeAction` / `cancelAction` (`execute` is anyone's and is sent) |
| `handover --to <addr>` | `transferAdmin(addr)` (hand on to a new Safe) |
| `handover --withdraw` | `transferAdmin(0)` on every pending nomination |
| `handover --accept [--as <nominee>]` | the nominee's `acceptAdmin` on each contract; refused, with no file, until every contract's 24 h handover delay is over (the times are printed) |
| `brake <verb>` | the brake, sent if the signer is the admin |

`brake` verbs, each instant on chain: `pause --contract <AdManager|OrderPortal|BLSKeyRegistry|ObjectionFund>`,
`all-stop` (the two escrows and the key registry, not the fund), `unwire --peer <chainId>` (both escrows),
`disallow-escrow --escrow <addr>`, `remove-manager --account <addr>`, `remove-operator` (the fund has no
operator until `fund set-operator` names one: the answer to a stolen relayer key), `cancel --contract <name> --id <hex>`.
Pausing the fund stops objections only; bonds still come back to it. `all-stop` leaves the fund
running on purpose and prints a `[skip]` line saying so: a refund already asked for still finalizes
while the escrows are paused, and the fund is what objects to it for a party who is offline. To stop
the fund itself use `pause --contract ObjectionFund`; for a stolen operator key, `remove-operator`.
If the chain's state changed after a brake file was written, delete it and re-run the brake before signing.

`scripts/handover-check.sh` runs these batches through a real 2-of-3 Safe (the canonical v1.4.1
code, planted on Anvil) with the test-only `scripts/safe-exec.ts`.

### A Safe as arbiter: `arbiter answer`, `arbiter inspect`

The arbiter answers one fact about a dispute: was the person asking for the refund already paid on
the other chain? Its only call is `DisputeManager.resolveDispute(orderHash, outcome)`, with
`2` (`TradeProceeds`) for yes and `1` (`MutualRefund`) for no. The arbiter is a committee Safe
(5 of 7), separate from the admin's. A member's vote is a signature on one of these files.

```
evm-deploy arbiter answer --order <0x…> --answer yes|no|both --committee <Safe> [--nonce <n>]
evm-deploy arbiter inspect --file <answer.safe-batch.json> [--nonce <n>]
```

`arbiter answer` reads `EVM_RPC_URL` and the manifest, and no key. It writes one Safe Transaction
Builder file per answer to `EVM_BATCH_DIR`, named `arbiter-<answer>-<order prefix>-<chainId>-<ms>.safe-batch.json`,
and next to each a `.summary.txt` saying what is being signed: the chain, the contract, the
function, the order hash, the answer in words, when the dispute period ends, the Safe's owners and
threshold, the Safe nonce, and the Safe transaction hash a signer's wallet shows (both for the call
made directly and for the Transaction Builder's batch of one). The summary is read back from the
written file. It exits 0: writing the files is the whole job.

Nothing is written when the answer cannot land, each read from the chain: no arbiter is named, the
arbiter is suspended, the arbiter on chain is not `--committee`, no dispute is open for the order,
the dispute already has an answer, the dispute period is over, the Safe is already past `--nonce`,
or the call itself reverts when made from the committee.

`--answer both` writes the yes and the no as two files for the **same Safe nonce**. Each member
signs the one they agree with; the first to reach the threshold is executed by anyone, and the
other can then never be executed (its nonce is spent, and the contract takes one answer per
dispute). The contract's one-answer rule is what stops a second answer; the shared nonce is only a
convenience, since a Transaction Builder file carries no nonce and the Safe app queues an import at
the next one. The files are prepared for Safe v1.4.1; a Safe of another version is refused. A Safe signature covers the chain, the Safe, the contract, the order hash, the answer and
the nonce, so it cannot be moved to the other answer or to another order. Two disputes open at once
also compete for the Safe's nonce: prepare the second with `--nonce <next>`, or prepare it again
once the first has been executed.

`arbiter inspect` is the member's own check of a file they were sent: it prints the same summary
from the file and exits 1 if the answer can no longer land. It refuses a file that is not exactly
one `resolveDispute` call with a yes or a no to the manifest's DisputeManager, or whose checksum
does not match.

`scripts/arbiter-check.sh` runs the files through a real 5-of-7 Safe on Anvil.

### `verifier-sample --escrow <AdManager|OrderPortal> --peer <chainId> [--tx <unlock tx>]`

`setRootVerifier` takes a sample: a root the escrow already paid a trade under, and the envelope it
handed its root verifier in that payout. With one that passes, a verifier goes back onto a paused
route in 24 hours; without one it waits 7 days. This command rebuilds the sample from a past payout
and prints it as the setting `link` and `deploy` read. It reads the chain only: no key, no transaction.

```
pnpm cli verifier-sample --escrow AdManager --peer 31338 --tx 0x<unlock tx hash> [--candidate <verifier>] [--log-page <blocks>] [--in <manifest>]
```

Stdout is one line, `VERIFIER_SAMPLE_ADMANAGER_31338=<root>:<envelope>` (or `..._ORDERPORTAL_...`),
ready to put in the environment of `link`. The account of what was read goes to stderr.

- `--tx` is a payout sent straight to the escrow. One made through another contract is refused.
- Without `--tx` the newest roots in the escrow's book for that chain are tried, newest first
  (`--from-block` bounds the search; it defaults to the MerkleManager's deploy block).
- Events are searched backward from the payout (or the head), a page of blocks at a time, and the
  search stops at the first match. Hosted nodes cap the block range of one log query: the page is
  2000 blocks unless `--log-page <blocks>` says otherwise, and it is halved when the node refuses
  it. `--from-block` is how far back the search may go; a miss says how far it looked.
- `--candidate` names a verifier about to be wired; it must accept the sample too. On a paused
  route no verifier is wired, so a candidate is required.

Before printing it checks what the setter will check: the root is in the escrow's book and is not
the genesis root, and each verifier answers yes to `isRootValid`. If a check fails it says which
and prints nothing. A verifier judges the parties' keys as they stood when the order opened, so a
payout whose keys were pruned since no longer passes; the command reports the refusal and cannot
tell that cause from another. Use a more recent payout.

`scripts/verifier-sample-check.sh` rehearses it on two local chains with real trades.

### `retirements-audit --file <vault-export.json>`

A one-off check (review 50-4): each pre-signed retirement in the relayer vault's export
(`[{ account, keyCommitment, validUntil, scheme, sig, evmSig }]`) is replayed against this chain's
registry as a simulated `setValidUntil` and listed as `current`, `stale-format` (signed under an
older RetireKey message; collect it again), `no-slot` or `already-shorter`. Exits 1 when any row is
stale or could not be checked.

### `timelock status` / `timelock activate --confirm` / `timelock {propose|execute|cancel}`

The 24-hour admin delay (#586) on the AdManager, the OrderPortal, the MerkleManager, the
DisputeManager and the BLSKeyRegistry, and on the ObjectionFund when the manifest has one (there a
cap raise and a withdrawal wait; a cap lowering, pause, unpause and naming the operator do not). Until `activate`, their setters are the admin's
and instant: that setup window is how `deploy` and `link` configure a fresh chain. `timelock activate
--confirm` closes it for good on every one of them (the manifest records `timelock.activatedAt` once all
are on). From then on a change is proposed by the admin, waits its delay, and is executed by anyone with
exactly the proposed arguments; the admin may cancel it first. Pause, unpause and the admin handover stay instant.

- **Two delays.** Most setters wait 24 hours. The three that decide which proofs are believed wait 7 days:
  `setRootVerifier` on a live route (both escrows), `setKeyRegistry` (AdManager) and `setManager`
  (MerkleManager). 7 days is the longest order window (2 d), the longest refund wait (1 d), the longest
  dispute period (3 d) and the 24-hour extension: a trade whose refund is requested at its deadline has ended
  by then. A refund may be requested later, with no limit; such a trade is judged by the verifier in force
  when it settles. The tool prints each call's
  own ready time, read from the contract.
- **Grants wait, revocations do not.** On the BLSKeyRegistry only the setter that adds trust is
  delayed (the position guards).
  On the MerkleManager, removing a non-escrow appender (`setManager(x, false)`) is instant; the escrows are
  escrow appenders, added and removed only through the delayed `setEscrowAppender`.
- **Unwiring a root verifier is instant, and pauses the route.** `setRootVerifier(chainId, address(0), 0x0, 0x)`
  on either escrow removes that chain's root verifier at once. While it is gone no new order or lock is
  taken on that route, no unlock from that chain is paid and no refund, cancel or dispute finalizes there. Putting a verifier back waits 7 days, or 24 hours
  with a sample (next point). For 24 hours after it is back still nothing finalizes, so everyone can collect first.
- **A sample is the fast path, not the only path.** A sample is a root that escrow already paid a trade under
  and the envelope that unlock sent. With a sample the verifier accepts, a paused route gets its verifier back
  in 24 hours. With no sample (a zero root) the wait is 7 days on any route and nothing is checked: this is the
  way in for a verifier that reads a new key registry, or a route with no usable past package. A sample that is
  given and fails is refused; it is never treated as no sample. A live route waits 7 days either way. The CLI
  reads the sample from `VERIFIER_SAMPLE_ADMANAGER_<peerChainId>` and `VERIFIER_SAMPLE_ORDERPORTAL_<peerChainId>`,
  each `<root>:<envelope hex>`; unset means no sample, and the tool prints which path it is taking. A passing
  sample shows the verifier accepts genuine packages; it cannot show it refuses fake ones.
- **A brake voids what would undo it.** An instant revocation voids every pending proposal that would
  reverse it. The voided proposal still holds its id: cancel it, then propose again. For the
  fund's caps `link` does both itself.
- **Proposals expire.** A proposal can run for 14 days after its delay is up, then never; propose
  it again. An admin handover voids every proposal the previous admin made.
- **Activation is checked.** Outside `local`, `activate` refuses a manifest missing any of the
  required contracts that carry the delay, before sending anything. The ObjectionFund is not
  required: it is activated when present. If any contract fails to activate, the command exits 1 naming
  each one, and does not record the activation. It prints `status` at the end either way.
- **A redeploy into an activated chain activates what it adds.** A contract `deploy` deploys into a
  chain whose manifest records the activation is wired while still in setup, then activated in the
  same run. `status` flags any contract still in setup on an activated chain.

`deploy` and `link` follow the delay on their own: on a contract whose delay is on, a call they would
have sent is proposed instead (or, when the signer is not the admin, the `proposeAction` is described),
the command exits 2, and the same command re-run after the printed time executes it. The fee pool and the fee
split are proposed in the same run, so one 24-hour round sets both. For a change neither makes, use the
commands directly:

```bash
evm-deploy timelock propose --contract AdManager --fn setFeeBps --args '[30, 20]'
evm-deploy timelock execute --contract AdManager --fn setFeeBps --args '[30, 20]'   # 24 hours later, any key
evm-deploy timelock cancel  --contract AdManager --fn setFeeBps --args '[30, 20]'   # admin, before then
```

## Moving to a new key registry

Pointing the AdManager at a new registry (`setKeyRegistry`, with every co-signature verifier on the same one)
starts that registry empty. Before ads lock again, each settlement signer must:

- register its key on the new registry, and
- file its maker approvals again (`approveMaker`, one per maker that names it): a signer that is not
  the ad's maker is refused at the lock until it has approved that maker on the registry the
  escrow reads now.

Orders locked before the move finish on their own registry epoch; only new locks need the above.

## Flags

A flag a command does not take is refused with the command's usage line, and the command exits 2. A
mistyped flag used to be ignored. The same goes for a stray word (`deploy fund`), a value flag with
no value or with another `--flag` as its value (`deploy --out`), and a flag given twice.

## Environment

An empty value counts as unset for every setting that has a `local`-only default.

| Variable | Default | Purpose |
|---|---|---|
| `EVM_RPC_URL` | *required* | JSON-RPC endpoint |
| `EVM_ADMIN_PRIVATE_KEY` | *required* | Deployer, and the admin until `handover` |
| `ADMIN` | — | **No longer read.** The deployer is always the admin at deploy time (deploy and link are admin-only); `deploy` refuses it if set to anyone else. Hand over afterwards with `handover` (#424). |
| `CHAIN_NAME` | `evm-<chainId>` | Human-readable name in the manifest |
| `DEPLOY_ENV` | *required* | `local`/`testnet`/`mainnet`; must match the RPC's chain id |
| `LOCAL_EVM_CHAIN_IDS` / `TESTNET_EVM_CHAIN_IDS` / `MAINNET_EVM_CHAIN_IDS` | — | Extra chain ids for that env (comma-separated). Built in: local 31337, 1337; testnet Sepolia, Base Sepolia, Arbitrum Sepolia, OP Sepolia, Holesky, Amoy; mainnet 1, 10, 56, 137, 8453, 42161, 43114. An unlisted id is refused in every env |
| `GIT_COMMIT` | `unknown` | Commit sha stamped into `meta.commit` |
| `WNATIVE_NAME` | `Wrapped Native` | wNativeToken `name()` |
| `WNATIVE_SYMBOL` | `WNATIVE` | wNativeToken `symbol()` |
| `WNATIVE_DECIMALS` | `18` | wNativeToken `decimals()` |
| `EVM_OUT_DIR` | `contracts/evm/out` | Override Foundry artifact dir |
| `EVM_DEPLOYMENTS_DIR` | `contracts/evm/deployments` | Override manifest output dir |
| `EVM_BATCH_DIR` | working directory | Where Safe Transaction Builder batches are written |
| `DISPUTE_ARBITER` | admin (`local` only) | The only account that may rule a dispute (2.3g). Must not be the admin outside `local`: its whole containment is that it holds no escrow powers |
| `PROTOCOL_FEE_POOL` | admin (`local` only) | #586: where the AdManager pays the protocol fee. |
| `LP_FEE_BPS` | `30` (`local` only) | #586: the maker's share of the bridge fee, kept in the ad, in bps (at most 100) |
| `PROTOCOL_FEE_BPS` | `20` (`local` only) | #586: the protocol's share, paid to the pool, in bps (at most 100; above 0 needs the pool) |
| `OBJECTION_FUND_OPERATOR` | admin (`local` only) | `deploy`, only in the run that creates the fund: the one account that may make the fund object. Must not be the admin (the deployer, or the admin or nominee of a chain already handed over) outside `local`, never the zero address. Later changes: `fund set-operator` |
| `OBJECTION_FUND_CAPS` | one bond per objection, ten a day (`local` only) | `link`, only when the manifest has a fund: `{"<pairKey>" \| "native": {"perObjection": "<base units>", "perDay": "<base units>"}}`, the fund's caps per bond token. Outside `local` every bond token of the route must be named |
| `DISPUTE_TOKEN_BONDS` | unset | #586 (`link`): `{"<pairKey>": {"minBond": "<base units>", "bondBps": <0..500>}}` — routes whose dispute bond is `max(minBond, amount × bondBps / 10,000)` in the order's own token. Outside `local`, a routed token not named gets the start values: 100 bps (1%) and a minimum of 10 whole units of the token, in its own base units from the manifest's `decimals` (a config already on chain is kept). A native-coin route token not named gets 100 bps and a minimum of 0.005 whole coins (`DEFAULT_NATIVE_MIN_BOND` in `src/link.ts`; 5000000000000000 wei, posted as the call's value). `link` prints one `[bond]` line per route token before sending anything: the rate, the minimum in whole and raw units, and whether it is the `default`, the `native default` or an `override`. In `local` a route not named keeps `DISPUTE_BOND_FLOOR` in native |
| `DISPUTE_CHALLENGE_PERIOD_S` | `3600` (`local` only) | How long the arbiter has to rule. A floor, never a licence to finish early — no dispute completes before the order's own `deadline + buffer` |
| `DISPUTE_BOND_FLOOR` | `1` (`local` only) | The route's dispute bond, flat for every order, in wrapped-native base units. Must be ≥ 1; the contract rejects zero. No default outside `local`, and there it must be at least `1000000000000000` (0.001 ETH): the floor is the whole bond, so a dust floor would make disputes free. A sanity bound, not the tuned value (the operating rules size each route) |
| `DISPUTE_BOND_BPS` | — | Removed: the bond is the flat floor. `link` refuses to run while it is still set |
