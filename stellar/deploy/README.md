# Stellar per-chain deploy

Node CLI wrapping the `stellar` command line. Emits a
[shared manifest](../../../packages/deployment-manifest/README.md) at
`contracts/stellar/deployments/<chainId>.json`.

## Prerequisites

- `stellar` CLI on `$PATH` (configured with the target network + a funded
  source account)
- Built WASMs under `contracts/stellar/target/wasm32v1-none/release/`
  (run `stellar contract build` for each package)
- The deposit verifier key at
  `proof_circuits/deposits/target/vk`

## Commands

Every command checks its flags before it reads the manifest or the network. A flag the command does
not take, a flag given twice, a flag with no value and the `--flag=value` form are refused with the
command's usage line and exit code 2; nothing is sent. `src/cli-args.ts` holds each command's flags
(`rent` has its own in `src/rent-args.ts`). The set of contracts every command works on is one table,
`src/contracts.ts`.

### `deploy`

Deploys (or reuses) Verifier, MerkleManager, native XLM SAC
(`w_native_token`), AdManager, OrderPortal. Each contract's admin and settings are passed as
constructor arguments in the call that creates it (there is no separate `initialize`); then it
wires `set_escrow_appender` on MerkleManager for both AdManager + OrderPortal.
`scripts/admin-at-deploy-drill.sh` shows this on a local network: the creating transactions store
the admin, and a later `initialize` is refused.
The Verifier is `groth16_verifier.wasm`, constructed with the Groth16 VK in `STELLAR_EVENT_VK`. A rerun
compares a reused verifier's `get_vk` with that VK (an answer that is not a Groth16 VK is refused), and
refuses escrows whose `get_config().verifier` is not the manifest's verifier.

**The objection fund (`--fund`).** The fund holds bond money for one operator key to object with;
it is optional. `deploy --fund` creates it after the escrows, with the admin, the operator
(`OBJECTION_FUND_OPERATOR`) and the two escrows as constructor arguments, and records it as
`contracts.objectionFund`. Without the flag a chain with no fund stays without one, and the run
says so in one `[skip]` line. A fund already in the manifest is kept whether or not the flag is
passed: every run reuses it and never lists it as replaced. Checked before anything is sent:

- the operator is named outside `local` (a local stack falls back to the deployer), and outside
  `local` it is not the admin: the fund's safety is that the key that objects cannot withdraw.
  On a chain already handed over that means every admin the chain's contracts answer with, and the
  manifest's `admin.current` and `admin.pending`, as well as the deployer: the new fund is handed
  to that admin next;
- a fund in the manifest names the manifest's AdManager and OrderPortal. A fund cannot be moved to
  new escrows, so a mismatch stops the run.

`deploy` names the operator only in the run that creates the fund. On a fund that exists it never
sends `set_operator` and does not need `OBJECTION_FUND_OPERATOR`; if the setting is there and is
not the operator on chain, the run prints one `[note]` line and leaves the chain as it is. So a
re-run of `deploy` never puts a key back after `brake remove-operator`.
A fund is always created with an operator: `OBJECTION_FUND_OPERATOR=none` (or another way of
writing "no operator") is refused before anything is sent. A fund has no operator only after
`brake remove-operator`.

### `fund set-operator --operator <address>`

Names the objection fund's operator (`set_operator`, which the contract takes at once, delay or
not). Sent when the source account is the fund's admin; after a handover it is written as an
unsigned transaction for the admin, like the other admin calls, and the command exits 2. Refused
before anything is sent: a manifest with no fund, a value that is not an account or contract
address ("no operator" values such as `none` point to `brake remove-operator`), and, outside
`local`, the fund's own admin as read from the chain, or an admin nominated on the fund and not
yet accepted. The key that is already the operator is a `[skip]`.

After a key is lost or leaked: `brake remove-operator` first (no key can object from then on),
then `fund set-operator --operator <new key>`.
A deploy that reuses nothing (`reuseExisting: false`, a library option) starts a whole new set of
contracts: the old fund is listed under `replacedContracts` with the rest, and `--fund` creates a
new one for the new escrows.

```bash
pnpm --filter @proofbridge/stellar-deploy cli deploy
# or with overrides
pnpm --filter @proofbridge/stellar-deploy cli deploy --chain-id 1000001
```

Re-runs are idempotent: addresses already present in the manifest are
reused; missing ones are deployed and merged in.

Two contracts are reused only under the code they were deployed from. The
deploy records the wasm hash of the `bls-key-registry` and the
`counterparty-verifier` in the manifest (`wasmHashes.blsKeyRegistry`,
`wasmHashes.counterpartyVerifier`, beside `wasmHashes.agentAccount`), and a
re-run compares each recorded hash with the hash of the wasm it is about to
deploy before anything is sent. A different hash refuses, naming the
contract and both hashes; a manifest with no recorded hash (written before
the hash was recorded) refuses too, saying why. Either way the fix is to
deploy the contract again (drop it from the manifest) or, once you have
checked that the code on chain is this bundle's, to pass
`deploy --allow-wasm-mismatch` (the `allowWasmMismatch` option) to that one
run; the override reuses without reading the bundle's wasm, leaves the
recorded hash as it was, and is announced as a warning, once up front and
once per contract it skipped. On a local stack `STELLAR_ALLOW_WASM_MISMATCH=1`
(exactly `1`) does the same from the environment; outside local the variable
is ignored, and the CLI says so, because the deploy orchestrator sources env
files with `set -a` and a variable left in one would carry into every later
run on a real network. The flag is the only override there.

### `deploy-test-tokens`

Registers the native XLM SAC as a tradeable token under `pairKey="xlm"`
and deploys two SEP-41 test tokens (`wETH`, `PB`).

```bash
pnpm --filter @proofbridge/stellar-deploy cli deploy-test-tokens
```

**Do not run this against production.** Curate the manifest by hand
for prod token registration.

### `link --peer <peer-manifest>`

Wires `set_chain` + `set_token_route` on this chain so AdManager +
OrderPortal accept proofs from the peer chain.

```bash
pnpm --filter @proofbridge/stellar-deploy cli link \
  --peer ../../evm/deployments/11155111.json
```

**The objection fund's caps.** When the manifest has a fund, `link` also sets how much it may post:
per objection and per UTC day, for each token a dispute bond can be posted in on the route (the
routed token itself where it has a token bond, else the wrapped native token, which carries the
flat floor). The caps come from `OBJECTION_FUND_CAPS` and are printed, as `[caps]` lines, before
anything is sent. Outside `local` a bond token with no caps named refuses the link; a local stack
gets one bond per objection and ten a day (one bond being the flat floor, or a token bond's
minimum: a percentage bond above the minimum needs caps of its own). That default only fills
empty caps: caps already on chain are left, with a `[keep]` line, unless the token is named. For each token `link` reads
the fund's caps, skips what is already set, and otherwise calls `set_caps`: a change where neither
number rises is sent at once, anything else waits the 24-hour delay once the fund's timelock is
on. The chain is the record: the manifest holds no caps.

Under the delay only the raise `link` was asked for may wait for a token. The contract keeps no
list of proposals, so `link` does not look for others. Before it proposes a raise it sends
`set_caps` with the caps the fund already has: the contract counts that as a lowering, takes it
at once, and from then on no raise proposed earlier for that token can run (a mistyped one
included). Then it proposes. A raise that already waits is left to wait, and nothing extra is
sent. A raise that a later lowering voided still holds its id and would block the same raise for
good: `link` says so, sends `cancel_action` for it, and proposes again (24 hours from then). Under
a multi-signer admin these are files for it, sent in order, one at a time; for a voided raise the
cancel is written first and the re-run after it is sent writes the proposal. What `link` cannot
see: a raise left waiting when the caps wanted are the ones already on chain (`[skip]`). To drop
that one, `brake cancel --contract ObjectionFund --id <id>` (the id printed when it was proposed),
or lower the caps. `link` also checks that the fund names
this chain's two escrows and that its operator is not its admin (both before sending), and prints
what the fund holds of each bond token, with a warning when that is under one bond. It never
sends the fund money: paying it is a plain token transfer by whoever funds it.

### `handover --to <G…>` / `handover --verify`

Every contract is created with the source account as admin. `handover --to` nominates the
real admin on every admin-bearing contract (MerkleManager, AdManager, OrderPortal, BLSKeyRegistry,
DisputeManager, and the ObjectionFund when the chain has one: the same set as on EVM) over `transfer_admin` /
`accept_admin`; the nominee calls `accept_admin` on each, and `handover --verify` records it.
The pending nominee is read from each contract's instance storage, so a second `handover` skips
what is already pending. Outside `local`, `--to` the objection fund's operator (as the chain names
it today) is refused before any nomination: the key that objects must not be the one that withdraws.

The manifest gets `pending` once the chain shows the nomination: at the end of a run that sent every
nomination itself, or, if any went into files, on a re-run of the same `--to` after they are sent.
Every contract's admin must be the source account or the manifest's `current` or `pending`, and a
G-account; anyone else's is refused with nothing sent or written. Both rules are the same on EVM
(bar the G-account).

`handover --verify` records as `current` any admin that every contract names, whatever nominee is on
record: a nominee may have accepted before the re-run, or the handover may have been re-pointed.

After the handover, `deploy` and `link` describe admin-only calls as the
`stellar contract invoke` lines the admin has to run, send nothing, and exit 2.

### A multi-signer account as admin: transaction files, `handover --accept|--withdraw`, `brake`

Every admin command describes instead of sending when the source account is not the admin, and
writes one unsigned transaction per call, with the admin as source, to
`STELLAR_BATCH_DIR/<tag>-<network>-<ms>/NN-<Contract>-<fn>.xdr` (default `./stellar-batches`). Each
file is built with `--build-only`, given consecutive sequence numbers and a `maxTime` (`--valid-for
<s>`, default 7 days), then simulated; the CLI refuses a simulated envelope that is not the call it
built (contract, function, arguments, source, sequence, `maxTime`, and one `SourceAccount` auth entry
for that call with nothing under it). It prints each hash and the `stellar tx sign` / `stellar tx send`
lines, one signature per line up to the account's medium threshold. The files share the
admin's sequence: sign and send them **in order**, each with exactly the threshold's signatures.
While a batch from the same account is unsent in the batch directory, a new one is refused unless
`--sequence-from <n>` says where it starts. A run that writes for more than one account builds and
checks every account's transactions first, so a refusal writes no files at all. The command exits 2.

A transaction whose simulated fee is over 10 XLM is refused, with nothing written.
`STELLAR_MAX_FEE_STROOPS` sets another limit for the run.

| Command | Files |
|---|---|
| `deploy`, `link` | wiring setters, or `propose_action` once the delay is on |
| `timelock activate --confirm` / `propose` / `cancel` | `activate_timelock` / `propose_action` / `cancel_action` (`execute` is anyone's and is sent) |
| `handover --to <G…>` | `transfer_admin` (hand on to a new account) |
| `handover --withdraw` | `transfer_admin(<admin>)` on every pending nomination |
| `handover --accept [--as <G…>]` | the nominee's `accept_admin` on every admin-bearing contract; refused, with no file, until every contract's 24 h handover delay is over |
| `brake <verb>` | the brake, sent if the source account is the admin |
| `fund set-operator --operator <address>` | `set_operator` on the objection fund |

`brake` takes the EVM CLI's verbs: `pause --contract <AdManager|OrderPortal|BLSKeyRegistry|ObjectionFund>`,
`all-stop`, `unwire --peer <chainId>` (`unset_root_verifier` on both escrows: the route is paused until a verifier is back), `disallow-escrow`,
`remove-manager`, `remove-operator`, `cancel --contract <name> --id <hex>`.
`remove-operator` takes the objection fund's operator away (`set_operator` with no operator): from
then on no key can make the fund object, and its money stays where it is; `fund set-operator`
names the next one. `all-stop` pauses the AdManager, the OrderPortal and the BLSKeyRegistry and
leaves the objection fund running, with a `[skip]` line saying so: a refund already requested
still finalizes on a paused escrow, and the fund objecting is what stops a wrong one. To stop the
fund itself: `brake pause --contract ObjectionFund`, or `brake remove-operator` for a stolen
operator key.
If the chain's state changed after a brake file was written, delete it and re-run the brake before signing.

```
stellar-deploy handover --accept
stellar tx sign --sign-with-ledger --network testnet stellar-batches/…/01-MerkleManager-accept_admin.xdr > 01.sig1.xdr
stellar tx sign --sign-with-ledger --network testnet 01.sig1.xdr > 01.sig2.xdr   # the second signer
stellar tx send --network testnet 01.sig2.xdr                                    # then 02, 03, …
```

`scripts/drills/soroban-admin-handover.sh` (monorepo) runs this against a real 2-of-3 account.

### A multi-signer account as arbiter: `arbiter answer`, `arbiter inspect`

The arbiter answers one fact about a dispute: was the person asking for the refund already paid on
the other chain? Its only call is `resolve_dispute(order_hash, outcome)` on the DisputeManager, with
`2` (`TradeProceeds`) for yes and `1` (`MutualRefund`) for no. The arbiter is a classic account with
seven signers of weight 1, every threshold 5 and master weight 0, separate from the admin's. A
member's vote is a signature on one of these files.

```
stellar-deploy arbiter answer --order <32 bytes hex> --answer yes|no|both --committee <G…>
stellar-deploy arbiter inspect --file <answer.xdr>
```

`arbiter answer` reads the chain and no key. It writes one unsigned transaction per answer to
`STELLAR_BATCH_DIR/arbiter-<order prefix>-<network>-<ms>/<answer>-DisputeManager-resolve_dispute.xdr`,
built and checked by the same code as the admin's files (source, sequence, `maxTime`, fee limit,
one `SourceAccount` auth entry for that call and nothing under it), and next to each a
`.summary.txt` saying what is being signed, read back from the written file. It prints the
`stellar tx sign` / `stellar tx send` lines and exits 0.

What differs from an admin batch:

- **Both answers carry the same sequence number** (the account's next). The first to land uses it,
  and the other is `tx_bad_seq` from then on. Delete it. The contract's one-answer rule is what
  stops a second answer; the shared sequence number only spares the committee a failed transaction.
- **The file expires with the dispute period** (`maxTime` = one second before it ends, or
  `--valid-for <s>` if that is sooner). An expired file holds no sequence number. `arbiter inspect`
  refuses a file with no expiry, one that expires after the period, or one whose fee is over the limit.
- While files from the committee account wait unsent, a new run is refused. For another dispute,
  `--sequence-from <n>` places it: the same number competes with the waiting files, the next number
  can land only after one of them has.

Nothing is written when the answer cannot land, each read from the chain: no arbiter is named, the
arbiter is suspended, the arbiter on chain is not `--committee`, no dispute is open for the order,
the dispute already has an answer, the dispute period is over, or the chain's simulation refuses the
call. `--committee` must be a `G…` account, since it is the transaction's source.

A transaction that reaches the ledger and fails there (sent after the admin suspended the arbiter,
for one) still uses its sequence number and its fee. `arbiter inspect --file` before sending says
whether a file can still land; it exits 1 when it cannot.

`scripts/arbiter-drill.sh` signs and sends the files with a real 5-of-7 account on a local network.

### `verifier-sample --escrow <AdManager|OrderPortal> --peer <chainId> --tx <unlock tx>`

`set_root_verifier` takes a sample: a root the escrow already paid a trade under, and the envelope
it handed its root verifier in that payout. With one that passes, a verifier goes back onto a
paused route in 24 hours; without one it waits 7 days. This command rebuilds the sample from a past
payout and prints it as the setting `link` reads. It reads the chain only: the
source account is used to simulate, so a bare `G…` address is enough; nothing is signed or sent.

```
pnpm cli verifier-sample --escrow AdManager --peer 31337 --tx <unlock tx hash> [--candidate <verifier C…>] [--in <manifest>]
```

Stdout is one line, `VERIFIER_SAMPLE_ADMANAGER_31337=<root hex>:<envelope hex>` (or
`..._ORDERPORTAL_...`), ready to put in the environment of `link`. It is that escrow's and that
peer's alone. The account of what was read goes to stderr.

- `--tx` is a payout sent straight to the escrow, and it must still be on the RPC: an RPC keeps
  transactions for a limited time (often 7 days). There is no search for a recent payout here, for
  the same reason: events that old are gone too.
- `--candidate` names a verifier about to be wired; it must accept the sample too. On a paused
  route no verifier is wired, so a candidate is required.
- To propose the one call without `link`, stderr prints the `timelock propose` arguments.

Before printing it checks what the setter will check: the root is in the escrow's book and is not
the genesis root, and each verifier answers yes to `is_root_valid`. If a check fails it says which
and prints nothing. A verifier judges the parties' keys as they stood when the order opened, so a
payout whose keys were pruned since no longer passes; the command reports the refusal and cannot
tell that cause from another. Use a more recent payout.

`scripts/verifier-sample-drill.sh` runs it on a local network against real payouts.

### The objection fund on a local network: `scripts/fund-drill.sh`

Deploys with and without `--fund`, sets the caps through `link`, then drives real orders through
the deployed escrows: a refund is requested, the operator tells the fund to object (the bond
leaves it), the arbiter says yes and the bond comes back. It also shows what is refused (a
stranger, a paused fund, the two caps, a withdrawal by the operator, a withdrawal by the admin
before its 24 hours), that a corrected raise voids the one before it, that a voided raise is
cancelled and proposed again, `brake remove-operator`, and that after `brake all-stop` the fund
is not paused and still objects. Exit code = number of failed checks.

### `rent status` / `rent extend --payer <identity>`

A contract and its code are stored on Stellar for a limited number of ledgers. When one runs low the
next caller pays to extend it (the contracts cap that at 7 days a call, and code is dear). When it
runs out the entry is archived. The contract is not blocked: the network restores the entry as part
of the next call that was simulated first, and that caller pays for the restore, which for code is
tens of XLM. A call sent without simulating fails. These two commands keep that cost off the users.

**The scheduled run lives on the relayer, every two weeks**, which holds a funded account and applies the same rules
(`src/rent-rules.ts`: which entries, and when one is under the margin). This command is for a run
by hand, and `rent status` is the check that the scheduled run worked: it exits 1 when anything is
under the margin and 3 when it could not check, so it can sit in a monitor.

```
pnpm cli rent status [--target-days 120] [--margin-days 60] [--in <manifest>]
pnpm cli rent extend --payer <identity> [--dry-run] [--max-fee-stroops <n>] [--max-run-fee-stroops <n>]
                    [--target-days 120] [--margin-days 60] [--in <manifest>]
```

- **Arguments.** `rent extend` pays, so every argument is checked before anything is read or sent.
  An unknown flag, a stray word, `--flag=value` (give the value as its own argument), a flag with no
  value, a flag given twice, or `--payer` / `--dry-run` / a fee limit on `status` stops the run with exit 2 and
  names the argument. `--dry-run=true` and `--dryrun` are refused; they are not read as a real run.
- **Which entries.** Every contract the manifest names (the protocol's own and the tokens it
  trades): its instance entry, and the code entry behind it, each distinct code once. The built-in
  token contracts (XLM, issued assets) have no code entry. The agent-account code that per-user
  contracts share is included (`wasmHashes.agentAccount`); the per-user contracts themselves are
  their owners', are not in the manifest, and are not counted or paid for. Data entries (orders,
  tree nodes, keys) are not walked: the contracts extend those themselves when they are used.
- **What an earlier deploy left in use.** Accounts created before a redeploy still run the
  agent-account code of that time, and a replaced contract may still hold open orders. `deploy`
  keeps both in the manifest it writes over: `wasmHashes.agentAccountEarlier` and
  `replacedContracts`. An entry is added once and never removed, and both commands list them
  ("earlier agent accounts", "replaced AdManager"). This works only while the old manifest is
  there to be written over: a manifest deleted before a fresh deploy carries nothing forward, so
  copy those two lists into the new file by hand. The fields need the manifest package that has
  them; an older one drops them on a read.
- **Contracts in use that the manifest does not name.** A verifier or a key registry put in use
  through the 24-hour delay (`timelock execute` of `set_root_verifier` or `set_key_registry`) is not
  written to the manifest, so both commands also ask the chain: the verifier each escrow holds for
  every chain it is wired to, the ad-manager's key registry, and the registry of each of those
  verifiers. Any the manifest lacks is listed as "in use", with its code. These reads sign nothing
  and are made from the manifest's deployer address, so `status` still needs no key. A paused route
  has no verifier and adds nothing. A read that fails is shown as `UNREAD` and the run is not
  reported as safe.
- **The rule.** An entry with fewer ledgers left than the margin (60 days) is extended to the target
  (120 days); one at or past the margin is left alone and costs nothing, so a second run is free.
  Days convert at 17,280 ledgers a day, as in the contracts. The target is held under the network's
  longest entry life, which is read from the network. `STELLAR_RENT_TARGET_DAYS` and
  `STELLAR_RENT_MARGIN_DAYS` set the same two numbers. The contracts start charging callers when an
  instance has under about 29 days left, so the scheduled run comes every two weeks: an entry just
  over the margin at one run is still above 45 days at the next. A run that finds nothing to do
  sends nothing and costs nothing.
- **Archived entries** are restored first and then extended. An extension sent to an archived entry
  is accepted by the network, charged, and changes nothing, so the order matters.
- **The payer** is any funded account, named as a `stellar keys` identity with `--payer` or
  `STELLAR_RENT_PAYER`. Extending and restoring are open to everyone: this is not the admin key, no
  admin is read, and `STELLAR_SOURCE_ACCOUNT` is not used. `--dry-run` signs nothing, so a bare
  `G…` address is enough for it. A secret is never printed.
- **One transaction per entry.** One that fails is reported and the rest go on.
- **Cost.** `--dry-run` prints the fee each transaction may charge at most (the simulation's
  figure, a ceiling). A real run prints what the network charged for each and in all, and the
  payer's balance before and after.
- **Spending limits.** Rent rises with the network's stored data, so nothing is signed above a
  limit: 150 XLM for one transaction and 500 XLM for one run by default (`--max-fee-stroops` and
  `--max-run-fee-stroops`, or `STELLAR_RENT_MAX_FEE_STROOPS` and `STELLAR_RENT_MAX_RUN_FEE_STROOPS`;
  whole stroops, 10,000,000 to the XLM). The simulated fee is what is compared, before signing; a
  fee equal to the limit is sent. The run's total counts what each transaction was charged, or its
  estimate when the network did not report a fee. A transaction over a limit is shown as
  `[REFUSED]` with its estimate and the limit, nothing is sent for that entry, the other entries
  go on, and the command exits 1. A dry run reports the same. Zero, a negative number or anything
  that is not a whole number is refused with exit 2.
- **What mainnet charges (priced 2026-12-23, by simulation only; nothing was sent).** Two contracts
  already on mainnet were priced there, and the same two code files were then priced beside ours on
  a local network to carry the figure over (the objection fund's code, a ninth entry on a chain
  that has one, was not priced). For the eight code entries that comes to about 96 XLM
  for each 30 days as the simulated ceiling, about 80 XLM as charged; the instances add under
  0.1 XLM. The largest single entry is the AdManager code, at about 24 XLM for 30 days. A
  fortnightly run tops an entry up by 60 to 74 days at a time: at most about 58 XLM for the largest
  entry and about 240 XLM when all eight come due in one run. Restoring the largest entry after it
  was archived is about 95 XLM. The default limits sit above those figures and far below a
  runaway estimate. Keep the paying account above about 300 XLM.
- **Exit code.** Four codes, so a monitor can tell "low" from "could not look":

  | Code | Meaning |
  | --- | --- |
  | 0 | Every entry was read and is at or past the margin (for `extend`: as read from the chain after the run) |
  | 1 | Every entry was read, and one is low, archived or missing. Also a dry run that found work, and an `extend` where a payment was refused or failed, even if every entry reads fine afterwards |
  | 2 | Bad arguments or settings. Nothing was read or sent |
  | 3 | Could not check: the manifest or the network could not be read, or an entry or a wiring read came back `UNREAD` |

  When both 1 and 3 apply the code is 3: a reading with a gap in it is not a verdict.

The table shows ledgers left, and days at the network's real ledger time when the RPC gives it
(5 s is assumed when it does not).

`scripts/rent-drill.sh` runs both on a local network against the deployed contracts, including an
archived contract and its archived code.

### `retirements-audit --file <vault-export.json>`

A one-off check (review 50-4): each pre-signed retirement in the relayer vault's export
(`[{ account, keyCommitment, validUntil, scheme, sig }]`) is replayed against this chain's
registry as a simulated `set_valid_until` and listed as `current`, `stale-format` (signed under an
older RetireKey message; collect it again), `no-slot` or `already-shorter`. Exits 1 when any row is
stale or could not be checked.

### `timelock status` / `timelock activate --confirm` / `timelock {propose|execute|cancel}`

The 24-hour admin delay (#586) on the ad-manager, the order-portal, the merkle-manager, the
dispute-manager, the bls-key-registry and, when the chain has one, the objection fund (optional:
outside `local`, `activate` refuses a manifest missing any of the first five, never one without a
fund; a fund that `deploy --fund` adds to an activated chain is activated in that same run). Until `activate`, their setters are the
admin's and instant: that setup window is how `deploy` and `link` configure a fresh chain. `timelock
activate --confirm` closes it for good on every one of them (the manifest records
`timelock.activatedAt` once all are on). From then on a change is proposed by the admin, waits 24 hours,
and is executed by anyone with exactly the proposed arguments; the admin may cancel it first. Three
setters wait 7 days instead (the longest a trade can take to end: order window, wait, dispute period
and extension): `set_root_verifier` on either escrow, `set_manager` on the merkle-manager and
`set_key_registry` on the ad-manager. The dispute module's wiring is fixed at activation and has no delay. Pause,
unpause and the admin handover stay instant.

- **The objection fund.** `withdraw` (the only way money leaves it for good) and a raise of
  `set_caps` wait the delay; lowering the caps, removing or naming the operator (`brake
  remove-operator`, `fund set-operator`), and pause are instant.
- **Grants wait, revocations do not.** On the bls-key-registry the position guards are delayed
  and its pause is instant. On the merkle-manager, removing a non-escrow appender (`set_manager(x, false)`) is instant;
  the escrows are escrow appenders, added and removed only through the delayed `set_escrow_appender`.
- **Unwiring a root verifier is instant and pauses the route.** `unset_root_verifier(chain_id)` on
  either escrow unwires that chain's root verifier at once: no new order or lock is taken on the
  route until a verifier is back, its unlocks fail closed, and nothing on the route finalizes until a
  verifier is back and 24 hours more have passed. Wiring one onto the
  paused route waits 7 days, or 24 hours with a sample (next point).
- **A sample is the fast path, not the only path.** A sample is a root from the escrow's book and
  the envelope of the unlock that paid under it. With a sample the new verifier accepts, a paused
  route gets its verifier back in 24 hours. With no sample (the zero root) the wait is 7 days on any
  route and nothing is checked. A sample that is given and fails is refused. A live route waits 7
  days either way. A sample belongs to one escrow and one peer chain: set
  `VERIFIER_SAMPLE_ADMANAGER_<peer>` or `VERIFIER_SAMPLE_ORDERPORTAL_<peer>` to
  `<root hex>:<envelope hex>` for `link` (the EVM CLI's form; `0x` is optional), or pass
  `sample_root` and `sample_envelope` to `timelock propose` / `execute`. Unset, the CLI sends the
  zero root and no bytes, and prints which path it is taking. The older
  `ROOT_VERIFIER_SAMPLE_ROOT` / `ROOT_VERIFIER_SAMPLE_ENVELOPE` are no longer read; a run with
  either set stops and names the new variables.
- **Empty bytes go in as an empty file.** The `stellar` CLI refuses an empty value
  (`--sample_envelope ""`), so the tools pass `--sample_envelope-file-path /dev/null`, in sends,
  in built transaction files and in the lines printed for an admin to run.
- **A brake voids what would undo it.** An instant revocation voids every pending proposal that would
  reverse it. The voided proposal still holds its id: cancel it, then propose again.
- **A brake counts from the proposal's start.** One pulled at any point of a 7-day wait voids the proposal.
- **Proposals expire.** A proposal can run for 14 days after its delay is up, then never; propose
  it again. An admin handover voids every proposal the previous admin made.
- **Activation is checked.** Outside `local`, `activate` refuses a manifest missing any of the
  contracts that carry the delay before sending anything. If any contract fails to activate, the command exits 1 naming
  each one, and does not record the activation. It prints `status` at the end either way.
- **A redeploy into an activated chain activates what it adds.** A contract `deploy` deploys into a
  chain whose manifest records the activation is wired while still in setup, then activated in the
  same run. `status` flags any contract still in setup on an activated chain.

`deploy` and `link` follow the delay on their own: on a contract whose delay is on, a call they would
have sent is proposed instead (or, when the signer is not the admin, the `propose_action` is described),
the command exits 2 and prints `executable from <time>` (the contract's own answer: 24 hours, or 7 days
for the three setters above), and the same command re-run from then executes it. The fee pool and the fee
split are proposed in the same run, so one 24-hour round sets both. For a change neither makes, use the
commands directly; `--args` names each argument, and the CLI encodes the list the
contract keys the proposal by:

```bash
stellar-deploy timelock propose --contract AdManager --fn set_fee_bps --args '{"lp_bps": 30, "protocol_bps": 20}'
stellar-deploy timelock execute --contract AdManager --fn set_fee_bps --args '{"lp_bps": 30, "protocol_bps": 20}'   # 24 hours later, any key
stellar-deploy timelock cancel  --contract AdManager --fn set_fee_bps --args '{"lp_bps": 30, "protocol_bps": 20}'   # admin, before then
```

## Moving to a new key registry

Pointing the AdManager at a new registry (`set_key_registry`, with every co-signature verifier on the same one)
starts that registry empty. Before ads lock again, each settlement signer must:

- register its key on the new registry, and
- file its maker approvals again (`approve_maker`, one per maker that names it): a signer that is not
  the ad's maker is refused at the lock until it has approved that maker on the registry the
  escrow reads now.

Orders locked before the move finish on their own registry epoch; only new locks need the above.

### Key registry storage change (one key commitment)

The registry stores keccak256 of a key's EIP-2537 128-byte form as the slot commitment (the
value EVM stores and the owner messages name); earlier builds stored keccak256 of the 96-byte
key plus a separate fingerprint, and old slots do not decode under the new `KeySlot`. So a
registry is not `upgrade`d across this change: redeploy it (and the counterparty verifier that
reads it) and register the keys again. `deploy` enforces this: it refuses to reuse a registry
or verifier whose recorded wasm hash is not this bundle's (see `deploy` above).

### Replacing a Soroban key registry (cut-over)

The redeploy is a deliberate step, because the relayer and the vault keep work that names the
registry:

1. **Drain the relayer's open Stellar key legs first.** A key publication stores its filing,
   including the registry address it was signed for; re-drives and the landed check use that
   stored address. A register or retirement leg still `PENDING` / `SUBMITTED` for the Stellar
   chain when the registry changes is sent to the **old** registry, lands there, and is recorded
   `CONFIRMED` while the new registry has no slot. Before changing the relayer's chain row: stop
   taking new key publications for that chain (disable the key publisher or hold the Stellar
   lane), wait until no publication for the chain is `PENDING` or `SUBMITTED`, and finalize or fail
   what is left by hand.
2. **Check the retirement vault for that chain.** `PreSignedRetirement` rows are per registry chain
   and record the slot id the key held on that registry. The signature itself names the key, not
   the registry or the slot, so it stays valid for the same key once it is registered again; but
   the row is sent against the chain row's current registry at submit time and its slot id is the
   old registry's. After the keys are registered again, run the retirement drill for the chain and
   fix what it reports: a key with no usable pre-signed retirement on the new registry has lost its
   kill switch until one is exported again.
3. Redeploy the registry and the verifier: drop `blsKeyRegistry` and `counterpartyVerifier` (and
   their `wasmHashes` entries) from the manifest and run `deploy`, which deploys what is missing,
   re-wires the position guards (`[AdManager, OrderPortal]`) and records the new hashes; then point
   the relayer's chain row (`blsKeyRegistryAddress`) and the frontend / pods at the new address.
   A re-run against an old manifest stops at the hash check instead of keeping the old registry;
   outside local the only override is `deploy --allow-wasm-mismatch` on the one run that needs it,
   once the on-chain code has been checked (the env variable counts on a local stack only).
4. Every account registers its keys again; the relayer names no maker key for a Stellar trade
   until the maker's key is live on the new registry.
5. **Regenerate the Soroban integration fixtures** (`stellar/tests/fixtures`,
   `npx tsx generate_fixtures.ts`): the registration subject binds the commitment, so fixtures a
   checkout holds from before the change fail the register-by-proof tests until regenerated.

The monorepo's `scripts/deploy/README.md` carries the same section for the operator running the
orchestrator.

## Environment

| Variable | Default | Purpose |
|---|---|---|
| `STELLAR_NETWORK` | `local` (`DEPLOY_ENV=local` only) | Name of the `stellar network` profile to use. Required outside local; `deploy` and `link` refuse unless its RPC's passphrase (`stellar network info`) is the env's network |
| `STELLAR_SOURCE_ACCOUNT` | `admin` | `stellar keys` identity that signs deploys, and the admin until `handover` |
| `STELLAR_WASM_DIR` | `contracts/stellar/target/wasm32v1-none/release` | Build artifacts |
| `STELLAR_EVENT_VK` | `proof_circuits/events-groth16/target/vk.json` | The Groth16 VK (`scripts/gen-groth16-vk.sh`, or the bundle), passed to the `groth16-verifier` constructor; the sha256 of its points is recorded as `meta.vkSha256`. Missing refuses outside local |
| `STELLAR_DEPLOYMENTS_DIR` | `contracts/stellar/deployments` | Manifest output dir |
| `STELLAR_BATCH_DIR` | `./stellar-batches` | Where unsigned transaction files are written |
| `STELLAR_RENT_PAYER` | unset | (`rent extend`) The identity that pays to extend and restore, when `--payer` is not given. Any funded account; not the admin |
| `STELLAR_RENT_TARGET_DAYS` / `STELLAR_RENT_MARGIN_DAYS` | `120` / `60` | (`rent`) Extend an entry with less than the margin left up to the target |
| `STELLAR_RENT_MAX_FEE_STROOPS` / `STELLAR_RENT_MAX_RUN_FEE_STROOPS` | `1500000000` / `5000000000` (150 / 500 XLM) | (`rent extend`) The most one transaction, and one whole run, may cost. Nothing is signed above either |
| `CHAIN_NAME` | `stellar-<chainId>` | Name stamped in the manifest |
| `DEPLOY_ENV` | *required* | `meta.env` (`local`/`testnet`/`mainnet`); must match the network's passphrase |
| `GIT_COMMIT` | `unknown` | `meta.commit` |
| `DISPUTE_ARBITER` | admin (`local` only) | The only account that may answer an objection (yes: a 24-hour extension; no). It moves no funds. Must not be the admin outside `local`: its whole containment is that it holds no escrow powers |
| `PROTOCOL_FEE_POOL` | admin (`local` only) | #586: where the ad-manager pays the protocol fee: a Stellar account (G…), paid like a payout recipient. |
| `LP_FEE_BPS` | `30` (`local` only) | #586: the maker's share of the bridge fee, kept in the ad, in bps (at most 100) |
| `PROTOCOL_FEE_BPS` | `20` (`local` only) | #586: the protocol's share, paid to the pool, in bps (at most 100; above 0 needs the pool) |
| `OBJECTION_FUND_OPERATOR` | admin (`local` only) | (`deploy --fund`) The one key that may tell the objection fund to object; `none` is refused, a fund is created with an operator. Read and required (outside `local`) only by the run that creates the fund; there it must not be the admin: it can spend bonds, the admin can withdraw, and one key must not do both. On a fund that exists `deploy` only notes a difference: `fund set-operator` changes the operator |
| `OBJECTION_FUND_CAPS` | unset | (`link`, only when the manifest has a fund) `{"<pairKey>" | "native": {"perObjection": "<base units>", "perDay": "<base units>"}}`: the most the fund may post for one objection, and in one UTC day, in that token (`native`, or the native token's pairKey, names the wrapped native token, which carries the flat floor bond). Whole numbers as strings, zero allowed (it closes the token), at most 2^128 - 1 (what the contract holds); `perDay` is at least `perObjection`. Outside `local` every token a bond can be posted in on the route must be named, or `link` refuses before sending; `local` defaults to one bond and ten bonds |
| `DISPUTE_TOKEN_BONDS` | unset | #586 (`link`): `{"<pairKey>": {"minBond": "<base units>", "bondBps": <0..500>}}`: the dispute bond of a route, `max(minBond, amount × bondBps / 10,000)` in the order's own token. Outside `local` a routed token not named gets the start values: 100 bps (1%) and 10 whole units, in the token's own decimals from the manifest. A routed XLM not named gets the native default instead: 100 bps and 50 XLM (`DEFAULT_NATIVE_MIN_BOND`, 500000000 stroops). `link` prints one `[bond]` line per route token with the rate, the minimum in whole and raw units, and where it came from (`default`, `native default` or `override`). In `local` a route not named keeps `DISPUTE_BOND_FLOOR` in native |
| `DISPUTE_CHALLENGE_PERIOD_S` | `3600` (`local` only) | The dispute period: how long after an objection the arbiter has to answer (1 hour to 3 days). A yes takes effect when it ends |
| `DISPUTE_BOND_FLOOR` | `1` (`local` only) | The route's dispute bond, flat for every order, in wrapped-native base units. Must be ≥ 1; the contract rejects zero. No default outside `local`, and there it must be at least `10000000` (1 XLM): the floor is the whole bond, so a dust floor would make disputes free. A sanity bound, not the tuned value (the operating rules size each route) |
| `DISPUTE_BOND_BPS` | — | Removed: the bond is the flat floor. `link` refuses to run while it is still set |
| `ROUTE_MIN_WINDOW_S` | `300` (`local` only) | (`link`) The shortest order window a route accepts, in seconds |
| `ROUTE_BUFFER_S` | `3600` (`local` only) | (`link`) The wait after a refund request, in seconds: at least 3600, at most 86400; `link` refuses a value outside before anything is sent. The route's only two clocks: `ROUTE_MARGIN_S` and `ROUTE_CLAIM_STAGGER_S` are retired and not read |
