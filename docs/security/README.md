# Security scans

Before the audit we ran two free scanners over the contracts and checked every warning they raised. This
folder holds the reports.

## In plain terms

A scanner reads code and flags patterns that are often bugs. It raises many warnings on safe code, so each
one has to be checked. For every warning we wrote a test that tries to do the thing the scanner is afraid of,
and then broke the contract by hand to make sure the test would notice.

Neither scanner found a way for an outsider to take funds or block another user. Between them they pointed
at three rough edges, which are fixed, and two places where a contract accepted more input than it needed,
which are tightened.

| Report                                | Contracts                    | Scanner        | Warnings                      | Real problems for outsiders | Code changes          |
| ------------------------------------- | ---------------------------- | -------------- | ----------------------------- | --------------------------- | --------------------- |
| [Slither report](./slither-report.md) | Solidity, `evm/src`          | Slither 0.11.6 | 57 high and medium, 150 lower | 0                           | 2                     |
| [Scout report](./scout-report.md)     | Soroban, `stellar/contracts` | Scout 0.3.19   | 236                           | 0                           | 4, plus an SDK update |

## What was fixed

- **The key registry checks its list of guards, on both chains.** A bad entry set by the admin used to block
  every key revoke until the list was replaced.
- **`sweep` refuses the zero address, on EVM.** An account owner could burn their own ether by mistake.
- **An agent account checks its list of targets, on Stellar.** An owner could block their own account with a
  list of entries that were not contracts.
- **The deposit tree's proof check caps the list it is given, on Stellar.** A padded list used to be walked
  in full before it was refused.
- **The objection fund takes exactly an order, on Stellar.** Extra entries in the order it is handed used to
  be ignored; they are now refused.

The plan for the last two, and the one point left as a decision, is in the
[hardening plan](./hardening-plan.md).

## Where the tests are

| Tests          | Location                                                                                                 | Run with                                                                     |
| -------------- | -------------------------------------------------------------------------------------------------------- | ---------------------------------------------------------------------------- |
| Slither        | [`evm/test/slither/`](../../evm/test/slither/)                                                           | `forge test --match-path 'test/slither/*'` from `evm`                        |
| Scout          | `scout_test.rs` in each package under [`stellar/contracts/`](../../stellar/contracts/)                   | `cargo test --workspace --exclude proofbridge-stellar scout_` from `stellar` |
| Shared library | [`stellar/lib/proofbridge-core/src/scout_test.rs`](../../stellar/lib/proofbridge-core/src/scout_test.rs) | the same `cargo test` command                                                |

Each test folder has its own README with the working notes from the investigation, including the exact code
locations Scout and Slither named.

## What these reports are not

A scan is not an audit. Scanners find known patterns, and they do not judge the design. These reports show
that the known patterns were checked, one by one, with tests anyone can run.

Slither also runs in CI on every pull request. It fails the build on any new high or medium warning that is
not on the accepted list in `evm/test/slither-baseline.json`.
