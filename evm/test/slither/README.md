# Slither worries: the investigation

Slither reports 203 findings that touch `src/`. This folder tests whether each one is a real problem.

- The high and medium findings are accepted in `test/slither-baseline.json`, each with a written reason. Every row below tests that reason.
- The low, informational and optimization findings have no written reason yet. They are grouped by detector here.
- Slither was not rerun. The findings are the 2026-12-28 run on `main` at the commit this branch starts from.

How to run: `forge build` once (some suites deploy from `out/`), then `forge test --match-path 'test/slither/*' -vv`.

## How to read the tables

- **How**: attack test (try to do the bad thing), boundary test (the exact second or value), fuzz, or reading only.
- **Verdict**: `holds`, `holds, reason needs rewording`, `does not hold`, or `not testable, by reading`.
- **Proof the test can fail**: the change made to `src/` that turned the test red. The change was reverted afterwards. A test with no such proof is not evidence, and the row says so.

## High and medium (the 33 baseline rows)

| # | Worry (Slither) | Our written reason | How | Test | Verdict | Proof the test can fail |
|---|---|---|---|---|---|---|
| H1 | arbitrary-send-erc20 `DisputeManager._takeBond`: `transferFrom` with a `from` that is not the caller, so anyone might spend a victim's approval | Only the escrow can call this, and it passes the caller, or the maker when the ad's operator files. The payer must have approved the module. | attack test | | | |
| H2 | arbitrary-send-eth `ProofBridgeCustodyAccount._call`: sends ether to any address | Calling any target is what the maker's account is for. Every entry point checks who may ask. | attack test | | | |
| H3 | weak-prng `ProofBridgeAgentPolicy._adAmount`: `%` used as randomness | A remainder check on decimals, not a random number. | fuzz (existing) and reading | | | |
| H4 | reentrancy-eth `AdManager.dispute`: state written after the module call | Whole call under the escrow's guard. The one unguarded function on an order, `repinOrder`, moves no money and makes only view calls. Module called first so a failed filing leaves no disputed order without a record. | attack test | | | |
| H5 | reentrancy-eth `OrderPortal.dispute` | Whole call under the guard. Every unguarded function that reads an order is a view. Module called first. | attack test | | | |
| H6 | reentrancy-no-eth `AdManager._payNet`: credit written after the first payout call | Whole call under the guard. Each payout only adds to its own recipient's credit when it fails. | attack test | | | |
| H7 | divide-before-multiply `KeyMessages.date` (4) | The standard days-to-date algorithm, which needs the rounding. | fuzz against an independent reference | | | |
| H8 | unused-return `OrderHash.structHash` (20) | `EfficientHashLib.set` returns the buffer it was given, for chaining. | fuzz against `abi.encode` | | | |
| H9 | unused-return `ProofBridgeAgentPolicy.validateUserOp` | Only the third value, the error's detail, is dropped. The error itself is checked. | attack test (bad signatures) | | | |
| H10 | unused-return `AdManager.dispute` | The bond is recorded by the module. The escrow has no use for it. | attack test | | | |
| H11 | unused-return `OrderPortal.dispute` | Same. | attack test | | | |
| H12 | unused-return `AdManager.finalizeDispute` | The module's third answer is when the dispute ends. The finalize needs only the answer and whether it is over. | attack test and reading | | | |
| H13 | unused-return `OrderPortal.finalizeDispute` | Same. | attack test and reading | | | |
| H14 | unused-return `ProofBridgeUtils._requireUsableSlot` | Called because it reverts when the slot is not usable. | attack test | | | |
| H15 | incorrect-equality `AdManager.dispute` | Compares an order's status. | attack test (donations) | | | |
| H16 | incorrect-equality `OrderPortal.dispute` | Compares an order's status. | attack test (donations) | | | |
| H17 | incorrect-equality `OrderPortal.refundOpensAt` (2) | Compares an order's status. | attack test (donations) | | | |
| H18 | incorrect-equality `OrderPortal._requireUnlockOpen` | Compares an order's status. | attack test (donations) | | | |
| H19 | incorrect-equality `ProofBridgeAgentPolicy._checkStatic` (2) | Compares an identifier, a decimals value, or an amount the policy itself tracks. None is a balance someone can push tokens into. | attack test (donations) and reading | | | |
| H20 | incorrect-equality `ProofBridgeAgentPolicy._release` | Same. | same | | | |
| H21 | incorrect-equality `ProofBridgeAgentPolicy._slotFor` | Same. | same | | | |
| H22 | incorrect-equality `ProofBridgeAgentPolicy._fitsFloor` | Same. | same | | | |
| H23 | incorrect-equality `ProofBridgeAgentPolicy._spend` | Same. | same | | | |
| H24 | incorrect-equality `ProofBridgeAgentPolicy._actionIdOf` | Same. | same | | | |
| H25 | incorrect-equality `ProofBridgeAgentPolicy._askedIndex` | Same. | same | | | |
| H26 | incorrect-equality `ProofBridgeAgentPolicy._adAmount` | Same. | same | | | |
| H27 | uninitialized-local `AgentPolicyCodec.parse.prevToken` | Starts at zero on purpose. | reading, existing tests | | | |
| H28 | uninitialized-local `ProofBridgeAgentPolicy._checkStatic.params` | Starts at zero on purpose. | reading, existing tests | | | |
| H29 | uninitialized-local `BLSKeyRegistry._requireOwnLeg.at` | Starts at zero on purpose. | reading, existing tests | | | |
| H30 | uninitialized-local `BLSKeyRegistry._requireOwnLeg.found` | Starts at zero on purpose. | reading, existing tests | | | |
| H31 | uninitialized-local `KeyBundle.digest.at` | Starts at zero on purpose. | reading, existing tests | | | |
| H32 | uninitialized-local `ProofBridgeAgentPolicy._decodeCalls.execs` | Starts at zero on purpose. | reading, existing tests | | | |
| H33 | locked-ether `wNativeToken`: takes ether, no way out seen | The withdraw is in the library it inherits (Solady WETH), which sends the ether in assembly, so Slither does not see it. | attack test and fuzz | | | |

## Low, informational, optimization (no written reasons)

| # | Worry (Slither) | Our written reason | How | Test | Verdict | Proof the test can fail |
|---|---|---|---|---|---|---|
| L1 | timestamp (48): a block producer can nudge the clock | none written | boundary tests at the exact second and one either side, per distinct rule. Existing tests are cited where they already do this. | | | |
| L2 | shadowing-local (9): `admin` in six constructors, `name`/`symbol` in `MockERC20`, `timingVersion` in `IEscrow.orders` | none written | reading: does any shadow change which variable is read | | | |
| L3 | calls-loop `ProofBridgeCustodyAccount._call` (1) | none written | attack test: a batch where one call fails | | | |
| L4 | calls-loop `ProofBridgeAgentPolicy._checkStatic` (4) | none written | reading and existing tests: a batch with one bad call | | | |
| L5 | calls-loop `BLSKeyRegistry._hasOpenPositions` (2) | none written | attack test: one guard that reverts | | | |
| L6 | missing-zero-check `ProofBridgeCustodyAccount.transferOwnership` | none written | attack test: pass zero, see what happens | | | |
| L7 | missing-zero-check `ProofBridgeCustodyAccount.sweep` (`to`) | none written | attack test | | | |
| L8 | missing-zero-check `ProofBridgeCustodyAccount.executeAsAgent` (`target`) | none written | attack test | | | |
| L9 | missing-zero-check `ProofBridgeCustodyAccount` constructor (`factory_`) | none written | attack test and reading | | | |
| L10 | missing-zero-check `ObjectionFund.setOperator` and its constructor (2) | none written | attack test | | | |
| L11 | reentrancy-benign `EscrowBase._payOrCredit`, `AdManager.dispute`, `OrderPortal.dispute`, `OrderPortal.createOrder` (4) | none written | attack test (shared with H4 to H6) | | | |
| L12 | reentrancy-benign and reentrancy-events `DisputeManager._payOrCredit`, `_payOrCreditToken`, `_routeBond` (5): the module has no guard | none written | attack test: the bond's recipient calls back into the module | | | |
| L13 | reentrancy-events `EscrowBase._payOrCredit` (1) | none written | reading (event order only) | | | |
| L14 | reentrancy-events `CustodyAccountFactory.deploy` (1) | none written | reading | | | |
| L15 | assembly (21) | none written | reading | | | |
| L16 | naming-convention (13) | none written | reading | | | |
| L17 | low-level-calls (10): is every result checked | none written | reading, with the tests above for the custody account | | | |
| L18 | too-many-digits (9) | none written | reading | | | |
| L19 | dead-code (7): five in `RootVerifierRegistry`, two in `TwoStepAdmin` | none written | reading and grep: is each really unreachable from a deployed contract | | | |
| L20 | cyclomatic-complexity (3) | none written | reading | | | |
| L21 | missing-inheritance (2) | none written | reading | | | |
| L22 | pragma (2) | none written | reading | | | |
| L23 | unimplemented-functions `wNativeToken` (1) | none written | attack test (shared with H33) and reading | | | |
| L24 | cache-array-length `BLSKeyRegistry._hasOpenPositions` (1) | none written | reading | | | |

## Findings in full

Filled in when the tests are done.
