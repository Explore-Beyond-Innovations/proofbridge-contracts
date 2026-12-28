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
| H1 | arbitrary-send-erc20 `DisputeManager._takeBond`: `transferFrom` with a `from` that is not the caller, so anyone might spend a victim's approval | Only the escrow can call this, and it passes the caller, or the maker when the ad's operator files. The payer must have approved the module. | attack test | `SlitherDispute`: `test_H1_aStrangerCannotMakeTheModulePullAVictimsApproval`, `test_H1_adLeg_theBondComesFromTheCaller_neverFromAnApprovedMaker`, `test_H1_orderLeg_theBondComesFromTheCaller_neverFromAnApprovedBridger`, `test_H1_anAdsOperatorFilesWithItsOwnBond_notTheMakers` | **holds, reason needs rewording** (finding 1) | Removed `onlyEscrow` from `openDispute`: the stranger test went red. Passed the maker (ad leg) and the bridger (order leg) as the filer instead of `msg.sender`: the other three went red. |
| H2 | arbitrary-send-eth `ProofBridgeCustodyAccount._call`: sends ether to any address | Calling any target is what the maker's account is for. Every entry point checks who may ask. | attack test | `SlitherCustody`: `test_H2_execute_…`, `test_H2_executeBatch_…`, `test_H2_sweep_aStrangerCannotSendTheAccountsEtherOrTokens`, `test_H2_executeAsAgent_aStrangerReachesNoTarget`, `test_H2_executeAsAgent_theAgentsLockCarriesNoEther`, `test_H2_aPendingOwnerCannotActBeforeAccepting`, `test_H2_theOwnerSendsEtherAndTokens` | **holds** | Removed `onlyOwner` from `execute`, `executeBatch`, `sweep`: the three stranger tests and the pending-owner test went red. Removed the `module.authorizeDirect` call: the agent-door test went red. Sent the account's balance with the agent's call: the no-ether test went red. Sent zero value from `_call`: the owner test went red. |
| H3 | weak-prng `ProofBridgeAgentPolicy._adAmount`: `%` used as randomness | A remainder check on decimals, not a random number. | fuzz (existing) and reading | existing: `AgentPolicyUnit::testFuzz_scalingMatchesTheEscrowsOrRefuses`, `AgentPolicyMathParity::test_scalingMatchesTheSharedVectors` | **holds** | Removed the `p.amount % divisor != 0` refusal: both went red. |
| H4 | reentrancy-eth `AdManager.dispute`: state written after the module call | Whole call under the escrow's guard. The one unguarded function on an order, `repinOrder`, moves no money and makes only view calls. Module called first so a failed filing leaves no disputed order without a record. | attack test | `SlitherReentrancy`: `test_H4_adDispute_bondTokenReentersEveryDoor`, `test_H4_adDispute_hostileModuleReentersEveryDoor`, `test_H4_H5_bondReturn_filerReentersEveryDoor` | **holds** (note 6) | Removed `nonReentrant` from `AdManager.dispute`: red, the re-entered `dispute` got past the guard. Separately removed it from `unlock`, and from `claim`/`claimTo`: red each time. |
| H5 | reentrancy-eth `OrderPortal.dispute` | Whole call under the guard. Every unguarded function that reads an order is a view. Module called first. | attack test | `SlitherReentrancy`: `test_H5_orderDispute_bondTokenReentersEveryDoor`, `test_H5_orderDispute_hostileModuleReentersEveryDoor`, `test_H4_H5_bondReturn_filerReentersEveryDoor` | **holds** | Removed `nonReentrant` from `OrderPortal.dispute`, then from `OrderPortal.unlock`, then from `claim`/`claimTo`: red each time. |
| H6 | reentrancy-no-eth `AdManager._payNet`: credit written after the first payout call | Whole call under the guard. Each payout only adds to its own recipient's credit when it fails. | attack test | `SlitherReentrancy`: `test_H6_payNet_recipientAndFeePoolReenterEveryDoor`, `test_H6_payNet_aFailedPayoutCreditsOnlyItsOwnRecipient` | **holds** | Removed `nonReentrant` from `AdManager.unlock`: both red. Paid the protocol fee to the recipient instead of the pool in `_payNet`: the credit test went red (995 against 992 finney). |
| H7 | divide-before-multiply `KeyMessages.date` (4) | The standard days-to-date algorithm, which needs the rounding. | fuzz against an independent reference | `SlitherPure`: `testFuzz_H7_dateMatchesAnIndependentCalendar`, `test_H7_everyLeapDayBoundary`, `test_H7_knownAnswers` | **holds** | Changed `doe / 1460` to `doe / 1461`: all three red (first bad second found: 68169601, 29 Feb 1972). |
| H8 | unused-return `OrderHash.structHash` (20) | `EfficientHashLib.set` returns the buffer it was given, for chaining. | fuzz against `abi.encode` | `SlitherPure`: `testFuzz_H8_structHashIsTheAbiEncodingOfEveryField`, `testFuzz_H8_everyFieldReachesTheHash` | **holds** | Deleted the `set` for `salt`: both red ("field did not reach the hash: 13"). |
| H9 | unused-return `ProofBridgeAgentPolicy.validateUserOp` | Only the third value, the error's detail, is dropped. The error itself is checked. | attack test (bad signatures) | `SlitherAgentSignature`: `test_H9_onlyTheAgentsOwnSignatureOverThisOperationValidates` | **holds** (note 7) | Replaced `ECDSA.tryRecover` with a bare `ecrecover`: red, the high-s twin of a good signature was accepted. |
| H10 | unused-return `AdManager.dispute` | The bond is recorded by the module. The escrow has no use for it. | attack test | `SlitherDispute`: `test_H10_H11_theModuleRecordsTheBond_andReturnsExactlyIt`, `test_H10_H11_aFailedFilingLeavesNoDisputedOrder` | **holds** | Recorded `bond: 0` in `openDispute`: the first went red. Removed the native amount check in `_takeBond`: the second went red. |
| H11 | unused-return `OrderPortal.dispute` | Same. | attack test | same two tests (they run both legs) | **holds** | same |
| H12 | unused-return `AdManager.finalizeDispute` | The module's third answer is when the dispute ends. The finalize needs only the answer and whether it is over. | attack test and reading | `SlitherDispute`: `test_H12_H13_theDroppedAnswerIsTheFiler_andTheBondStillReachesThem`, `test_H12_H13_afterANo_theBondGoesToTheRefundsOwner` | **holds, reason needs rewording** (finding 2) | Removed `if (to == address(0)) to = filer` in `settleBond`: the first went red. Passed `address(0)` to `settleBond` on a "no": the second went red. |
| H13 | unused-return `OrderPortal.finalizeDispute` | Same. | attack test and reading | same two tests (they run both legs) | **holds, reason needs rewording** (finding 2) | same, with the `OrderPortal.finalizeDispute` line |
| H14 | unused-return `ProofBridgeUtils._requireUsableSlot` | Called because it reverts when the slot is not usable. | attack test | existing: `SlotPin::test_lock_refusesAMissingSlot`, `test_lock_refusesADeadSlot`, `test_repin_refusesAnUnusableTarget` | **holds** | Removed the revert in the `catch` of `_requireUsableSlot`: all three red. |
| H15 | incorrect-equality `AdManager.dispute` | Compares an order's status. | attack test (donations) | `SlitherDispute`: `testFuzz_H15_adDispute_statusChecksIgnoreDonations` | **holds** | Injected fault, not a removed protection: made the status check also require `address(this).balance < 1e24`. Red. |
| H16 | incorrect-equality `OrderPortal.dispute` | Compares an order's status. | attack test (donations) | `SlitherDispute`: `testFuzz_H16_orderDispute_statusChecksIgnoreDonations` | **holds** | Same injected fault in `OrderPortal.dispute`. Red. |
| H17 | incorrect-equality `OrderPortal.refundOpensAt` (2) | Compares an order's status. | attack test (donations) | `SlitherDispute`: `testFuzz_H17_refundOpensAt_statusChecksIgnoreDonations` | **holds** | Same injected fault in `refundOpensAt`. Red. |
| H18 | incorrect-equality `OrderPortal._requireUnlockOpen` | Compares an order's status. | attack test (donations) | `SlitherDispute`: `testFuzz_H18_orderUnlockGate_statusChecksIgnoreDonations` | **holds** | Same injected fault in `_requireUnlockOpen`. Red. |
| H19 | incorrect-equality `ProofBridgeAgentPolicy._checkStatic` (2) | Compares an identifier, a decimals value, or an amount the policy itself tracks. None is a balance someone can push tokens into. | attack test (donations) and reading | `SlitherCustody`: `testFuzz_H19_H26_policyChecksIgnoreDonations`, and reading: the policy has no `balanceOf` or `.balance` read | **holds** | Injected fault: `_checkStatic` also refused when `ctx.account.balance >= 1e24`. Red. One test and one fault stand for all of H19 to H26. |
| H20 | incorrect-equality `ProofBridgeAgentPolicy._release` | Same. | same | same test as H19 | **holds** | same as H19 |
| H21 | incorrect-equality `ProofBridgeAgentPolicy._slotFor` | Same. | same | same test as H19 | **holds** | same as H19 |
| H22 | incorrect-equality `ProofBridgeAgentPolicy._fitsFloor` | Same. | same | same test as H19 | **holds** | same as H19 |
| H23 | incorrect-equality `ProofBridgeAgentPolicy._spend` | Same. | same | same test as H19 | **holds** | same as H19 |
| H24 | incorrect-equality `ProofBridgeAgentPolicy._actionIdOf` | Same. | same | same test as H19 | **holds** | same as H19 |
| H25 | incorrect-equality `ProofBridgeAgentPolicy._askedIndex` | Same. | same | same test as H19 | **holds** | same as H19 |
| H26 | incorrect-equality `ProofBridgeAgentPolicy._adAmount` | Same. | same | same test as H19 | **holds** | same as H19 |
| H27 | uninitialized-local `AgentPolicyCodec.parse.prevToken` | Starts at zero on purpose. | reading, existing tests | by reading | **not testable, by reading**: holds. The first row is compared with `i > 0` first, so the zero is never read as a real token. | none |
| H28 | uninitialized-local `ProofBridgeAgentPolicy._checkStatic.params` | Starts at zero on purpose. | reading, existing tests | by reading | **not testable, by reading**: holds. `params` is set by the `try`, and the `catch` returns. | none |
| H29 | uninitialized-local `BLSKeyRegistry._requireOwnLeg.at` | Starts at zero on purpose. | reading, existing tests | by reading | **not testable, by reading**: holds. `legs[at]` is read only after `found != 1` has been ruled out, so `at` was set. | none |
| H30 | uninitialized-local `BLSKeyRegistry._requireOwnLeg.found` | Starts at zero on purpose. | reading, existing tests | by reading | **not testable, by reading**: holds. A counter that starts at zero. | none |
| H31 | uninitialized-local `KeyBundle.digest.at` | Starts at zero on purpose. | reading, existing tests | by reading | **not testable, by reading**: holds. Both branches that do not revert assign `at`. | none |
| H32 | uninitialized-local `ProofBridgeAgentPolicy._decodeCalls.execs` | Starts at zero on purpose. | reading, existing tests | by reading | **not testable, by reading**: holds. `execs` is set by the `try`, and the `catch` returns. | none |
| H33 | locked-ether `wNativeToken`: takes ether, no way out seen | The withdraw is in the library it inherits (Solady WETH), which sends the ether in assembly, so Slither does not see it. | attack test and fuzz | `SlitherPure`: `testFuzz_H33_everyDepositCanBeWithdrawnInFull`, `test_H33_withdrawIsBoundedByTheCallersTokens` | **holds** (note 8) | Removed `super.withdraw(amount)` from `wNativeToken.withdraw`: both red. |

## Low, informational, optimization (no written reasons)

| # | Worry (Slither) | Our written reason | How | Test | Verdict | Proof the test can fail |
|---|---|---|---|---|---|---|
| L1 | timestamp (48): a block producer can nudge the clock | none written | boundary tests at the exact second and one either side, per distinct rule. Existing tests are cited where they already do this. | `SlitherClock` (10 tests), `SlitherCustody`: `test_L1_policyExpiry_lastSecondAllowed_expirySecondRefused`. Existing tests cover the other rules (note 9). | **holds** for the rules tested here. The cited existing tests were read, not mutated (note 9). | Nine one-second shifts (`>=` to `>`, `<` to `<=`) in the unlock, objection, answer, extension, entry-window and re-pin checks, and one in the policy expiry: all 11 tests red, each on the matching line. |
| L2 | shadowing-local (9): `admin` in six constructors, `name`/`symbol` in `MockERC20`, `timingVersion` in `IEscrow.orders` | none written | reading: does any shadow change which variable is read | by reading | **not testable, by reading**: no shadow changes which variable is read (note 10). | none |
| L3 | calls-loop `ProofBridgeCustodyAccount._call` (1) | none written | attack test: a batch where one call fails | `SlitherCustody`: `test_L3_aBatchWithOneFailingCallRevertsWhole` | **holds**: one failing call reverts the whole batch, and only the owner builds a batch. | Removed `if (!ok) _bubble(ret)` in `_call`: red. |
| L4 | calls-loop `ProofBridgeAgentPolicy._checkStatic` (4) | none written | reading and existing tests: a batch with one bad call | by reading; existing `CustodyAccount::test_authorizeDirectRefusesABatch` | **not testable, by reading**: the only call in the loop is `this.decodeLock`, the policy calling itself to decode. No outside party is called. | none |
| L5 | calls-loop `BLSKeyRegistry._hasOpenPositions` (2) | none written | attack test: one guard that reverts | `SlitherRegistryGuards`: `test_L5_aRevertingGuardBlocksEveryRevoke_andNothingElse`, `test_L5_aBusyGuardRefusesWithTheRegistrysError`, `test_L5_onlyTheAdminNamesTheGuards` | **holds**, with a limit worth writing down (finding 4) | Removed the guard check from `revoke`: the first two red. Removed `timelocked` from `setPositionGuards`: the third red. Dropped the `AccountInFlight` revert: the second red. |
| L6 | missing-zero-check `ProofBridgeCustodyAccount.transferOwnership` | none written | attack test: pass zero, see what happens | `SlitherCustody`: `test_L6_transferOwnershipToZero_withdrawsThePendingTransferOnly` | **holds**: zero only clears a pending transfer. The owner stays. | Removed the pending-owner check in `acceptOwnership`: red. |
| L7 | missing-zero-check `ProofBridgeCustodyAccount.sweep` (`to`) | none written | attack test | `SlitherCustody`: `test_L7_sweepToZero_tokenRefuses_nativeIsBurned` | **holds**, with a limit (finding 3): the owner can burn its own ether. | Added a zero check to `sweep`: red, so the test does observe the burn. |
| L8 | missing-zero-check `ProofBridgeCustodyAccount.executeAsAgent` (`target`) | none written | attack test | `SlitherCustody`: `test_L8_executeAsAgent_zeroTargetIsRefusedByThePolicy` | **holds**: zero is not a pinned target. | Removed the `TargetNotPinned` refusal: red. |
| L9 | missing-zero-check `ProofBridgeCustodyAccount` constructor (`factory_`) | none written | attack test and reading | `SlitherCustody`: `test_L9_theFactoryIsPinned_andAStrayCloneIsInert` | **holds**: the factory passes `address(this)`, and a clone nobody can initialise has no owner. | Removed the `NotFactory` check in `initialize`: red. |
| L10 | missing-zero-check `ObjectionFund.setOperator` and its constructor (2) | none written | attack test | existing: `ObjectionFund::test_operator_removed_nobodyCanObject`, `test_object_onlyTheOperator_notTheAdmin_notAStranger`, `test_creation_refusesAZeroAdminOrEscrow_orOneEscrowTwice_butAllowsNoOperatorYet` | **holds**: zero means "no operator", and the code comment says so. | Removed the `NotOperator` check in `_post`: the first two red. The creation test was not mutated. |
| L11 | reentrancy-benign `EscrowBase._payOrCredit`, `AdManager.dispute`, `OrderPortal.dispute`, `OrderPortal.createOrder` (4) | none written | attack test (shared with H4 to H6) | `SlitherReentrancy`: `test_L11_createOrder_tokenReentersEveryDoor`, `test_L11_createAdAndFundAd_tokenReentersEveryDoor`, `test_L11_payouts_tokenReentersEveryDoor`, and the H4 to H6 tests | **holds** (note 11) | Removed `nonReentrant` from one door at a time (`dispute`, `unlock`, `claim`): all red. |
| L12 | reentrancy-benign and reentrancy-events `DisputeManager._payOrCredit`, `_payOrCreditToken`, `_routeBond` (5): the module has no guard | none written | attack test: the bond's recipient calls back into the module | `SlitherReentrancy`: `test_L12_module_nativeClaim_cannotBeRepeatedFromItsOwnPush`, `test_L12_module_tokenClaim_cannotBeRepeatedFromItsOwnPush` | **holds**: the module has no guard, and its ordering is enough. | Moved the zeroing of `claimable` and of `tokenClaimable` to after the send: red, a call back into the module went through. |
| L13 | reentrancy-events `EscrowBase._payOrCredit` (1) | none written | reading (event order only) | by reading | **not testable, by reading**: event order only. The payout tests in L11 show no state is exposed. | none |
| L14 | reentrancy-events `CustodyAccountFactory.deploy` (1) | none written | reading | by reading | **not testable, by reading**: `deploy` calls only the clone it has just made, then emits. No outside party runs in between. | none |
| L15 | assembly (21) | none written | reading | by reading | **not testable, by reading**: listed, not audited line by line (note 12). | none |
| L16 | naming-convention (13) | none written | reading | by reading | **not testable, by reading**: style only. `i_` prefixes, `w_name`, `wNativeToken`, `TIMELOCK_DELAY` are the house style. | none |
| L17 | low-level-calls (10): is every result checked | none written | reading, with the tests above for the custody account | by reading; `SlitherCustody` tests for the account | **not testable, by reading**: every result is checked (note 13). | `_call` only: see L3. |
| L18 | too-many-digits (9) | none written | reading | by reading | **not testable, by reading**: curve constants, verifying-key words and the bit masks in `AdId.derive`. None is a typed-by-hand amount. | none |
| L19 | dead-code (7): five in `RootVerifierRegistry`, two in `TwoStepAdmin` | none written | reading and grep: is each really unreachable from a deployed contract | by reading and grep | **not testable, by reading**: Slither is wrong on five of seven (note 14). | none |
| L20 | cyclomatic-complexity (3) | none written | reading | by reading | **not testable, by reading**: `parse`, `text`, `validateLock` are flat lists of checks. Each has vector or unit tests. | none |
| L21 | missing-inheritance (2) | none written | reading | by reading; existing `CustodyAccount::test_theAgentLocksAnOrderOnItsAd`, `test_theAccountReportsTheModuleTypesActuallyInstalled` | **not testable, by reading**: the two interfaces are declared in the caller's file. The existing tests call through both, so the selectors match. | none |
| L22 | pragma (2) | none written | reading | by reading | **not testable, by reading**: `src/` has `^0.8.34` (47 files), `^0.8.27` (1), `>=0.8.21` (1). `foundry.toml` pins solc 0.8.34, so one compiler builds everything. | none |
| L23 | unimplemented-functions `wNativeToken` (1) | none written | attack test (shared with H33) and reading | `SlitherPure`: `test_L23_theInterfaceFunctionsAreImplemented` | **holds**: Slither is wrong. Both functions are overridden in `wNativeToken` and answer through `IwNativeToken`. | Removed `super.withdraw(amount)`: red. |
| L24 | cache-array-length `BLSKeyRegistry._hasOpenPositions` (1) | none written | reading | by reading | **not testable, by reading**: gas only. The admin sets the guard list, and it is short. | none |

## Totals

- 57 rows: 33 high and medium, 24 groups of low, informational and optimization findings.
- 60 new tests in seven files. `SlitherCustody` also re-runs the 15 tests of `CustodyAccountTest`, which it inherits. Those are not counted.
- All 60 were turned red by a change to `src/`, then `src/` was restored with `git checkout`. Seven existing tests cited for H3, H14 and L10 were turned red the same way.
- 38 rows are settled by a test that was made to fail. 19 rows are settled by reading only.
- Verdicts: 54 hold as accepted, 3 hold but the written reason is wrong (H1, H12, H13), none fails. Four limits are written up below.

## Findings in full

### 1. H1: the reason names a payer the code never uses (reword)

The baseline says the escrow "passes the caller, or the maker when the ad's operator files". Both escrows always pass `msg.sender`. When an ad's operator objects, the operator pays the bond and gets it back. The maker's approval is never touched.

Run: `test_H1_anAdsOperatorFilesWithItsOwnBond_notTheMakers`. The maker had approved the module for 100 tokens and the operator objected. The operator's balance fell by the bond and the maker's did not move. With `AdManager.dispute` changed to pass the maker, the test went red.

The protection is stronger than the reason says, so nothing is at risk. Suggested wording: "Only an escrow can call this, and the escrow always passes its own caller as the payer. That is whoever files the objection, an ad's operator included. The payer must have approved the module."

### 2. H12, H13: the dropped answer is the filer, not a time (reword)

The baseline says "the module's third answer is when the dispute ends". `outcomeOf` returns `(outcome, windowOver, initiator)`. The third value is the address that filed. The end time comes from `effectiveChallengeDeadline`.

Run: `test_H12_H13_theDroppedAnswerIsTheFiler_andTheBondStillReachesThem` reads the third value and compares it with the filer, on both legs. It then finalizes with no answer and checks both bonds are back with the filer. Dropping the value is safe because `settleBond` looks the filer up itself.

Suggested wording: "The module's third answer is who filed. The finalize needs only the answer and whether it is over. The bond goes back through `settleBond`, which knows the filer."

### 3. L7: the owner can burn the account's ether with `sweep` (limit, no attacker)

`sweep(NATIVE, address(0), amount)` sends the ether to the zero address. The token path refuses zero, because the token does. Only the owner can call `sweep`, so this is a slip the owner can make, not something anyone else gains from.

Run: `test_L7_sweepToZero_tokenRefuses_nativeIsBurned`. 2 ether left the account and landed on the zero address. Not fixed here. A one-line zero check in `sweep` would close it.

### 4. L5: one guard that reverts blocks every account's `revoke` (limit, admin only)

`revoke` asks each position guard in turn. If one guard reverts, every account with a live key is unable to revoke until the admin replaces the list, and `setPositionGuards` waits out the timelock once it is on. Nothing else is touched: `commitmentAt`, `commitmentAsOf` and `hasUsableSlot` still answer, so locks and unlocks go on.

Run: `test_L5_aRevertingGuardBlocksEveryRevoke_andNothingElse`. Two accounts were blocked, the reads still answered, and after the admin swapped the list the same two signatures went through.

Only the admin names guards. The guards in use are the two escrows, whose `hasOpenPositions` is one storage read and cannot revert. Suggested reason: "The guards are our own escrows, set by the admin. A guard that reverts stops revokes and nothing else."

### Notes

6. H4. The reason calls `repinOrder` "the one unguarded function on an order". That is right for functions that take an order. `setAdOperator` is also unguarded. It is maker-only, sets one address on an ad and moves no money. The bond-token test also calls `repinOrder` from inside the dispute and sees `Escrow__OrderNotOpen`. That one assertion was not given its own mutation.

7. H9. The mutation swapped the whole `tryRecover` call. The `err` check alone could not be isolated: with it removed, a bad signature recovers to address zero, which the next line refuses anyway. So the test proves bad signatures are refused. It does not prove the `err` check is the line doing it.

8. H33. Ether that reaches the contract without a deposit (a self-destruct) has no tokens against it and stays there. This is how every WETH behaves. It was reasoned, not run.

9. L1. Rules tested here to the exact second, both legs: the unlock ends where the cancel or refund request and the objection begin; the finalize begins where objecting ends; an answer ends where the dispute's finalize begins; the unlock under an extension ends where the finalize begins; the shortest and longest deadline at entry; the re-pin closes with the unlock; the agent policy's expiry. In each pair no second has both doors open and none has both shut. Rules left to existing tests, which were read and not mutated: the timelock (`Timelock::test_theDelayIsAtLeast24Hours`, `test_theLastSecondOfTheWindowRuns`), the admin handover (`AdminHandoverDelay::test_acceptAfterTheDelayWorksAndVoidsOldProposals`), key deadlines and key expiry (`BLSKeyRegistry.t.sol`, `BearerPackage.t.sol`), the fund's daily cap (`ObjectionFund::test_caps_perDay_bindsUntilTheLastSecond_andResetsAtMidnightUTC`), route pauses (`RoutePause.t.sol`). Not checked at all: the agent policy's rate windows (`_slotFor`, `_spend`, `_reserve`) and the trust delay in `setRootVerifier`.

10. L2. Six constructors take a parameter named `admin`, which hides the state variable. Each uses it for the zero check and for `_initAdmin(admin)`, and nothing after. Reading the state variable instead would make every deploy revert, since it is zero until `_initAdmin`. `timingVersion` in `IEscrow.orders` is a return name in an interface with no body. `MockERC20` is a test token.

11. L11. In `createOrder` the token is pulled before the order is counted. A token with a hook could act in between. Route tokens are admitted by the admin, and the hook cannot reach any guarded door (tested). What a hook could do to the unguarded key registry in that gap was reasoned, not run: no gain was found.

12. L15. The 21 blocks: `BLS.expandMsgXmd`, `BLS.slice64`, `BLSKeyRegistry.checkErc1271Owner`, `CounterpartyVerifier.isCurrentVersion`, five in `EventsGroth16Verifier`, eight in `ProofBridgeAgentPolicy`, `ProofBridgeCustodyAccount._bubble`, three in `SafeNativeToken`. They were located, not audited line by line. This row is not evidence either way.

13. L17. BLS precompile calls revert on failure or a wrong length. `_hookMounted` and `_verifierRegistry` are static calls that treat failure as "no". `ObjectionFund.withdraw`, `sweep`, `executeAsAgent` and `_call` revert on failure.

14. L19. `_acceptRoot`, `_requireRootAccepted`, `_requireRootValid`, `_requireSample` and `_setRootVerifier` are called from `AdManager`, `OrderPortal` and `EscrowBase`. They are live. The two empty hooks in `TwoStepAdmin` are overridden in `AdminTimelock`, and every deployed contract inherits `AdminTimelock`, so the empty bodies never run. They are the base of a virtual hook, not leftovers.

## Not covered

- Findings that sit only in `lib/` (OpenZeppelin, Solady, crypto-lib, solidity-mmr) are out of scope here.

## Full suite

`forge test` once, at the end: 3163 passed, 14 failed, 3 skipped, 3180 tests in 106 suites. All 75 tests in this folder passed.

The 14 failures are the real-proof tests: `LinkedRootTest` (6), `ProofBridge` (6), and one each in `AdManagerUnlockGas` and `OrderPortalUnlockGas`. They build a proof with the prover in the sibling `proof_circuits` checkout. On this machine that checkout is not at the commit the contracts pin, and the prover refuses the arguments (`pbprove: isAd: strconv.ParseBool`). None of them touches this folder, and this branch changes nothing outside it. They were not rerun on a matching circuits checkout.

## Fixed since this was written

The tables above record the code as it was first tested. Three things have changed since, and the tests
were changed with them:

- **L5 is fixed.** `setPositionGuards` now refuses a list over `MAX_POSITION_GUARDS` (4), and any list with an
  entry that has no code or cannot answer `hasOpenPositions`, with `BadGuards`. The tests are now
  `test_L5_aGuardThatCannotAnswerIsRefused_andRevokeStillWorks` and `test_L5_theGuardListIsCapped`.
- **L7 is fixed.** `sweep` refuses a zero `to` with `CustodyAccount__ZeroAddress`. The test is now
  `test_L7_sweepToZero_isRefusedForTokenAndNative`.
- **H1, H12 and H13 are reworded** in `test/slither-baseline.json`.
