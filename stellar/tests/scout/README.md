# Scout findings: tests and verdicts

Scout (CoinFabrik, `cargo-scout-audit` 0.3.19) raised 236 findings on the Soroban contracts.
This folder records what was done about each one.

Status: **plan**. The verdict column is filled in as each row is investigated.

## How to read this

- One row is one group of findings: the same detector on the same function or helper.
- Every finding is in exactly one row. The spans are `file line:col`, as Scout printed them.
- "Attack test" means a test that tries to cause the bad outcome the way a caller would.
- "Boundary test" means the largest and smallest values an entry point accepts.
- "Property test" means many generated inputs checked against an independent model.
- "Reading" means no test can show it; the reasoning is written in the row.
- A verdict is one of: **holds**, **holds, with a limit**, **does not hold**, **not testable, by reading**.
- Each test was shown able to fail: the protection it leans on was broken in the source, the test
  went red, and the source was restored. The mutation is listed with the verdict.

## Where the tests live

The tests follow the repo's pattern of one in-crate test module per contract.

| Contract | Test file |
|---|---|
| merkle-manager | `stellar/contracts/merkle-manager/src/scout_test.rs` |
| bls-key-registry | `stellar/contracts/bls-key-registry/src/scout_test.rs` |
| ad-manager | `stellar/contracts/ad-manager/src/scout_test.rs` |
| order-portal | `stellar/contracts/order-portal/src/scout_test.rs` |
| dispute-manager | `stellar/contracts/dispute-manager/src/scout_test.rs` |
| objection-fund | `stellar/contracts/objection-fund/src/scout_test.rs` |
| agent-account | `stellar/contracts/agent-account/src/scout_test.rs` |
| counterparty-verifier | `stellar/contracts/counterparty-verifier/src/scout_test.rs` |
| groth16-verifier | `stellar/contracts/groth16-verifier/tests/scout.rs` |

Run one contract's tests with `cargo test -p <crate> scout_`.

## Two facts that apply to many rows

- The workspace builds with `overflow-checks = true` in `[profile.release]`. An overflow traps the
  call. It does not wrap to a wrong number. So the question for each arithmetic row is: can a
  caller make this line trap, and if so, who is blocked and for how long.
- A trapped call changes nothing. Soroban rolls back every write the call made.

## Known gap

Scout reported nothing in `stellar/lib/proofbridge-core`, the shared escrow logic. It analysed
the contract crates only. That code was not covered by this scan.

## Rows

### merkle-manager (73 findings)

| Row | Detector | Count | Scout's worry | Where (spans) | How investigated | Verdict |
|---|---|---|---|---|---|---|
| MM-1 | integer_overflow_or_underflow | 8 | Size and peak math could overflow or underflow for a large leaf count. | `calc_size`, `num_of_peaks`, `get_peak_indexes`, `get_leaf_index`. `mmr.rs` 119:5, 128:9, 144:11, 150:12, 151:28, 165:8, 168:9, 168:19 | property test against a reference model, plus boundary test at the largest width |  |
| MM-2 | integer_overflow_or_underflow | 6 | Node height math could overflow or underflow for a large node index. | `height_at`, `get_children`, `mountain_height`. `mmr.rs` 179:9, 184:5, 184:14, 194:16, 195:17, 203:11 | property test against a reference model, plus boundary test |  |
| MM-3 | integer_overflow_or_underflow | 4 | The append counter and its bit math could overflow. | `append`. `mmr.rs` 218:17, 233:17, 237:45, 259:9 | boundary test: append at a seeded width near the top, and at the first width that traps |  |
| MM-4 | integer_overflow_or_underflow | 3 | The proof builder's level counters could underflow. | `get_merkle_proof` (view). `mmr.rs` 340:17, 347:9, 356:22 | attack test: every index of a real tree, and hostile indexes |  |
| MM-5 | integer_overflow_or_underflow | 6 | The proof checker's counters could overflow or underflow on a caller's input. | `verify_inclusion` (view). `mmr.rs` 398:20, 406:9, 423:33, 424:40, 425:16, 433:9 | attack test: short, long and empty sibling lists, hostile width and index |  |
| MM-6 | unsafe_unwrap | 9 | An `unwrap` could panic on a missing list entry. | `append`, `get_peaks`, `get_merkle_proof`, `verify_inclusion`, `peak_bagging`, `u256_to_bytes32`. `mmr.rs` 88:47, 91:20, 254:35, 297:19, 326:24, 385:24, 387:27, 418:18, 458:5 | attack test on the views with wrong-length lists; reading for the append path |  |
| MM-7 | assert_violation | 11 | An `assert!` panics where an error value could be returned. | MMR helpers and the two debug views. `mmr.rs` 85:5, 157:5, 196:5, 268:5, 315:5, 316:5, 334:5, 373:5, 378:5, 393:5, 436:5 | attack test that each caller-reachable assert fires and changes nothing; reading for the rest |  |
| MM-8 | avoid_vec_map_input | 2 | A caller's list is taken without checking its entries or its length. | `verify_inclusion(peak_bag, siblings)`. `lib.rs` 382:9, 383:9 | attack test: oversized lists and a list holding a wrong-typed entry |  |
| MM-9 | dos_unbounded_operation | 7 | A loop with no fixed bound could use up a transaction's budget. | `append`, `get_peaks`, `get_merkle_proof`, `verify_inclusion`, `peak_bagging`. `mmr.rs` 90:5, 253:5, 296:5, 325:5, 340:5, 384:5, 400:5 | boundary test: cost of the most expensive append the tree allows; reading for the loop bounds |  |
| MM-10 | dos_unexpected_revert_with_storage | 10 | A list is grown by a call anyone can make. | every `push_back` in `mmr.rs`. `mmr.rs` 44:12, 61:12, 72:12, 94:16, 107:18, 152:26, 240:16, 299:15, 341:18, 401:14 | reading (are these stored lists?), covered by the MM-9 cost test |  |
| MM-11 | infinite_recursion_over_storage | 2 | `get_or_create_node` calls itself; the depth could be driven by stored data. | `get_or_create_node`. `mmr.rs` 278:21, 279:22 | boundary test: the deepest merge the tree allows, with its cost |  |
| MM-12 | storage_change_events | 5 | Storage changes with no event. | 5 entry points. `lib.rs` 120:5, 136:5, 201:5, 242:5, 276:5 | reading: is an event published on each path |  |

### bls-key-registry (49 findings)

| Row | Detector | Count | Scout's worry | Where (spans) | How investigated | Verdict |
|---|---|---|---|---|---|---|
| KR-1 | integer_overflow_or_underflow | 2 | `deadline - now` could underflow. | `register`, `approve_maker`. `lib.rs` 197:12, 356:12 | boundary test: deadline below, at and far above ledger time |  |
| KR-2 | integer_overflow_or_underflow | 6 | A nonce or the approval generation could overflow on `+ 1`. | `register`, `revoke`, `cancel_pending`, `approve_maker`, `approve_repin`. `lib.rs` 222:44, 306:44, 309:51, 330:44, 376:19, 425:19 | boundary test: stored counter seeded at the maximum |  |
| KR-3 | integer_overflow_or_underflow | 1 | The slot id counter could overflow. | `add_slot`. `lib.rs` 636:5 | boundary test: counter seeded at the maximum |  |
| KR-4 | integer_overflow_or_underflow | 17 | The date and number formatting for the signed text could overflow. | `push_utc`, `push_padded`, `push_decimal`, `hex_0x_lower`, `setup_text`. `owner.rs` 396:30, 590:13, 592:15, 593:15, 594:15, 595:14, 596:13, 597:27, 597:43, 598:13, 607:20, 614:17, 614:28, 626:9, 627:18, 643:13, 644:13 | property test against a reference calendar, plus the largest inputs |  |
| KR-5 | unsafe_unwrap | 4 | A getter unwraps a value that might not be stored. | `get_admin`, `get_chain_id`, `get_keys_env`, `get_domain`. `storage.rs` 63:5, 71:5, 80:5, 84:5 | test that the constructor writes all four; reading for any path that removes them |  |
| KR-6 | avoid_vec_map_input | 1 | The guard list is stored without checking its entries. | `set_position_guards(guards)`. `lib.rs` 167:42 | attack test: a list holding a wrong-typed entry, and a very long list |  |
| KR-7 | dynamic_storage | 2 | A value of caller-chosen size is written to instance storage. | `set_keys_env` (name), `set_guards` (list). `storage.rs` 75:5, 88:5 | boundary test on the name; attack test on the list size |  |
| KR-8 | dos_unexpected_revert_with_storage | 2 | A stored list is grown; someone else could fill it. | `add_slot` (`live`), `prune` (`kept`). `lib.rs` 637:16, 700:18 | attack test: can a stranger add to another account's slots; the cap of 5 |  |
| KR-9 | unused_return_enum | 3 | The function returns a `Result` but only ever one side of it. | `pause`, `unpause`, `transfer_admin`. `lib.rs` 89:9, 97:9, 113:9 | reading: can a failure be swallowed |  |
| KR-10 | storage_change_events | 11 | Storage changes with no event. | 11 entry points. `lib.rs` 84:5, 92:5, 100:5, 116:5, 167:5, 180:5, 238:5, 283:5, 317:5, 340:5, 399:5 | reading |  |

### ad-manager (31 findings)

| Row | Detector | Count | Scout's worry | Where (spans) | How investigated | Verdict |
|---|---|---|---|---|---|---|
| AM-1 | integer_overflow_or_underflow | 11 | The ad's `balance` and `locked` sums could overflow or underflow. | `fund_ad`, `withdraw_from_ad`, `lock_for_order`, `finalize_dispute`, `finalize_cancel`, `available_liquidity`, `pay_from_ad`, `charge_fee`. `lib.rs` 690:9, 722:25, 734:9, 867:25, 883:9, 1094:9, 1126:9, 1252:13, 1373:9, 1402:9, 1409:10 | boundary tests with the largest amounts a token can hold; property test of `locked <= balance` over random action sequences |  |
| AM-2 | integer_overflow_or_underflow | 1 | The open-order counter could overflow. | `lock_for_order`. `lib.rs` 902:13 | boundary test: counter seeded at the maximum |  |
| AM-3 | integer_overflow_or_underflow | 1 | The key-registry epoch could overflow. | `set_key_registry`. `storage.rs` 93:17 | boundary test: epoch seeded at the maximum |  |
| AM-4 | unused_return_enum | 1 | The function returns a `Result` but only ever `Ok`. | `halt_settlement`. `lib.rs` 563:9 | reading |  |
| AM-5 | storage_change_events | 17 | Storage changes with no event. | 17 entry points. `lib.rs` 186:5, 207:5, 237:5, 330:5, 383:5, 474:5, 555:5, 567:5, 615:5, 644:5, 660:5, 707:5, 753:5, 811:5, 933:5, 1087:5, 1118:5 | reading |  |

### order-portal (3 findings)

| Row | Detector | Count | Scout's worry | Where (spans) | How investigated | Verdict |
|---|---|---|---|---|---|---|
| OP-1 | integer_overflow_or_underflow | 1 | The open-order counter could overflow. | `create_order`. `lib.rs` 452:13 | boundary test: counter seeded at the maximum |  |
| OP-2 | storage_change_events | 2 | Storage changes with no event. | `set_chain`, `remove_chain`. `lib.rs` 180:5, 308:5 | reading |  |

### dispute-manager (21 findings)

| Row | Detector | Count | Scout's worry | Where (spans) | How investigated | Verdict |
|---|---|---|---|---|---|---|
| DM-1 | integer_overflow_or_underflow | 1 | The bond balance difference could overflow. | `open_dispute`. `lib.rs` 289:12 | attack test with a token that reports hostile balances |  |
| DM-2 | integer_overflow_or_underflow | 2 | A deadline sum could overflow. | `open_dispute`, `end_of`. `lib.rs` 294:34, 563:9 | boundary test: ledger time near the top of u64 |  |
| DM-3 | integer_overflow_or_underflow | 2 | A credited bond total could overflow. | `pay_or_credit`. `lib.rs` 644:45, 652:58 | boundary test: credits of the largest bond a route can set |  |
| DM-4 | avoid_panic_error | 1 | A `panic!` where an error could be returned. | `set_dispute_params`. `lib.rs` 105:22 | test every value `dispute::validate` can return; reading |  |
| DM-5 | unused_return_enum | 2 | A `Result` with one side unused. | `__constructor`, `claim_token_to`. `lib.rs` 61:9, 520:20 | test both outcomes of `claim_token_to`; reading for the constructor |  |
| DM-6 | storage_change_events | 13 | Storage changes with no event. | 13 entry points. `lib.rs` 68:5, 90:5, 117:5, 142:5, 165:5, 226:5, 236:5, 259:5, 327:5, 360:5, 505:5, 511:5, 526:5 | reading |  |

### objection-fund (12 findings)

| Row | Detector | Count | Scout's worry | Where (spans) | How investigated | Verdict |
|---|---|---|---|---|---|---|
| OF-1 | integer_overflow_or_underflow | 1 | The fund's balance difference could overflow. | `object`. `lib.rs` 403:12 | reading, plus the existing bond-mismatch test |  |
| OF-2 | avoid_vec_map_input | 2 | The order params map is taken without checking its entries. | `object_ad`, `object_order`. `lib.rs` 106:9, 123:9 | attack test: junk and oversized maps, by the operator and by a stranger |  |
| OF-3 | unsafe_map_get | 1 | A map read could panic on a missing key. | `object` (`peer_key`). `lib.rs` 354:29 | attack test: missing key and wrong-typed value |  |
| OF-4 | storage_change_events | 8 | Storage changes with no event. | 8 entry points. `lib.rs` 104:5, 121:5, 139:5, 147:5, 156:5, 166:5, 252:5, 263:5 | reading |  |

### agent-account (22 findings)

| Row | Detector | Count | Scout's worry | Where (spans) | How investigated | Verdict |
|---|---|---|---|---|---|---|
| AA-1 | avoid_vec_map_input | 6 | Lists are taken without checking entries or length. | `set_targets`, `set_policy` (2), `batch`, `call` (2). `lib.rs` 89:34, 106:9, 107:9, 158:28, 226:9, 228:9 | attack test: oversized lists and wrong-typed entries on each |  |
| AA-2 | dos_unbounded_operation | 2 | Duplicate checks loop over a caller's list. | `check_token`, `validate` (ad scope). `policy.rs` 279:5, 344:13 | boundary test: the largest lists accepted and the first size refused |  |
| AA-3 | dos_unexpected_revert_with_storage | 4 | A list is grown; could it grow without limit or be filled by someone else. | `call_with`, `approved_tokens`, `put_bucket`, `validate`. `owner.rs` 69:16, 115:20; `policy.rs` 135:20, 303:14 | reading, plus a test that an agent's bucket list never outgrows its token list |  |
| AA-4 | dynamic_storage | 1 | A list of caller-chosen size is written to instance storage. | `set_targets`. `policy.rs` 217:5 | boundary test: 0, 1, 2, 3 targets |  |
| AA-5 | infinite_recursion_over_storage | 1 | `approved_tokens` calls itself; depth could be driven by the caller. | `approved_tokens`. `owner.rs` 132:13 | attack test: an approval nested three deep |  |
| AA-6 | unsafe_map_get | 1 | A map read could panic on a missing key. | `field` (lock args). `escrow.rs` 31:13 | attack test: a lock with a key missing and with a wrong type |  |
| AA-7 | unused_return_enum | 1 | The function returns a `Result` but only ever `Ok`. | `upgrade`. `lib.rs` 186:9 | reading |  |
| AA-8 | storage_change_events | 6 | Storage changes with no event. | 6 entry points. `lib.rs` 89:5, 102:5, 135:5, 148:5, 158:5, 191:5 | reading |  |

### counterparty-verifier (4 findings)

| Row | Detector | Count | Scout's worry | Where (spans) | How investigated | Verdict |
|---|---|---|---|---|---|---|
| CV-1 | integer_overflow_or_underflow | 2 | A slice bound and a flag test are flagged as arithmetic. | `arr`, `verify_aggregate`. `lib.rs` 219:21, 251:8 | attack test: envelopes of every wrong length; reading |  |
| CV-2 | unsafe_unwrap | 2 | The registry address is unwrapped from storage. | `registry`, `is_root_valid`. `lib.rs` 79:9, 132:33 | test that the constructor writes it; reading |  |

### groth16-verifier (10 findings)

| Row | Detector | Count | Scout's worry | Where (spans) | How investigated | Verdict |
|---|---|---|---|---|---|---|
| GV-1 | integer_overflow_or_underflow | 6 | Input count and slice bounds could overflow or underflow. | `verify_proof`, `g1`, `g2`. `lib.rs` 67:41, 72:42, 113:17, 114:12, 122:68, 122:76 | attack test: empty key, wrong-length proof and inputs |  |
| GV-2 | unsafe_unwrap | 2 | A slice conversion is unwrapped. | `g1`, `g2`. `lib.rs` 67:27, 72:28 | attack test: proofs one byte short and one byte long |  |
| GV-3 | dos_unbounded_operation | 1 | The loop over public inputs has no fixed bound. | `verify_proof`. `lib.rs` 121:9 | reading: what sets the bound; boundary test on the input length |  |
| GV-4 | dos_unexpected_revert_with_storage | 1 | A list is grown by a call anyone can make. | `verify_proof` (`scalars`). `lib.rs` 126:21 | reading |  |

### every crate (11 findings)

| Row | Detector | Count | Scout's worry | Where (spans) | How investigated | Verdict |
|---|---|---|---|---|---|---|
| SV-1 | soroban_version | 11 | The contracts do not use the latest Soroban SDK. | all 11 crates. ad-manager, agent-account, bls-key-registry, counterparty-verifier, dispute-manager, groth16-verifier, merkle-manager, objection-fund, order-portal, test-token, verifier (`lib.rs:1:1` each) | reading: pinned version, latest version, what differs |  |
