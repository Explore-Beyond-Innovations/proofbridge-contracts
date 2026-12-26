import { test } from "node:test";
import assert from "node:assert/strict";
import { ALL_STOP, CONTRACTS, CONTRACT_NAMES, LINK_ADMIN_KEYS, OPTIONAL, PAUSABLE, TIMELOCK_REQUIRED, timelockIds, wasmOf } from "../src/contracts.js";
import { ADMIN_BEARING } from "../src/handover.js";
import { TIMELOCK_CONTRACTS, TIMELOCKED_SETTERS } from "../src/timelock.js";
import { VERIFIER_WASM } from "../src/deploy-core.js";
import { CONTRACT_NAMES as RENT_NAMES } from "../src/rent-rules.js";

// Every list the tools once typed by hand is derived from src/contracts.ts. Each is held here to
// its exact value, order included: the order numbers a multisig's transaction files.

test("the timelock's contracts, in the order its commands walk them", () => {
  assert.deepEqual(Object.entries(TIMELOCK_CONTRACTS), [
    ["AdManager", "adManager"],
    ["OrderPortal", "orderPortal"],
    ["MerkleManager", "merkleManager"],
    ["DisputeManager", "disputeManager"],
    ["BLSKeyRegistry", "blsKeyRegistry"],
    ["ObjectionFund", "objectionFund"],
  ]);
  // The fund carries the delay but a chain may be without it: it is never required.
  assert.deepEqual(OPTIONAL, ["ObjectionFund"]);
  assert.deepEqual(TIMELOCK_REQUIRED, ["AdManager", "OrderPortal", "MerkleManager", "DisputeManager", "BLSKeyRegistry"]);
  assert.deepEqual(Object.keys(TIMELOCKED_SETTERS).sort(), Object.keys(TIMELOCK_CONTRACTS).sort(), "each has its setters' argument shapes");
});

test("the admin-bearing contracts and how each one's admin is read, in the order handover walks them", () => {
  assert.deepEqual(ADMIN_BEARING, [
    { key: "merkleManager", label: "MerkleManager", view: "get_admin", field: null },
    { key: "adManager", label: "AdManager", view: "get_config", field: "admin" },
    { key: "orderPortal", label: "OrderPortal", view: "get_config", field: "admin" },
    { key: "blsKeyRegistry", label: "BLSKeyRegistry", view: "admin", field: null },
    { key: "disputeManager", label: "DisputeManager", view: "get_admin", field: null },
    { key: "objectionFund", label: "ObjectionFund", view: "get_admin", field: null },
  ]);
});

test("the contracts the brake can pause, and the ones link reads the admin of", () => {
  assert.deepEqual(PAUSABLE, ["AdManager", "OrderPortal", "BLSKeyRegistry", "ObjectionFund"]);
  // The fund can be paused by name, and all-stop leaves it running: it must still object.
  assert.deepEqual(ALL_STOP, ["AdManager", "OrderPortal", "BLSKeyRegistry"]);
  assert.deepEqual(LINK_ADMIN_KEYS, ["adManager", "orderPortal", "disputeManager", "objectionFund"]);
});

test("the names rent prints, by manifest key", () => {
  assert.deepEqual(CONTRACT_NAMES, {
    verifier: "Verifier", merkleManager: "MerkleManager", wNativeToken: "wNativeToken", adManager: "AdManager", orderPortal: "OrderPortal",
    blsKeyRegistry: "BLSKeyRegistry", counterpartyVerifier: "CounterpartyVerifier", disputeManager: "DisputeManager",
    objectionFund: "ObjectionFund",
  });
  // The rent rules keep their own copy (they import nothing): it is the table's, name for name.
  assert.deepEqual(RENT_NAMES, CONTRACT_NAMES);
});

test("the ids deploy hands to activation, by label; and each contract's wasm file", () => {
  const all = Object.fromEntries(CONTRACTS.map((c) => [c.key, `id-${c.key}`]));
  assert.deepEqual(timelockIds(all), {
    AdManager: "id-adManager", OrderPortal: "id-orderPortal", MerkleManager: "id-merkleManager",
    DisputeManager: "id-disputeManager", BLSKeyRegistry: "id-blsKeyRegistry", ObjectionFund: "id-objectionFund",
  });
  assert.deepEqual(timelockIds({ adManager: "a" }), { AdManager: "a" }, "an absent contract has no id");
  assert.deepEqual(CONTRACTS.map((c) => [c.label, c.wasm]), [
    ["Verifier", "groth16_verifier.wasm"],
    ["MerkleManager", "merkle_manager.wasm"],
    ["wNativeToken", null],
    ["AdManager", "ad_manager.wasm"],
    ["OrderPortal", "order_portal.wasm"],
    ["BLSKeyRegistry", "bls_key_registry.wasm"],
    ["CounterpartyVerifier", "counterparty_verifier.wasm"],
    ["DisputeManager", "dispute_manager.wasm"],
    ["ObjectionFund", "objection_fund.wasm"],
  ]);
  assert.equal(VERIFIER_WASM, "groth16_verifier.wasm");
  assert.equal(wasmOf("DisputeManager"), "dispute_manager.wasm");
});
