import { test } from "node:test";
import assert from "node:assert/strict";
import { ADMIN_BEARING, TIMELOCKED } from "../src/common.js";
import { ALL_STOP, CONTRACTS, LINKED, PAUSABLE, REQUIRED_TIMELOCKED, TIMELOCK_CONTRACTS, presentIn } from "../src/contracts-table.js";
import { buildManifest } from "../src/manifest.js";

// Every list the commands walk comes from one table. Each is pinned here to its exact value, in
// order, so a row that changes a list by accident turns this red.

const addr = (n: number) => "0x" + n.toString(16).padStart(40, "0");

test("the table names every contract once, in the manifest's order", () => {
  assert.deepEqual(
    CONTRACTS.map((r) => `${r.key}:${r.label}`),
    [
      "verifier:Verifier",
      "merkleManager:MerkleManager",
      "poseidon2Yul:Poseidon2Yul",
      "wNativeToken:wNativeToken",
      "adManager:AdManager",
      "orderPortal:OrderPortal",
      "sclEip6565:SCL_EIP6565",
      "blsKeyRegistry:BLSKeyRegistry",
      "counterpartyVerifier:CounterpartyVerifier",
      "disputeManager:DisputeManager",
      "agentPolicyCodec:AgentPolicyCodec",
      "agentPolicy:ProofBridgeAgentPolicy",
      "custodyAccountFactory:CustodyAccountFactory",
      "proofBridgeUtils:ProofBridgeUtils",
      "objectionFund:ObjectionFund",
    ],
  );
  // The fund is the one contract a deploy may leave out.
  assert.deepEqual(CONTRACTS.filter((r) => !r.required).map((r) => r.key), ["objectionFund"]);
});

test("the admin-bearing list: handover, and the admin reads of deploy", () => {
  assert.deepEqual(ADMIN_BEARING, [
    ["merkleManager", "MerkleManager"],
    ["adManager", "AdManager"],
    ["orderPortal", "OrderPortal"],
    ["blsKeyRegistry", "BLSKeyRegistry"],
    ["disputeManager", "DisputeManager"],
    ["objectionFund", "ObjectionFund"],
  ]);
});

test("the delay lists: timelock's names in the order it walks them, and the set deploy and link read", () => {
  assert.deepEqual(Object.entries(TIMELOCK_CONTRACTS), [
    ["AdManager", "adManager"],
    ["OrderPortal", "orderPortal"],
    ["MerkleManager", "merkleManager"],
    ["DisputeManager", "disputeManager"],
    ["BLSKeyRegistry", "blsKeyRegistry"],
    ["ObjectionFund", "objectionFund"],
  ]);
  assert.deepEqual([...TIMELOCKED], ["AdManager", "OrderPortal", "MerkleManager", "DisputeManager", "BLSKeyRegistry", "ObjectionFund"]);
  // Activation outside local asks only for these: the fund is activated when present, never demanded.
  assert.deepEqual(REQUIRED_TIMELOCKED, ["AdManager", "OrderPortal", "MerkleManager", "DisputeManager", "BLSKeyRegistry"]);
});

test("the pausable list: brake pause takes each by name; all-stop leaves the fund running", () => {
  assert.deepEqual(PAUSABLE, ["AdManager", "OrderPortal", "BLSKeyRegistry", "ObjectionFund"]);
  assert.deepEqual(ALL_STOP, ["AdManager", "OrderPortal", "BLSKeyRegistry"]);
});

test("what link configures: both escrows, and the dispute module and the fund when the manifest has them", () => {
  assert.deepEqual(LINKED, [
    ["adManager", "AdManager"],
    ["orderPortal", "OrderPortal"],
    ["disputeManager", "DisputeManager"],
    ["objectionFund", "ObjectionFund"],
  ]);
  const contracts = { adManager: { address: addr(1) }, orderPortal: { address: addr(2) }, merkleManager: { address: addr(9) } };
  assert.deepEqual(presentIn(contracts, LINKED), [
    { label: "AdManager", artifact: "AdManager", address: addr(1) },
    { label: "OrderPortal", artifact: "OrderPortal", address: addr(2) },
  ]);
  assert.deepEqual(
    presentIn({ ...contracts, disputeManager: { address: addr(3) }, objectionFund: { address: addr(4) } }, LINKED).map((c) => c.label),
    ["AdManager", "OrderPortal", "DisputeManager", "ObjectionFund"],
  );
});

test("the manifest gets one entry per address given, and the MerkleManager's deploy block", () => {
  const all = Object.fromEntries(CONTRACTS.map((r, i) => [r.key, addr(i + 1)])) as Parameters<typeof buildManifest>[0]["contracts"];
  const base = { chainName: "t", chainId: 31337n, env: "local", commit: "c", deployer: addr(99), tokens: [] };
  const full = buildManifest({ ...base, contracts: { ...all, merkleManagerDeployBlock: "7" } }).contracts;
  assert.deepEqual(Object.keys(full).sort(), CONTRACTS.map((r) => r.key).sort());
  assert.deepEqual(full.merkleManager, { address: addr(2), addressBytes32: "0x" + "0".repeat(24) + addr(2).slice(2), deployBlock: "7" });
  assert.deepEqual(full.adManager, { address: addr(5), addressBytes32: "0x" + "0".repeat(24) + addr(5).slice(2) });
  // Only what was given: an absent optional address leaves no entry.
  const { disputeManager: _dm, agentPolicy: _ap, ...some } = all;
  const partial = buildManifest({ ...base, contracts: some }).contracts;
  assert.equal(partial.disputeManager, undefined);
  assert.equal(partial.agentPolicy, undefined);
  assert.equal(partial.merkleManager.deployBlock, undefined);
});
