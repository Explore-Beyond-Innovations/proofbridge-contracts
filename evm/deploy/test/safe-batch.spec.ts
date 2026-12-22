import { test } from "node:test";
import assert from "node:assert/strict";
import { ethers } from "ethers";
import { batchChecksum, batchTransaction, buildBatch, builderParses, calldataOf, type BatchFile } from "../src/safe-batch.js";

// The Transaction Builder's own checksum vector: safe-wallet-monorepo apps/tx-builder/src/lib/checksum.test.ts.
const UPSTREAM: BatchFile = {
  version: "1.0",
  chainId: "4",
  createdAt: 1646321521061,
  meta: {
    name: "test batch file",
    txBuilderVersion: "1.4.0",
    checksum: "",
    createdFromSafeAddress: "0xDF8a1Ce35c9a6ACE153B4e0767942f1E2291a1Aa",
    createdFromOwnerAddress: "0x49d4450977E2c95362C13D3a31a09311E0Ea26A6",
  },
  transactions: [
    {
      to: "0x49d4450977E2c95362C13D3a31a09311E0Ea26A6",
      value: "0",
      contractMethod: { inputs: [{ internalType: "address", name: "paramAddress", type: "address" }], name: "testAddress", payable: false },
      contractInputsValues: { paramAddress: "0x49d4450977E2c95362C13D3a31a09311E0Ea26A6" },
    },
    {
      to: "0x49d4450977E2c95362C13D3a31a09311E0Ea26A6",
      value: "0",
      contractMethod: { inputs: [{ internalType: "bool", name: "paramBool", type: "bool" }], name: "testBool", payable: false },
      contractInputsValues: { paramAddress: "", paramBool: "false" },
    },
    { to: "0x49d4450977E2c95362C13D3a31a09311E0Ea26A6", value: "2000000000000000000", data: "0x42f4579000000000000000000000000049d4450977e2c95362c13d3a31a09311e0ea26a6" },
  ],
};

test("the checksum is the Transaction Builder's own (its test vector)", () => {
  assert.equal(batchChecksum(UPSTREAM), "0x86c81826dbf7e8a37612153294cc85fdf5c81998dd0a44b86d945502a7eace7c");
  // key order does not matter, as in the builder
  const reversed = Object.fromEntries(Object.entries(UPSTREAM).reverse()) as unknown as BatchFile;
  assert.equal(batchChecksum(reversed), batchChecksum(UPSTREAM));
});

const iface = new ethers.Interface([
  "function setRootVerifier(uint256 chainId, address verifier, bytes32 sampleRoot, bytes sampleEnvelope)",
  "function setProofRegistration(address anchor_, address verifier_, uint256[] sources, bool enabled)",
  "function proposeAction(bytes data)",
  "function cancelAction(bytes32 id)",
  "function acceptAdmin()",
  "function setRouteTiming(uint256 chainId, (uint64 minWindow, uint64 buffer) timing)",
]);
const TO = "0x5FbDB2315678afecb367f032d93F642f64180aa3";
const A = "0x70997970C51812dc3A010C7d01b50e0d17dc79C8";
const calls = [
  { to: TO, fragment: iface.getFunction("setRootVerifier")!, args: [1000002n, ethers.ZeroAddress, ethers.ZeroHash, "0x"] },
  { to: TO, fragment: iface.getFunction("setProofRegistration")!, args: [A, A, [1000001n, 31337n], false] },
  { to: TO, fragment: iface.getFunction("proposeAction")!, args: ["0xdeadbeef"] },
  { to: TO, fragment: iface.getFunction("cancelAction")!, args: [ethers.keccak256("0x01")] },
  { to: TO, fragment: iface.getFunction("acceptAdmin")!, args: [] },
  { to: TO, fragment: iface.getFunction("setRouteTiming")!, args: [7n, [1800n, 3600n]] },
];

test("every call decodes back to the calldata ethers encodes for it", () => {
  const batch = buildBatch({ chainId: 31338n, safe: A, name: "t", calls });
  assert.equal(batch.transactions.length, calls.length);
  batch.transactions.forEach((tx, i) => {
    assert.equal(calldataOf(tx), iface.encodeFunctionData(calls[i]!.fragment, calls[i]!.args), `call ${i}`);
  });
});

test("simple types come out decoded for signers; a tuple comes out as data", () => {
  const txs = calls.map(batchTransaction);
  for (const tx of txs.slice(0, 5)) {
    assert.ok(tx.contractMethod && tx.contractInputsValues, `${tx.contractMethod?.name} is decoded`);
    assert.equal(tx.data, undefined, "data would win over the decoded fields in the builder");
  }
  assert.deepEqual(txs[0]!.contractInputsValues, { chainId: "1000002", verifier: ethers.ZeroAddress, sampleRoot: ethers.ZeroHash, sampleEnvelope: "0x" });
  assert.deepEqual(txs[1]!.contractInputsValues, { anchor_: A, verifier_: A, sources: "[1000001,31337]", enabled: "false" });
  assert.equal(txs[5]!.contractMethod, undefined);
  assert.match(txs[5]!.data!, /^0x/);
  assert.equal(builderParses(iface.getFunction("setRouteTiming")!.inputs[1]!), false);
});

test("the file's numbers are strings, chainId included, and its checksum validates", () => {
  const batch = buildBatch({ chainId: 11155111n, safe: A, name: "t", calls });
  const text = JSON.stringify(batch);
  const parsed = JSON.parse(text) as BatchFile;
  assert.equal(typeof parsed.chainId, "string");
  for (const tx of parsed.transactions) {
    assert.equal(typeof tx.value, "string");
    for (const v of Object.values(tx.contractInputsValues ?? {})) assert.equal(typeof v, "string");
  }
  assert.equal(parsed.meta.createdFromSafeAddress, A);
  assert.equal(batchChecksum(parsed), parsed.meta.checksum, "the written file validates in the builder");
  parsed.transactions[0]!.contractInputsValues!.chainId = "1";
  assert.notEqual(batchChecksum(parsed), parsed.meta.checksum, "an edited file shows as modified");
});
