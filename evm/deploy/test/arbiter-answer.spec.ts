import { test, before, after } from "node:test";
import assert from "node:assert/strict";
import * as fs from "fs";
import * as os from "os";
import * as path from "path";
import { ethers } from "ethers";
import { readManifest } from "@proofbridge/deployment-manifest";
import { deployCore } from "../src/deploy-core.js";
import { attachContract } from "../src/artifacts.js";
import { ANSWERS, arbiterAnswer, arbiterInspect, decodeAnswer, safeTxHash, safeVersionRefusal, whyNot, type DisputeState } from "../src/arbiter.js";
import { batchChecksum, buildBatch, calldataOf, type BatchFile } from "../src/safe-batch.js";
import { A1, K0, startAnvil, withEnv, type Anvil } from "./helpers/anvil.js";

// The arbiter's answer under a committee Safe: what is written for it to sign, and every answer
// that cannot land refused with nothing written. The Safe is the canonical v1.4.1 code planted on
// Anvil, 4 of 7; a plain key stands in for the escrow that opens a dispute. The signing and the
// execution run in scripts/arbiter-check.sh.

const HERE = path.dirname(new URL(import.meta.url).pathname);
const FIX = JSON.parse(fs.readFileSync(path.join(HERE, "..", "scripts", "fixtures", "safe-v1.4.1.json"), "utf8")) as {
  contracts: Record<string, { address: string; code: string }>;
};
const CLEAN: Record<string, string | undefined> = {
  DEPLOY_ENV: undefined,
  DISPUTE_ARBITER: undefined,
  PROTOCOL_FEE_POOL: undefined,
  LP_FEE_BPS: undefined,
  PROTOCOL_FEE_BPS: undefined,
  STELLAR_EVENT_VK: undefined,
  LOCAL_EVM_CHAIN_IDS: undefined,
};
const PEER = 777n;
const PERIOD = 86_400n;
const BOND = 5n;
const OWNERS = Array.from({ length: 7 }, (_, i) => ethers.HDNodeWallet.fromPhrase("test test test test test test test test test test test junk", undefined, `m/44'/60'/0'/0/${i + 2}`).address);

let a: Anvil;
const tmp = fs.mkdtempSync(path.join(os.tmpdir(), "evm-arbiter-"));
const BATCHES = path.join(tmp, "batches");
let M = "";
let SAFE = "";
let dm: ethers.Contract;
let admin: ethers.NonceManager;
let n = 0;

const files = () => (fs.existsSync(BATCHES) ? fs.readdirSync(BATCHES).sort() : []);
const read = (f: string) => JSON.parse(fs.readFileSync(f, "utf8")) as BatchFile;
const opts = () => ({ rpcUrl: a.url, manifest: M });
// Uncached: ethers keeps a block number for 250 ms, which would hide a block mined just before.
const block = async () => Number(await a.provider.send("eth_blockNumber", []));

/** A fresh order with a dispute opened on it by the stand-in escrow (the admin's key). */
async function openDispute(): Promise<string> {
  const order = ethers.keccak256(ethers.toUtf8Bytes(`order-${++n}`));
  await (await dm.getFunction("openDispute")(order, PEER, A1, ethers.ZeroHash, ethers.ZeroAddress, 1000n, { value: BOND })).wait();
  return order;
}

before(async () => {
  process.env.EVM_BATCH_DIR = BATCHES;
  a = await startAnvil(31337);
  await withEnv({ ...CLEAN, EVENT_VK: path.join(tmp, "no-vk") }, async () => {
    M = (await deployCore({ rpcUrl: a.url, privateKey: K0, env: "local", manifestOut: path.join(tmp, "a.json") })).manifestPath;
  });
  for (const c of Object.values(FIX.contracts)) await a.provider.send("anvil_setCode", [c.address, c.code]);
  admin = new ethers.NonceManager(new ethers.Wallet(K0, new ethers.JsonRpcProvider(a.url, undefined, { staticNetwork: true, cacheTimeout: -1 })));
  const factory = new ethers.Contract(FIX.contracts.SafeProxyFactory!.address, ["function createProxyWithNonce(address,bytes,uint256) returns (address)"], admin);
  const init = new ethers.Interface(["function setup(address[],uint256,address,bytes,address,address,uint256,address)"]).encodeFunctionData("setup", [
    OWNERS, 4, ethers.ZeroAddress, "0x", FIX.contracts.CompatibilityFallbackHandler!.address, ethers.ZeroAddress, 0, ethers.ZeroAddress,
  ]);
  SAFE = await factory.getFunction("createProxyWithNonce").staticCall(FIX.contracts.Safe!.address, init, 0);
  await (await factory.getFunction("createProxyWithNonce")(FIX.contracts.Safe!.address, init, 0)).wait();
  dm = attachContract((await readManifest(M)).contracts.disputeManager!.address, "DisputeManager", "DisputeManager", admin as unknown as ethers.Wallet);
  // Setup mode: the admin wires its own key as the escrow, a route's parameters, and the Safe as arbiter.
  await (await dm.getFunction("setEscrow")(await admin.getAddress(), true)).wait();
  await (await dm.getFunction("setDisputeParams")(PEER, { challengePeriod: PERIOD, bondFloor: BOND })).wait();
  await (await dm.getFunction("setArbiter")(SAFE)).wait();
});
after(() => {
  delete process.env.EVM_BATCH_DIR;
  a?.stop();
  fs.rmSync(tmp, { recursive: true, force: true });
});

/** Rejects with `re`, and neither a file nor a block was added. */
async function refused(run: () => Promise<unknown>, re: RegExp): Promise<void> {
  const [f0, b0] = [files(), await block()];
  await assert.rejects(run(), re);
  assert.deepEqual(files(), f0, "nothing written");
  assert.equal(await block(), b0, "nothing sent");
}

test("yes: one Safe file for the committee holding resolveDispute(order, TradeProceeds), a summary of it, and nothing sent", async () => {
  const order = await openDispute();
  const b0 = await block();
  const [w] = await arbiterAnswer({ ...opts(), order, answer: "yes", committee: SAFE });
  assert.equal(await block(), b0, "nothing sent");
  const batch = read(w!.file);
  assert.equal(batch.meta.createdFromSafeAddress, SAFE);
  assert.equal(batch.chainId, "31337");
  assert.equal(batchChecksum(batch), batch.meta.checksum);
  assert.equal(batch.transactions.length, 1);
  assert.equal(batch.transactions[0]!.to, await dm.getAddress());
  assert.equal(calldataOf(batch.transactions[0]!), dm.interface.encodeFunctionData("resolveDispute", [order, 2]));
  // The file is the call the contract takes: made by the Safe, it is recorded as a yes.
  const period = (await dm.getFunction("disputes")(order)).challengeDeadline as bigint;
  const hash = await new ethers.Contract(SAFE, ["function getTransactionHash(address,uint256,bytes,uint8,uint256,uint256,uint256,address,address,uint256) view returns (bytes32)"], a.provider)
    .getFunction("getTransactionHash")(batch.transactions[0]!.to, 0, calldataOf(batch.transactions[0]!), 0, 0, 0, 0, ethers.ZeroAddress, ethers.ZeroAddress, 0);
  for (const needle of [
    "arbiter answer: YES", `DisputeManager ${await dm.getAddress()}`, "resolveDispute(bytes32 orderHash, uint8 outcome)", order, "2 (TradeProceeds)",
    `${SAFE} (4 of 7 owners)`, `unix ${period}`, new Date(Number(period) * 1000).toISOString(), "EVM chain id 31337", "Safe nonce:   0", `Safe transaction hash: ${hash}`,
  ]) {
    assert.ok(w!.summary.includes(needle), `the summary names ${needle}`);
  }
  assert.equal(fs.readFileSync(w!.summaryFile, "utf8"), w!.summary);
});

test("both: two files for the same Safe nonce, one per answer, with different hashes; another order's differ again", async () => {
  const order = await openDispute();
  const other = await openDispute();
  const w = await arbiterAnswer({ ...opts(), order, answer: "both", committee: SAFE });
  assert.deepEqual(w.map((x) => x.answer), ["yes", "no"]);
  const [yes, no] = w.map((x) => decodeAnswer(read(x.file)));
  assert.equal(yes!.data, dm.interface.encodeFunctionData("resolveDispute", [order, ANSWERS.yes.outcome]));
  assert.equal(no!.data, dm.interface.encodeFunctionData("resolveDispute", [order, ANSWERS.no.outcome]));
  // The numbers are the shared vector's, which both chains' contract tests hold their own enum to.
  const table = (JSON.parse(fs.readFileSync(path.join(HERE, "..", "..", "..", "test-vectors", "dispute.json"), "utf8")) as { outcomes: { name: string; value: number }[] }).outcomes;
  for (const a of Object.values(ANSWERS)) assert.equal(a.outcome, table.find((o) => o.name === a.name)?.value, `${a.name} is numbered as the contracts number it`);
  for (const x of w) assert.ok(x.summary.includes("Safe nonce:   0 (the Safe's current nonce)"));
  assert.ok(w[1]!.summary.includes("arbiter answer: NO") && w[1]!.summary.includes("1 (MutualRefund)"));
  const [o] = await arbiterAnswer({ ...opts(), order: other, answer: "yes", committee: SAFE });
  const hashes = [yes!, no!, decodeAnswer(read(o!.file))].map((d) => safeTxHash(31337n, SAFE, d.to, d.data, 0n));
  assert.equal(new Set(hashes).size, 3, "yes, no and another order's yes are three different things to sign");
});

test("refused: no dispute is open for the order", async () => {
  const order = ethers.keccak256(ethers.toUtf8Bytes("never disputed"));
  await refused(() => arbiterAnswer({ ...opts(), order, answer: "both", committee: SAFE }), /no dispute is open for order 0x[0-9a-f]{64}; nothing was written/);
});

test("refused: the arbiter on chain is not the committee wallet named", async () => {
  const order = await openDispute();
  await refused(() => arbiterAnswer({ ...opts(), order, answer: "yes", committee: A1 }), new RegExp(`the arbiter on chain is ${SAFE}, not the committee wallet ${A1}`));
});

test("refused: the dispute already has an answer; inspect says so for a file written before it", async () => {
  const order = await openDispute();
  const [w] = await arbiterAnswer({ ...opts(), order, answer: "yes", committee: SAFE });
  assert.equal((await arbiterInspect({ ...opts(), file: w!.file })).refusal, undefined);
  // The Safe answers no (impersonated: the signatures are arbiter-check.sh's subject).
  await a.provider.send("anvil_impersonateAccount", [SAFE]);
  await a.provider.send("anvil_setBalance", [SAFE, "0x56BC75E2D63100000"]);
  await a.provider.send("eth_sendTransaction", [{ from: SAFE, to: await dm.getAddress(), data: dm.interface.encodeFunctionData("resolveDispute", [order, 1]) }]);
  await a.provider.send("anvil_stopImpersonatingAccount", [SAFE]);
  assert.equal(Number((await dm.getFunction("disputes")(order)).ruling), 1);
  await refused(() => arbiterAnswer({ ...opts(), order, answer: "yes", committee: SAFE }), /is already answered \(no\); there is one answer per dispute/);
  assert.match((await arbiterInspect({ ...opts(), file: w!.file })).refusal ?? "", /already answered \(no\)/);
});

test("inspect refuses a file that is not one arbiter answer: changed after writing, two calls, another function", async () => {
  const order = await openDispute();
  const [w] = await arbiterAnswer({ ...opts(), order, answer: "no", committee: SAFE });
  const good = read(w!.file);
  const put = (b: BatchFile) => {
    const f = path.join(tmp, `tampered-${++n}.json`);
    fs.writeFileSync(f, JSON.stringify(b));
    return f;
  };
  // The no turned into a yes by hand: the checksum no longer matches.
  const flipped = structuredClone(good);
  flipped.transactions[0]!.contractInputsValues!.outcome = "2";
  await assert.rejects(arbiterInspect({ ...opts(), file: put(flipped) }), /checksum does not match/);
  const fragment = dm.interface.getFunction("resolveDispute")!;
  const two = buildBatch({ chainId: 31337n, safe: SAFE, name: "x", calls: [1, 2].map((o) => ({ to: good.transactions[0]!.to, fragment, args: [order, o] })) });
  await assert.rejects(arbiterInspect({ ...opts(), file: put(two) }), /holds one call, this one holds 2/);
  const fn = buildBatch({ chainId: 31337n, safe: SAFE, name: "x", calls: [{ to: good.transactions[0]!.to, fragment: dm.interface.getFunction("setArbiter")!, args: [A1] }] });
  await assert.rejects(arbiterInspect({ ...opts(), file: put(fn) }), /the file's call is not resolveDispute/);
  const elsewhere = buildBatch({ chainId: 31337n, safe: SAFE, name: "x", calls: [{ to: A1, fragment, args: [order, 1] }] });
  await assert.rejects(arbiterInspect({ ...opts(), file: put(elsewhere) }), /is not the manifest's DisputeManager/);
  const none = buildBatch({ chainId: 31337n, safe: SAFE, name: "x", calls: [{ to: good.transactions[0]!.to, fragment, args: [order, 0] }] });
  await assert.rejects(arbiterInspect({ ...opts(), file: put(none) }), /outcome 0 is neither yes nor no/);
});

test("refused: a malformed order hash, an unknown answer, a committee that is not an address", async () => {
  await refused(() => arbiterAnswer({ ...opts(), order: "0x1234", answer: "yes", committee: SAFE }), /--order must be 32 bytes of hex/);
  await refused(() => arbiterAnswer({ ...opts(), order: ethers.ZeroHash, answer: "maybe" as "yes", committee: SAFE }), /--answer is yes, no or both/);
  await refused(() => arbiterAnswer({ ...opts(), order: ethers.ZeroHash, answer: "yes", committee: "0xnope" }), /--committee is not an address/);
});

test("refused: a file for a Safe nonce already spent; a later nonce is written and says what comes first", async () => {
  const order = await openDispute();
  // The Safe has executed three transactions (its nonce is storage slot 5).
  await a.provider.send("anvil_setStorageAt", [SAFE, "0x5", ethers.zeroPadValue("0x03", 32)]);
  try {
    await refused(() => arbiterAnswer({ ...opts(), order, answer: "yes", committee: SAFE, nonce: 2n }), /the Safe is already at nonce 3; a file for nonce 2 can never be executed/);
    const [now] = await arbiterAnswer({ ...opts(), order, answer: "yes", committee: SAFE });
    assert.ok(now!.summary.includes("Safe nonce:   3 (the Safe's current nonce)"));
    const [later] = await arbiterAnswer({ ...opts(), order, answer: "no", committee: SAFE, nonce: 5n });
    assert.ok(later!.summary.includes("Safe nonce:   5 (the Safe is at 3: nonce(s) 3..4 must be executed first)"));
  } finally {
    await a.provider.send("anvil_setStorageAt", [SAFE, "0x5", ethers.ZeroHash]);
  }
});

test("refused: the dispute period is over", async () => {
  const order = await openDispute();
  await a.provider.send("evm_increaseTime", [Number(PERIOD)]);
  await a.provider.send("evm_mine", []);
  await refused(() => arbiterAnswer({ ...opts(), order, answer: "both", committee: SAFE }), /the dispute period for order 0x[0-9a-f]{64} ended at \d{4}-.*an answer can no longer land/);
});

test("refused: the arbiter is suspended", async () => {
  const order = await openDispute();
  await (await dm.getFunction("suspendArbiter")()).wait();
  await refused(() => arbiterAnswer({ ...opts(), order, answer: "yes", committee: SAFE }), /no arbiter is named on this DisputeManager: none was set, or the arbiter was suspended/);
});

test("refused: no arbiter was ever named", () => {
  const s: DisputeState = { chainId: 1n, disputeManager: A1, arbiter: ethers.ZeroAddress, initiator: A1, ruling: 0, periodEnds: 10n, now: 1n };
  assert.match(whyNot(s, A1, ethers.ZeroHash) ?? "", /no arbiter is named on this DisputeManager/);
  assert.equal(whyNot({ ...s, arbiter: A1 }, A1, ethers.ZeroHash), undefined, "the same dispute with the committee as arbiter can be answered");
});

test("only a Safe v1.4.1 is served: another version wraps a batch in a different contract", () => {
  assert.equal(safeVersionRefusal("1.4.1"), undefined);
  assert.match(safeVersionRefusal("1.3.0") ?? "", /reports version 1\.3\.0; this tool prepares answers for Safe v1\.4\.1 only/);
  assert.match(safeVersionRefusal("") ?? "", /reports version \(none\)/);
});
