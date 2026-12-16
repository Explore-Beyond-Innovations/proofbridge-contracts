import { test, before, after } from "node:test";
import assert from "node:assert/strict";
import * as fs from "fs";
import * as os from "os";
import * as path from "path";
import { ethers } from "ethers";
import { readManifest } from "@proofbridge/deployment-manifest";
import { deployCore } from "../src/deploy-core.js";
import { handover } from "../src/handover.js";
import { brake } from "../src/brake.js";
import { timelockActivate, timelockCancel, timelockPropose, proposalId } from "../src/timelock.js";
import { attachContract } from "../src/artifacts.js";
import { calldataOf, batchChecksum, type BatchFile } from "../src/safe-batch.js";
import { A1, K0, startAnvil, withEnv, type Anvil } from "./helpers/anvil.js";

// Every admin command under an admin that is not the signer: nothing is sent, a Transaction Builder
// batch is written for the admin, and the batch, made by that admin, does what the command meant.
// Anvil #1 stands in for the Safe here; handover-check.sh runs the same files through a real Safe.

const K1 = "0x59c6995e998f97a5a0044966f0945389dc9e86dae88c7a8412f4603b6b78690d";
const K2 = "0x5de4111afa1a4b94908f83103eb1f1706367c2e68ca870fc3fb9a804cdab365a";
const A2 = new ethers.Wallet(K2).address;
const CLEAN: Record<string, string | undefined> = {
  DEPLOY_ENV: undefined,
  ANCHOR_PUBLISHER: undefined,
  DISPUTE_ARBITER: undefined,
  DISPUTE_FEE_POOL: undefined,
  PROTOCOL_FEE_POOL: undefined,
  LP_FEE_BPS: undefined,
  PROTOCOL_FEE_BPS: undefined,
  STELLAR_EVENT_VK: undefined,
  LOCAL_EVM_CHAIN_IDS: undefined,
};
const KEYS = ["merkleManager", "adManager", "orderPortal", "blsKeyRegistry", "rootAnchor", "disputeManager"] as const;
const ARTIFACT = { merkleManager: "MerkleManager", adManager: "AdManager", orderPortal: "OrderPortal", blsKeyRegistry: "BLSKeyRegistry", rootAnchor: "RootAnchor", disputeManager: "DisputeManager" } as const;

let a: Anvil;
const tmp = fs.mkdtempSync(path.join(os.tmpdir(), "evm-multisig-"));
const BATCHES = path.join(tmp, "batches");
let M = "";

before(async () => {
  process.env.EVM_BATCH_DIR = BATCHES;
  a = await startAnvil(31337);
  await withEnv({ ...CLEAN, EVENT_VK: path.join(tmp, "no-vk") }, async () => {
    M = (await deployCore({ rpcUrl: a.url, privateKey: K0, env: "local", manifestOut: path.join(tmp, "a.json") })).manifestPath;
  });
  // Setup mode: the stand-in takes the admin at once.
  await handover({ rpcUrl: a.url, privateKey: K0, manifest: M, to: A1 });
  const m = await readManifest(M);
  const batch = { transactions: KEYS.map((k) => ({ to: m.contracts[k]!.address, value: "0", data: "0x0e18b681" })) } as BatchFile;
  await run(batch, K1); // acceptAdmin() on all six
});
after(() => {
  delete process.env.EVM_BATCH_DIR;
  a?.stop();
  fs.rmSync(tmp, { recursive: true, force: true });
});

// ethers caches reads for 250 ms; a fresh nonce per send needs it off.
const wallet = (key: string) =>
  new ethers.NonceManager(new ethers.Wallet(key, new ethers.JsonRpcProvider(a.url, undefined, { staticNetwork: true, cacheTimeout: -1 })));
const opts = () => ({ rpcUrl: a.url, privateKey: K0, manifest: M });
const files = () => (fs.existsSync(BATCHES) ? fs.readdirSync(BATCHES).sort() : []);
const contract = async (k: (typeof KEYS)[number]) =>
  attachContract((await readManifest(M)).contracts[k]!.address, ARTIFACT[k], ARTIFACT[k], new ethers.Wallet(K0, a.provider));

/** The one batch the last command wrote, after checking it is for `from` and validates. */
function lastBatch(before: string[], from: string): BatchFile {
  const added = files().filter((f) => !before.includes(f));
  assert.equal(added.length, 1, `one new batch file (got ${added.join(", ") || "none"})`);
  const batch = JSON.parse(fs.readFileSync(path.join(BATCHES, added[0]!), "utf8")) as BatchFile;
  assert.equal(batch.meta.createdFromSafeAddress, ethers.getAddress(from));
  assert.equal(batch.chainId, "31337");
  assert.equal(batchChecksum(batch), batch.meta.checksum);
  return batch;
}

/** Make every call of `batch` from `key`, in order, as the Safe would. */
async function run(batch: BatchFile, key: string): Promise<void> {
  const w = wallet(key);
  for (const tx of batch.transactions) await (await w.sendTransaction({ to: tx.to, data: calldataOf(tx) })).wait();
}

/** What `fn` printed (log and warn), line by line. */
async function printed(fn: () => Promise<unknown>): Promise<string[]> {
  const lines: string[] = [];
  const { log, warn } = console;
  console.log = console.warn = (...x: unknown[]) => void lines.push(x.map(String).join(" "));
  try {
    await fn();
  } finally {
    Object.assign(console, { log, warn });
  }
  return lines;
}

const fnNames = (b: BatchFile) => b.transactions.map((t) => t.contractMethod?.name ?? t.data!.slice(0, 10));
const warpDay = async () => {
  await a.provider.send("evm_increaseTime", [86_400]);
  await a.provider.send("evm_mine", []);
};

test("timelock activate, propose and cancel write batches for the admin and send nothing", async () => {
  let n = await a.nonce();
  let seen = files();
  const act = await timelockActivate(opts());
  assert.equal(act.acting.described.length, 6);
  assert.equal(await a.nonce(), n, "nothing sent");
  assert.equal((await readManifest(M)).timelock, undefined, "a described activation is not recorded");
  const b1 = lastBatch(seen, A1);
  assert.deepEqual(fnNames(b1), Array(6).fill("activateTimelock"));
  await run(b1, K1);
  for (const k of KEYS) assert.equal(await (await contract(k)).getFunction("timelockActive")(), true, `${k} active`);

  const call = { ...opts(), contract: "AdManager" as const, fn: "setFeeBps", args: [5, 5] };
  const am = await contract("adManager");
  const { id } = proposalId(am, "setFeeBps", [5, 5]);
  n = await a.nonce();
  seen = files();
  const p = await timelockPropose(call);
  assert.equal(p.acting.described.length, 1);
  assert.equal(await a.nonce(), n);
  const b2 = lastBatch(seen, A1);
  assert.deepEqual(fnNames(b2), ["proposeAction"]);
  assert.equal(BigInt(await am.getFunction("timelockEta")(id)), 0n, "not proposed yet");
  await run(b2, K1);
  assert.notEqual(BigInt(await am.getFunction("timelockEta")(id)), 0n, "the admin's batch proposed it");

  seen = files();
  await timelockCancel(call);
  const b3 = lastBatch(seen, A1);
  assert.deepEqual(fnNames(b3), ["cancelAction"]);
  await run(b3, K1);
  assert.equal(BigInt(await am.getFunction("timelockEta")(id)), 0n, "the admin's batch cancelled it");
});

test("brake raise-anchor-delay writes the raise; a lowering is refused with nothing sent or written", async () => {
  const ra = await contract("rootAnchor");
  let seen = files();
  await brake({ ...opts(), verb: "raise-anchor-delay", chain: "1000002", delay: "120" });
  await run(lastBatch(seen, A1), K1);
  assert.equal(BigInt(await ra.getFunction("anchorDelay")(1000002n)), 120n);

  const n = await a.nonce();
  seen = files();
  await assert.rejects(() => brake({ ...opts(), verb: "raise-anchor-delay", chain: "1000002", delay: "60" }), /is a lowering, which waits the 24-hour delay/);
  assert.equal(await a.nonce(), n);
  assert.deepEqual(files(), seen, "no file for a refused brake");
});

test("brake all-stop pauses the four in one batch; a rerun has nothing to pull", async () => {
  const seen = files();
  const r = await brake({ ...opts(), verb: "all-stop" });
  assert.equal(r.sent, 0);
  const b = lastBatch(seen, A1);
  assert.deepEqual(fnNames(b), ["pause", "pause", "pause", "pause"]);
  await run(b, K1);
  for (const k of ["adManager", "orderPortal", "rootAnchor", "blsKeyRegistry"] as const) {
    assert.equal(await (await contract(k)).getFunction("paused")(), true, `${k} paused`);
  }
  const again = await brake({ ...opts(), verb: "all-stop" });
  assert.equal(again.acting.described.length, 0);

  // The root anchor's pause lapses after 3 days and cannot be renewed for 3 more; all-stop says so and goes on.
  await a.provider.send("evm_increaseTime", [3 * 86_400]);
  await a.provider.send("evm_mine", []);
  const cooled = await printed(() => brake({ ...opts(), verb: "all-stop" }));
  assert.ok(cooled.some((l) => l.includes("WARNING") && l.includes("RootAnchor is NOT paused")), cooled.join("\n"));
  assert.ok(cooled.some((l) => l.includes("BLSKeyRegistry is already paused")), cooled.join("\n"));
  await assert.rejects(() => brake({ ...opts(), verb: "pause", contract: "RootAnchor" }), /cannot be until/);
});

test("an escrow appender is not removable by brake, refused before a batch is written", async () => {
  const account = await (await contract("adManager")).getAddress();
  const seen = files();
  await assert.rejects(() => brake({ ...opts(), verb: "remove-manager", account }), /is an escrow appender, fixed at activation; pause the escrow instead/);
  assert.deepEqual(files(), seen);
});

test("a second batch for the same Safe names the earlier one; another Safe's or chain's is not mentioned", async () => {
  const dir = path.join(tmp, "second");
  process.env.EVM_BATCH_DIR = dir;
  const again = () => printed(() => brake({ ...opts(), verb: "raise-anchor-delay", chain: "1000002", delay: "900" }));
  try {
    assert.ok(!(await again()).some((l) => l.includes("WARNING")), "nothing on disk, no warning");
    const [first] = fs.readdirSync(dir);
    const warned = (await again()).filter((l) => l.includes("WARNING"));
    assert.equal(warned.length, 1);
    assert.ok(warned[0]!.includes(first!) && warned[0]!.includes(A1), warned[0]);
    assert.match(warned[0]!, /execute or delete it before this one/);
    assert.equal(fs.readdirSync(dir).length, 2, "a warning, not a refusal");

    const b = JSON.parse(fs.readFileSync(path.join(dir, first!), "utf8")) as BatchFile;
    fs.rmSync(dir, { recursive: true });
    fs.mkdirSync(dir);
    fs.writeFileSync(path.join(dir, "a.safe-batch.json"), JSON.stringify({ ...b, chainId: "1" }));
    fs.writeFileSync(path.join(dir, "b.safe-batch.json"), JSON.stringify({ ...b, meta: { ...b.meta, createdFromSafeAddress: A2 } }));
    fs.writeFileSync(path.join(dir, "c.safe-batch.json"), "not json");
    assert.ok(!(await again()).some((l) => l.includes("WARNING")));
  } finally {
    process.env.EVM_BATCH_DIR = BATCHES;
  }
});

test("handover from the multisig: --to is a batch, --accept waits out the delay, then is the nominee's batch", async () => {
  let seen = files();
  const r = await handover({ ...opts(), to: A2 });
  assert.equal(r.described, 6);
  const nominate = lastBatch(seen, A1);
  assert.deepEqual(fnNames(nominate), Array(6).fill("transferAdmin"));
  await run(nominate, K1);
  await handover({ ...opts(), to: A2 });
  assert.equal((await readManifest(M)).admin?.pending, A2, "the re-run records the multisig's nomination");

  const n = await a.nonce();
  seen = files();
  await assert.rejects(() => handover({ ...opts(), accept: true }), /can accept from 20\d\d-.*Nothing was sent or written/);
  assert.deepEqual(files(), seen, "no file before the delay is over");
  assert.equal(await a.nonce(), n);

  await warpDay();
  const acc = await handover({ ...opts(), accept: true });
  assert.equal(acc.described, 6);
  const b = lastBatch(seen, A2);
  assert.deepEqual(fnNames(b), Array(6).fill("acceptAdmin"));
  assert.equal(await a.nonce(), n, "still nothing sent by the CLI");
  await run(b, K2);
  for (const k of KEYS) assert.equal(String(await (await contract(k)).getFunction("admin")()), A2, `${k} admin`);
  await handover({ ...opts(), verify: true });
  assert.equal((await readManifest(M)).admin?.current, A2, "--verify records the acceptance");
});

test("handover --withdraw writes transferAdmin(0) for every pending nomination", async () => {
  let seen = files();
  await handover({ ...opts(), to: A1 });
  await run(lastBatch(seen, A2), K2);
  for (const k of KEYS) assert.equal(String(await (await contract(k)).getFunction("pendingAdmin")()), A1);
  const A3 = ethers.Wallet.createRandom().address;
  const replaced = (await printed(() => handover({ ...opts(), to: A3 }))).filter((l) => l.includes("[replace]"));
  assert.equal(replaced.length, 6, "each nomination --to would replace is named");
  for (const l of replaced) assert.ok(l.endsWith(`${A1} → ${A3}; the 24 h restarts`), l);
  seen = files();
  const r = await handover({ ...opts(), withdraw: true });
  assert.equal(r.described, 6);
  const b = lastBatch(seen, A2);
  assert.deepEqual(b.transactions.map((t) => t.contractInputsValues?.to), Array(6).fill(ethers.ZeroAddress));
  await run(b, K2);
  for (const k of KEYS) assert.equal(String(await (await contract(k)).getFunction("pendingAdmin")()), ethers.ZeroAddress);
});

// Mixed admins: a fresh deployment whose DisputeManager is already the stand-in's.
async function mixed(name: string): Promise<{ manifest: string; dm: ethers.Contract }> {
  let manifest = "";
  await withEnv({ ...CLEAN, EVENT_VK: path.join(tmp, "no-vk") }, async () => {
    manifest = (await deployCore({ rpcUrl: a.url, privateKey: K0, env: "local", manifestOut: path.join(tmp, `${name}.json`) })).manifestPath;
  });
  const addr = (await readManifest(manifest)).contracts.disputeManager!.address;
  const mine = attachContract(addr, "DisputeManager", "DisputeManager", wallet(K0));
  await (await mine.getFunction("transferAdmin")(A1)).wait();
  await (await attachContract(addr, "DisputeManager", "DisputeManager", wallet(K1)).getFunction("acceptAdmin")()).wait();
  return { manifest, dm: mine };
}
const setRecorded = async (manifest: string, current: string) => {
  const m = JSON.parse(fs.readFileSync(manifest, "utf8"));
  m.admin = { current };
  fs.writeFileSync(manifest, JSON.stringify(m, null, 2));
};

test("an admin that is neither the deployer nor the one on record is refused before anything is sent or written", async () => {
  const { manifest } = await mixed("foreign");
  const n = await a.nonce();
  const seen = files();
  await assert.rejects(
    () => handover({ rpcUrl: a.url, privateKey: K0, manifest, to: A2 }),
    new RegExp(`DisputeManager at 0x[0-9a-fA-F]{40} has admin ${A1}, which is neither the deployer .* nor the admin on record.*nothing was sent`),
  );
  assert.equal(await a.nonce(), n, "no deployer nomination went out");
  assert.deepEqual(files(), seen, "no batch for the unexpected admin");
});

test("a batch that cannot be written sends none of the deployer's nominations", async () => {
  const { manifest } = await mixed("unwritable");
  await setRecorded(manifest, A1);
  const n = await a.nonce();
  const blocker = path.join(tmp, "not-a-dir");
  fs.writeFileSync(blocker, "");
  process.env.EVM_BATCH_DIR = path.join(blocker, "batches");
  try {
    await assert.rejects(() => handover({ rpcUrl: a.url, privateKey: K0, manifest, to: A2 }));
  } finally {
    process.env.EVM_BATCH_DIR = BATCHES;
  }
  assert.equal(await a.nonce(), n, "nothing sent when the batch failed");
});

test("mixed admins: the deployer's nominations are sent, the multisig's batched, and the re-run records the nominee for --verify", async () => {
  const { manifest, dm } = await mixed("mixed");
  await setRecorded(manifest, A1);
  const o = { rpcUrl: a.url, privateKey: K0, manifest };
  let seen = files();
  const r = await handover({ ...o, to: A2 });
  assert.equal(r.described, 1);
  assert.equal(r.nominated.length, 5);
  const b = lastBatch(seen, A1);
  assert.deepEqual(fnNames(b), ["transferAdmin"]);
  await run(b, K1);
  assert.equal(String(await dm.getFunction("pendingAdmin")()), A2);

  await handover({ ...o, to: A2 });
  assert.equal((await readManifest(manifest)).admin?.pending, A2, "the re-run records the nominee");
  assert.equal((await readManifest(manifest)).admin?.current, A1, "the admins are still mixed: the one on record stays current, not the deployer (E4)");

  seen = files();
  await handover({ ...o, accept: true });
  await run(lastBatch(seen, A2), K2);
  await handover({ ...o, verify: true });
  assert.equal((await readManifest(manifest)).admin?.current, A2, "--verify records the acceptance");
});

// CR109-1: the nominee accepted before any run recorded it, so the manifest still names the deployer.
test("--verify with no nominee on record records an admin every contract agrees on; a disagreement is left alone", async () => {
  let manifest = "";
  await withEnv({ ...CLEAN, EVENT_VK: path.join(tmp, "no-vk") }, async () => {
    manifest = (await deployCore({ rpcUrl: a.url, privateKey: K0, env: "local", manifestOut: path.join(tmp, "late.json") })).manifestPath;
  });
  const m0 = await readManifest(manifest);
  const o = { rpcUrl: a.url, privateKey: K0, manifest };
  const at = (k: (typeof KEYS)[number], key: string) => attachContract(m0.contracts[k]!.address, ARTIFACT[k], ARTIFACT[k], wallet(key));
  for (const k of KEYS) await (await at(k, K0).getFunction("transferAdmin")(A1)).wait();
  for (const k of KEYS.slice(0, -1)) await (await at(k, K1).getFunction("acceptAdmin")()).wait();

  await handover({ ...o, verify: true });
  assert.deepEqual((await readManifest(manifest)).admin, m0.admin, "five of six accepted: unchanged");

  await (await at(KEYS[KEYS.length - 1]!, K1).getFunction("acceptAdmin")()).wait();
  const r = await handover({ ...o, verify: true });
  const rec = (await readManifest(manifest)).admin;
  assert.equal(rec?.current, A1);
  assert.ok(rec?.acceptedAt);
  assert.equal(rec?.pending, undefined);
  assert.deepEqual([r.accepted.length, r.outstanding.length], [6, 0]);

  // a second --verify changes nothing, and the next handover is the recorded admin's batch
  await handover({ ...o, verify: true });
  assert.deepEqual((await readManifest(manifest)).admin, rec);
  assert.equal((await handover({ ...o, to: A2 })).described, 6);

  // P2-109-a: a nominee on record that was re-pointed does not hide who the admin now is.
  const stale = JSON.parse(fs.readFileSync(manifest, "utf8"));
  stale.admin = { current: new ethers.Wallet(K0).address, pending: A2, nominatedAt: "2026-01-01T00:00:00.000Z" };
  fs.writeFileSync(manifest, JSON.stringify(stale, null, 2));
  await handover({ ...o, verify: true });
  const fixed = (await readManifest(manifest)).admin;
  assert.equal(fixed?.current, A1);
  assert.equal(fixed?.pending, undefined);
});
