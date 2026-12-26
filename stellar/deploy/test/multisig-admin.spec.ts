import { test, after, beforeEach } from "node:test";
import assert from "node:assert/strict";
import * as fs from "fs";
import * as os from "os";
import * as path from "path";
import { randomBytes } from "crypto";
import { Keypair, StrKey } from "@stellar/stellar-sdk";
import { buildManifest } from "../src/manifest.js";
import { ADMIN_BEARING, handover } from "../src/handover.js";
import { stellarBrake } from "../src/brake.js";
import { timelockActivate, timelockPropose } from "../src/timelock.js";
import { decodeEnvelope } from "../src/xdr-batch.js";

// The admin commands under a multi-signer admin, against a stand-in chain (test/helpers/fake-chain):
// what is sent, what is written as transaction files and for whom, and what is refused with
// nothing sent or written. scripts/drills/soroban-admin-handover.sh (monorepo) signs and sends them.

const HERE = path.dirname(new URL(import.meta.url).pathname);
const tmp = fs.mkdtempSync(path.join(os.tmpdir(), "stellar-multisig-"));
after(() => fs.rmSync(tmp, { recursive: true, force: true }));

const DEP = Keypair.random().publicKey();
const MS = Keypair.random().publicKey();
const NEXT = Keypair.random().publicKey();
const cid = () => StrKey.encodeContract(randomBytes(32));
const C = {
  verifier: cid(), merkleManager: cid(), wNativeToken: cid(), adManager: cid(), orderPortal: cid(),
  blsKeyRegistry: cid(), counterpartyVerifier: cid(), disputeManager: cid(),
};
// The admin-bearing contracts this manifest names, from the tool's own table, and how many they are.
const ADMIN = ADMIN_BEARING.map((s) => s.key).filter((k) => k in C);
const N = ADMIN.length;
const LOG = path.join(tmp, "calls.log");
const STATE = path.join(tmp, "state.json");
const BATCHES = path.join(tmp, "batches");
const MANIFEST = path.join(tmp, "1000001.json");
const PASS = "Standalone Network ; February 2017";

type State = { address: string; passphrase: string; log: string; seq: Record<string, string>; views: Record<string, unknown>; instance: Record<string, Record<string, unknown>>; accounts?: Record<string, unknown>; simFee?: Record<string, number> };
let st: State;

/** Every admin view answers `admin`; nothing pending, paused or timelocked. */
function chain(admin: string): State {
  const views: Record<string, unknown> = {};
  for (const k of ["merkleManager", "disputeManager"] as const) views[`${C[k]} get_admin`] = admin;
  views[`${C.blsKeyRegistry} admin`] = admin;
  for (const k of ["adManager", "orderPortal"] as const) views[`${C[k]} get_config`] = { admin };
  for (const k of ADMIN) views[`${C[k]} timelock_active`] = false;
  return { address: DEP, passphrase: PASS, log: LOG, seq: { [MS]: "500", [DEP]: "7", [NEXT]: "900" }, views, instance: {} };
}
const save = () => fs.writeFileSync(STATE, JSON.stringify(st));
const calls = () => (fs.existsSync(LOG) ? fs.readFileSync(LOG, "utf8").trim().split("\n").filter(Boolean) : []);
const sends = () => calls().filter((l) => l.startsWith("send "));
const batchDirs = () => (fs.existsSync(BATCHES) ? fs.readdirSync(BATCHES).sort() : []);
const filesOf = (d: string) => fs.readdirSync(path.join(BATCHES, d)).sort();
const envOf = (d: string, f: string) => decodeEnvelope(fs.readFileSync(path.join(BATCHES, d, f), "utf8").trim());

Object.assign(process.env, {
  PATH: `${path.join(HERE, "helpers", "fake-chain")}:${process.env.PATH}`,
  FAKE_CHAIN_STATE: STATE,
  FAKE_CHAIN_REQUIRE: path.join(HERE, ".."),
  STELLAR_NETWORK: "pb-fake",
  STELLAR_BATCH_DIR: BATCHES,
  STELLAR_SOURCE_ACCOUNT: "deployer",
});
fs.writeFileSync(MANIFEST, JSON.stringify(buildManifest({
  chainName: "s", chainId: 1000001n, env: "local", commit: "unknown", deployer: DEP, contracts: C, tokens: [],
}), null, 2));

beforeEach(() => {
  fs.rmSync(LOG, { force: true });
  fs.rmSync(BATCHES, { recursive: true, force: true });
  delete process.env.STELLAR_SEQUENCE_FROM;
  st = chain(MS);
  save();
});

const ho = (o: Parameters<typeof handover>[0]) => handover({ manifest: MANIFEST, chainId: 1000001n, ...o });

test("timelock activate under a multisig writes one file per contract for it, in sequence after its own, and sends nothing", async () => {
  const r = await timelockActivate({ manifest: MANIFEST });
  assert.equal(r.acting.described.length, N);
  assert.deepEqual(sends(), []);
  const [d] = batchDirs();
  assert.match(d!, /^timelock-pb-fake-\d+$/);
  const f = filesOf(d!);
  assert.deepEqual(f.map((x) => x.replace(/^\d\d-\w+-/, "")), Array(N).fill("activate_timelock.xdr"));
  assert.deepEqual(f.map((x) => envOf(d!, x).source), Array(N).fill(MS));
  assert.deepEqual(f.map((x) => envOf(d!, x).sequence), ADMIN.map((_, i) => 501n + BigInt(i)));
  // A second run while those are unsent is refused, and placed after them with --sequence-from.
  await assert.rejects(timelockActivate({ manifest: MANIFEST }), new RegExp(`${N} transaction\\(s\\) from G.* are not sent yet`));
  assert.equal(batchDirs().length, 1);
});

test("timelock propose under a multisig writes the propose_action for it; under the source account it is sent", async () => {
  const call = { manifest: MANIFEST, contract: "BLSKeyRegistry" as const, fn: "set_position_guards", named: { guards: JSON.stringify([C.adManager]) } };
  const r = await timelockPropose(call);
  assert.equal(r.eta, 0);
  const [d] = batchDirs();
  assert.deepEqual(filesOf(d!), ["01-BLSKeyRegistry-propose_action.xdr"]);
  assert.equal(envOf(d!, filesOf(d!)[0]!).contractId, C.blsKeyRegistry);
  assert.deepEqual(sends(), []);
  st = chain(DEP);
  st.views[`${C.blsKeyRegistry} timelock_eta --id ${r.id}`] = 1_900_000_000;
  save();
  const r2 = await timelockPropose(call);
  assert.equal(r2.acting.described.length, 0);
  assert.equal(sends().length, 1);
  assert.match(sends()[0]!, new RegExp(`^send ${C.blsKeyRegistry} propose_action --fn_name set_position_guards`));
});

test("handover --accept is refused, nothing written, until every contract's delay is over; then it is the nominee's", async () => {
  st = chain(DEP);
  const soon = Math.floor(Date.now() / 1000) + 3600;
  for (const k of ADMIN) {
    st.instance[C[k]] = { pendadm: MS, tlhandov: k === "blsKeyRegistry" ? soon : 1000 };
    st.views[`${C[k]} timelock_active`] = true;
  }
  save();
  await assert.rejects(ho({ accept: true }), new RegExp(`BLSKeyRegistry can accept from ${new Date(soon * 1000).toISOString()}.*Nothing was sent or written`));
  assert.deepEqual(batchDirs(), []);
  st.instance[C.blsKeyRegistry] = { pendadm: NEXT };
  save();
  await assert.rejects(ho({ accept: true }), /no single nominee/);
  await assert.rejects(ho({ accept: true, as: MS }), /BLSKeyRegistry has not nominated G/);
  st.instance[C.blsKeyRegistry] = { pendadm: MS, tlhandov: 1000 };
  save();
  const r = await ho({ accept: true });
  assert.equal(r.described, N);
  const [d] = batchDirs();
  assert.deepEqual(filesOf(d!).map((f) => envOf(d!, f).fn), Array(N).fill("accept_admin"));
  assert.deepEqual(filesOf(d!).map((f) => envOf(d!, f).source), Array(N).fill(MS));
  assert.deepEqual(sends(), []);
});

/** What `fn` printed, line by line, with its result. */
async function logged<T>(fn: () => Promise<T>): Promise<[T, string[]]> {
  const lines: string[] = [];
  const log = console.log;
  console.log = (...a: unknown[]) => void lines.push(a.map(String).join(" "));
  try {
    return [await fn(), lines];
  } finally {
    console.log = log;
  }
}

test("handover --to under a multisig writes a transfer_admin per contract and records them once on chain; already pending is skipped; --withdraw names the admin", async () => {
  recordAdmin({ current: MS });
  st.accounts = { [MS]: { thresholds: "00030303", signers: [{ weight: 1 }, { weight: 1 }, { weight: 1 }, { weight: 1 }] } };
  save();
  let lines: string[];
  let r: Awaited<ReturnType<typeof ho>>;
  [r, lines] = await logged(() => ho({ to: NEXT }));
  assert.equal(r.described, N);
  assert.equal(lines.join("\n").match(/tx sign /g)?.length, 3 * N, "three signatures on each file, as the account asks");
  assert.deepEqual(sends(), []);
  assert.equal(readM().admin.pending, undefined, "files written, nothing on chain: nothing recorded");
  const [d] = batchDirs();
  assert.deepEqual(filesOf(d!).map((f) => envOf(d!, f).fn), Array(N).fill("transfer_admin"));
  fs.rmSync(BATCHES, { recursive: true, force: true });
  for (const k of ADMIN) st.instance[C[k]] = { pendadm: NEXT };
  save();
  r = await ho({ to: NEXT });
  assert.equal(r.described, 0);
  assert.equal(r.outstanding.length, N);
  assert.deepEqual(batchDirs(), []);
  assert.equal(readM().admin.pending, NEXT, "the rerun records the nomination the chain shows");
  assert.equal(readM().admin.current, MS);
  fs.rmSync(LOG, { force: true });
  r = await ho({ withdraw: true });
  assert.equal(r.described, N);
  const built = calls().filter((l) => l.startsWith("build "));
  assert.deepEqual(built.map((l) => l.split(" ").slice(3).join(" ")), Array(N).fill(`transfer_admin --to ${MS}`));
  recordAdmin({ current: DEP });
});

test("handover --to refuses an admin that is a contract, even the one on record, with nothing sent or written (S5)", async () => {
  const CADM = cid();
  recordAdmin({ current: CADM });
  for (const k of ADMIN) setAdmin(k, k === "adManager" ? DEP : CADM);
  save();
  await assert.rejects(ho({ to: NEXT }), /admin C\w+ is neither the source account nor the recorded admin \(C\w+\) as a G-account; nothing was sent/);
  assert.deepEqual(sends(), []);
  assert.deepEqual(batchDirs(), []);
  assert.deepEqual(readM().admin, { current: CADM });
  recordAdmin({ current: DEP });
});

test("a handover accepted on some contracts can be re-pointed: the recorded nominee is ours, and each replaced nomination is named", async () => {
  const THIRD = Keypair.random().publicKey();
  recordAdmin({ current: MS, pending: NEXT });
  for (const k of ADMIN) {
    if (k === "adManager" || k === "orderPortal") setAdmin(k, NEXT);
    else {
      setAdmin(k, MS);
      st.instance[C[k]] = { pendadm: NEXT };
    }
  }
  st.views[`${C.blsKeyRegistry} timelock_active`] = true;
  save();
  const [r, lines] = await logged(() => ho({ to: THIRD }));
  assert.equal(r.described, N, "two from the accepted nominee, the rest from the multisig");
  assert.equal(batchDirs().length, 2);
  const replaced = lines.filter((l) => l.includes("[replace]"));
  assert.equal(replaced.length, N - 2);
  assert.ok(replaced.some((l) => l.endsWith(`BLSKeyRegistry: ${NEXT} → ${THIRD}; the 24 h restarts`)), replaced.join("\n"));
  assert.ok(replaced.some((l) => l.endsWith(`MerkleManager: ${NEXT} → ${THIRD}`)), replaced.join("\n"));
  assert.deepEqual(readM().admin, { current: MS, pending: NEXT }, "files only: the record is unchanged");
  recordAdmin({ current: DEP });
});

test("brake all-stop pulls only what is not pulled yet; as the admin itself a brake is sent", async () => {
  st.instance[C.blsKeyRegistry] = { paused: true };
  save();
  const r = await stellarBrake({ manifest: MANIFEST, verb: "all-stop" });
  const [d] = batchDirs();
  assert.deepEqual(filesOf(d!), ["01-AdManager-pause.xdr", "02-OrderPortal-pause.xdr"]);
  assert.equal(r.acting.described.length, 2);
  // As the admin itself, the brake is sent.
  st = chain(DEP);
  save();
  fs.rmSync(LOG, { force: true });
  const r2 = await stellarBrake({ manifest: MANIFEST, verb: "pause", contract: "BLSKeyRegistry" });
  assert.equal(r2.sent, 1);
  assert.deepEqual(sends(), [`send ${C.blsKeyRegistry} pause`]);
});

// The notary's levers went with the RootAnchor and the registry's proof path.
test("the retired anchor and proof-registration verbs are refused by name", async () => {
  for (const verb of ["revoke-anchor", "raise-seq", "raise-anchor-delay", "monotonic-on", "proof-registration-off"]) {
    await assert.rejects(stellarBrake({ manifest: MANIFEST, verb: verb as never }), /unknown verb/);
  }
  await assert.rejects(stellarBrake({ manifest: MANIFEST, verb: "pause", contract: "RootAnchor" }), /--contract is one of AdManager, OrderPortal, BLSKeyRegistry/);
  assert.deepEqual(sends(), []);
  assert.deepEqual(batchDirs(), []);
});

test("an escrow appender is not removable by brake", async () => {
  st.views[`${C.merkleManager} is_escrow_appender --addr ${C.adManager}`] = true;
  save();
  await assert.rejects(stellarBrake({ manifest: MANIFEST, verb: "remove-manager", account: C.adManager }), /escrow appender, fixed at activation/);
});

// One contract's admin view, set to `addr`.
function setAdmin(k: (typeof ADMIN)[number], addr: string) {
  if (k === "merkleManager" || k === "disputeManager") st.views[`${C[k]} get_admin`] = addr;
  else if (k === "blsKeyRegistry") st.views[`${C[k]} admin`] = addr;
  else st.views[`${C[k]} get_config`] = { admin: addr };
}
const readM = () => JSON.parse(fs.readFileSync(MANIFEST, "utf8"));
function recordAdmin(block: Record<string, unknown>) {
  const m = readM();
  m.admin = block;
  fs.writeFileSync(MANIFEST, JSON.stringify(m, null, 2));
}

test("handover --to with mixed admins records the nominee, so --verify records the acceptance", async () => {
  recordAdmin({ current: MS });
  setAdmin("adManager", DEP);
  setAdmin("orderPortal", DEP);
  save();
  const r = await ho({ to: NEXT });
  assert.equal(r.described, 3);
  assert.deepEqual(sends().map((l) => l.split(" ").slice(1, 3).join(" ")), [`${C.adManager} transfer_admin`, `${C.orderPortal} transfer_admin`]);
  assert.deepEqual(readM().admin, { current: MS }, "the multisig's half is only written: nothing recorded yet");
  // The rerun once every nomination is on chain records it, though the admins are still mixed,
  // and keeps the multisig on record as current, not the deployer.
  for (const k of ADMIN) st.instance[C[k]] = { pendadm: NEXT };
  save();
  fs.rmSync(BATCHES, { recursive: true, force: true });
  await ho({ to: NEXT });
  assert.equal(readM().admin.pending, NEXT);
  assert.equal(readM().admin.current, MS);
  for (const k of ADMIN) setAdmin(k, NEXT);
  save();
  await ho({ verify: true });
  assert.equal(readM().admin.current, NEXT);
  recordAdmin({ current: DEP });
});

test("handover --to sends nothing when any contract's admin is unexpected, or the other admin's files can't be written", async () => {
  recordAdmin({ current: MS });
  setAdmin("adManager", DEP);
  setAdmin("blsKeyRegistry", Keypair.random().publicKey());
  save();
  await assert.rejects(ho({ to: NEXT }), /BLSKeyRegistry .*admin G\w+ is neither the source account nor the recorded admin.*nothing was sent/);
  assert.deepEqual(sends(), []);
  assert.deepEqual(batchDirs(), []);
  // An unsent earlier batch for the multisig stops the run before the deployer's nomination is sent.
  setAdmin("blsKeyRegistry", MS);
  save();
  await timelockActivate({ manifest: MANIFEST });
  fs.rmSync(LOG, { force: true });
  await assert.rejects(ho({ to: NEXT }), /not sent yet/);
  assert.deepEqual(sends(), []);
  recordAdmin({ current: DEP });
});

test("--sequence-from is refused, nothing written, when a run writes for more than one account", async () => {
  setAdmin("adManager", NEXT);
  save();
  process.env.STELLAR_SEQUENCE_FROM = "800";
  await assert.rejects(stellarBrake({ manifest: MANIFEST, verb: "all-stop" }), /--sequence-from .*one source account.*2/);
  assert.deepEqual(batchDirs(), []);
});

// CR109-1: the nominee accepted before any run recorded it, so the manifest still names the old admin.
test("--verify with no nominee on record records an admin every contract agrees on; a disagreement is left alone", async () => {
  recordAdmin({ current: DEP });
  setAdmin("adManager", DEP);
  save();
  await ho({ verify: true });
  assert.deepEqual(readM().admin, { current: DEP }, "all but one: unchanged");

  setAdmin("adManager", MS);
  save();
  const r = await ho({ verify: true });
  const rec = readM().admin;
  assert.equal(rec.current, MS);
  assert.ok(rec.acceptedAt);
  assert.equal(rec.pending, undefined);
  assert.deepEqual([r.accepted.length, r.outstanding.length], [N, 0]);

  // a second --verify changes nothing, and the next handover is the recorded admin's files
  await ho({ verify: true });
  assert.deepEqual(readM().admin, rec);
  assert.equal((await ho({ to: NEXT })).described, N);
  recordAdmin({ current: DEP });
});

// CR109-2: every account is checked before any file is written.
test("a run for two accounts writes nothing when the second one has an unsent batch", async () => {
  recordAdmin({ current: MS, pending: NEXT });
  await timelockActivate({ manifest: MANIFEST }); // one unsent file per contract for MS
  setAdmin("merkleManager", NEXT); // the nominee accepted on the first contract
  save();
  const before = batchDirs();
  assert.equal(before.length, 1);
  await assert.rejects(ho({ to: Keypair.random().publicKey() }), /not sent yet.*nothing was written/);
  assert.deepEqual(batchDirs(), before, "no files for the other account");
  assert.deepEqual(sends(), []);
  recordAdmin({ current: DEP });
});

// P2-109-a: a recorded nominee that was re-pointed must not hide who the admin now is.
test("--verify records the admin every contract agrees on, even when another nominee is on record", async () => {
  recordAdmin({ current: DEP, pending: NEXT, nominatedAt: "2026-01-01T00:00:00.000Z" });
  await ho({ verify: true }); // every contract answers with MS
  const rec = readM().admin;
  assert.equal(rec.current, MS);
  assert.equal(rec.pending, undefined);
  assert.ok(rec.acceptedAt);
  // nobody has accepted yet: the nomination on record stays
  const waiting = { current: MS, pending: NEXT, nominatedAt: "2026-01-01T00:00:00.000Z" };
  recordAdmin(waiting);
  const r = await ho({ verify: true });
  assert.deepEqual(readM().admin, waiting);
  assert.equal(r.outstanding.length, N);
  recordAdmin({ current: DEP });
});

// P2-109-b: every account's transactions are built and checked before any file is written.
test("a run for two accounts writes nothing when the second one's simulation is refused", async () => {
  recordAdmin({ current: MS, pending: NEXT });
  setAdmin("merkleManager", NEXT); // the first account in the run
  st.simFee = { [C.disputeManager]: 200_000_000 }; // one of the second account's calls
  save();
  const to = Keypair.random().publicKey();
  await assert.rejects(ho({ to }), /DisputeManager\.transfer_admin: .*fee 200000000 stroops.*nothing was written/);
  assert.deepEqual(batchDirs(), [], "no files for the first account either");
  assert.deepEqual(sends(), []);
  delete st.simFee;
  save();
  assert.equal((await ho({ to })).described, N);
  assert.equal(batchDirs().length, 2, "one directory per account");
  assert.deepEqual(batchDirs().map((d) => filesOf(d).length).sort(), [1, N - 1]);
  recordAdmin({ current: DEP });
});

test("outside local, timelock activate refuses a manifest missing one of the contracts, before anything is sent or written", async () => {
  const { disputeManager: _gone, ...rest } = C;
  const partial = path.join(tmp, "partial.json");
  const write = (env: string) => fs.writeFileSync(partial, JSON.stringify(buildManifest({
    chainName: "s", chainId: 1000002n, env, commit: "unknown", deployer: DEP, contracts: rest, tokens: [],
  }), null, 2));
  write("testnet");
  await assert.rejects(timelockActivate({ manifest: partial }), /the testnet manifest .* has no DisputeManager; nothing was sent/);
  assert.deepEqual(calls(), [], "no read, no send");
  assert.deepEqual(batchDirs(), []);
  // A local stack may hold fewer: what is there is activated.
  st = chain(DEP);
  save();
  write("local");
  assert.deepEqual((await timelockActivate({ manifest: partial })).activated, ["AdManager", "OrderPortal", "MerkleManager", "BLSKeyRegistry"]);
});
