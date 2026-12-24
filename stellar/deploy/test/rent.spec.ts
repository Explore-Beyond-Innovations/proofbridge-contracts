import { test, after, beforeEach } from "node:test";
import assert from "node:assert/strict";
import * as fs from "fs";
import * as os from "os";
import * as path from "path";
import { randomBytes } from "crypto";
import { spawnSync } from "child_process";
import { Keypair, StrKey } from "@stellar/stellar-sdk";
import { buildManifest } from "../src/manifest.js";
import { DEFAULT_MAX_FEE_STROOPS, DEFAULT_MAX_RUN_FEE_STROOPS, LEDGERS_PER_DAY, rentExtend, rentFeeLimits, rentLimits, rentStatus, xlm, type RentRow } from "../src/rent.js";

// `rent status` and `rent extend` against the stand-in chain (test/helpers/fake-chain): every entry
// has a last live ledger, an extension or a restore moves it as the real network does, and every
// build, signature and send is logged. A real network, real contracts and a real archived entry are
// scripts/rent-drill.sh's subject.

const HERE = path.dirname(new URL(import.meta.url).pathname);
const tmp = fs.mkdtempSync(path.join(os.tmpdir(), "stellar-rent-"));
after(() => fs.rmSync(tmp, { recursive: true, force: true }));

const DEP = Keypair.random().publicKey();
const PAYER = "rent-payer";
const cid = () => StrKey.encodeContract(randomBytes(32));
const hash = () => randomBytes(32).toString("hex");
const C = {
  verifier: cid(), merkleManager: cid(), wNativeToken: cid(), adManager: cid(), orderPortal: cid(),
  blsKeyRegistry: cid(), counterpartyVerifier: cid(), disputeManager: cid(),
};
const PROTOCOL = ["verifier", "merkleManager", "adManager", "orderPortal", "blsKeyRegistry", "counterpartyVerifier", "disputeManager"] as const;
const CODE = Object.fromEntries(PROTOCOL.map((k) => [k, hash()])) as Record<(typeof PROTOCOL)[number], string>;
// Two contract tokens made from one code; the native token is built in and has no code entry.
const [TKA, TKB, TOKEN_CODE, AGENT_CODE] = [cid(), cid(), hash(), hash()];
const PEER = "1000002";
const LOG = path.join(tmp, "calls.log");
const VIEWS = path.join(tmp, "views.log");
const STATE = path.join(tmp, "state.json");
const MANIFEST = path.join(tmp, "1000001.json");

const LATEST = 1_000_000;
const MARGIN = 60 * LEDGERS_PER_DAY;
const TARGET = 120 * LEDGERS_PER_DAY;
const LONG = LATEST + 2_000_000;

type Entry = { liveUntil: number; wasm?: string };
type Rent = {
  latest: number; maxTtl: number; minTtl: number; entries: Record<string, Entry>;
  estimate?: Record<string, number>; charge?: Record<string, number>; sendFail?: Record<string, string>; unread?: string[]; feeUnreported?: string[];
  sendLost?: Record<string, string>; sendNoChange?: string[]; sendStatus?: Record<string, string>;
  window?: Record<string, number>;
};
type State = { address: string; passphrase: string; log: string; viewLog: string; seq: Record<string, string>; views: Record<string, unknown>; instance: Record<string, never>; rent: Rent };
let st: State;
const save = () => fs.writeFileSync(STATE, JSON.stringify(st));
const onChain = (): Rent => (JSON.parse(fs.readFileSync(STATE, "utf8")) as State).rent;
const calls = () => (fs.existsSync(LOG) ? fs.readFileSync(LOG, "utf8").trim().split("\n").filter(Boolean) : []);
const views = () => (fs.existsSync(VIEWS) ? fs.readFileSync(VIEWS, "utf8").trim().split("\n").filter(Boolean) : []);
// What the escrows answer: one peer chain, the manifest's verifier on it, the manifest's key registry.
const ROUTE = { ad: `${C.adManager} root_verifier --chain_id ${PEER}`, op: `${C.orderPortal} root_verifier --chain_id ${PEER}` };
const wiring = (): Record<string, unknown> => ({
  [`${C.adManager} wired_chains`]: [PEER], [`${C.orderPortal} wired_chains`]: [PEER],
  [ROUTE.ad]: C.counterpartyVerifier, [ROUTE.op]: C.counterpartyVerifier,
  [`${C.adManager} key_registry`]: C.blsKeyRegistry, [`${C.counterpartyVerifier} registry`]: C.blsKeyRegistry,
});

/** Every contract and code entry with a long life: nothing to do. */
function chain(): State {
  const entries: Record<string, Entry> = { [C.wNativeToken]: { liveUntil: LONG }, [TKA]: { liveUntil: LONG, wasm: TOKEN_CODE }, [TKB]: { liveUntil: LONG, wasm: TOKEN_CODE } };
  for (const k of PROTOCOL) entries[C[k]] = { liveUntil: LONG, wasm: CODE[k] };
  for (const h of [...Object.values(CODE), TOKEN_CODE, AGENT_CODE]) entries[h] = { liveUntil: LONG };
  return { address: DEP, passphrase: "Standalone Network ; February 2017", log: LOG, viewLog: VIEWS, seq: {}, views: wiring(), instance: {}, rent: { latest: LATEST, maxTtl: 3_110_400, minTtl: 2_073_600, entries } };
}
const ALL = () => Object.keys(chain().rent.entries);

Object.assign(process.env, {
  PATH: `${path.join(HERE, "helpers", "fake-chain")}:${process.env.PATH}`,
  FAKE_CHAIN_STATE: STATE,
  FAKE_CHAIN_REQUIRE: path.join(HERE, ".."),
  STELLAR_NETWORK: "pb-fake",
});
delete process.env.STELLAR_RENT_PAYER;
delete process.env.STELLAR_SOURCE_ACCOUNT;
delete process.env.STELLAR_RENT_TARGET_DAYS;
delete process.env.STELLAR_RENT_MARGIN_DAYS;
delete process.env.STELLAR_RENT_MAX_FEE_STROOPS;
delete process.env.STELLAR_RENT_MAX_RUN_FEE_STROOPS;
const token = (symbol: string, contractId: string, kind: "NATIVE" | "SEP41") => ({ pairKey: symbol, symbol, name: symbol, contractId, kind, decimals: 7 });
fs.writeFileSync(MANIFEST, JSON.stringify(buildManifest({
  chainName: "s", chainId: 1000001n, env: "local", commit: "unknown", deployer: DEP, contracts: C,
  tokens: [token("XLM", C.wNativeToken, "NATIVE"), token("TKA", TKA, "SEP41"), token("TKB", TKB, "SEP41")],
  wasmHashes: { agentAccount: AGENT_CODE },
}), null, 2));

beforeEach(() => {
  fs.rmSync(LOG, { force: true });
  fs.rmSync(VIEWS, { force: true });
  st = chain();
  save();
});

/** Run with the console captured; the printed text comes back with the result. */
async function quiet<T>(run: () => Promise<T>): Promise<{ r: T; text: string }> {
  const printed: string[] = [];
  const [log, err] = [console.log, console.error];
  console.log = console.error = (...a: unknown[]) => void printed.push(a.join(" "));
  try {
    return { r: await run(), text: printed.join("\n") };
  } finally {
    [console.log, console.error] = [log, err];
  }
}
const status = () => quiet(() => rentStatus({ manifest: MANIFEST }));
const extend = (o: { payer?: string; dryRun?: boolean; maxFeeStroops?: string | bigint; maxRunFeeStroops?: string | bigint } = {}) => quiet(() => rentExtend({ manifest: MANIFEST, payer: PAYER, ...o }));
const row = (rows: RentRow[], id: string) => rows.find((r) => r.id === id)!;
const sent = (verb: string, id: string, to?: number) => [`build ${verb} ${id}`, `sign ${verb} ${id}`, `send ${verb} ${id}${to === undefined ? "" : ` ${to}`}`];
const low = (...ids: string[]) => {
  for (const id of ids) st.rent.entries[id]!.liveUntil = LATEST + 1000;
  save();
};

test("status: every contract in the manifest once, every distinct code entry once, the agent-account code too; reads only", async () => {
  const { r, text } = await status();
  const ids = (kind: string) => r.rows.filter((x) => x.kind === kind).map((x) => x.id).sort();
  // The native token is in the manifest twice (wNativeToken and the XLM token): one row.
  assert.deepEqual(ids("contract"), [...Object.values(C), TKA, TKB].sort());
  // Two tokens share one code entry; the built-in native token has none; the agent account's is not behind any listed contract.
  assert.deepEqual(ids("code"), [...Object.values(CODE), TOKEN_CODE, AGENT_CODE].sort());
  assert.equal(row(r.rows, TOKEN_CODE).name, "code of token TKA + token TKB");
  assert.match(row(r.rows, AGENT_CODE).name, /agent account/);
  assert.equal(row(r.rows, C.wNativeToken).name, "wNativeToken / token XLM");
  assert.ok(r.rows.every((x) => x.state === "ok" && x.left === 2_000_000));
  assert.equal(r.safe, true);
  assert.deepEqual(calls(), [], "nothing built, nothing sent");
  assert.match(text, /all 19 entries are at or past the margin/);
  assert.match(text, /per-user agent accounts are not listed in the manifest/);
});

test("status: an entry under the margin, an archived one, one not on the chain and one that cannot be read are each named, and none of them is safe", async () => {
  const cases: [string, (r: Rent) => void, RentRow["state"]][] = [
    [C.adManager, (r) => (r.entries[C.adManager]!.liveUntil = LATEST + MARGIN - 1), "low"],
    [CODE.orderPortal, (r) => (r.entries[CODE.orderPortal]!.liveUntil = 0), "archived"],
    [CODE.verifier, (r) => (r.entries[CODE.verifier]!.liveUntil = LATEST - 1), "archived"],
    [AGENT_CODE, (r) => delete r.entries[AGENT_CODE], "missing"],
    [C.disputeManager, (r) => (r.unread = [C.disputeManager]), "unread"],
  ];
  for (const [id, change, want] of cases) {
    st = chain();
    change(st.rent);
    save();
    const { r, text } = await status();
    assert.equal(row(r.rows, id).state, want, `${id} is ${want}`);
    assert.equal(r.safe, false, `${want} is not safe`);
    assert.equal(r.rows.filter((x) => x.state !== "ok").length, 1, "the other entries are still read");
    assert.match(text, /1 of \d+ entries are NOT at the margin/);
  }
  // Exactly at the margin is safe; one ledger under is not.
  st = chain();
  st.rent.entries[C.adManager]!.liveUntil = LATEST + MARGIN;
  save();
  assert.equal((await status()).r.safe, true);
});

test("status: a contract that cannot be read hides its code entry, and says so", async () => {
  st.rent.unread = [C.disputeManager];
  save();
  const { r } = await status();
  assert.equal(r.rows.some((x) => x.id === CODE.disputeManager), false);
  assert.match(row(r.rows, C.disputeManager).note ?? "", /its code entry is not known either/);
});

// A verifier and a key registry put in use after the deploy (a setter run through the 24-hour delay): on the chain, not in the manifest.
const swapped = () => {
  const [verifier, verifierCode, registry, registryCode] = [cid(), hash(), cid(), hash()];
  Object.assign(st.rent.entries, { [verifier]: { liveUntil: LONG, wasm: verifierCode }, [verifierCode]: { liveUntil: LONG }, [registry]: { liveUntil: LONG, wasm: registryCode }, [registryCode]: { liveUntil: LONG } });
  Object.assign(st.views, { [ROUTE.ad]: verifier, [ROUTE.op]: verifier, [`${verifier} registry`]: registry, [`${C.adManager} key_registry`]: registry });
  save();
  return { verifier, verifierCode, registry, registryCode };
};

test("status: the verifier and the key registry the chain has in use are listed with their code, though the manifest does not name them", async () => {
  const now = swapped();
  const { r, text } = await status();
  assert.equal(row(r.rows, now.verifier).name, `verifier in use (AdManager, peer ${PEER}) / verifier in use (OrderPortal, peer ${PEER})`);
  assert.equal(row(r.rows, now.registry).name, "key registry in use (AdManager) / key registry of a verifier in use");
  assert.equal(row(r.rows, now.verifierCode).kind, "code");
  assert.equal(row(r.rows, now.registryCode).kind, "code");
  // The manifest's own are still kept alive, under their manifest names, once each.
  assert.equal(row(r.rows, C.counterpartyVerifier).name, "CounterpartyVerifier");
  assert.equal(r.rows.length, 23);
  assert.equal(new Set(r.rows.map((x) => x.id)).size, 23);
  assert.equal(r.safe, true);
  assert.match(text, /all 23 entries are at or past the margin/);
  assert.deepEqual(calls(), [], "reads only");
});

test("status: with the chain's verifier and registry the ones in the manifest, nothing is listed twice", async () => {
  const { r } = await status();
  assert.equal(r.rows.length, 19);
  assert.equal(row(r.rows, C.counterpartyVerifier).name, "CounterpartyVerifier");
  assert.equal(row(r.rows, C.blsKeyRegistry).name, "BLSKeyRegistry");
});

test("status: an archived verifier in use that the manifest does not name is not safe, and extend restores it", async () => {
  const now = swapped();
  st.rent.entries[now.verifier]!.liveUntil = 0;
  st.rent.entries[now.registryCode]!.liveUntil = LATEST + 1000;
  save();
  const before = await status();
  assert.equal(row(before.r.rows, now.verifier).state, "archived");
  assert.equal(row(before.r.rows, now.registryCode).state, "low");
  assert.equal(before.r.safe, false);
  const p = cli("status");
  assert.notEqual(p.status, 0);
  assert.ok(p.stdout.includes(now.verifier), "the verifier in use is named");
  const { r } = await extend();
  assert.deepEqual(calls(), [...sent("restore", now.verifier), ...sent("extend", now.registryCode, TARGET)]);
  assert.equal(onChain().entries[now.verifier]!.liveUntil, LATEST + 2_073_600 - 1);
  assert.equal(r.safe, true);
});

test("status: a paused route has no verifier, and that is not an error; one route paused, the other still read", async () => {
  const now = swapped();
  st.views[ROUTE.ad] = null;
  save();
  const one = await status();
  assert.equal(row(one.r.rows, now.verifier).name, `verifier in use (OrderPortal, peer ${PEER})`);
  assert.equal(one.r.safe, true);
  st.views[ROUTE.op] = null;
  st.views[`${C.adManager} key_registry`] = null;
  save();
  const none = await status();
  assert.equal(none.r.rows.length, 19, "no verifier in use, no registry in use: the manifest's entries and nothing more");
  assert.equal(none.r.rows.some((x) => x.state !== "ok"), false);
  assert.equal(none.r.safe, true);
});

test("status: a read of the wiring that fails is shown as unread and the run is not safe, whichever read it is", async () => {
  const reads = [`${C.adManager} wired_chains`, `${C.orderPortal} wired_chains`, ROUTE.ad, ROUTE.op, `${C.adManager} key_registry`, `${C.counterpartyVerifier} registry`];
  for (const key of reads) {
    st = chain();
    delete st.views[key];
    save();
    const { r, text } = await status();
    const unread = r.rows.filter((x) => x.state === "unread");
    assert.equal(unread.length, 1, key);
    assert.match(unread[0]!.note ?? "", /no answer for .*what it names is not known/);
    assert.equal(r.safe, false, `${key} unread is not safe`);
    assert.match(text, /1 of \d+ entries are NOT at the margin.*UNREAD/);
    assert.equal(r.rows.filter((x) => x.state === "ok").length, 19, "every entry that could be read still is");
  }
  // An answer that is not a contract id is a failed read too.
  st = chain();
  st.views[ROUTE.ad] = 7;
  save();
  assert.equal((await status()).r.safe, false);
  // extend sends nothing for what it could not read, and says so.
  st = chain();
  delete st.views[ROUTE.op];
  save();
  const { r, text } = await extend();
  assert.deepEqual(calls(), []);
  assert.equal(r.safe, false);
  assert.match(text, /\[FAILED\]\s+verifier in use \(OrderPortal, peer 1000002\).*UNREAD.*nothing was sent for it/);
});

test("status needs no key: every read of the wiring is made from the manifest's public address, and no identity is asked for", async () => {
  assert.equal(process.env.STELLAR_SOURCE_ACCOUNT, undefined);
  await status();
  const made = views();
  assert.equal(made.length, 6);
  assert.ok(made.every((v) => v.startsWith(`view ${DEP} `)), made.join("\n"));
  assert.deepEqual(made.map((v) => v.split(" ").slice(3).join(" ")).sort(), ["key_registry", "registry", `root_verifier --chain_id ${PEER}`, `root_verifier --chain_id ${PEER}`, "wired_chains", "wired_chains"]);
});

test("status and extend: agent-account code from an earlier deploy and a contract a later deploy replaced are listed and paid for", async () => {
  const [oldAgent, oldAd, oldAdCode] = [hash(), cid(), hash()];
  const file = path.join(tmp, "with-earlier.json");
  const m = JSON.parse(fs.readFileSync(MANIFEST, "utf8"));
  m.wasmHashes.agentAccountEarlier = [oldAgent];
  m.replacedContracts = [{ name: "adManager", address: oldAd, replacedAt: "2027-01-02T03:04:05.000Z" }];
  fs.writeFileSync(file, JSON.stringify(m));
  Object.assign(st.rent.entries, { [oldAgent]: { liveUntil: LATEST + 1000 }, [oldAd]: { liveUntil: 0, wasm: oldAdCode }, [oldAdCode]: { liveUntil: LONG } });
  save();
  const before = await quiet(() => rentStatus({ manifest: file }));
  assert.equal(before.r.rows.length, 22);
  assert.deepEqual([row(before.r.rows, oldAgent).name, row(before.r.rows, oldAgent).state], ["code of earlier agent accounts (per-user contracts)", "low"]);
  assert.deepEqual([row(before.r.rows, oldAd).name, row(before.r.rows, oldAd).state], ["replaced AdManager", "archived"]);
  assert.equal(row(before.r.rows, oldAdCode).name, "code of replaced AdManager");
  assert.match(row(before.r.rows, AGENT_CODE).name, /^code of the agent account/);
  assert.equal(before.r.safe, false);
  const { r } = await quiet(() => rentExtend({ manifest: file, payer: PAYER }));
  assert.deepEqual(calls(), [...sent("restore", oldAd), ...sent("extend", oldAgent, TARGET)]);
  assert.equal(r.safe, true);
  // The manifest without the lists reads as before: 19 entries.
  assert.equal((await status()).r.rows.length, 19);
});

test("status: days are counted at the network's real ledger time when the RPC gives it, at 5 s when it does not", async () => {
  const nominal = await status();
  assert.equal(nominal.r.clock.measuredOver, 0);
  assert.match(nominal.text, /5 s a ledger \(assumed; not measured\)/);
  assert.match(nominal.text, new RegExp(`\\b2000000\\s+${((2_000_000 * 5) / 86_400).toFixed(1)}\\b`));
  // 10,000 ledgers in 60,000 seconds: 6 s a ledger.
  st.rent.window = { latestLedgerCloseTime: 1_800_060_000, oldestLedger: LATEST - 10_000, oldestLedgerCloseTime: 1_800_000_000 };
  save();
  const measured = await status();
  assert.equal(measured.r.clock.secondsPerLedger, 6);
  assert.match(measured.text, /6\.00 s a ledger \(measured over 10000 ledgers\)/);
  assert.match(measured.text, new RegExp(`\\b2000000\\s+${((2_000_000 * 6) / 86_400).toFixed(1)}\\b`));
});

test("limits: 120 and 60 days by default, from flags or the environment; held under the network's longest life; a margin the target cannot clear is refused", () => {
  assert.deepEqual(rentLimits({}, {}), { margin: MARGIN, target: TARGET, maxTtl: 3_110_400, minTtl: 2_073_600 });
  assert.equal(rentLimits({ targetDays: 150, marginDays: 90 }, {}).target, 150 * LEDGERS_PER_DAY);
  const fromEnv = rentLimits({}, { STELLAR_RENT_TARGET_DAYS: "100", STELLAR_RENT_MARGIN_DAYS: "40" });
  assert.deepEqual([fromEnv.target, fromEnv.margin], [100 * LEDGERS_PER_DAY, 40 * LEDGERS_PER_DAY]);
  // The longest life is the network's: a target past it becomes one ledger under it.
  assert.equal(rentLimits({ targetDays: 365 }, {}).target, 3_110_400 - 1);
  st.rent.maxTtl = 1_500_000;
  save();
  assert.equal(rentLimits({ marginDays: 30 }, {}).target, 1_499_999);
  st.rent.maxTtl = MARGIN;
  save();
  assert.throws(() => rentLimits({}, {}), /the margin \(1036800 ledgers, 60 days\) must be under the target \(1036799 ledgers\)/);
  assert.throws(() => rentLimits({ targetDays: 30, marginDays: 30 }, {}), /must be under the target/);
  for (const bad of [0, -5, Number.NaN]) assert.throws(() => rentLimits({ targetDays: bad }, {}), /must be a number of days above 0/);
  assert.throws(() => rentLimits({}, { STELLAR_RENT_MARGIN_DAYS: "soon" }), /must be a number of days above 0/);
});

test("extend: entries already long are left alone: nothing built, nothing sent, nothing paid", async () => {
  const before = JSON.stringify(onChain());
  const { r, text } = await extend();
  assert.deepEqual(calls(), []);
  assert.deepEqual(r.actions, []);
  assert.equal(r.paid, 0n);
  assert.equal(r.safe, true);
  assert.equal(JSON.stringify(onChain()), before);
  assert.match(text, /nothing to extend: no transaction was sent, nothing was paid/);
});

test("extend: a contract and a code entry under the margin are brought to the target, the rest are not touched, and the cost is what the network charged", async () => {
  low(C.adManager, CODE.merkleManager);
  st.rent.estimate = { [C.adManager]: 18_294, [CODE.merkleManager]: 964_004 };
  st.rent.charge = { [C.adManager]: 5_912, [CODE.merkleManager]: 828_274 };
  save();
  const { r, text } = await extend();
  assert.deepEqual(calls(), [...sent("extend", C.adManager, TARGET), ...sent("extend", CODE.merkleManager, TARGET)]);
  const now = onChain().entries;
  for (const id of ALL()) assert.equal(now[id]!.liveUntil, id === C.adManager || id === CODE.merkleManager ? LATEST + TARGET : LONG, id);
  assert.deepEqual(r.actions.map((a) => [a.did, a.id, a.leftBefore, a.leftAfter, a.paid, a.estimate, a.rent]), [
    ["extend", C.adManager, 1000, TARGET, 5_912n, 18_294n, 4_912n],
    ["extend", CODE.merkleManager, 1000, TARGET, 828_274n, 964_004n, 827_274n],
  ]);
  assert.equal(r.paid, 834_186n);
  assert.equal(r.estimate, 982_298n);
  assert.equal(r.safe, true);
  assert.match(text, /sent 2 transaction\(s\), paid 0\.0834186 XLM in all \(the estimates summed to 0\.0982298\)/);
  assert.match(text, /all 19 entries are at or past the margin/);
  // A second run finds nothing to do.
  fs.rmSync(LOG);
  assert.equal((await extend()).r.paid, 0n);
  assert.deepEqual(calls(), []);
});

test("extend: the code entries are extended too: the shared token code and the agent-account code no listed contract runs", async () => {
  low(TOKEN_CODE, AGENT_CODE);
  const { r } = await extend();
  assert.deepEqual(calls(), [...sent("extend", TOKEN_CODE, TARGET), ...sent("extend", AGENT_CODE, TARGET)]);
  assert.equal(onChain().entries[AGENT_CODE]!.liveUntil, LATEST + TARGET);
  assert.equal(r.safe, true);
});

test("extend: one entry that fails does not stop the rest, and the run is not safe", async () => {
  low(C.adManager, C.orderPortal, CODE.disputeManager);
  st.rent.sendFail = { [C.orderPortal]: "transaction submission failed: TxInsufficientBalance" };
  save();
  const { r, text } = await extend();
  assert.deepEqual(calls(), [...sent("extend", C.adManager, TARGET), ...sent("extend", C.orderPortal, TARGET), ...sent("extend", CODE.disputeManager, TARGET)]);
  assert.deepEqual(r.actions.map((a) => [a.did, a.id]), [["extend", C.adManager], ["failed", C.orderPortal], ["extend", CODE.disputeManager]]);
  assert.match(r.actions[1]!.note ?? "", /TxInsufficientBalance/);
  const now = onChain().entries;
  assert.equal(now[C.adManager]!.liveUntil, LATEST + TARGET);
  assert.equal(now[CODE.disputeManager]!.liveUntil, LATEST + TARGET);
  assert.equal(now[C.orderPortal]!.liveUntil, LATEST + 1000);
  assert.equal(r.safe, false);
  assert.equal(row(r.rows, C.orderPortal).state, "low");
  assert.match(text, /\[FAILED\]\s+OrderPortal/);
  assert.match(text, /1 of 19 entries are NOT at the margin of 1036800 ledgers: OrderPortal \(LOW\)/);
});

test("extend: an archived entry is restored first, then extended when the restored life is under the margin", async () => {
  // A restored entry gets the network's minimum life: here 1000 ledgers, well under the margin.
  st.rent.minTtl = 1000;
  st.rent.entries[C.blsKeyRegistry]!.liveUntil = 0;
  st.rent.entries[CODE.blsKeyRegistry]!.liveUntil = LATEST - 50;
  save();
  const { r } = await extend();
  assert.deepEqual(calls(), [
    ...sent("restore", C.blsKeyRegistry), ...sent("extend", C.blsKeyRegistry, TARGET),
    ...sent("restore", CODE.blsKeyRegistry), ...sent("extend", CODE.blsKeyRegistry, TARGET),
  ]);
  assert.deepEqual(r.actions.map((a) => [a.did, a.leftBefore, a.leftAfter]), [["restore", 0, 999], ["extend", 999, TARGET], ["restore", 0, 999], ["extend", 999, TARGET]]);
  assert.equal(onChain().entries[C.blsKeyRegistry]!.liveUntil, LATEST + TARGET);
  assert.equal(onChain().entries[CODE.blsKeyRegistry]!.liveUntil, LATEST + TARGET);
  assert.equal(r.paid, 16_000n);
  assert.equal(r.safe, true);
});

test("extend: a restore that already gives enough life is not followed by an extension", async () => {
  st.rent.entries[CODE.adManager]!.liveUntil = 0;
  save();
  const { r } = await extend();
  assert.deepEqual(calls(), sent("restore", CODE.adManager));
  assert.equal(onChain().entries[CODE.adManager]!.liveUntil, LATEST + 2_073_600 - 1);
  assert.equal(r.safe, true);
});

// The three checks made on each transaction, each shown by a send that would fool a run without it.
test("extend: an extension the network accepts and that changes nothing is reported as failed: the entry is read again, the send is not believed", async () => {
  low(C.adManager, CODE.merkleManager);
  st.rent.sendNoChange = [C.adManager];
  save();
  const { r, text } = await extend();
  assert.deepEqual(calls(), [...sent("extend", C.adManager, TARGET), ...sent("extend", CODE.merkleManager, TARGET)]);
  assert.deepEqual(r.actions.map((a) => [a.did, a.id]), [["extend", C.adManager], ["failed", C.adManager], ["extend", CODE.merkleManager]]);
  assert.match(r.actions[1]!.note ?? "", /extension sent, and the entry still reads as LOW with 1000 ledgers left/);
  // What was paid for it is still shown, with the life it did not gain.
  assert.deepEqual([r.actions[0]!.paid, r.actions[0]!.leftBefore, r.actions[0]!.leftAfter], [4_000n, 1000, 1000]);
  assert.match(text, /\[FAILED\]\s+AdManager .*extension sent, and the entry still reads as LOW/);
  assert.equal(r.safe, false);
  const p = cli("extend", "--payer", PAYER);
  assert.equal(p.status, 1, "the command does not exit 0");
  assert.match(p.stdout, /\[FAILED\]\s+AdManager /);
});

test("extend: a restore the network accepts and that leaves the entry archived is reported as failed, and no extension is sent after it", async () => {
  st.rent.minTtl = 1000;
  st.rent.entries[C.blsKeyRegistry]!.liveUntil = 0;
  st.rent.sendNoChange = [C.blsKeyRegistry];
  save();
  const { r, text } = await extend();
  // An extension sent to an archived entry is charged and changes nothing: it must not follow.
  assert.deepEqual(calls(), sent("restore", C.blsKeyRegistry));
  assert.deepEqual(r.actions.map((a) => a.did), ["restore", "failed"]);
  assert.match(r.actions[1]!.note ?? "", /restore sent, and the entry reads as ARCHIVED afterwards/);
  assert.match(text, /\[FAILED\]\s+BLSKeyRegistry .*restore sent, and the entry reads as ARCHIVED afterwards/);
  assert.equal(r.safe, false);
  assert.equal(row(r.rows, C.blsKeyRegistry).state, "archived");
  assert.notEqual(cli("extend", "--payer", PAYER).status, 0);
});

test("extend: a transaction that is included and comes back FAILED is reported as failed with that status, for an extension and for a restore", async () => {
  low(C.adManager);
  st.rent.entries[CODE.orderPortal]!.liveUntil = 0;
  st.rent.sendStatus = { [C.adManager]: "FAILED", [CODE.orderPortal]: "FAILED" };
  save();
  const { r, text } = await extend();
  assert.deepEqual(calls(), [...sent("extend", C.adManager, TARGET), ...sent("restore", CODE.orderPortal)]);
  assert.deepEqual(r.actions.map((a) => [a.did, a.id]), [["failed", C.adManager], ["failed", CODE.orderPortal]]);
  assert.match(r.actions[0]!.note ?? "", /^the extend transaction [0-9a-f]{64} ended as FAILED \(charged 0\.0004000 XLM\)$/);
  assert.match(r.actions[1]!.note ?? "", /^the restore transaction [0-9a-f]{64} ended as FAILED \(charged 0\.0004000 XLM\)$/);
  assert.match(text, /\[FAILED\]\s+AdManager .*ended as FAILED/);
  // Not "nothing was paid": a transaction that failed on the chain is charged.
  assert.match(text, /no transaction went through/);
  assert.equal(/nothing was paid/.test(text), false);
  assert.equal(r.safe, false);
  assert.equal(onChain().entries[C.adManager]!.liveUntil, LATEST + 1000);
  const p = cli("extend", "--payer", PAYER);
  assert.equal(p.status, 1);
  assert.match(p.stdout, /ended as FAILED/);
});

test("extend: a send the network refuses in many lines is reported by its error, not by the last line of the output", async () => {
  low(C.adManager);
  // As `stellar tx send` printed it for an extension past the longest life (run on a local network).
  st.rent.sendFail = { [C.adManager]: "transaction submission failed: TxFailed(\n    VecM(\n        [\n            OpInner(\n                ExtendFootprintTtl(\n                    Malformed,\n                ),\n            ),\n        ],\n    ),\n)" };
  save();
  const { r } = await extend();
  assert.equal(r.actions[0]!.did, "failed");
  assert.match(r.actions[0]!.note ?? "", /^error: transaction submission failed: TxFailed\( VecM\( \[ OpInner\( ExtendFootprintTtl\( Malformed,/);
});

test("extend: an entry that is not on the chain gets no transaction, the others do, and the run is not safe", async () => {
  delete st.rent.entries[CODE.verifier];
  low(C.verifier);
  const { r, text } = await extend();
  assert.deepEqual(calls(), sent("extend", C.verifier, TARGET));
  assert.equal(r.safe, false);
  assert.match(text, /\[FAILED\]\s+code of Verifier .*MISSING.*nothing was sent for it/);
});

test("fee limit: an estimate of 400 XLM for one entry is refused before signing; nothing is sent for it, the rest go on, and the run is not safe", async () => {
  low(C.adManager, CODE.merkleManager);
  st.rent.estimate = { [C.adManager]: 4_000_000_000, [CODE.merkleManager]: 964_004 };
  st.rent.charge = { [C.adManager]: 3_900_000_000 };
  save();
  const { r, text } = await extend();
  // Built and priced, never signed.
  assert.deepEqual(calls(), [`build extend ${C.adManager}`, ...sent("extend", CODE.merkleManager, TARGET)]);
  assert.deepEqual(r.actions.map((a) => [a.did, a.id, a.over, a.refused]), [["failed", C.adManager, "transaction", 4_000_000_000n], ["extend", CODE.merkleManager, undefined, undefined]]);
  assert.equal(onChain().entries[C.adManager]!.liveUntil, LATEST + 1000);
  assert.equal(r.paid, 4_000n);
  assert.equal(r.estimate, 964_004n, "a refused estimate is not in the total of what was sent");
  assert.equal(r.safe, false);
  assert.match(text, /fee limits: at most 150\.0000000 XLM for one transaction, 500\.0000000 XLM for the run/);
  assert.match(text, /\[REFUSED\]\s+AdManager .*may cost up to 400\.0000000 XLM, over the limit of 150\.0000000 XLM for one transaction; nothing was sent for it/);
  assert.match(text, /1 transaction\(s\) over a fee limit were not sent/);
});

test("fee limit: an estimate equal to the limit is sent; one stroop over is not", async () => {
  low(C.adManager);
  st.rent.estimate = { [C.adManager]: 50_000 };
  save();
  const over = await extend({ maxFeeStroops: 49_999n });
  assert.deepEqual(calls(), [`build extend ${C.adManager}`]);
  assert.equal(over.r.actions[0]!.over, "transaction");
  assert.equal(over.r.safe, false);
  fs.rmSync(LOG);
  const at = await extend({ maxFeeStroops: 50_000n });
  assert.deepEqual(calls(), sent("extend", C.adManager, TARGET));
  assert.equal(at.r.safe, true);
  // The same edge on the run's limit.
  st = chain();
  low(C.adManager);
  st.rent.estimate = { [C.adManager]: 50_000 };
  save();
  fs.rmSync(LOG);
  assert.equal((await extend({ maxRunFeeStroops: 49_999n })).r.actions[0]!.over, "run");
  assert.deepEqual(calls(), [`build extend ${C.adManager}`]);
  fs.rmSync(LOG);
  assert.equal((await extend({ maxRunFeeStroops: 50_000n })).r.safe, true);
});

test("fee limit: a run stops at its total, counting what was paid so far and the estimate where the fee was not reported", async () => {
  // Three entries, each estimated at 30,000 and charged 20,000.
  const three = () => {
    st = chain();
    low(C.adManager, C.orderPortal, C.disputeManager);
    st.rent.estimate = { [C.adManager]: 30_000, [C.orderPortal]: 30_000, [C.disputeManager]: 30_000 };
    st.rent.charge = { [C.adManager]: 20_000, [C.orderPortal]: 20_000, [C.disputeManager]: 20_000 };
  };
  three();
  save();
  // 20,000 + 30,000 fits 50,000 for the second; 40,000 + 30,000 does not for the third.
  const { r, text } = await extend({ maxRunFeeStroops: 50_000n });
  assert.deepEqual(calls(), [...sent("extend", C.adManager, TARGET), ...sent("extend", C.orderPortal, TARGET), `build extend ${C.disputeManager}`]);
  assert.deepEqual(r.actions.map((a) => [a.did, a.over]), [["extend", undefined], ["extend", undefined], ["failed", "run"]]);
  assert.equal(r.paid, 40_000n);
  assert.ok(r.paid <= 50_000n);
  assert.equal(r.safe, false);
  assert.match(text, /\[REFUSED\]\s+DisputeManager .*may cost up to 0\.0030000 XLM, over the limit of 0\.0050000 XLM for the run \(0\.0040000 XLM already spent\); nothing was sent for it/);
  // The first send reports no fee: it counts at its estimate, so the second no longer fits.
  three();
  st.rent.feeUnreported = [C.adManager];
  save();
  fs.rmSync(LOG);
  const blind = await extend({ maxRunFeeStroops: 50_000n });
  assert.deepEqual(calls(), [...sent("extend", C.adManager, TARGET), `build extend ${C.orderPortal}`, `build extend ${C.disputeManager}`]);
  assert.deepEqual(blind.r.actions.map((a) => [a.did, a.over]), [["extend", undefined], ["failed", "run"], ["failed", "run"]]);
  // A later, cheaper entry that still fits is sent: the limit is on the total, not on the order.
  three();
  st.rent.estimate![C.orderPortal] = 45_000;
  save();
  fs.rmSync(LOG);
  const mixed = await extend({ maxRunFeeStroops: 50_000n });
  assert.deepEqual(mixed.r.actions.map((a) => [a.did, a.over]), [["extend", undefined], ["failed", "run"], ["extend", undefined]]);
  assert.equal(mixed.r.paid, 40_000n);
});

test("fee limit: a failed send counts at its estimate, a restore over the limit is not sent and is not followed by an extension", async () => {
  low(C.adManager, C.orderPortal);
  st.rent.estimate = { [C.adManager]: 30_000, [C.orderPortal]: 30_000 };
  st.rent.sendFail = { [C.adManager]: "transaction submission failed: TxInsufficientBalance" };
  save();
  const failed = await extend({ maxRunFeeStroops: 50_000n });
  assert.deepEqual(failed.r.actions.map((a) => [a.did, a.over]), [["failed", undefined], ["failed", "run"]]);
  st = chain();
  st.rent.minTtl = 1000;
  st.rent.entries[C.merkleManager]!.liveUntil = 0;
  st.rent.estimate = { [C.merkleManager]: 70_000 };
  save();
  fs.rmSync(LOG);
  const { r } = await extend({ maxFeeStroops: 60_000n });
  assert.deepEqual(calls(), [`build restore ${C.merkleManager}`]);
  assert.deepEqual(r.actions.map((a) => [a.did, a.over, a.refused]), [["failed", "transaction", 70_000n]]);
  assert.equal(onChain().entries[C.merkleManager]!.liveUntil, 0);
});

test("fee limit: a dry run reports what is over a limit too, and still signs nothing", async () => {
  low(C.adManager, C.orderPortal, C.disputeManager);
  st.rent.estimate = { [C.adManager]: 4_000_000_000, [C.orderPortal]: 30_000, [C.disputeManager]: 30_000 };
  save();
  const { r, text } = await extend({ dryRun: true, payer: DEP, maxRunFeeStroops: 50_000n });
  assert.deepEqual(calls(), [`build extend ${C.adManager}`, `build extend ${C.orderPortal}`, `build extend ${C.disputeManager}`]);
  // In a dry run the estimates are what counts toward the run.
  assert.deepEqual(r.actions.map((a) => [a.did, a.over]), [["failed", "transaction"], ["extend", undefined], ["failed", "run"]]);
  assert.equal(r.estimate, 30_000n);
  assert.match(text, /\[REFUSED\]\s+AdManager .*over the limit of 150\.0000000 XLM for one transaction; nothing would be sent for it/);
  assert.match(text, /1 transaction\(s\) would be sent.*2 transaction\(s\) over a fee limit would not be sent/);
});

test("fee limit: 150 XLM a transaction and 500 XLM a run by default, from the options or the environment; zero, negative and non-numbers are refused before anything is read", async () => {
  assert.equal(DEFAULT_MAX_FEE_STROOPS, 1_500_000_000n);
  assert.equal(DEFAULT_MAX_RUN_FEE_STROOPS, 5_000_000_000n);
  assert.deepEqual(rentFeeLimits({}, {}), { perTx: 1_500_000_000n, perRun: 5_000_000_000n });
  assert.deepEqual(rentFeeLimits({}, { STELLAR_RENT_MAX_FEE_STROOPS: "7", STELLAR_RENT_MAX_RUN_FEE_STROOPS: "9" }), { perTx: 7n, perRun: 9n });
  assert.deepEqual(rentFeeLimits({ maxFeeStroops: "5" }, { STELLAR_RENT_MAX_FEE_STROOPS: "7", STELLAR_RENT_MAX_RUN_FEE_STROOPS: "" }), { perTx: 5n, perRun: 5_000_000_000n });
  low(C.adManager);
  for (const bad of ["0", "-1", "abc", "1.5", "1e9", " "]) {
    await assert.rejects(extend({ maxFeeStroops: bad }), /--max-fee-stroops.*must be a whole number of stroops above 0/, bad);
    await assert.rejects(extend({ maxRunFeeStroops: bad }), /--max-run-fee-stroops.*must be a whole number of stroops above 0/, bad);
  }
  assert.throws(() => rentFeeLimits({}, { STELLAR_RENT_MAX_FEE_STROOPS: "0" }), /STELLAR_RENT_MAX_FEE_STROOPS.*must be a whole number of stroops above 0/);
  assert.deepEqual(calls(), [], "nothing built");
  assert.deepEqual(views(), [], "nothing read");
});

test("fee limit, from the command: the flags and the environment set it, a bad one exits 2 with nothing read, and status does not take one", () => {
  low(C.adManager);
  st.rent.estimate = { [C.adManager]: 50_000 };
  save();
  const refused = cli("extend", "--payer", PAYER, "--max-fee-stroops", "49999");
  assert.equal(refused.status, 1, refused.stderr);
  assert.deepEqual(calls(), [`build extend ${C.adManager}`]);
  assert.match(refused.stdout, /over the limit of 0\.0049999 XLM for one transaction/);
  for (const args of [["extend", "--payer", PAYER, "--max-fee-stroops", "0"], ["extend", "--payer", PAYER, "--max-run-fee-stroops", "-4"], ["extend", "--payer", PAYER, "--max-fee-stroops", "lots"], ["status", "--max-fee-stroops", "5"]]) {
    fs.rmSync(LOG, { force: true });
    fs.rmSync(VIEWS, { force: true });
    const p = cli(...args);
    assert.equal(p.status, 2, `${args.join(" ")}: ${p.stderr}`);
    assert.deepEqual([calls(), views(), p.stdout], [[], [], ""], args.join(" "));
  }
  const env = spawnSync(process.execPath, [path.join(HERE, "..", "node_modules", "tsx", "dist", "cli.mjs"), path.join(HERE, "..", "bin", "cli.ts"), "rent", "extend", "--payer", PAYER, "--in", MANIFEST],
    { encoding: "utf8", env: { ...process.env, STELLAR_RENT_MAX_RUN_FEE_STROOPS: "nope" } });
  assert.equal(env.status, 2, env.stderr);
  assert.match(env.stderr, /STELLAR_RENT_MAX_RUN_FEE_STROOPS/);
  fs.rmSync(LOG, { force: true });
  const sentNow = cli("extend", "--payer", PAYER, "--max-fee-stroops", "50000", "--max-run-fee-stroops", "50000");
  assert.equal(sentNow.status, 0, sentNow.stderr);
  assert.deepEqual(calls(), sent("extend", C.adManager, TARGET));
});

test("dry run: every transaction is built and priced, none is signed or sent, and the chain is as it was", async () => {
  low(C.adManager, AGENT_CODE);
  st.rent.entries[CODE.orderPortal]!.liveUntil = 0;
  st.rent.estimate = { [C.adManager]: 18_294, [AGENT_CODE]: 1_065_343, [CODE.orderPortal]: 76_856 };
  save();
  const before = JSON.stringify(onChain());
  // A bare address is enough: nothing is signed.
  const { r, text } = await extend({ dryRun: true, payer: DEP });
  assert.deepEqual(calls(), [`build extend ${C.adManager}`, `build restore ${CODE.orderPortal}`, `build extend ${AGENT_CODE}`]);
  assert.equal(JSON.stringify(onChain()), before);
  assert.deepEqual(r.actions.map((a) => [a.did, a.id, a.estimate, a.paid]), [
    ["extend", C.adManager, 18_294n, undefined], ["restore", CODE.orderPortal, 76_856n, undefined], ["extend", AGENT_CODE, 1_065_343n, undefined],
  ]);
  assert.equal(r.estimate, 1_160_493n);
  assert.equal(r.paid, 0n);
  // Nothing changed, so the entries are still under the margin.
  assert.equal(r.safe, false);
  assert.match(text, /dry run: nothing was sent\. 3 transaction\(s\) would be sent, for at most 0\.1160493 XLM in all/);
});

test("dry run: an archived entry whose restored life is under the margin says the extension after it is not priced", async () => {
  st.rent.minTtl = 1000;
  st.rent.entries[C.merkleManager]!.liveUntil = 0;
  save();
  const { r, text } = await extend({ dryRun: true, payer: DEP });
  assert.deepEqual(calls(), [`build restore ${C.merkleManager}`]);
  assert.match(r.actions[0]!.note ?? "", /then an extension to 2073600, which cannot be priced until the entry is back/);
  assert.match(text, /1 restored entry\(ies\) then need an extension that is not in this figure/);
});

test("a payer that cannot sign (a bare address) sends nothing: every entry fails and the run is not safe", async () => {
  low(C.adManager, CODE.adManager);
  const { r } = await extend({ payer: DEP });
  assert.deepEqual(calls(), [`build extend ${C.adManager}`, `build extend ${CODE.adManager}`]);
  assert.deepEqual(r.actions.map((a) => a.did), ["failed", "failed"]);
  assert.match(r.actions[0]!.note ?? "", /invalid signing key or identity name/);
  assert.equal(r.safe, false);
});

test("the payer is any account: no admin is read, and a secret given as the payer is never printed", async () => {
  const secret = Keypair.random().secret();
  low(C.adManager, C.orderPortal);
  st.rent.sendFail = { [C.orderPortal]: `transaction submission failed for ${secret}` };
  save();
  const { r, text } = await extend({ payer: secret });
  assert.equal(r.actions[0]!.did, "extend");
  assert.equal(r.actions[1]!.did, "failed");
  assert.equal(text.includes(secret), false, "the secret is not in the output");
  assert.equal(r.actions.some((a) => Object.values(a).some((v) => String(v).includes(secret))), false, "nor in what is returned");
  assert.match(text, /S…\[redacted\]/);
  // The fake chain answers the escrows' wiring and nothing else: a read of any contract's admin would have failed the run.
  assert.equal(views().some((v) => /admin/.test(v)), false);
  assert.equal(onChain().entries[C.adManager]!.liveUntil, LATEST + TARGET);
});

test("the fake chain refuses what the real CLI refuses: an extension with no length, an unsigned send, an extension past the longest life", () => {
  const run = (...args: string[]) => spawnSync("stellar", args, { encoding: "utf8" });
  const build = run("contract", "extend", "--id", C.adManager, "--ledgers-to-extend", "3110400", "--source-account", DEP, "--network", "pb-fake", "--build-only");
  assert.equal(build.status, 0);
  assert.match(run("contract", "extend", "--id", C.adManager, "--source-account", DEP, "--network", "pb-fake", "--build-only").stderr, /--ledgers-to-extend/);
  const unsigned = run("tx", "send", "--network", "pb-fake", build.stdout.trim());
  assert.match(unsigned.stderr, /TxBadAuth/);
  const signed = run("tx", "sign", "--sign-with-key", PAYER, "--network", "pb-fake", build.stdout.trim()).stdout.trim();
  // One ledger past what the network allows (its longest life less one).
  assert.notEqual(run("tx", "send", "--network", "pb-fake", signed).status, 0);
  assert.equal(onChain().entries[C.adManager]!.liveUntil, LONG);
});

test("the fake chain, as the real network: an extension sent to an archived entry succeeds, is charged, and changes nothing", () => {
  st.rent.entries[CODE.adManager]!.liveUntil = 0;
  save();
  const run = (...args: string[]) => spawnSync("stellar", args, { encoding: "utf8" }).stdout.trim();
  const built = run("contract", "extend", "--wasm-hash", CODE.adManager, "--ledgers-to-extend", "1000", "--source-account", DEP, "--network", "pb-fake", "--build-only");
  const out = JSON.parse(run("tx", "send", "--network", "pb-fake", run("tx", "sign", "--sign-with-key", PAYER, "--network", "pb-fake", built))) as { status: string };
  assert.equal(out.status, "SUCCESS");
  assert.equal(onChain().entries[CODE.adManager]!.liveUntil, 0);
});

/** The command itself, as a process: `run` with the arguments as given, `cli` with the manifest named. */
const run = (args: string[], env: NodeJS.ProcessEnv = process.env) =>
  spawnSync(process.execPath, [path.join(HERE, "..", "node_modules", "tsx", "dist", "cli.mjs"), path.join(HERE, "..", "bin", "cli.ts"), "rent", ...args], { encoding: "utf8", env });
const cli = (...args: string[]) => run([...args, "--in", MANIFEST]);

test("the command refuses an argument it does not know before anything is read or sent: exit 2, the argument named, no call made", () => {
  // An entry is low: a run that went ahead would build, sign and send.
  low(C.adManager);
  const cases: [string[], RegExp][] = [
    [["extend", "--payer", PAYER, "--dry-run=true"], /"--dry-run=true"/],
    [["extend", "--payer", PAYER, "--dryrun"], /unknown flag "--dryrun"/],
    [["extend", "--payer", PAYER, "--target-days=90"], /"--target-days=90"/],
    [["extend", "--payer", "--dry-run"], /"--payer" needs a value/],
    [["extend", "--payer", PAYER, "--payer", PAYER], /"--payer" is given twice/],
    [["extend", "--payer", PAYER, "now"], /"now" is not a flag/],
    [["status", "--payer", PAYER], /"--payer" does not apply to rent status/],
  ];
  for (const [args, names] of cases) {
    const p = cli(...args);
    assert.equal(p.status, 2, `${args.join(" ")}: ${p.stderr}`);
    assert.match(p.stderr, names);
    assert.deepEqual(calls(), [], `${args.join(" ")} built or sent something`);
    assert.equal(p.stdout, "", "nothing was read either");
  }
  assert.equal(onChain().entries[C.adManager]!.liveUntil, LATEST + 1000);
  // The correct forms still work: a dry run prices and sends nothing.
  const dry = cli("extend", "--dry-run", "--payer", DEP, "--target-days", "90", "--margin-days", "30");
  assert.equal(dry.status, 1, dry.stderr);
  assert.deepEqual(calls(), [`build extend ${C.adManager}`]);
  assert.match(dry.stdout, new RegExp(`would extend AdManager .*1000 -> ${90 * LEDGERS_PER_DAY} ledgers left`));
});

// The exit code, one test for each: 0 all fine, 1 something is low, 2 bad arguments, 3 could not check.
test("exit 0: every entry was read and is at or past the margin; extend exits 0 once it has made them so", () => {
  assert.equal(cli("status").status, 0);
  low(CODE.adManager);
  const done = cli("extend", "--payer", PAYER);
  assert.equal(done.status, 0, done.stderr);
  assert.match(done.stdout, /paid 0\.0004000 XLM in all/);
  assert.equal(cli("status").status, 0);
  assert.equal(cli("extend", "--payer", PAYER).status, 0, "nothing to do is fine too");
  assert.equal(xlm(-15n), "-0.0000015");
});

test("exit 1: everything was read and an entry is low, archived or missing; a dry run that found work; a payment refused or failed", () => {
  const cases: [string, (r: Rent) => void][] = [
    ["low", (r) => (r.entries[CODE.adManager]!.liveUntil = LATEST + 1000)],
    ["archived", (r) => (r.entries[C.orderPortal]!.liveUntil = 0)],
    ["missing", (r) => delete r.entries[AGENT_CODE]],
  ];
  for (const [what, change] of cases) {
    st = chain();
    change(st.rent);
    save();
    const p = cli("status");
    assert.equal(p.status, 1, `${what}: ${p.stderr}`);
    assert.equal(p.stderr, "", "a verdict, not an error");
  }
  st = chain();
  low(CODE.adManager);
  assert.equal(cli("extend", "--dry-run", "--payer", DEP).status, 1, "nothing has changed yet");
  // Refused by the fee limit: the entry is still low.
  assert.equal(cli("extend", "--payer", PAYER, "--max-fee-stroops", "1").status, 1);
  // A send that failed, with the entry at the margin when read afterwards (it landed; the answer was lost): still 1.
  st.rent.sendLost = { [CODE.adManager]: "transaction submission timeout" };
  save();
  const lost = cli("extend", "--payer", PAYER);
  assert.match(lost.stdout, /\[FAILED\]\s+code of AdManager .*transaction submission timeout/);
  assert.match(lost.stdout, /all 19 entries are at or past the margin/);
  assert.equal(lost.status, 1, "a failed payment is not a clean run");
});

test("exit 2: a call it cannot make sense of, before anything is read", () => {
  low(CODE.adManager);
  const noManifest = { ...process.env };
  delete noManifest.DEPLOY_ENV;
  const cases: [string, ReturnType<typeof run>][] = [
    ["no payer", cli("extend")],
    ["an unknown subcommand", cli("sweep")],
    ["no subcommand", run([])],
    ["a margin the target cannot clear", cli("status", "--target-days", "30", "--margin-days", "60")],
    ["no manifest named", run(["status"], noManifest)],
  ];
  for (const [what, p] of cases) {
    assert.equal(p.status, 2, `${what}: ${p.stderr}`);
    assert.match(p.stderr, /^rent: /, what);
    assert.deepEqual(calls(), [], what);
  }
  assert.match(cases[3]![1].stderr, /the margin .* must be under the target/);
  assert.match(cases[4]![1].stderr, /no manifest named: give --in <manifest>, or set DEPLOY_ENV/);
});

test("exit 3: it could not check: no such manifest, a network that does not answer, an entry or a wiring read that failed; 3 wins over 1", () => {
  const missing = run(["status", "--in", path.join(tmp, "nope.json")]);
  assert.equal(missing.status, 3, missing.stderr);
  assert.match(missing.stderr, /^rent: could not check: /);
  const evm = path.join(tmp, "evm.json");
  fs.writeFileSync(evm, JSON.stringify({ ...JSON.parse(fs.readFileSync(MANIFEST, "utf8")), chain: { name: "e", kind: "EVM", chainId: "1" } }));
  assert.equal(run(["status", "--in", evm]).status, 3, "not a manifest this command can check");
  // The network: the stand-in chain has no state to answer from.
  const down = run(["status", "--in", MANIFEST], { ...process.env, FAKE_CHAIN_STATE: path.join(tmp, "no-chain.json") });
  assert.equal(down.status, 3, down.stderr);
  assert.match(down.stderr, /^rent: could not check: /);
  assert.equal(run(["extend", "--payer", PAYER, "--in", MANIFEST], { ...process.env, FAKE_CHAIN_STATE: path.join(tmp, "no-chain.json") }).status, 3);
  // One entry unread; every other entry is fine.
  st.rent.unread = [C.disputeManager];
  save();
  assert.equal(cli("status").status, 3);
  // A read of the wiring that failed.
  st = chain();
  delete st.views[ROUTE.ad];
  save();
  assert.equal(cli("status").status, 3);
  // Unread and low together: 3, since the reading is not complete.
  st = chain();
  st.rent.unread = [C.disputeManager];
  low(CODE.adManager);
  const both = cli("status");
  assert.equal(both.status, 3);
  assert.match(both.stdout, /2 of 18 entries are NOT at the margin.*UNREAD.*LOW/);
  // extend pays for what it could read, and still exits 3.
  const paid = cli("extend", "--payer", PAYER);
  assert.deepEqual(calls(), sent("extend", CODE.adManager, TARGET));
  assert.equal(paid.status, 3);
});
