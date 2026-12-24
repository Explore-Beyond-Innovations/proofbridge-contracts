import { test } from "node:test";
import assert from "node:assert/strict";
import * as fs from "fs";
import * as path from "path";
import { randomBytes } from "crypto";
import { Keypair, StrKey } from "@stellar/stellar-sdk";
import { buildManifest } from "../src/manifest.js";
import {
  DEFAULT_MAX_FEE_STROOPS, DEFAULT_MAX_RUN_FEE_STROOPS, LEDGERS_PER_DAY, codeEntries, entryState, feeCheck, feeLimitsFor, limitsFor, manifestContracts, nextStep, stroopsValue,
} from "../src/rent-rules.js";

// The rent rules on their own: no `stellar` binary is on the path here and none is called. A
// scheduled job uses these same functions, so what they decide is pinned without a chain.

const cid = () => StrKey.encodeContract(randomBytes(32));
const hash = () => randomBytes(32).toString("hex");
const C = {
  verifier: cid(), merkleManager: cid(), wNativeToken: cid(), adManager: cid(), orderPortal: cid(),
  blsKeyRegistry: cid(), counterpartyVerifier: cid(), disputeManager: cid(),
};
const [TKA, TKB, AGENT] = [cid(), cid(), hash()];
const token = (symbol: string, contractId: string, kind: "NATIVE" | "SEP41") => ({ pairKey: symbol, symbol, name: symbol, contractId, kind, decimals: 7 });
const manifest = (o: { agent?: string } = { agent: AGENT }) =>
  buildManifest({
    chainName: "s", chainId: 1000001n, env: "local", commit: "unknown", deployer: Keypair.random().publicKey(), contracts: C,
    tokens: [token("XLM", C.wNativeToken, "NATIVE"), token("TKA", TKA, "SEP41"), token("TKB", TKB, "SEP41")],
    ...(o.agent ? { wasmHashes: { agentAccount: o.agent } } : {}),
  });
const NET = { maxTtl: 3_110_400, minTtl: 2_073_600 };

test("the rules module reaches no chain: it imports nothing that runs a command", () => {
  const src = fs.readFileSync(path.join(path.dirname(new URL(import.meta.url).pathname), "..", "src", "rent-rules.ts"), "utf8");
  const imports = [...src.matchAll(/^import\s+(type\s+)?.*from\s+"([^"]+)"/gm)].map((m) => [Boolean(m[1]), m[2]]);
  assert.deepEqual(imports, [[true, "@proofbridge/deployment-manifest"]], "one import, of a type");
});

test("which contracts: every one the manifest names, once; the native token listed twice is one entry", () => {
  const got = manifestContracts(manifest());
  assert.deepEqual(got.map((c) => c.id).sort(), [...Object.values(C), TKA, TKB].sort());
  assert.ok(got.every((c) => c.kind === "contract"));
  const name = (id: string) => got.find((c) => c.id === id)!.name;
  assert.equal(name(C.wNativeToken), "wNativeToken / token XLM");
  assert.equal(name(C.blsKeyRegistry), "BLSKeyRegistry");
  assert.equal(name(TKA), "token TKA");
});

test("which contracts: one the chain has in use is added once; one the manifest already names keeps its name and is not repeated", () => {
  const [live, registry] = [cid(), cid()];
  const inUse = [
    { name: "verifier in use (AdManager, peer 2)", id: live }, { name: "verifier in use (OrderPortal, peer 2)", id: live },
    { name: "key registry of a verifier in use", id: registry }, { name: "key registry of a verifier in use", id: registry },
    { name: "verifier in use (AdManager, peer 3)", id: C.counterpartyVerifier }, { name: "key registry in use (AdManager)", id: C.blsKeyRegistry },
  ];
  const got = manifestContracts(manifest(), inUse);
  assert.deepEqual(got.map((c) => c.id).sort(), [...Object.values(C), TKA, TKB, live, registry].sort());
  const name = (id: string) => got.find((c) => c.id === id)!.name;
  assert.equal(name(live), "verifier in use (AdManager, peer 2) / verifier in use (OrderPortal, peer 2)");
  assert.equal(name(registry), "key registry of a verifier in use");
  assert.equal(name(C.counterpartyVerifier), "CounterpartyVerifier");
  assert.equal(name(C.blsKeyRegistry), "BLSKeyRegistry");
  // Its code is kept alive too.
  const code = hash();
  const entries = codeEntries(manifest(), new Map([[live, code]]), inUse);
  assert.deepEqual(entries.map((e) => [e.id, e.name]), [[code, "code of verifier in use (AdManager, peer 2) / verifier in use (OrderPortal, peer 2)"], [AGENT, "code of the agent account (per-user contracts)"]]);
  assert.deepEqual(codeEntries(manifest(), new Map([[live, code]])).map((e) => e.id), [AGENT], "not asked for, not listed");
});

test("which entries: contracts a later deploy replaced and agent-account code earlier deploys installed are kept alive too, each once", () => {
  const [oldAd, oldPortal, a1, a2] = [cid(), cid(), hash(), hash()];
  const at = "2027-01-02T03:04:05.000Z";
  const m = { ...manifest(), replacedContracts: [{ name: "adManager", address: oldAd, replacedAt: at }, { name: "orderPortal", address: oldPortal, replacedAt: at }, { name: "adManager", address: C.adManager, replacedAt: at }] };
  m.wasmHashes = { ...m.wasmHashes, agentAccountEarlier: [a1, a2, a1, AGENT] };
  const got = manifestContracts(m);
  assert.deepEqual(got.map((c) => c.id).sort(), [...Object.values(C), TKA, TKB, oldAd, oldPortal].sort());
  const name = (id: string) => got.find((c) => c.id === id)!.name;
  assert.equal(name(oldAd), "replaced AdManager");
  assert.equal(name(oldPortal), "replaced OrderPortal");
  // One that is in use again keeps its own name.
  assert.equal(name(C.adManager), "AdManager");
  // The code a replaced contract runs, and each earlier agent-account code.
  const oldCode = hash();
  const code = codeEntries(m, new Map([[oldAd, oldCode]]));
  assert.deepEqual(code.map((e) => [e.id, e.name]), [
    [oldCode, "code of replaced AdManager"],
    [AGENT, "code of the agent account (per-user contracts) + earlier agent accounts (per-user contracts)"],
    [a1, "code of earlier agent accounts (per-user contracts)"],
    [a2, "code of earlier agent accounts (per-user contracts)"],
  ]);
});

test("which code entries: one per distinct hash behind the contracts, plus the agent-account code; a contract with no code adds none", () => {
  const [hAd, hOp, hTok] = [hash(), hash(), hash()];
  // Hashes are compared as hex whatever their case.
  const wasmOf = new Map<string, string | undefined>([[C.adManager, hAd], [C.orderPortal, hOp], [TKA, hTok], [TKB, hTok.toUpperCase()], [C.wNativeToken, undefined]]);
  const got = codeEntries(manifest(), wasmOf);
  assert.deepEqual(got.map((c) => [c.kind, c.id, c.name]), [
    ["code", hAd, "code of AdManager"],
    ["code", hOp, "code of OrderPortal"],
    ["code", hTok, "code of token TKA + token TKB"],
    ["code", AGENT, "code of the agent account (per-user contracts)"],
  ]);
  // No agent-account hash recorded: nothing is invented for it.
  assert.equal(codeEntries(manifest({}), wasmOf).length, 3);
  // The agent account's code is one entry even when a listed contract runs the same code.
  assert.equal(codeEntries(manifest(), new Map([[C.adManager, AGENT]])).length, 1);
  assert.deepEqual(codeEntries(manifest({}), new Map()), []);
});

test("is an entry under the margin: counted from the ledger of the read; the margin itself is safe, one ledger less is not", () => {
  const [latest, margin] = [1_000_000, 1_036_800];
  assert.deepEqual(entryState(latest + margin, latest, margin), { state: "ok", left: margin });
  assert.deepEqual(entryState(latest + margin - 1, latest, margin), { state: "low", left: margin - 1 });
  // Live through its last ledger: zero left is low, not archived.
  assert.deepEqual(entryState(latest, latest, margin), { state: "low", left: 0 });
  assert.deepEqual(entryState(latest - 1, latest, margin), { state: "archived", left: 0 });
  // An entry the network has put away reads back with life 0.
  assert.deepEqual(entryState(0, latest, margin), { state: "archived", left: 0 });
  assert.deepEqual(entryState(undefined, latest, margin), { state: "missing" });
});

test("what an entry needs: nothing when safe, an extension when low, a restore first when archived, nothing sendable otherwise", () => {
  assert.deepEqual((["ok", "low", "archived", "missing", "unread"] as const).map(nextStep), ["none", "extend", "restore", "cannot", "cannot"]);
});

test("limits: 120 and 60 days by default at 17,280 ledgers a day, the target held one ledger under the network's longest life, a margin it cannot clear refused", () => {
  assert.deepEqual(limitsFor({}, NET), { margin: 60 * LEDGERS_PER_DAY, target: 120 * LEDGERS_PER_DAY, ...NET });
  assert.equal(limitsFor({ targetDays: 365 }, NET).target, NET.maxTtl - 1);
  assert.equal(limitsFor({ targetDays: 180 }, NET).target, NET.maxTtl - 1);
  assert.equal(limitsFor({ targetDays: 90.5, marginDays: 0.5 }, NET).margin, 8_640);
  assert.throws(() => limitsFor({ targetDays: 60, marginDays: 60 }, NET), /must be under the target/);
  assert.throws(() => limitsFor({}, { maxTtl: 60 * LEDGERS_PER_DAY, minTtl: 16 }), /must be under the target \(1036799 ledgers\)/);
  for (const bad of [0, -1, Number.NaN, Number.POSITIVE_INFINITY]) assert.throws(() => limitsFor({ marginDays: bad }, NET), /must be a number of days above 0/);
  assert.throws(() => limitsFor({}, { maxTtl: Number.NaN, minTtl: 16 }), /not whole numbers of ledgers/);
});

test("fee limits: a fee equal to the limit passes, one stroop over does not; the run's limit counts what is already spent", () => {
  const l = { perTx: 1_000n, perRun: 2_500n };
  assert.deepEqual(feeCheck(1_000n, 0n, l), { ok: true });
  assert.deepEqual(feeCheck(1_001n, 0n, l), { ok: false, over: "transaction", limit: 1_000n });
  assert.deepEqual(feeCheck(1_000n, 1_500n, l), { ok: true });
  assert.deepEqual(feeCheck(1_000n, 1_501n, l), { ok: false, over: "run", limit: 2_500n });
  assert.deepEqual(feeCheck(1n, 2_500n, l), { ok: false, over: "run", limit: 2_500n });
  // Over both: the transaction's own limit is the one named.
  assert.deepEqual(feeCheck(3_000n, 0n, l), { ok: false, over: "transaction", limit: 1_000n });
});

test("fee limits: 150 XLM a transaction and 500 XLM a run unless given; a limit is a whole number of stroops above 0", () => {
  assert.equal(DEFAULT_MAX_FEE_STROOPS, 150n * 10_000_000n);
  assert.equal(DEFAULT_MAX_RUN_FEE_STROOPS, 500n * 10_000_000n);
  assert.deepEqual(feeLimitsFor({}), { perTx: DEFAULT_MAX_FEE_STROOPS, perRun: DEFAULT_MAX_RUN_FEE_STROOPS });
  assert.deepEqual(feeLimitsFor({ perTx: "", perRun: undefined }), { perTx: DEFAULT_MAX_FEE_STROOPS, perRun: DEFAULT_MAX_RUN_FEE_STROOPS });
  assert.deepEqual(feeLimitsFor({ perTx: "250", perRun: 900n }), { perTx: 250n, perRun: 900n });
  assert.equal(stroopsValue("1", "x"), 1n);
  assert.equal(stroopsValue(12, "x"), 12n);
  for (const bad of ["0", "-1", "1.5", "1e3", "abc", "", " ", "0x10", "+5", 0, -3, 2.5, Number.NaN, -1n, 0n]) {
    assert.throws(() => stroopsValue(bad, "the limit"), /the limit must be a whole number of stroops above 0/, String(bad));
  }
  assert.throws(() => feeLimitsFor({ perRun: "0" }), /the limit for one run must be a whole number of stroops above 0/);
  assert.throws(() => feeLimitsFor({ perTx: -5 }), /the limit for one transaction must be a whole number/);
});
