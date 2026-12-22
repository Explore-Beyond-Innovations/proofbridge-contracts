import { test, after, beforeEach } from "node:test";
import assert from "node:assert/strict";
import * as fs from "fs";
import * as os from "os";
import * as path from "path";
import { randomBytes } from "crypto";
import { Address, Keypair, StrKey, xdr } from "@stellar/stellar-sdk";
import { buildManifest } from "../src/manifest.js";
import { ANSWERS, arbiterAnswer, arbiterInspect, decodeAnswer } from "../src/arbiter.js";
import { decodeEnvelope } from "../src/xdr-batch.js";
import { rewriteTx } from "./helpers/envelope.js";

// The arbiter's answer under a multi-signer committee account, against the stand-in chain
// (test/helpers/fake-chain): what is written for the committee to sign, and every answer that
// cannot land refused with nothing written. The signing and sending run against a real local
// network in the drill scripts/arbiter-drill.sh.

const HERE = path.dirname(new URL(import.meta.url).pathname);
const tmp = fs.mkdtempSync(path.join(os.tmpdir(), "stellar-arbiter-"));
after(() => fs.rmSync(tmp, { recursive: true, force: true }));

const DEP = Keypair.random().publicKey();
const COMMITTEE = Keypair.random().publicKey();
const OTHER = Keypair.random().publicKey();
const FILER = Keypair.random().publicKey();
const cid = () => StrKey.encodeContract(randomBytes(32));
const C = {
  verifier: cid(), merkleManager: cid(), wNativeToken: cid(), adManager: cid(), orderPortal: cid(),
  blsKeyRegistry: cid(), counterpartyVerifier: cid(), disputeManager: cid(),
};
const DM = C.disputeManager;
const LOG = path.join(tmp, "calls.log");
const STATE = path.join(tmp, "state.json");
const BATCHES = path.join(tmp, "batches");
const MANIFEST = path.join(tmp, "1000001.json");
const PASS = "Standalone Network ; February 2017";
const ORDER = "11".repeat(32);
const ORDER2 = "22".repeat(32);
const NOW = Math.floor(Date.now() / 1000);
const ENDS = NOW + 86_400;

type State = {
  address: string; passphrase: string; log: string; closeTime: number; seq: Record<string, string>; views: Record<string, unknown>;
  instance: Record<string, Record<string, unknown>>; accounts: Record<string, unknown>; simFail?: Record<string, string>;
};
let st: State;

const dispute = (ruling = 0, challenge_deadline = ENDS) => ({ initiator: FILER, ruling, challenge_deadline });
/** The committee is the arbiter, 4 of 7, at sequence 500; a dispute is open on ORDER and ORDER2, a day to run. */
function chain(): State {
  return {
    address: DEP, passphrase: PASS, log: LOG, closeTime: NOW, seq: { [COMMITTEE]: "500" },
    views: {
      [`${DM} get_arbiter`]: COMMITTEE,
      [`${DM} get_dispute`]: null,
      [`${DM} get_dispute --order_hash ${ORDER}`]: dispute(),
      [`${DM} get_dispute --order_hash ${ORDER2}`]: dispute(),
    },
    instance: {},
    accounts: { [COMMITTEE]: { thresholds: "00040404", signers: Array(7).fill({ weight: 1 }) } },
  };
}
const save = () => fs.writeFileSync(STATE, JSON.stringify(st));
const calls = () => (fs.existsSync(LOG) ? fs.readFileSync(LOG, "utf8").trim().split("\n").filter(Boolean) : []);
const sends = () => calls().filter((l) => l.startsWith("send "));
const written = () => (fs.existsSync(BATCHES) ? fs.readdirSync(BATCHES).flatMap((d) => fs.readdirSync(path.join(BATCHES, d)).map((f) => `${d}/${f}`)).sort() : []);
const envelope = (f: string) => fs.readFileSync(f, "utf8").trim();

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
  delete process.env.STELLAR_VALID_FOR_S;
  st = chain();
  save();
});

const answer = (o: Partial<Parameters<typeof arbiterAnswer>[0]> = {}) => arbiterAnswer({ manifest: MANIFEST, order: ORDER, answer: "yes", committee: COMMITTEE, ...o });

/** Rejects with `re`; no file was written and nothing was sent. */
async function refused(run: () => Promise<unknown>, re: RegExp): Promise<void> {
  const before = written();
  await assert.rejects(run(), re);
  assert.deepEqual(written(), before, "nothing written");
  assert.deepEqual(sends(), [], "nothing sent");
}

test("yes: one unsigned transaction from the committee account calling resolve_dispute(order, TradeProceeds), expiring with the dispute period", async () => {
  const [w] = await answer();
  assert.deepEqual(sends(), []);
  assert.match(path.relative(BATCHES, w!.file), /^arbiter-11111111-pb-fake-\d+\/yes-DisputeManager-resolve_dispute\.xdr$/);
  const d = decodeEnvelope(envelope(w!.file));
  assert.equal(d.source, COMMITTEE);
  assert.equal(d.sequence, 501n, "the committee account's next sequence number");
  assert.equal(d.contractId, DM);
  assert.equal(d.fn, "resolve_dispute");
  assert.equal(d.args, xdr.ScVal.scvVec([xdr.ScVal.scvBytes(Buffer.from(ORDER, "hex")), xdr.ScVal.scvU32(2)]).toXDR("base64"));
  assert.deepEqual(d.auth, ["sorobanCredentialsSourceAccount"], "covered by the envelope's signatures: no auth entry with its own expiry");
  assert.equal(d.maxTime, BigInt(ENDS - 1), "the file expires just before the dispute period ends");
  for (const needle of [
    "arbiter answer: YES", `DisputeManager ${DM}`, "resolve_dispute(order_hash: BytesN<32>, outcome: DisputeOutcome)", ORDER, "2 (TradeProceeds)",
    `${COMMITTEE} (threshold 4, 7 signer(s) of weight 1)`, `unix ${ENDS}`, new Date(ENDS * 1000).toISOString(), "Sequence number: 501 (the committee account's next)",
    `Transaction hash: ${w!.hash}`, `Objection by: ${FILER}`, "Signatures in the file: 0",
  ]) {
    assert.ok(w!.summary.includes(needle), `the summary names ${needle}`);
  }
  assert.equal(fs.readFileSync(w!.summaryFile, "utf8"), w!.summary);
});

test("both: two files in one folder with the SAME sequence number, one per answer, with different hashes", async () => {
  const w = await answer({ answer: "both" });
  assert.deepEqual(w.map((x) => x.answer), ["yes", "no"]);
  assert.equal(path.dirname(w[0]!.file), path.dirname(w[1]!.file));
  const [yes, no] = w.map((x) => decodeAnswer(envelope(x.file)));
  assert.deepEqual([yes!.sequence, no!.sequence], [501n, 501n], "they compete for one sequence number");
  assert.deepEqual([yes!.answer, no!.answer], ["yes", "no"]);
  // The numbers are the shared vector's, which both chains' contract tests hold their own enum to.
  const table = (JSON.parse(fs.readFileSync(path.join(HERE, "..", "..", "..", "test-vectors", "dispute.json"), "utf8")) as { outcomes: { name: string; value: number }[] }).outcomes;
  for (const a of Object.values(ANSWERS)) assert.equal(a.outcome, table.find((o) => o.name === a.name)?.value, `${a.name} is numbered as the contracts number it`);
  assert.deepEqual([yes!.order, no!.order], [ORDER, ORDER]);
  assert.notEqual(w[0]!.hash, w[1]!.hash);
  assert.ok(w[1]!.summary.includes("arbiter answer: NO") && w[1]!.summary.includes("1 (MutualRefund)"));
  assert.deepEqual(sends(), []);
});

test("a second dispute while the first one's files are unsent is refused, and takes the next sequence number when told to", async () => {
  await answer({ answer: "both" });
  await refused(() => answer({ order: ORDER2 }), /2 transaction\(s\) from G.* are not sent yet \(arbiter-11111111-pb-fake-\d+\/no-DisputeManager-resolve_dispute\.xdr, .*yes-DisputeManager-resolve_dispute\.xdr\)/);
  process.env.STELLAR_SEQUENCE_FROM = "502";
  const [w] = await answer({ order: ORDER2 });
  assert.equal(decodeAnswer(envelope(w!.file)).sequence, 502n);
  assert.match((await arbiterInspect({ manifest: MANIFEST, file: w!.file })).refusal ?? "", /sequence number 502 is not the account's next \(501\)/);
});

test("refused: no dispute is open for the order", async () => {
  await refused(() => answer({ order: "33".repeat(32), answer: "both" }), /no dispute is open for order 3{64}; nothing was written/);
});

test("refused: the arbiter on chain is not the committee account named", async () => {
  await refused(() => answer({ committee: OTHER }), new RegExp(`the arbiter on chain is ${COMMITTEE}, not the committee account ${OTHER}`));
});

test("refused: the dispute already has an answer", async () => {
  st.views[`${DM} get_dispute --order_hash ${ORDER}`] = dispute(1);
  save();
  await refused(() => answer(), /is already answered \(no\); there is one answer per dispute/);
  st.views[`${DM} get_dispute --order_hash ${ORDER}`] = dispute(4);
  save();
  await refused(() => answer(), /is already answered \(outcome 4\)/);
});

test("refused: the dispute period is over", async () => {
  st.closeTime = ENDS;
  save();
  await refused(() => answer({ answer: "both" }), /the dispute period for order 1{64} ended at \d{4}-.*an answer can no longer land/);
});

test("refused: the arbiter is suspended, or was never named", async () => {
  st.views[`${DM} get_arbiter`] = null;
  save();
  await refused(() => answer(), /no arbiter is named on this DisputeManager: none was set, or the arbiter was suspended/);
});

test("refused: a committee that is not a G account, a malformed order hash, an unknown answer", async () => {
  await refused(() => answer({ committee: DM }), /--committee must be a G… account/);
  await refused(() => answer({ order: "0x1234" }), /--order must be 32 bytes of hex/);
  await refused(() => answer({ answer: "maybe" as "yes" }), /--answer is yes, no or both/);
});

test("refused: the chain's own simulation refuses the call", async () => {
  st.simFail = { [DM]: "Error(Contract, #19)" };
  save();
  await refused(() => answer({ answer: "both" }), /resolve_dispute\(1{64}, yes\) from G.* could not be prepared: the chain refuses it \(error: transaction simulation failed: Error\(Contract, #19\)\); nothing was written/);
});

test("inspect: a member reads the file back, and is told when it can no longer land", async () => {
  const [yes, no] = await answer({ answer: "both" });
  const ok = await arbiterInspect({ manifest: MANIFEST, file: no!.file });
  assert.equal(ok.refusal, undefined);
  assert.ok(ok.summary.includes("arbiter answer: NO") && ok.summary.includes(ORDER));
  // The yes landed: the account moved on, and the dispute is answered.
  st.seq[COMMITTEE] = "501";
  save();
  assert.match((await arbiterInspect({ manifest: MANIFEST, file: no!.file })).refusal ?? "", /sequence number 501 is used \(the committee account is at 501\)/);
  st.views[`${DM} get_dispute --order_hash ${ORDER}`] = dispute(2);
  save();
  assert.match((await arbiterInspect({ manifest: MANIFEST, file: yes!.file })).refusal ?? "", /already answered \(yes\)/);
});

test("inspect refuses a file that is not one arbiter answer: another function, another contract, an expired file", async () => {
  const [w] = await answer();
  const put = (e: string) => {
    const f = path.join(tmp, `tampered-${randomBytes(4).toString("hex")}.xdr`);
    fs.writeFileSync(f, e + "\n");
    return f;
  };
  const retarget = (fn: string, contract: string) => rewriteTx(envelope(w!.file), (t) => {
    const op = t.operations[0]!;
    if (op.body.type !== "invokeHostFunction") throw new Error("not an invoke");
    const ic = op.body.invokeHostFunctionOp.hostFunction.invokeContract;
    const call = new xdr.InvokeContractArgs({ contractAddress: new Address(contract).toScAddress(), functionName: fn, args: ic.args });
    const auth = [new xdr.SorobanAuthorizationEntry({
      credentials: xdr.SorobanCredentials.sorobanCredentialsSourceAccount(),
      rootInvocation: new xdr.SorobanAuthorizedInvocation({ function: xdr.SorobanAuthorizedFunction.sorobanAuthorizedFunctionTypeContractFn(call), subInvocations: [] }),
    })];
    const body = xdr.OperationBody.invokeHostFunction(new xdr.InvokeHostFunctionOp({ hostFunction: xdr.HostFunction.hostFunctionTypeInvokeContract(call), auth }));
    return { ...t, operations: [new xdr.Operation({ sourceAccount: op.sourceAccount, body })] };
  });
  await assert.rejects(arbiterInspect({ manifest: MANIFEST, file: put(retarget("set_arbiter", DM)) }), /the file's call is set_arbiter, not resolve_dispute/);
  await assert.rejects(arbiterInspect({ manifest: MANIFEST, file: put(retarget("resolve_dispute", C.adManager)) }), /is not the manifest's DisputeManager/);
  const expired = rewriteTx(envelope(w!.file), (t) => ({ ...t, cond: xdr.Preconditions.precondTime(new xdr.TimeBounds({ minTime: 0n, maxTime: BigInt(NOW - 10) })) }));
  assert.match((await arbiterInspect({ manifest: MANIFEST, file: put(expired) })).refusal ?? "", /the file expired at/);
  // A file that could be sent after the period, or cost more than the limit, is refused too.
  const noExpiry = rewriteTx(envelope(w!.file), (t) => ({ ...t, cond: xdr.Preconditions.precondNone() }));
  assert.match((await arbiterInspect({ manifest: MANIFEST, file: put(noExpiry) })).refusal ?? "", /the file has no expiry \(maxTime\)/);
  const late = rewriteTx(envelope(w!.file), (t) => ({ ...t, cond: xdr.Preconditions.precondTime(new xdr.TimeBounds({ minTime: 0n, maxTime: BigInt(NOW + 10_000_000) })) }));
  assert.match((await arbiterInspect({ manifest: MANIFEST, file: put(late) })).refusal ?? "", /not before the dispute period ends/);
  const dear = rewriteTx(envelope(w!.file), (t) => ({ ...t, fee: 200_000_000 }));
  assert.match((await arbiterInspect({ manifest: MANIFEST, file: put(dear) })).refusal ?? "", /its fee of 20 XLM is over the limit of 10 XLM/);
});
