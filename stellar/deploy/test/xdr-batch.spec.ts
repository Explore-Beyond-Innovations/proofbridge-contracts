import { test, after } from "node:test";
import assert from "node:assert/strict";
import * as fs from "fs";
import * as os from "os";
import * as path from "path";
import { createHash, randomBytes } from "crypto";
import { Account, Address, Keypair, nativeToScVal, Operation, StrKey, TransactionBuilder, xdr } from "@stellar/stellar-sdk";
import { checkSimulated, decodeEnvelope, DEFAULT_MAX_FEE_STROOPS, signingInstructions, signingPolicyOf, stampEnvelope, unsentFiles, writeXdrBatch, type XdrCall, type XdrRunner } from "../src/xdr-batch.js";
import { authFor, invokeOf, rewriteTx, withAuth } from "./helpers/envelope.js";
import { batchOptions } from "../src/stellar-cli.js";

// The transaction files a multi-signer admin signs: built, stamped, simulated, checked, numbered.
// The network is a stand-in here; scripts/drills/soroban-admin-handover.sh runs the real thing.

const tmp = fs.mkdtempSync(path.join(os.tmpdir(), "stellar-xdr-"));
after(() => fs.rmSync(tmp, { recursive: true, force: true }));

const ADMIN = Keypair.random().publicKey();
const OTHER = Keypair.random().publicKey();
const C1 = StrKey.encodeContract(randomBytes(32));
const C2 = StrKey.encodeContract(randomBytes(32));
const PASS = "Standalone Network ; February 2017";
const NOW = 1_800_000_000_000;

const argsOf = (call: XdrCall): xdr.ScVal[] => (call.fn === "unset_root_verifier" ? [nativeToScVal(BigInt(call.args[1]!), { type: "u128" })] : []);

function built(call: XdrCall, source: string, seq: bigint): string {
  return new TransactionBuilder(new Account(source, (seq - 1n).toString()), { fee: "100", networkPassphrase: PASS })
    .addOperation(Operation.invokeContractFunction({ contract: call.contractId, function: call.fn, args: argsOf(call) }))
    .setTimeout(0)
    .build()
    .toEnvelope()
    .toXDR("base64");
}

function sourceAuth(envelope: string, cred: xdr.SorobanCredentials = xdr.SorobanCredentials.sorobanCredentialsSourceAccount()): string {
  return withAuth(envelope, [authFor(invokeOf(envelope), cred)]);
}

const noTimeBounds = (envelope: string) => rewriteTx(envelope, (t) => ({ ...t, cond: xdr.Preconditions.precondNone() }));

/** The network stand-in: build-only answers the account's next sequence, as the CLI does; simulate adds SourceAccount auth. */
function runner(seq: { now: bigint }, simulate: (e: string) => string = (e) => sourceAuth(e)): XdrRunner {
  return {
    network: "pb-test",
    buildOnly: (c, src) => built(c, src, seq.now + 1n),
    simulate: (e) => simulate(e),
    hash: (e) => createHash("sha256").update(e).digest("hex"),
    accountSeq: () => seq.now,
  };
}

const PAUSE: XdrCall = { label: "AdManager", contractId: C1, fn: "pause", args: [] };
const UNWIRE: XdrCall = { label: "OrderPortal", contractId: C2, fn: "unset_root_verifier", args: ["--chain_id", "31337"] };

test("a batch is one numbered file per call, each the intended call from the admin, in sequence, with a maxTime", () => {
  const root = path.join(tmp, "a");
  const b = writeXdrBatch([PAUSE, UNWIRE], ADMIN, "brake-all-stop", runner({ now: 41n }), { root, now: NOW, validForS: 3600 });
  assert.deepEqual(b.files.map((f) => path.basename(f.file)), ["01-AdManager-pause.xdr", "02-OrderPortal-unset_root_verifier.xdr"]);
  const [one, two] = b.files.map((f) => decodeEnvelope(fs.readFileSync(f.file, "utf8").trim()));
  for (const [d, call] of [[one!, PAUSE], [two!, UNWIRE]] as const) {
    assert.equal(d.type, "invokeHostFunction");
    assert.equal(d.ops, 1);
    assert.equal(d.contractId, call.contractId);
    assert.equal(d.fn, call.fn);
    assert.equal(d.source, ADMIN);
    assert.deepEqual(d.auth, ["sorobanCredentialsSourceAccount"]);
    assert.equal(d.maxTime, BigInt(NOW / 1000 + 3600));
  }
  assert.equal(two!.args, xdr.ScVal.scvVec([nativeToScVal(31337n, { type: "u128" })]).toXDR("base64"), "the arguments are the call's");
  assert.deepEqual([one!.sequence, two!.sequence], [42n, 43n], "consecutive, from the account's next");
});

test("the simulated envelope is refused unless it is the built call, as stamped, with one SourceAccount auth for that call alone", () => {
  const b = stampEnvelope(built(PAUSE, ADMIN, 9n), 9n, 1000n);
  const expect = { call: PAUSE, source: ADMIN, sequence: 9n, maxTime: 1000n };
  checkSimulated(sourceAuth(b), b, expect);
  const cases: [string, string, RegExp][] = [
    ["another contract", sourceAuth(stampEnvelope(built({ ...PAUSE, contractId: C2 }, ADMIN, 9n), 9n, 1000n)), /contract C/],
    ["another function", sourceAuth(stampEnvelope(built({ ...PAUSE, fn: "unpause" }, ADMIN, 9n), 9n, 1000n)), /function unpause, not pause/],
    ["another source", sourceAuth(stampEnvelope(built(PAUSE, OTHER, 9n), 9n, 1000n)), /not the admin/],
    ["a changed sequence", stampEnvelope(sourceAuth(b), 10n, 1000n), /sequence 10, not 9/],
    ["a lost maxTime", noTimeBounds(sourceAuth(b)), /maxTime unset, not 1000/],
    ["an Address auth entry", sourceAuth(b, xdr.SorobanCredentials.sorobanCredentialsAddress(new xdr.SorobanAddressCredentials({
      address: new Address(ADMIN).toScAddress(),
      nonce: 1n,
      signatureExpirationLedger: 100,
      signature: xdr.ScVal.scvVoid(),
    }))), /auth entries the envelope signature does not cover: sorobanCredentialsAddress/],
    ["no auth entry", withAuth(b, []), /0 auth entries, not one/],
    ["an extra auth entry", withAuth(b, [authFor(invokeOf(b)), authFor(invokeOf(b))]), /2 auth entries, not one/],
    ["an auth entry for another call", withAuth(b, [authFor(invokeOf(built(UNWIRE, ADMIN, 9n)))]), /an auth entry for C\w+\.unset_root_verifier, not the built call/],
    [
      "a sub-invocation under the auth entry",
      withAuth(b, [authFor(invokeOf(b), undefined, [authFor(invokeOf(built({ ...PAUSE, contractId: C2, fn: "transfer" }, ADMIN, 9n))).rootInvocation])]),
      /an auth entry also covering C\w+\.transfer/,
    ],
  ];
  for (const [what, sim, msg] of cases) assert.throws(() => checkSimulated(sim, b, expect), msg, what);

  // Same contract and function, other arguments: the UNWIRE call for another chain.
  const u = stampEnvelope(built(UNWIRE, ADMIN, 9n), 9n, 1000n);
  const other = sourceAuth(stampEnvelope(built({ ...UNWIRE, args: ["--chain_id", "1"] }, ADMIN, 9n), 9n, 1000n));
  assert.throws(() => checkSimulated(other, u, { ...expect, call: UNWIRE }), /arguments differ from the built call/, "other arguments");
  checkSimulated(sourceAuth(u), u, { ...expect, call: UNWIRE });
  // The call is the built one, but the one auth entry is for other arguments.
  const otherArgs = withAuth(u, [authFor(invokeOf(built({ ...UNWIRE, args: ["--chain_id", "1"] }, ADMIN, 9n)))]);
  assert.throws(
    () => checkSimulated(otherArgs, u, { ...expect, call: UNWIRE }),
    (e: Error) => /an auth entry for C\w+\.unset_root_verifier with other arguments, not the built call/.test(e.message) && !/arguments differ/.test(e.message),
  );
});

const withFee = (envelope: string, fee: number) => rewriteTx(envelope, (t) => ({ ...t, fee }));

// CR109-3: the simulation sets the fee, and the signers sign it.
test("a simulated fee over the limit is refused, naming it; the limit is 10 XLM unless the run sets another", () => {
  const b = stampEnvelope(built(PAUSE, ADMIN, 9n), 9n, 1000n);
  const expect = { call: PAUSE, source: ADMIN, sequence: 9n, maxTime: 1000n };
  assert.equal(DEFAULT_MAX_FEE_STROOPS, 100_000_000);
  assert.equal(decodeEnvelope(withFee(b, 123)).fee, 123);
  checkSimulated(withFee(sourceAuth(b), DEFAULT_MAX_FEE_STROOPS), b, expect);
  assert.throws(() => checkSimulated(withFee(sourceAuth(b), DEFAULT_MAX_FEE_STROOPS + 1), b, expect), /fee 100000001 stroops \(10\.0000001 XLM\), over the limit of 100000000 \(10 XLM\)/);
  assert.throws(() => checkSimulated(withFee(sourceAuth(b), 4294967295), b, expect), /fee 4294967295 stroops \(429\.4967295 XLM\)/);
  checkSimulated(withFee(sourceAuth(b), 4294967295), b, { ...expect, maxFeeStroops: 4294967295 });
  assert.throws(() => checkSimulated(withFee(sourceAuth(b), 501), b, { ...expect, maxFeeStroops: 500 }), /over the limit of 500 /);

  // through the batch: nothing is written, and the run's own limit is the one used
  const root = path.join(tmp, "fee");
  const costly = (e: string) => withFee(sourceAuth(e), 200_000_000);
  assert.throws(() => writeXdrBatch([PAUSE], ADMIN, "t", runner({ now: 1n }, costly), { root, now: NOW }), /fee 200000000 stroops \(20 XLM\).*nothing was written/);
  assert.equal(fs.existsSync(root) ? fs.readdirSync(root).length : 0, 0);
  const ok = writeXdrBatch([PAUSE], ADMIN, "t", runner({ now: 1n }, costly), { root, now: NOW, maxFeeStroops: 200_000_000 });
  assert.equal(decodeEnvelope(fs.readFileSync(ok.files[0]!.file, "utf8").trim()).fee, 200_000_000);

  assert.equal(batchOptions({}).maxFeeStroops, undefined);
  assert.equal(batchOptions({ STELLAR_MAX_FEE_STROOPS: "250000000" }).maxFeeStroops, 250_000_000);
  assert.throws(() => batchOptions({ STELLAR_MAX_FEE_STROOPS: "20 XLM" }), /STELLAR_MAX_FEE_STROOPS must be a whole number of stroops/);
});

test("the signing policy is the medium threshold and every weight above zero, the master key's first", () => {
  assert.deepEqual(signingPolicyOf({ thresholds: "02010304", signers: [{ weight: 1 }, { weight: 0 }, { weight: 3 }] }), { threshold: 3, weights: [2, 1, 3] });
  assert.deepEqual(signingPolicyOf({ thresholds: "00010204", signers: [{ weight: 1 }, { weight: 1 }] }), { threshold: 2, weights: [1, 1] }, "a master weight of 0 is no signer");
  // A master key that weighs 2 means the signatures are not counted one each.
  const b = { dir: "d", files: [{ file: "d/01-x.xdr", sequence: 1n, hash: "h" }] };
  const heavy = signingInstructions(b, "net", ADMIN, signingPolicyOf({ thresholds: "02010204", signers: [{ weight: 1 }] }));
  assert.match(heavy, /repeat with the next signer until the signatures' weight reaches the medium threshold \(2\)/);
  const even = signingInstructions(b, "net", ADMIN, signingPolicyOf({ thresholds: "01010204", signers: [{ weight: 1 }] }));
  assert.equal(even.split("\n").filter((l) => l.includes("tx sign")).length, 2, "master 1 + signer 1 at threshold 2: two signatures");
});

test("a simulation that changes the call writes no file", () => {
  const root = path.join(tmp, "b");
  const lose = (e: string) => noTimeBounds(sourceAuth(e));
  assert.throws(() => writeXdrBatch([PAUSE], ADMIN, "t", runner({ now: 1n }, lose), { root, now: NOW }), /maxTime unset/);
  assert.equal(fs.existsSync(root) ? fs.readdirSync(root).length : 0, 0);
});

test("a second batch is refused while the first is unsent, unless --sequence-from places it after", () => {
  const root = path.join(tmp, "c");
  const seq = { now: 100n };
  const first = writeXdrBatch([PAUSE, UNWIRE], ADMIN, "one", runner(seq), { root, now: NOW });
  assert.equal(unsentFiles(root, ADMIN, seq.now).length, 2);
  assert.throws(() => writeXdrBatch([PAUSE], ADMIN, "two", runner(seq), { root, now: NOW + 1 }), /2 transaction\(s\) from G.* are not sent yet .*--sequence-from/);
  assert.equal(fs.readdirSync(root).length, 1, "nothing written for the refused batch");
  const after = writeXdrBatch([PAUSE], ADMIN, "two", runner(seq), { root, now: NOW + 2, sequenceFrom: 103n });
  assert.equal(decodeEnvelope(fs.readFileSync(after.files[0]!.file, "utf8").trim()).sequence, 103n);
  // Another account's batch is not this one's business.
  assert.doesNotThrow(() => writeXdrBatch([PAUSE], OTHER, "other", runner({ now: 5n }), { root, now: NOW + 3 }));
  // Files past their maxTime can never land: they hold nothing back.
  assert.equal(unsentFiles(root, ADMIN, seq.now, BigInt(NOW / 1000 + 7 * 86400 + 1)).length, 0);
  // Once the account has sent past them, nothing is unsent.
  seq.now = 103n;
  assert.equal(unsentFiles(root, ADMIN, seq.now).length, 0);
  assert.equal(first.files.length, 2);
});

test("the signing steps follow the account: one per signature when every signer weighs 1, else repeat to the threshold", () => {
  const b = { dir: "/b", files: [{ file: "/b/01-AdManager-pause.xdr", sequence: 9n, hash: "ab" }] };
  const steps = (p?: ReturnType<typeof signingPolicyOf>) => signingInstructions(b, "net", ADMIN, p).split("\n");
  const signs = (l: string[]) => l.filter((x) => x.includes("tx sign")).length;
  // thresholds are master weight, low, medium, high.
  const three = steps(signingPolicyOf({ thresholds: "00010304", signers: [{ weight: 1 }, { weight: 1 }, { weight: 1 }] }));
  assert.equal(signs(three), 3, "the medium threshold, not low or high");
  assert.match(three.at(-1)!, /tx send .*\.sig3\.xdr$/);
  assert.equal(signs(steps(signingPolicyOf({ thresholds: "01000000", signers: [] }))), 1, "a threshold of 0 still takes one signature");

  const mixed = steps(signingPolicyOf({ thresholds: "00010304", signers: [{ weight: 2 }, { weight: 1 }] }));
  assert.equal(signs(mixed), 1);
  assert.ok(mixed.some((l) => /repeat .* medium threshold \(3\)/.test(l)), mixed.join("\n"));
  const unknown = steps(signingPolicyOf({ thresholds: "nonsense" }));
  assert.equal(signs(unknown), 1);
  assert.ok(unknown.some((l) => /repeat .* medium threshold$/.test(l)), unknown.join("\n"));
});
