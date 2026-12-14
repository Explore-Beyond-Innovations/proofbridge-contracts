import { test, after } from "node:test";
import assert from "node:assert/strict";
import * as fs from "fs";
import * as os from "os";
import * as path from "path";
import { createHash, randomBytes } from "crypto";
import { Account, Address, Keypair, nativeToScVal, Operation, StrKey, TransactionBuilder, xdr } from "@stellar/stellar-sdk";
import { checkSimulated, decodeEnvelope, stampEnvelope, unsentFiles, writeXdrBatch, type XdrCall, type XdrRunner } from "../src/xdr-batch.js";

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
  const env = xdr.TransactionEnvelope.fromXDR(envelope, "base64");
  const ihf = env.v1().tx().operations()[0]!.body().invokeHostFunctionOp();
  const ic = ihf.hostFunction().invokeContract();
  ihf.auth([
    new xdr.SorobanAuthorizationEntry({
      credentials: cred,
      rootInvocation: new xdr.SorobanAuthorizedInvocation({
        function: xdr.SorobanAuthorizedFunction.sorobanAuthorizedFunctionTypeContractFn(ic),
        subInvocations: [],
      }),
    }),
  ]);
  return env.toXDR("base64");
}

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

test("the simulated envelope is refused unless it is the built call, as stamped, with only SourceAccount auth", () => {
  const b = stampEnvelope(built(PAUSE, ADMIN, 9n), 9n, 1000n);
  const expect = { call: PAUSE, source: ADMIN, sequence: 9n, maxTime: 1000n };
  checkSimulated(sourceAuth(b), b, expect);
  const cases: [string, string, RegExp][] = [
    ["another contract", sourceAuth(stampEnvelope(built({ ...PAUSE, contractId: C2 }, ADMIN, 9n), 9n, 1000n)), /contract C/],
    ["another function", sourceAuth(stampEnvelope(built({ ...PAUSE, fn: "unpause" }, ADMIN, 9n), 9n, 1000n)), /function unpause, not pause/],
    ["another source", sourceAuth(stampEnvelope(built(PAUSE, OTHER, 9n), 9n, 1000n)), /not the admin/],
    ["a changed sequence", stampEnvelope(sourceAuth(b), 10n, 1000n), /sequence 10, not 9/],
    ["a lost maxTime", (() => {
      const e = xdr.TransactionEnvelope.fromXDR(sourceAuth(b), "base64");
      e.v1().tx().cond(xdr.Preconditions.precondNone());
      return e.toXDR("base64");
    })(), /maxTime unset, not 1000/],
    ["an Address auth entry", sourceAuth(b, xdr.SorobanCredentials.sorobanCredentialsAddress(new xdr.SorobanAddressCredentials({
      address: new Address(ADMIN).toScAddress(),
      nonce: xdr.Int64.fromString("1"),
      signatureExpirationLedger: 100,
      signature: xdr.ScVal.scvVoid(),
    }))), /auth entries the envelope signature does not cover: sorobanCredentialsAddress/],
  ];
  for (const [what, sim, msg] of cases) assert.throws(() => checkSimulated(sim, b, expect), msg, what);
});

test("a simulation that changes the call writes no file", () => {
  const root = path.join(tmp, "b");
  const lose = (e: string) => {
    const x = xdr.TransactionEnvelope.fromXDR(sourceAuth(e), "base64");
    x.v1().tx().cond(xdr.Preconditions.precondNone());
    return x.toXDR("base64");
  };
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
