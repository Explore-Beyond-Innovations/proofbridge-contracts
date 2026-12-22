import { test, after, beforeEach } from "node:test";
import assert from "node:assert/strict";
import * as fs from "fs";
import { spawnSync } from "child_process";
import * as os from "os";
import * as path from "path";
import { randomBytes } from "crypto";
import { Keypair, StrKey } from "@stellar/stellar-sdk";
import { Acting, cliFnArgs, cliRunner, invokeContract, readView } from "../src/stellar-cli.js";
import { stellarEscrowChain } from "../src/escrow-chain.js";

// How a root verifier's sample reaches the `stellar` CLI. The stand-in CLI (test/helpers/fake-chain)
// refuses an empty value for a function argument, as the real one does, and reads `--x-file-path`:
// a call the real CLI would reject cannot pass here.

const HERE = path.dirname(new URL(import.meta.url).pathname);
const tmp = fs.mkdtempSync(path.join(os.tmpdir(), "stellar-sample-setting-"));
after(() => fs.rmSync(tmp, { recursive: true, force: true }));

const DEP = Keypair.random().publicKey();
const cid = () => StrKey.encodeContract(randomBytes(32));
const [AD, OP, CV] = [cid(), cid(), cid()];
const LOG = path.join(tmp, "calls.log");
const STATE = path.join(tmp, "state.json");
const ZERO = "00".repeat(32);
const ROOT = "a7".repeat(32);
const calls = () => (fs.existsSync(LOG) ? fs.readFileSync(LOG, "utf8").split("\n").filter(Boolean) : []);

const VARS = ["VERIFIER_SAMPLE_ADMANAGER_31337", "VERIFIER_SAMPLE_ORDERPORTAL_31337", "ROOT_VERIFIER_SAMPLE_ROOT", "ROOT_VERIFIER_SAMPLE_ENVELOPE"];
Object.assign(process.env, {
  PATH: `${path.join(HERE, "helpers", "fake-chain")}:${process.env.PATH}`,
  FAKE_CHAIN_STATE: STATE,
  FAKE_CHAIN_REQUIRE: path.join(HERE, ".."),
  STELLAR_NETWORK: "pb-fake",
  STELLAR_SOURCE_ACCOUNT: DEP,
});
beforeEach(() => {
  for (const k of VARS) delete process.env[k];
  fs.rmSync(LOG, { force: true });
  fs.writeFileSync(STATE, JSON.stringify({
    address: DEP, passphrase: "Standalone Network ; February 2017", log: LOG, seq: { [DEP]: "7" }, instance: {},
    views: { [`${AD} probe --data `]: "empty", [`${AD} probe --data 01`]: "one" },
  }));
});

/** Wire the verifier on both escrows, as `link` and the registry cut-over do; returns the lines printed. */
function wire(acting: Acting): string[] {
  const lines: string[] = [];
  const log = console.log;
  console.log = (...a: unknown[]) => void lines.push(a.join(" "));
  try {
    const chain = stellarEscrowChain(acting, readView);
    chain.setRootVerifier(AD, "AdManager", "31337", CV);
    chain.setRootVerifier(OP, "OrderPortal", "31337", CV);
    acting.report();
  } finally {
    console.log = log;
  }
  return lines;
}
const sent = (escrow: string, root: string, envelope: string) => `send ${escrow} set_root_verifier --chain_id 31337 --module ${CV} --sample_root ${root} --sample_envelope ${envelope}`;

test("no sample set: the setter is sent with the zero root and no bytes, in a form the CLI takes", () => {
  const lines = wire(new Acting([], "link"));
  assert.deepEqual(calls(), [sent(AD, ZERO, ""), sent(OP, ZERO, "")]);
  assert.equal(lines.filter((l) => /\[verifier\] (AdManager|OrderPortal) peer 31337: no sample: the long path, 7 days/.test(l)).length, 2);
});

test("the stand-in CLI refuses an empty value as the real one does", () => {
  const r = spawnSync("stellar", ["contract", "invoke", "--id", AD, "--source-account", DEP, "--network", "pb-fake", "--send", "yes", "--", "set_root_verifier", "--sample_root", ZERO, "--sample_envelope", ""], { encoding: "utf8" });
  assert.equal(r.status, 2);
  assert.match(r.stderr, /a value is required for '--sample_envelope <VALUE>' but none was supplied/);
  assert.deepEqual(calls(), [], "a refused call is not logged as sent");
});

test("a sample set for one escrow goes to that escrow alone", () => {
  process.env.VERIFIER_SAMPLE_ADMANAGER_31337 = `${ROOT}:01abcd`;
  const lines = wire(new Acting([], "link"));
  assert.deepEqual(calls(), [sent(AD, ROOT, "01abcd"), sent(OP, ZERO, "")]);
  assert.ok(lines.some((l) => /\[verifier\] AdManager peer 31337: sample given: 24 hours if the route is paused/.test(l)), lines.join("\n"));
  assert.ok(lines.some((l) => /\[verifier\] OrderPortal peer 31337: no sample: the long path/.test(l)), lines.join("\n"));
});

test("an old global variable left set stops the run before anything is sent", () => {
  process.env.ROOT_VERIFIER_SAMPLE_ROOT = ROOT;
  process.env.ROOT_VERIFIER_SAMPLE_ENVELOPE = "01";
  assert.throws(() => wire(new Acting([], "link")), /ROOT_VERIFIER_SAMPLE_ROOT and ROOT_VERIFIER_SAMPLE_ENVELOPE are no longer read.*VERIFIER_SAMPLE_ADMANAGER_<peer> or VERIFIER_SAMPLE_ORDERPORTAL_<peer>/);
  assert.deepEqual(calls(), []);
});

test("an admin elsewhere: the call is built into a file, and the line printed for the admin is one the CLI takes", () => {
  process.env.STELLAR_BATCH_DIR = path.join(tmp, "batches");
  const acting = new Acting([AD, OP], "link", [], new Map([[AD, DEP], [OP, DEP]]));
  const lines = wire(acting);
  assert.equal(acting.described.length, 2);
  // Built, never sent: the build went through the CLI with the empty envelope.
  assert.deepEqual(calls().filter((c) => c.startsWith("build")), [
    `build ${DEP} ${AD} set_root_verifier --chain_id 31337 --module ${CV} --sample_root ${ZERO} --sample_envelope `,
    `build ${DEP} ${OP} set_root_verifier --chain_id 31337 --module ${CV} --sample_root ${ZERO} --sample_envelope `,
  ]);
  assert.equal(calls().filter((c) => c.startsWith("send")).length, 0);
  const printed = lines.filter((l) => l.includes("--source-account <admin>"));
  assert.equal(printed.length, 2);
  for (const l of printed) {
    assert.match(l, /--sample_envelope-file-path \/dev\/null$/);
    assert.doesNotMatch(l, /''/);
  }
  delete process.env.STELLAR_BATCH_DIR;
});

test("the build-only runner and a plain read take empty bytes too; a value that is not empty is passed as it is", () => {
  const env = cliRunner().buildOnly({ label: "AdManager", contractId: AD, fn: "set_root_verifier", args: ["--chain_id", "1", "--module", CV, "--sample_root", ZERO, "--sample_envelope", ""] }, DEP);
  assert.match(env, /^AAAA/);
  assert.equal(readView(AD, "probe", ["--data", ""]), "empty");
  assert.equal(readView(AD, "probe", ["--data", "01"]), "one");
  assert.deepEqual(cliFnArgs(["--a", "1", "--b", "", "--c", "x"]), ["--a", "1", "--b-file-path", "/dev/null", "--c", "x"]);
});
