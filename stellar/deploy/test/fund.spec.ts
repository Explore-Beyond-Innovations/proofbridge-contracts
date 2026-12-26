import { test, after, beforeEach } from "node:test";
import assert from "node:assert/strict";
import * as fs from "fs";
import * as os from "os";
import * as path from "path";
import { createHash, randomBytes } from "crypto";
import { Address, Keypair, StrKey, nativeToScVal, xdr } from "@stellar/stellar-sdk";
import type { ChainDeploymentManifest } from "@proofbridge/deployment-manifest";
import { deployCore, GENESIS_ROOT } from "../src/deploy-core.js";
import { link } from "../src/link.js";
import { buildManifest, readManifest } from "../src/manifest.js";
import { handover } from "../src/handover.js";
import { stellarBrake } from "../src/brake.js";
import { fundSetOperator } from "../src/fund-operator.js";
import { encodeCall, timelockActivate } from "../src/timelock.js";
import { NETWORK_PASSPHRASES } from "../src/stellar-cli.js";
import { stellarRoot } from "../src/common.js";
import { decodeEnvelope } from "../src/xdr-batch.js";
import { codeEntries, manifestContracts } from "../src/rent-rules.js";
import {
  bondTokensOf,
  fundCapsByToken,
  fundCapsFromEnv,
  fundCapsPlan,
  fundOperatorFromEnv,
  isLowering,
} from "../src/fund.js";

// The objection fund in every command that meets it, against a stand-in chain
// (test/helpers/fake-chain): what is created, sent, proposed or written, and what is refused with
// nothing sent. scripts/fund-drill.sh runs the same on a real local network, with real orders.

const HERE = path.dirname(new URL(import.meta.url).pathname);
const tmp = fs.mkdtempSync(path.join(os.tmpdir(), "stellar-fund-"));
after(() => fs.rmSync(tmp, { recursive: true, force: true }));

const DEP = Keypair.random().publicKey();
const OPR = Keypair.random().publicKey();
const MS = Keypair.random().publicKey();
const ARB = Keypair.random().publicKey();
const cid = () => StrKey.encodeContract(randomBytes(32));
const hex = (g: string) => Buffer.from(StrKey.decodeEd25519PublicKey(g)).toString("hex");

const LOG = path.join(tmp, "calls.log");
const STATE = path.join(tmp, "state.json");
const BATCHES = path.join(tmp, "batches");
const PARITY = JSON.parse(fs.readFileSync(path.join(stellarRoot(), "..", "test-vectors", "groth16", "parity.json"), "utf8"));
const VK = path.join(tmp, "vk.json");
fs.writeFileSync(VK, JSON.stringify(PARITY.vk_soroban));
const WASM = path.join(tmp, "wasm");
fs.mkdirSync(WASM);
const FILES = ["groth16_verifier", "merkle_manager", "ad_manager", "order_portal", "bls_key_registry", "counterparty_verifier", "dispute_manager", "objection_fund", "agent_account"];
for (const f of FILES) fs.writeFileSync(path.join(WASM, `${f}.wasm`), `${f} v1`);

/** The ids a creation answers, by wasm file. */
type Ids = Record<string, string>;
const freshIds = (): Ids => Object.fromEntries([...FILES.map((f) => `${f}.wasm`), "native"].map((w) => [w, cid()]));
const of = (ids: Ids) => ({
  verifier: ids["groth16_verifier.wasm"]!, merkleManager: ids["merkle_manager.wasm"]!, wNativeToken: ids.native!, adManager: ids["ad_manager.wasm"]!,
  orderPortal: ids["order_portal.wasm"]!, blsKeyRegistry: ids["bls_key_registry.wasm"]!, counterpartyVerifier: ids["counterparty_verifier.wasm"]!,
  disputeManager: ids["dispute_manager.wasm"]!, objectionFund: ids["objection_fund.wasm"]!,
});
type C = ReturnType<typeof of>;
const TIMELOCKED = ["adManager", "orderPortal", "merkleManager", "disputeManager", "blsKeyRegistry", "objectionFund"] as const;

type State = {
  address: string; passphrase: string; log: string; seq: Record<string, string>; ids?: Ids;
  views: Record<string, unknown>; instance: Record<string, Record<string, unknown>>;
  /** Persistent entries: contract id, then the key's XDR, to the value's XDR. */
  persistent?: Record<string, Record<string, string>>;
  /** `<id> <fn>` to the views that read differently once that send has landed. */
  onSend?: Record<string, Record<string, unknown>>;
};
let st: State;
const save = () => fs.writeFileSync(STATE, JSON.stringify(st));
const calls = () => (fs.existsSync(LOG) ? fs.readFileSync(LOG, "utf8").split("\n").map((l) => l.trimEnd()).filter(Boolean) : []);
const sends = () => calls().filter((l) => l.startsWith("send "));
const created = () => calls().filter((l) => l.startsWith("deploy "));
const batchDirs = () => (fs.existsSync(BATCHES) ? fs.readdirSync(BATCHES).sort() : []);

/** A chain with nothing on it: what each read answers before any wiring. `operator` is what a new fund holds. */
function fresh(ids: Ids, env: "local" | "testnet" = "local", operator: string = DEP): State {
  const c = of(ids);
  const views: Record<string, unknown> = {
    [`${c.counterpartyVerifier} registry`]: c.blsKeyRegistry,
    [`${c.blsKeyRegistry} position_guards`]: [],
    [`${c.adManager} wired_chains`]: [], [`${c.orderPortal} wired_chains`]: [],
    [`${c.adManager} key_registry`]: null,
    [`${c.disputeManager} get_arbiter`]: null,
    [`${c.adManager} get_dispute_manager`]: null, [`${c.orderPortal} get_dispute_manager`]: null,
    [`${c.disputeManager} is_escrow`]: false,
    [`${c.merkleManager} is_escrow_appender`]: false,
    [`${c.adManager} fee_config`]: { pool: null, lp_bps: 0, protocol_bps: 0 },
    [`${c.objectionFund} get_operator`]: operator,
  };
  for (const k of TIMELOCKED) views[`${c[k]} timelock_active`] = false;
  return { address: DEP, passphrase: NETWORK_PASSPHRASES[env], log: LOG, seq: { [DEP]: "7", [MS]: "500" }, ids, views, instance: {} };
}

/** The same chain once a deploy has wired it: every setting reads as set. `over` changes single answers. */
function settled(ids: Ids, o: { env?: "local" | "testnet"; admin?: string; arbiter?: string; pool?: string; operator?: string | null; active?: boolean; over?: Record<string, unknown> } = {}): State {
  const c = of(ids);
  const s = fresh(ids, o.env ?? "local");
  const admin = o.admin ?? DEP;
  Object.assign(s.views, {
    [`${c.merkleManager} get_admin`]: admin, [`${c.disputeManager} get_admin`]: admin, [`${c.objectionFund} get_admin`]: admin,
    [`${c.blsKeyRegistry} admin`]: admin,
    [`${c.adManager} get_config`]: { admin, verifier: c.verifier }, [`${c.orderPortal} get_config`]: { admin, verifier: c.verifier },
    [`${c.blsKeyRegistry} keys_env`]: o.env ?? "local",
    [`${c.verifier} get_vk`]: PARITY.vk_soroban,
    [`${c.disputeManager} extension_window`]: [0, 0],
    [`${c.merkleManager} get_root_at_index`]: GENESIS_ROOT,
    [`${c.blsKeyRegistry} position_guards`]: [c.adManager, c.orderPortal],
    [`${c.adManager} key_registry`]: c.blsKeyRegistry,
    [`${c.disputeManager} get_arbiter`]: o.arbiter ?? DEP,
    [`${c.adManager} get_dispute_manager`]: c.disputeManager, [`${c.orderPortal} get_dispute_manager`]: c.disputeManager,
    [`${c.disputeManager} is_escrow`]: true,
    [`${c.merkleManager} is_escrow_appender`]: true,
    [`${c.adManager} fee_config`]: { pool: hex(o.pool ?? DEP), lp_bps: 30, protocol_bps: 20 },
    [`${c.objectionFund} ad_manager`]: c.adManager, [`${c.objectionFund} order_portal`]: c.orderPortal,
    [`${c.objectionFund} get_operator`]: o.operator === undefined ? DEP : o.operator,
  });
  for (const k of TIMELOCKED) s.views[`${c[k]} timelock_active`] = o.active ?? false;
  Object.assign(s.views, o.over ?? {});
  return s;
}

const CLEAN = [
  "DEPLOY_ENV", "STELLAR_CHAIN_ID", "DISPUTE_ARBITER", "PROTOCOL_FEE_POOL", "LP_FEE_BPS", "PROTOCOL_FEE_BPS", "OBJECTION_FUND_OPERATOR", "OBJECTION_FUND_CAPS",
  "ROUTE_MIN_WINDOW_S", "ROUTE_BUFFER_S", "DISPUTE_CHALLENGE_PERIOD_S", "DISPUTE_BOND_FLOOR", "DISPUTE_TOKEN_BONDS", "STELLAR_SEQUENCE_FROM",
];
Object.assign(process.env, {
  PATH: `${path.join(HERE, "helpers", "fake-chain")}:${process.env.PATH}`,
  FAKE_CHAIN_STATE: STATE,
  FAKE_CHAIN_REQUIRE: path.join(HERE, ".."),
  STELLAR_BATCH_DIR: BATCHES,
  STELLAR_SOURCE_ACCOUNT: "deployer",
});
beforeEach(() => {
  fs.rmSync(LOG, { force: true });
  fs.rmSync(BATCHES, { recursive: true, force: true });
  for (const k of CLEAN) delete process.env[k];
  process.env.STELLAR_NETWORK = "local";
});
/** Run with these settings on top of a clean environment. */
function env(vars: Record<string, string>): void {
  Object.assign(process.env, vars);
}
const TESTNET = {
  STELLAR_NETWORK: "testnet", DISPUTE_ARBITER: ARB, PROTOCOL_FEE_POOL: ARB, LP_FEE_BPS: "30", PROTOCOL_FEE_BPS: "20",
  ROUTE_MIN_WINDOW_S: "300", ROUTE_BUFFER_S: "3600", DISPUTE_CHALLENGE_PERIOD_S: "3600", DISPUTE_BOND_FLOOR: "10000000",
};

/** What `fn` printed (log and warn), with its result. */
async function logged<T>(fn: () => Promise<T>): Promise<[T, string[]]> {
  const lines: string[] = [];
  const [log, warn] = [console.log, console.warn];
  console.log = console.warn = (...a: unknown[]) => void lines.push(a.map(String).join(" "));
  try {
    return [await fn(), lines];
  } finally {
    [console.log, console.warn] = [log, warn];
  }
}

let n = 0;
const deploy = (out: string, o: { fund?: boolean; env?: "local" | "testnet" } = {}) =>
  deployCore({ env: o.env ?? "local", ...(o.env === "testnet" ? { chainId: 1000002n } : {}), manifestOut: out, wasmDir: WASM, vkPath: VK, ...(o.fund ? { fund: true } : {}) });
/** A manifest a finished deploy wrote, on a chain that answers as wired. */
async function deployed(o: { fund: boolean; env?: "local" | "testnet" }): Promise<{ out: string; ids: Ids; c: C }> {
  const ids = freshIds();
  const out = path.join(tmp, `m-${n++}.json`);
  st = fresh(ids, o.env ?? "local", o.env === "testnet" ? OPR : DEP);
  save();
  if (o.env === "testnet") env({ ...TESTNET, OBJECTION_FUND_OPERATOR: OPR });
  await logged(() => deploy(out, o));
  fs.rmSync(LOG, { force: true });
  return { out, ids, c: of(ids) };
}

// ── deploy ─────────────────────────────────────────────────────────────

test("deploy --fund creates the fund after the escrows, with the admin, the operator and the two escrows, and records it", async () => {
  const ids = freshIds();
  const c = of(ids);
  const out = path.join(tmp, "with-fund.json");
  st = fresh(ids);
  save();
  const [r, lines] = await logged(() => deploy(out, { fund: true }));
  const made = created();
  const at = (w: string) => made.findIndex((l) => l.startsWith(`deploy ${w} `));
  // Local, no operator named: the deployer. An optional address goes to the CLI quoted.
  assert.equal(made[at("objection_fund.wasm")], `deploy objection_fund.wasm --admin ${DEP} --operator "${DEP}" --ad_manager ${c.adManager} --order_portal ${c.orderPortal}`);
  assert.ok(at("objection_fund.wasm") > at("ad_manager.wasm") && at("objection_fund.wasm") > at("order_portal.wasm"), "after both escrows");
  assert.equal(made.filter((l) => l.startsWith("deploy objection_fund.wasm")).length, 1);
  assert.ok(lines.includes(`  [deploy] ObjectionFund: ${c.objectionFund}`));
  assert.ok(lines.includes(`  [fund] ObjectionFund operator: ${DEP}`));
  assert.ok(!sends().some((l) => l.includes(" set_operator")), "the constructor named the operator: no second call");
  const m = await readManifest(out);
  assert.equal(m.contracts.objectionFund?.address, c.objectionFund);
  assert.equal(r.contracts.objectionFund, c.objectionFund);
  assert.ok(!fs.existsSync(out.replace(/\.json$/, ".deployed-this-run.txt")), "the fund is in the manifest, so the note is gone");
});

test("deploy --fund refuses to create a fund with no operator, on any stack, before anything is sent", async () => {
  for (const e of ["local", "testnet"] as const) {
    const ids = freshIds();
    const out = path.join(tmp, `none-${e}.json`);
    st = fresh(ids, e, OPR);
    save();
    fs.rmSync(LOG, { force: true });
    env(e === "testnet" ? TESTNET : {});
    for (const none of ["none", "None", "null", "0"]) {
      env({ OBJECTION_FUND_OPERATOR: none });
      await assert.rejects(
        deployCore({ env: e, ...(e === "testnet" ? { chainId: 1000002n } : {}), manifestOut: out, wasmDir: WASM, vkPath: VK, fund: true }),
        new RegExp(`OBJECTION_FUND_OPERATOR=${none}: a fund is created with an operator`),
      );
    }
    assert.deepEqual([...sends(), ...created()], [], "nothing sent, nothing created");
    assert.ok(!fs.existsSync(out));
  }
});

test("deploy without --fund creates no fund, says so in one line, and reads no operator", async () => {
  const ids = freshIds();
  const out = path.join(tmp, "no-fund.json");
  st = fresh(ids);
  save();
  // Not an address: it would be refused if it were read.
  env({ OBJECTION_FUND_OPERATOR: "not-an-address" });
  const [r, lines] = await logged(() => deploy(out));
  assert.deepEqual(created().filter((l) => l.includes("objection_fund")), []);
  assert.equal(lines.filter((l) => l.includes("ObjectionFund")).length, 1);
  assert.match(lines.find((l) => l.includes("ObjectionFund"))!, /^ {2}\[skip\] ObjectionFund: not asked for and not in the manifest \(`deploy --fund` creates it\)$/);
  const m = await readManifest(out);
  assert.equal(m.contracts.objectionFund, undefined);
  assert.equal(r.contracts.objectionFund, undefined);
  assert.ok(!calls().some((l) => l.includes(of(ids).objectionFund)), "no call names the fund's id");
});

test("a fund in the manifest is kept by a re-run without --fund: reused, not created again, not listed as replaced", async () => {
  const { out, ids, c } = await deployed({ fund: true });
  st = settled(ids);
  save();
  const [r, lines] = await logged(() => deploy(out));
  assert.deepEqual(created(), [], "nothing is created");
  assert.deepEqual(sends(), [], "nothing is sent");
  assert.ok(lines.includes(`  [reuse] ObjectionFund: ${c.objectionFund}`));
  const m = await readManifest(out);
  assert.equal(m.contracts.objectionFund?.address, c.objectionFund);
  assert.equal(m.replacedContracts, undefined, "nothing is listed as replaced");
  assert.equal(r.contracts.objectionFund, c.objectionFund);
});

test("deploy never changes the operator of a fund that exists: a setting that differs is a note, an unset one is no refusal", async () => {
  const { out, ids, c } = await deployed({ fund: true, env: "testnet" });
  const run = () => logged(() => deploy(out, { env: "testnet" }));
  const note = (onChain: string, named: string) =>
    `  [note] ObjectionFund's operator on chain is ${onChain}, OBJECTION_FUND_OPERATOR is ${named}: deploy does not change the operator of a fund that exists. ` +
    "`fund set-operator --operator <address>` names one, `brake remove-operator` takes it away";
  // The brake took the operator away and the old key is still in the setting: it is not put back.
  st = settled(ids, { env: "testnet", arbiter: ARB, pool: ARB, operator: null });
  save();
  env({ ...TESTNET, OBJECTION_FUND_OPERATOR: OPR });
  let [, lines] = await run();
  assert.deepEqual(sends(), [], "no set_operator, nothing else");
  assert.ok(lines.includes(note("none", OPR)), lines.filter((l) => l.includes("note")).join("|"));
  // Another key on chain than the setting: noted, left alone. Even the admin's own, which a creation would refuse.
  st = settled(ids, { env: "testnet", arbiter: ARB, pool: ARB, operator: MS });
  save();
  for (const named of [OPR, DEP, "none", "not-an-address"]) {
    env({ OBJECTION_FUND_OPERATOR: named });
    [, lines] = await run();
    assert.ok(lines.includes(note(MS, named)), named);
  }
  // The same key: nothing to say. Unset, outside local: no refusal, nothing to say.
  env({ OBJECTION_FUND_OPERATOR: MS });
  [, lines] = await run();
  assert.ok(!lines.some((l) => l.includes("[note]")));
  delete process.env.OBJECTION_FUND_OPERATOR;
  [, lines] = await run();
  assert.ok(!lines.some((l) => l.includes("[note]")));
  assert.ok(lines.includes(`  [reuse] ObjectionFund: ${c.objectionFund}`));
  assert.deepEqual([...sends(), ...created()], [], "none of these runs sent or created anything");
  assert.ok(!calls().some((l) => l.includes(" set_operator")));
});

test("a fund that names other escrows than the manifest's is refused before anything is sent", async () => {
  const { out, ids, c } = await deployed({ fund: true });
  for (const fn of ["ad_manager", "order_portal"]) {
    const other = cid();
    st = settled(ids, { over: { [`${c.objectionFund} ${fn}`]: other } });
    save();
    fs.rmSync(LOG, { force: true });
    await assert.rejects(deploy(out), new RegExp(`stellar-deploy: ObjectionFund ${c.objectionFund} objects on .*${other}.*A fund cannot be moved to new escrows`));
    assert.deepEqual([...sends(), ...created()], [], "nothing sent, nothing created");
  }
  assert.equal((await readManifest(out)).contracts.objectionFund?.address, c.objectionFund, "the manifest is as it was");
});

test("outside local the operator must be named and must not be the admin, refused before anything is sent; no fund, no operator needed", async () => {
  const ids = freshIds();
  const out = path.join(tmp, "testnet.json");
  st = fresh(ids, "testnet", OPR);
  save();
  const run = (fund: boolean) => deployCore({ env: "testnet", chainId: 1000002n, manifestOut: out, wasmDir: WASM, vkPath: VK, ...(fund ? { fund: true } : {}) });
  env(TESTNET);
  await assert.rejects(run(true), /OBJECTION_FUND_OPERATOR is unset for DEPLOY_ENV=testnet/);
  env({ OBJECTION_FUND_OPERATOR: DEP });
  await assert.rejects(run(true), new RegExp(`the operator \\(OBJECTION_FUND_OPERATOR\\) must not be the admin \\(${DEP}\\)`));
  env({ OBJECTION_FUND_OPERATOR: "GNOTANADDRESS" });
  await assert.rejects(run(true), /OBJECTION_FUND_OPERATOR=GNOTANADDRESS is not a Stellar account or contract address/);
  assert.deepEqual([...sends(), ...created()], [], "nothing sent, nothing created");
  assert.ok(!fs.existsSync(out));
  // No fund asked for: the operator is not read, and the deploy finishes without one.
  delete process.env.OBJECTION_FUND_OPERATOR;
  await logged(() => run(false));
  assert.equal((await readManifest(out)).contracts.objectionFund, undefined);
  // Asked for, with an operator that is not the admin: created with it.
  fs.rmSync(LOG, { force: true });
  st = settled(ids, { env: "testnet", arbiter: ARB, pool: ARB });
  st.views[`${of(ids).objectionFund} get_operator`] = OPR;
  save();
  env({ OBJECTION_FUND_OPERATOR: OPR });
  await logged(() => run(true));
  assert.deepEqual(created(), [`deploy objection_fund.wasm --admin ${DEP} --operator "${OPR}" --ad_manager ${of(ids).adManager} --order_portal ${of(ids).orderPortal}`]);
});

test("deploy --fund on a chain already handed over refuses an operator who is that admin, or the one nominated, before anything is sent", async () => {
  const { out, ids, c } = await deployed({ fund: false, env: "testnet" });
  const run = () => deploy(out, { fund: true, env: "testnet" });
  // Every contract answers with the multisig: the new fund goes to it next, so it must not operate.
  st = settled(ids, { env: "testnet", arbiter: ARB, pool: ARB, admin: MS });
  save();
  env({ ...TESTNET, OBJECTION_FUND_OPERATOR: MS });
  await assert.rejects(run(), new RegExp(`the operator \\(OBJECTION_FUND_OPERATOR\\) must not be the admin of MerkleManager \\(${MS}\\)`));
  // Nominated and on record, not yet accepted: the chain still answers with the deployer.
  st = settled(ids, { env: "testnet", arbiter: ARB, pool: ARB });
  save();
  const m = JSON.parse(fs.readFileSync(out, "utf8")) as ChainDeploymentManifest;
  fs.writeFileSync(out, JSON.stringify({ ...m, admin: { current: DEP, pending: MS, nominatedAt: "2027-01-01T00:00:00.000Z" } }, null, 2));
  await assert.rejects(run(), new RegExp(`must not be the nominated admin \\(${MS}\\)`));
  assert.deepEqual([...sends(), ...created()], [], "nothing sent, nothing created");
  assert.equal((await readManifest(out)).contracts.objectionFund, undefined);
  // Another key may operate a fund added after the handover.
  st = settled(ids, { env: "testnet", arbiter: ARB, pool: ARB, admin: MS, operator: OPR });
  save();
  env({ OBJECTION_FUND_OPERATOR: OPR });
  await logged(run);
  assert.deepEqual(created(), [`deploy objection_fund.wasm --admin ${DEP} --operator "${OPR}" --ad_manager ${c.adManager} --order_portal ${c.orderPortal}`]);
});

test("handover --to the fund's operator is refused outside local before any nomination; fund set-operator refuses the nominee", async () => {
  const NEXT = Keypair.random().publicKey();
  const { out, ids, c } = await deployed({ fund: true, env: "testnet" });
  st = settled(ids, { env: "testnet", operator: OPR });
  save();
  await assert.rejects(handover({ to: OPR, manifest: out, chainId: 1000002n }), new RegExp(`handover: --to ${OPR} is the ObjectionFund's operator: .*nothing was sent`));
  assert.deepEqual(sends(), []);
  assert.equal((await readManifest(out)).admin?.pending, undefined, "no nomination recorded");
  // The operator is the chain's answer today, not the setting the fund was created with.
  st = settled(ids, { env: "testnet", operator: NEXT });
  save();
  await assert.rejects(handover({ to: NEXT, manifest: out, chainId: 1000002n }), /is the ObjectionFund's operator/);
  await logged(() => handover({ to: OPR, manifest: out, chainId: 1000002n }));
  assert.equal(sends().filter((l) => l.includes(` transfer_admin --to ${OPR}`)).length, 6);
  // A nominee on the fund becomes its admin by accepting: it is not named operator meanwhile.
  fs.rmSync(LOG, { force: true });
  st = settled(ids, { env: "testnet", operator: NEXT });
  st.instance[c.objectionFund] = { pendadm: OPR };
  save();
  await assert.rejects(fundSetOperator({ manifest: out, operator: OPR }), new RegExp(`must not be the nominated admin \\(${OPR}\\)`));
  assert.deepEqual(sends(), []);
  // On a local stack one key may do everything.
  const l = await deployed({ fund: true });
  st = settled(l.ids, { operator: NEXT });
  save();
  await logged(() => handover({ to: NEXT, manifest: l.out, chainId: 1000001n }));
  assert.equal(sends().filter((l2) => l2.includes(` transfer_admin --to ${NEXT}`)).length, 6);
});

test("fund set-operator names the operator at once, skips the one already there, and under a multisig is a file for it", async () => {
  const { out, ids, c } = await deployed({ fund: true });
  const NEW = Keypair.random().publicKey();
  // No operator (the brake took it), and the delay is on: still sent, never proposed.
  st = settled(ids, { operator: null, active: true });
  save();
  let [r, lines] = await logged(() => fundSetOperator({ manifest: out, operator: NEW }));
  assert.equal(r.sent, true);
  assert.deepEqual(sends(), [`send ${c.objectionFund} set_operator --operator "${NEW}"`]);
  assert.ok(lines.includes(`  [fund-set-operator] ObjectionFund.set_operator(${NEW})`));
  fs.rmSync(LOG, { force: true });
  st = settled(ids, { operator: NEW });
  save();
  [r, lines] = await logged(() => fundSetOperator({ manifest: out, operator: NEW }));
  assert.equal(r.sent, false);
  assert.deepEqual(sends(), []);
  assert.ok(lines.includes(`  [skip] ObjectionFund.set_operator already ${NEW}`));
  // A contract may operate.
  const agent = cid();
  await logged(() => fundSetOperator({ manifest: out, operator: agent }));
  assert.deepEqual(sends(), [`send ${c.objectionFund} set_operator --operator "${agent}"`]);
  // After a handover: one unsigned transaction for the admin, nothing sent.
  fs.rmSync(LOG, { force: true });
  st = settled(ids, { operator: OPR, admin: MS });
  save();
  [r] = await logged(() => fundSetOperator({ manifest: out, operator: NEW }));
  assert.equal(r.sent, false);
  assert.equal(r.acting?.described.length, 1);
  assert.deepEqual(sends(), []);
  const [d] = batchDirs();
  const files = fs.readdirSync(path.join(BATCHES, d!)).filter((f) => f.endsWith(".xdr"));
  assert.deepEqual(files, ["01-ObjectionFund-set_operator.xdr"]);
  const e = decodeEnvelope(fs.readFileSync(path.join(BATCHES, d!, files[0]!), "utf8").trim());
  assert.deepEqual([e.source, e.contractId, e.fn], [MS, c.objectionFund, "set_operator"]);
  assert.ok(calls().some((l) => l === `build ${MS} ${c.objectionFund} set_operator --operator "${NEW}"`), "built with the new operator");
});

test("fund set-operator refuses before sending: no fund, not an address, and outside local the fund's own admin", async () => {
  const none = await deployed({ fund: false });
  await assert.rejects(fundSetOperator({ manifest: none.out, operator: OPR }), /the manifest has no ObjectionFund/);
  const { out, ids } = await deployed({ fund: true, env: "testnet" });
  st = settled(ids, { env: "testnet", operator: null, admin: MS });
  save();
  for (const bad of ["GNOTANADDRESS", ""]) {
    await assert.rejects(fundSetOperator({ manifest: out, operator: bad }), /is not a Stellar account or contract address/);
  }
  // "No operator" is the brake's to do, and the refusal says so.
  for (const none of ["none", "NONE", "null", "0"]) {
    await assert.rejects(fundSetOperator({ manifest: out, operator: none }), /names no operator\. To take the operator away: brake remove-operator/);
  }
  // The admin the chain names (it was handed over), not the deployer in the manifest.
  await assert.rejects(fundSetOperator({ manifest: out, operator: MS }), new RegExp(`must not be the admin \\(${MS}\\)`));
  assert.deepEqual(sends(), []);
  assert.deepEqual(batchDirs(), [], "and nothing is written for the admin");
  // The deployer is no longer the admin there: it may operate.
  const [r] = await logged(() => fundSetOperator({ manifest: out, operator: DEP }));
  assert.equal(r.acting?.described.length, 1);
  // On a local stack the admin may be the operator: one key does everything there.
  const l = await deployed({ fund: true });
  st = settled(l.ids, { operator: null });
  save();
  assert.equal((await logged(() => fundSetOperator({ manifest: l.out, operator: DEP })))[0].sent, true);
});

test("a fund added to a chain whose delay is already on is activated in the same run", async () => {
  const { out, ids, c } = await deployed({ fund: false });
  const m = JSON.parse(fs.readFileSync(out, "utf8")) as ChainDeploymentManifest;
  m.timelock = { activatedAt: "2027-01-01T00:00:00.000Z" };
  fs.writeFileSync(out, JSON.stringify(m, null, 2));
  st = settled(ids, { active: true, over: { [`${c.objectionFund} timelock_active`]: false } });
  save();
  const [r, lines] = await logged(() => deploy(out, { fund: true }));
  assert.deepEqual(created().map((l) => l.split(" ")[1]), ["objection_fund.wasm"]);
  assert.deepEqual(sends(), [`send ${c.objectionFund} activate_timelock`]);
  assert.deepEqual(r.activatedNow, ["ObjectionFund"]);
  assert.ok(lines.includes("  [timelock] ObjectionFund.activate_timelock() (the chain is activated)"));
  // A chain not activated: the new fund stays in setup.
  const b = await deployed({ fund: false });
  st = settled(b.ids);
  save();
  assert.deepEqual((await logged(() => deploy(b.out, { fund: true })))[0].activatedNow, []);
  assert.ok(!sends().some((l) => l.includes("activate_timelock")));
});

// ── timelock, brake, handover, rent ────────────────────────────────────

test("timelock activate outside local needs no fund, and switches the fund's delay on when there is one", async () => {
  const a = await deployed({ fund: false, env: "testnet" });
  st = settled(a.ids, { env: "testnet" });
  save();
  let r = await timelockActivate({ manifest: a.out });
  assert.deepEqual(r.activated, ["AdManager", "OrderPortal", "MerkleManager", "DisputeManager", "BLSKeyRegistry"]);
  assert.ok((await readManifest(a.out)).timelock?.activatedAt, "recorded as activated");
  fs.rmSync(LOG, { force: true });
  const b = await deployed({ fund: true, env: "testnet" });
  st = settled(b.ids, { env: "testnet" });
  save();
  r = await timelockActivate({ manifest: b.out });
  assert.deepEqual(r.activated, ["AdManager", "OrderPortal", "MerkleManager", "DisputeManager", "BLSKeyRegistry", "ObjectionFund"]);
  assert.equal(sends().at(-1), `send ${b.c.objectionFund} activate_timelock`);
});

test("brake all-stop pauses the rest and leaves the fund running, saying so; by name the fund is still paused", async () => {
  const a = await deployed({ fund: true });
  st = settled(a.ids);
  save();
  let [r, lines] = await logged(() => stellarBrake({ manifest: a.out, verb: "all-stop" }));
  assert.equal(r.sent, 3);
  assert.deepEqual(sends(), [a.c.adManager, a.c.orderPortal, a.c.blsKeyRegistry].map((id) => `send ${id} pause`));
  assert.ok(!calls().some((l) => l.includes(a.c.objectionFund)), "the fund is not read or sent to");
  assert.ok(lines.includes("  [skip] ObjectionFund is left running on purpose, so it can still object while refunds run (`brake pause --contract ObjectionFund` stops it)"));
  fs.rmSync(LOG, { force: true });
  [r] = await logged(() => stellarBrake({ manifest: a.out, verb: "pause", contract: "ObjectionFund" }));
  assert.deepEqual(sends(), [`send ${a.c.objectionFund} pause`]);
  fs.rmSync(LOG, { force: true });
  const b = await deployed({ fund: false });
  st = settled(b.ids);
  save();
  [r, lines] = await logged(() => stellarBrake({ manifest: b.out, verb: "all-stop" }));
  assert.equal(r.sent, 3);
  assert.deepEqual(sends(), [b.c.adManager, b.c.orderPortal, b.c.blsKeyRegistry].map((id) => `send ${id} pause`));
  assert.ok(lines.includes("  [skip] ObjectionFund is not deployed on this chain"));
  // Named outright, a fund that is not there is an error, not a skip.
  await assert.rejects(stellarBrake({ manifest: b.out, verb: "pause", contract: "ObjectionFund" }), /the manifest has no ObjectionFund/);
});

test("brake remove-operator takes the operator away at once; none to remove is a skip; under a multisig it is a file for it", async () => {
  const { out, ids, c } = await deployed({ fund: true });
  // The delay is on: a brake is still sent, never proposed.
  st = settled(ids, { operator: OPR, active: true });
  save();
  let [r, lines] = await logged(() => stellarBrake({ manifest: out, verb: "remove-operator" }));
  assert.equal(r.sent, 1);
  assert.deepEqual(sends(), [`send ${c.objectionFund} set_operator`], "set_operator with no operator: None");
  assert.ok(lines.includes("  [brake-remove-operator] ObjectionFund.set_operator(none)"));
  fs.rmSync(LOG, { force: true });
  st = settled(ids, { operator: null });
  save();
  [r, lines] = await logged(() => stellarBrake({ manifest: out, verb: "remove-operator" }));
  assert.equal(r.sent, 0);
  assert.deepEqual(sends(), []);
  assert.ok(lines.includes("  [skip] ObjectionFund has no operator"));
  // The admin is another account: one unsigned transaction for it, nothing sent.
  st = settled(ids, { operator: OPR, admin: MS });
  save();
  [r] = await logged(() => stellarBrake({ manifest: out, verb: "remove-operator" }));
  assert.equal(r.acting.described.length, 1);
  assert.deepEqual(sends(), []);
  const [d] = batchDirs();
  const files = fs.readdirSync(path.join(BATCHES, d!)).filter((f) => f.endsWith(".xdr"));
  assert.deepEqual(files, ["01-ObjectionFund-set_operator.xdr"]);
  const e = decodeEnvelope(fs.readFileSync(path.join(BATCHES, d!, files[0]!), "utf8").trim());
  assert.deepEqual([e.source, e.contractId, e.fn], [MS, c.objectionFund, "set_operator"]);
  // A chain with no fund has no operator to remove.
  const b = await deployed({ fund: false });
  await assert.rejects(stellarBrake({ manifest: b.out, verb: "remove-operator" }), /the manifest has no ObjectionFund/);
});

test("handover walks the fund when the chain has one, and only then", async () => {
  const NEXT = Keypair.random().publicKey();
  const a = await deployed({ fund: true });
  st = settled(a.ids);
  save();
  await logged(() => handover({ to: NEXT, manifest: a.out, chainId: 1000001n }));
  const moved = sends().filter((l) => l.includes(` transfer_admin --to ${NEXT}`)).map((l) => l.split(" ")[1]);
  assert.deepEqual(moved, [a.c.merkleManager, a.c.adManager, a.c.orderPortal, a.c.blsKeyRegistry, a.c.disputeManager, a.c.objectionFund]);
  fs.rmSync(LOG, { force: true });
  const b = await deployed({ fund: false });
  st = settled(b.ids);
  save();
  await logged(() => handover({ to: NEXT, manifest: b.out, chainId: 1000001n }));
  assert.equal(sends().filter((l) => l.includes(" transfer_admin ")).length, 5);
  assert.ok(!calls().some((l) => l.includes(b.c.objectionFund)));
});

test("rent walks a manifest's fund by name, with its code", async () => {
  const { out, c } = await deployed({ fund: true });
  const m = await readManifest(out);
  const got = manifestContracts(m);
  assert.equal(got.find((x) => x.id === c.objectionFund)?.name, "ObjectionFund");
  const code = "ab".repeat(32);
  assert.ok(codeEntries(m, new Map([[c.objectionFund, code]])).some((e) => e.id === code && e.name === "code of ObjectionFund"));
});

// ── the fund's timelocked calls, as the contract keys them ─────────────

test("set_caps and withdraw are encoded with the contract's own argument types", () => {
  const [token, to] = [cid(), Keypair.random().publicKey()];
  const u128 = (v: string) => nativeToScVal(BigInt(v), { type: "u128" });
  const idOf = (fn: string, args: xdr.ScVal[]) =>
    createHash("sha256").update(xdr.ScVal.scvVec([xdr.ScVal.scvSymbol(fn), xdr.ScVal.scvVec(args)]).toXDR()).digest("hex");
  const caps = encodeCall("ObjectionFund", "set_caps", { token, per_objection: "10000000", per_day: "340282366920938463463374607431768211455" });
  assert.equal(caps.id, idOf("set_caps", [new Address(token).toScVal(), u128("10000000"), u128("340282366920938463463374607431768211455")]));
  const w = encodeCall("ObjectionFund", "withdraw", { token, to, amount: "5" });
  assert.equal(w.id, idOf("withdraw", [new Address(token).toScVal(), new Address(to).toScVal(), u128("5")]));
  assert.throws(() => encodeCall("ObjectionFund", "set_operator", { operator: to }), /not a timelocked setter/);
  assert.throws(() => encodeCall("ObjectionFund", "set_caps", { token, per_objection: "1" }), /needs --per_day/);
});

// ── the settings, with no chain ────────────────────────────────────────

test("OBJECTION_FUND_OPERATOR: required outside local, the deployer on local, never the admin outside local", () => {
  assert.equal(fundOperatorFromEnv("local", DEP, {}), DEP);
  assert.equal(fundOperatorFromEnv("local", DEP, { OBJECTION_FUND_OPERATOR: OPR }), OPR);
  assert.equal(fundOperatorFromEnv("testnet", DEP, { OBJECTION_FUND_OPERATOR: OPR }), OPR);
  assert.equal(fundOperatorFromEnv("mainnet", DEP, { OBJECTION_FUND_OPERATOR: cid() }).startsWith("C"), true, "a contract may operate");
  assert.throws(() => fundOperatorFromEnv("testnet", DEP, {}), /OBJECTION_FUND_OPERATOR/);
  assert.throws(() => fundOperatorFromEnv("testnet", DEP, { OBJECTION_FUND_OPERATOR: "" }), /OBJECTION_FUND_OPERATOR/);
  assert.throws(() => fundOperatorFromEnv("mainnet", DEP, { OBJECTION_FUND_OPERATOR: DEP }), /must not be the admin/);
  assert.throws(() => fundOperatorFromEnv("local", DEP, { OBJECTION_FUND_OPERATOR: "nope" }), /is not a Stellar account or contract address/);
  // "No operator" is refused everywhere: a fund is created with one.
  for (const e of ["local", "testnet", "mainnet"] as const) assert.throws(() => fundOperatorFromEnv(e, DEP, { OBJECTION_FUND_OPERATOR: "none" }), /a fund is created with an operator/);
});

test("OBJECTION_FUND_CAPS: whole base units as strings per pairKey, a day's cap not under one objection's", () => {
  assert.deepEqual(fundCapsFromEnv({}), {});
  assert.deepEqual(fundCapsFromEnv({ OBJECTION_FUND_CAPS: " " }), {});
  assert.deepEqual(fundCapsFromEnv({ OBJECTION_FUND_CAPS: '{"xlm":{"perObjection":"5","perDay":"50"}}' }), { xlm: { perObjection: "5", perDay: "50" } });
  assert.deepEqual(fundCapsFromEnv({ OBJECTION_FUND_CAPS: '{"xlm":{"perObjection":"0","perDay":"0"}}' }), { xlm: { perObjection: "0", perDay: "0" } }, "zero closes a token");
  for (const [raw, why] of [
    ["nope", /is not JSON/],
    ["[]", /must be an object keyed by pairKey/],
    ['{"xlm":{"perObjection":5,"perDay":"50"}}', /\["xlm"\] is invalid \(perObjection: 5\)/],
    ['{"xlm":{"perObjection":"5"}}', /perDay: undefined/],
    ['{"xlm":{"perObjection":"5.5","perDay":"50"}}', /perObjection: "5\.5"/],
    ['{"xlm":{"perObjection":"-1","perDay":"50"}}', /perObjection: "-1"/],
    ['{"xlm":{"perObjection":"05","perDay":"50"}}', /perObjection: "05"/],
    ['{"xlm":{"perObjection":"5","perDay":"4"}}', /perDay 4 is under perObjection 5/],
    ['{"xlm":{"perObjection":"5","perDay":"50","perWeek":"1"}}', /unknown field perWeek/],
    ['{"xlm":null}', /perObjection: undefined/],
    // One over what a u128 holds: the contract could not take it, so it is refused here.
    [`{"xlm":{"perObjection":"5","perDay":"${2n ** 128n}"}}`, /perDay 340282366920938463463374607431768211456 is over the largest amount the contract holds, 340282366920938463463374607431768211455/],
    [`{"xlm":{"perObjection":"${2n ** 128n}","perDay":"${2n ** 128n}"}}`, /perObjection 340282366920938463463374607431768211456 is over the largest amount/],
  ] as const) {
    assert.throws(() => fundCapsFromEnv({ OBJECTION_FUND_CAPS: raw }), why, raw);
  }
  const max = (2n ** 128n - 1n).toString();
  assert.deepEqual(fundCapsFromEnv({ OBJECTION_FUND_CAPS: `{"xlm":{"perObjection":"${max}","perDay":"${max}"}}` }), { xlm: { perObjection: max, perDay: max } }, "the largest u128 is allowed");
});

test("the bond tokens of a route, their caps by name, and the plan: named wins, local gets a default, elsewhere a missing one refuses", () => {
  const [wn, usdc] = [cid(), cid()];
  const xlm = { pairKey: "xlm", kind: "NATIVE", address: wn };
  const usd = { pairKey: "usdc", kind: "SEP41", address: usdc };
  // No token bond: every route posts the flat floor, in the wrapped native token.
  assert.deepEqual(bondTokensOf([xlm, usd], {}, wn, "7", "xlm"), [{ token: wn, pairKey: "xlm", oneBond: "7" }]);
  // A token bond: that token is its own bond token; the native coin's is the wrapped native contract.
  assert.deepEqual(bondTokensOf([xlm, usd], { xlm: { minBond: "500" }, usdc: { minBond: "90" } }, wn, "7", "xlm"), [
    { token: wn, pairKey: "xlm", oneBond: "500" },
    { token: usdc, pairKey: "usdc", oneBond: "90" },
  ]);
  // One with, one without: the native token carries the larger of its two bonds.
  assert.deepEqual(bondTokensOf([usd, xlm], { xlm: { minBond: "3" } }, wn, "7", "xlm"), [{ token: wn, pairKey: "xlm", oneBond: "7" }]);
  assert.deepEqual(bondTokensOf([], {}, wn, "7", "xlm"), []);

  const named = fundCapsByToken({ xlm: { perObjection: "9", perDay: "90" }, usdc: { perObjection: "1", perDay: "2" } }, [xlm, usd], wn);
  assert.deepEqual([...named], [[wn, { perObjection: "9", perDay: "90" }], [usdc, { perObjection: "1", perDay: "2" }]]);
  assert.throws(() => fundCapsByToken({ usdt: { perObjection: "1", perDay: "2" } }, [xlm, usd], wn), /names "usdt", which is no token in the local manifest \(xlm, usdc\)/);
  // "native" names the wrapped native token, listed or not; naming it twice is refused.
  assert.deepEqual([...fundCapsByToken({ native: { perObjection: "1", perDay: "2" } }, [usd], wn)], [[wn, { perObjection: "1", perDay: "2" }]]);
  assert.deepEqual([...fundCapsByToken({ native: { perObjection: "1", perDay: "2" } }, [xlm, usd], wn)], [[wn, { perObjection: "1", perDay: "2" }]]);
  assert.throws(() => fundCapsByToken({ xlm: { perObjection: "1", perDay: "2" }, native: { perObjection: "1", perDay: "2" } }, [xlm], wn), /names the wrapped native token twice/);

  const bonds = [{ token: wn, pairKey: "xlm", oneBond: "7" }, { token: usdc, pairKey: "usdc", oneBond: "90" }];
  assert.deepEqual(fundCapsPlan(bonds, new Map(), "local").map((p) => [p.pairKey, p.caps, p.source]), [
    ["xlm", { perObjection: "7", perDay: "70" }, "local default"],
    ["usdc", { perObjection: "90", perDay: "900" }, "local default"],
  ]);
  assert.deepEqual(fundCapsPlan(bonds, named, "testnet").map((p) => [p.pairKey, p.caps, p.source]), [
    ["xlm", { perObjection: "9", perDay: "90" }, "override"],
    ["usdc", { perObjection: "1", perDay: "2" }, "override"],
  ]);
  for (const e of ["testnet", "mainnet"]) {
    assert.throws(() => fundCapsPlan(bonds, new Map([[wn, { perObjection: "9", perDay: "90" }]]), e), new RegExp(`OBJECTION_FUND_CAPS names no caps for "usdc" \\(${usdc}\\).*env=${e}`));
  }
  assert.deepEqual(fundCapsPlan([], new Map(), "mainnet"), [], "no bond token, nothing to name");
});

test("a lowering is when neither number rises", () => {
  const c = (perObjection: string, perDay: string) => ({ perObjection, perDay });
  assert.equal(isLowering(c("10", "100"), c("9", "100")), true);
  assert.equal(isLowering(c("10", "100"), c("10", "99")), true);
  assert.equal(isLowering(c("10", "100"), c("0", "0")), true);
  assert.equal(isLowering(c("10", "100"), c("11", "100")), false);
  assert.equal(isLowering(c("10", "100"), c("9", "101")), false, "one down, one up: it waits");
  assert.equal(isLowering(c("9", "100"), c("10", "100")), false, "numbers, not strings: 10 is over 9");
});

// ── link ───────────────────────────────────────────────────────────────

const PEER_ID = "11155111";
/** A local manifest with the fund, a peer routing the same tokens, and a chain that answers link's reads. */
function route(o: { env?: "local" | "testnet"; fund?: boolean; usdc?: boolean; caps?: [string, string]; balance?: string; operator?: string | null; admin?: string; fundActive?: boolean } = {}) {
  const e = o.env ?? "local";
  const ids = freshIds();
  const c = of(ids);
  const usdc = cid();
  const tokens = [
    { pairKey: "xlm", symbol: "XLM", name: "xlm", contractId: c.wNativeToken, kind: "NATIVE" as const, decimals: 7 },
    ...(o.usdc ? [{ pairKey: "usdc", symbol: "USDC", name: "usdc", contractId: usdc, kind: "SEP41" as const, decimals: 6 }] : []),
  ];
  const { objectionFund, ...rest } = c;
  const chainId = e === "local" ? 1000001n : 1000002n;
  const local = path.join(tmp, `l-${n++}.json`);
  fs.writeFileSync(local, JSON.stringify(buildManifest({
    chainName: "s", chainId, env: e, commit: "unknown", deployer: DEP, contracts: o.fund === false ? rest : c, tokens,
  }), null, 2));
  const p = of(freshIds());
  const peer = path.join(tmp, `p-${n++}.json`);
  fs.writeFileSync(peer, JSON.stringify(buildManifest({
    chainName: "p", chainId: BigInt(PEER_ID), env: e, commit: "unknown", deployer: DEP,
    contracts: { verifier: p.verifier, merkleManager: p.merkleManager, wNativeToken: p.wNativeToken, adManager: p.adManager, orderPortal: p.orderPortal },
    tokens: tokens.map((t) => ({ ...t, contractId: cid(), kind: "SEP41" as const })),
  }), null, 2));
  st = settled(ids, { env: e, operator: o.operator === undefined ? OPR : o.operator, admin: o.admin });
  Object.assign(st.views, {
    [`${c.adManager} root_verifier`]: c.counterpartyVerifier, [`${c.orderPortal} root_verifier`]: c.counterpartyVerifier,
    [`${c.adManager} token_route`]: null, [`${c.orderPortal} token_route`]: null,
    [`${c.disputeManager} bond_config`]: null,
    [`${c.objectionFund} caps`]: { per_objection: o.caps?.[0] ?? "0", per_day: o.caps?.[1] ?? "0" },
    [`${c.objectionFund} balance`]: o.balance ?? "0",
    [`${c.objectionFund} timelock_active`]: o.fundActive ?? false,
    [`${c.objectionFund} timelock_eta`]: 0,
  });
  save();
  return { local, peer, c, usdc, chainId, run: () => logged(() => link({ localManifest: local, peerManifest: peer, localChainId: chainId })) };
}
const fundSends = (fund: string) => sends().filter((l) => l.startsWith(`send ${fund} `));

test("link sets the fund's caps for the route's bond token: a local default with none named, and the named ones", async () => {
  env({ DISPUTE_BOND_FLOOR: "10000000" });
  let r = route();
  let [res, lines] = await r.run();
  // One bond per objection, ten a day; printed before the first send.
  assert.ok(lines.includes("  [caps] xlm: 10000000 per objection, 100000000 per day (raw), local default"));
  assert.ok(lines.findIndex((l) => l.includes("[caps] xlm")) < lines.findIndex((l) => l.includes("[link] ")), "the plan is printed before anything is sent");
  assert.deepEqual(fundSends(r.c.objectionFund), [`send ${r.c.objectionFund} set_caps --token ${r.c.wNativeToken} --per_objection 10000000 --per_day 100000000`]);
  assert.equal(res.fundTxs, 1);
  assert.ok(lines.includes("  [check] ObjectionFund names this chain's AdManager and OrderPortal"));
  assert.ok(lines.includes(`  [check] ObjectionFund operator: ${OPR}`));
  // Caps are the chain's to hold: the manifest records none.
  assert.ok(!fs.readFileSync(r.local, "utf8").includes("perObjection"));
  fs.rmSync(LOG, { force: true });
  env({ OBJECTION_FUND_CAPS: '{"xlm":{"perObjection":"20000000","perDay":"60000000"}}' });
  r = route();
  [res, lines] = await r.run();
  assert.ok(lines.includes("  [caps] xlm: 20000000 per objection, 60000000 per day (raw), override"));
  assert.deepEqual(fundSends(r.c.objectionFund), [`send ${r.c.objectionFund} set_caps --token ${r.c.wNativeToken} --per_objection 20000000 --per_day 60000000`]);
});

test("link skips caps the chain already holds, sends the fund no money, and warns when it cannot cover one bond", async () => {
  env({ DISPUTE_BOND_FLOOR: "10000000" });
  let r = route({ caps: ["10000000", "100000000"], balance: "9999999" });
  let [res, lines] = await r.run();
  assert.ok(lines.includes('  [skip] ObjectionFund.set_caps("xlm") already set'));
  assert.deepEqual(fundSends(r.c.objectionFund), []);
  assert.equal(res.fundTxs, 0);
  assert.ok(lines.includes('  [fund] WARNING: ObjectionFund holds 9999999 of "xlm" (raw), under one bond (10000000): it cannot object on this route until someone funds it'));
  assert.ok(!sends().some((l) => / (transfer|mint|deposit) /.test(l)), "no payment of any kind");
  fs.rmSync(LOG, { force: true });
  r = route({ caps: ["10000000", "100000000"], balance: "35000000" });
  [res, lines] = await r.run();
  assert.ok(lines.includes('  [fund] ObjectionFund holds 35000000 of "xlm" (raw): 3 bond(s) of 10000000'));
  assert.ok(!lines.some((l) => l.includes("WARNING")));
});

test("the local default only fills empty caps: ones already on chain are kept, and named ones still replace them", async () => {
  env({ DISPUTE_BOND_FLOOR: "10000000" });
  let r = route({ caps: ["5", "6"] });
  let [res, lines] = await r.run();
  assert.deepEqual(fundSends(r.c.objectionFund), []);
  assert.equal(res.fundTxs, 0);
  assert.ok(lines.includes('  [keep] ObjectionFund caps for "xlm": 5 per objection, 6 per day (on chain; the local default only fills empty caps)'));
  fs.rmSync(LOG, { force: true });
  env({ OBJECTION_FUND_CAPS: '{"native":{"perObjection":"7","perDay":"8"}}' });
  r = route({ caps: ["5", "6"] });
  [res, lines] = await r.run();
  assert.deepEqual(fundSends(r.c.objectionFund), [`send ${r.c.objectionFund} set_caps --token ${r.c.wNativeToken} --per_objection 7 --per_day 8`]);
  assert.ok(!lines.some((l) => l.includes("[keep]")));
});

test("under the delay a lowering of the caps is sent at once; a raise, or one number up and one down, is proposed", async () => {
  env({ DISPUTE_BOND_FLOOR: "10000000", OBJECTION_FUND_CAPS: '{"xlm":{"perObjection":"10000000","perDay":"100000000"}}' });
  const want = "--per_objection 10000000 --per_day 100000000";
  let r = route({ fundActive: true, caps: ["10000001", "100000000"] });
  let [res, lines] = await r.run();
  assert.deepEqual(fundSends(r.c.objectionFund), [`send ${r.c.objectionFund} set_caps --token ${r.c.wNativeToken} ${want}`]);
  assert.deepEqual(res.pending, []);
  assert.ok(lines.some((l) => l.includes("[link] ObjectionFund.set_caps") && l.endsWith("- a lowering, at once")));
  for (const have of [["9999999", "100000000"], ["10000000", "99999999"], ["10000001", "99999999"], ["0", "0"]] as [string, string][]) {
    fs.rmSync(LOG, { force: true });
    r = route({ fundActive: true, caps: have });
    [res, lines] = await r.run();
    const enc = encodeCall("ObjectionFund", "set_caps", { token: r.c.wNativeToken, per_objection: "10000000", per_day: "100000000" });
    // The caps as they are go first (a lowering to the contract: it voids any raise waiting for the token), then the proposal.
    assert.deepEqual(fundSends(r.c.objectionFund), [
      `send ${r.c.objectionFund} set_caps --token ${r.c.wNativeToken} --per_objection ${have[0]} --per_day ${have[1]}`,
      `send ${r.c.objectionFund} propose_action --fn_name set_caps --args ${enc.argsXdr}`,
    ], `from ${have}`);
    assert.deepEqual(res.pending.map((p) => [p.label, p.fn, p.id]), [["ObjectionFund", "set_caps", enc.id]]);
    assert.equal(res.fundTxs, 0, "proposed, not set");
  }
  // The delay off: a raise is sent as it is.
  fs.rmSync(LOG, { force: true });
  r = route({ caps: ["1", "1"] });
  [res] = await r.run();
  assert.deepEqual(fundSends(r.c.objectionFund), [`send ${r.c.objectionFund} set_caps --token ${r.c.wNativeToken} ${want}`]);
});

/** The fund's storage as the contract keeps it: a proposal `(eta, epoch, proposed at)`, and when the token's brake was last pulled. */
function stored(fund: string, token: string, id: string, proposedAt: number, braked?: number): Record<string, Record<string, string>> {
  const u64 = (v: number) => nativeToScVal(BigInt(v), { type: "u64" });
  const key = (name: string, bytes: Buffer) => xdr.ScVal.scvVec([xdr.ScVal.scvSymbol(name), xdr.ScVal.scvBytes(bytes)]).toXDR("base64");
  const brake = createHash("sha256").update(xdr.ScVal.scvVec([xdr.ScVal.scvSymbol("set_caps"), new Address(token).toScVal()]).toXDR()).digest();
  return {
    [fund]: {
      [key("tleta", Buffer.from(id, "hex"))]: xdr.ScVal.scvVec([u64(proposedAt + 86400), xdr.ScVal.scvU32(0), u64(proposedAt)]).toXDR("base64"),
      ...(braked === undefined ? {} : { [key("tlbrake", brake)]: u64(braked).toXDR("base64") }),
    },
  };
}

test("a raise that waits is left to wait; one a later lowering voided is cancelled and proposed again, or under a multisig its cancel is written", async () => {
  env({ DISPUTE_BOND_FLOOR: "10000000", OBJECTION_FUND_CAPS: '{"xlm":{"perObjection":"10000000","perDay":"100000000"}}' });
  const waiting = (o: { admin?: string } = {}) => {
    const r = route({ fundActive: true, caps: ["5", "6"], ...o });
    const enc = encodeCall("ObjectionFund", "set_caps", { token: r.c.wNativeToken, per_objection: "10000000", per_day: "100000000" });
    st.views[`${r.c.objectionFund} timelock_eta`] = 1_900_086_400;
    return { ...r, enc };
  };
  // Proposed after the last lowering (or with none ever): it waits, and nothing is sent to the fund.
  for (const braked of [undefined, 1_899_999_999]) {
    fs.rmSync(LOG, { force: true });
    const r = waiting();
    st.persistent = stored(r.c.objectionFund, r.c.wNativeToken, r.enc.id, 1_900_000_000, braked);
    save();
    const [res, lines] = await r.run();
    assert.deepEqual(fundSends(r.c.objectionFund), [], `brake at ${braked}`);
    assert.deepEqual(res.pending.map((p) => [p.fn, p.id, p.proposedNow]), [["set_caps", r.enc.id, false]]);
    assert.ok(!lines.some((l) => l.includes("voided")));
  }
  // A lowering at or after the proposal voided it: cancel, the caps as they are, then the proposal again.
  for (const braked of [1_900_000_000, 1_900_000_500]) {
    fs.rmSync(LOG, { force: true });
    const r = waiting();
    st.persistent = stored(r.c.objectionFund, r.c.wNativeToken, r.enc.id, 1_900_000_000, braked);
    st.onSend = { [`${r.c.objectionFund} cancel_action`]: { [`${r.c.objectionFund} timelock_eta`]: 0 } };
    save();
    const [res, lines] = await r.run();
    assert.deepEqual(fundSends(r.c.objectionFund), [
      `send ${r.c.objectionFund} cancel_action --id ${r.enc.id}`,
      `send ${r.c.objectionFund} set_caps --token ${r.c.wNativeToken} --per_objection 5 --per_day 6`,
      `send ${r.c.objectionFund} propose_action --fn_name set_caps --args ${r.enc.argsXdr}`,
    ], `brake at ${braked}`);
    assert.ok(lines.includes(`  [caps] "xlm": the waiting raise ${r.enc.id} was voided by a later lowering and can never run: cancel, then propose again`));
    assert.deepEqual(res.pending.map((p) => [p.fn, p.id, p.proposedNow]), [["set_caps", r.enc.id, true]]);
  }
  // The admin is another account: the cancel is written for it, and the raise is proposed by the run after.
  fs.rmSync(LOG, { force: true });
  const r = waiting({ admin: MS });
  st.persistent = stored(r.c.objectionFund, r.c.wNativeToken, r.enc.id, 1_900_000_000, 1_900_000_500);
  save();
  const [res, lines] = await r.run();
  assert.deepEqual(fundSends(r.c.objectionFund), []);
  assert.deepEqual(res.described.filter((d) => d.contractId === r.c.objectionFund).map((d) => [d.fn, d.args]), [["cancel_action", ["--id", r.enc.id]]]);
  assert.ok(lines.includes('  [caps] "xlm": re-run link once the admin has sent the cancel; the raise is proposed again then'));
  assert.deepEqual(res.pending.filter((p) => p.contractId === r.c.objectionFund), []);
});

test("under a multisig a new raise is two files in order: the caps as they are, then the proposal", async () => {
  env({ DISPUTE_BOND_FLOOR: "10000000", OBJECTION_FUND_CAPS: '{"xlm":{"perObjection":"10000000","perDay":"100000000"}}' });
  const r = route({ fundActive: true, caps: ["5", "6"], admin: MS });
  const enc = encodeCall("ObjectionFund", "set_caps", { token: r.c.wNativeToken, per_objection: "10000000", per_day: "100000000" });
  const [res] = await r.run();
  assert.deepEqual(fundSends(r.c.objectionFund), []);
  assert.deepEqual(res.described.filter((d) => d.contractId === r.c.objectionFund).map((d) => [d.fn, d.args]), [
    ["set_caps", ["--token", r.c.wNativeToken, "--per_objection", "5", "--per_day", "6"]],
    ["propose_action", ["--fn_name", "set_caps", "--args", enc.argsXdr]],
  ]);
});

test("outside local, link refuses before anything is sent when a token a bond can be posted in has no caps", async () => {
  // Outside local every routed token posts its bond in itself: XLM in the wrapped native token, USDC in USDC.
  env({ ...TESTNET, OBJECTION_FUND_OPERATOR: OPR });
  let r = route({ env: "testnet", usdc: true });
  await assert.rejects(r.run(), /OBJECTION_FUND_CAPS names no caps for "xlm" \(C\w+\), "usdc" \(C\w+\)/);
  env({ OBJECTION_FUND_CAPS: '{"xlm":{"perObjection":"500000000","perDay":"5000000000"}}' });
  r = route({ env: "testnet", usdc: true });
  await assert.rejects(r.run(), new RegExp(`OBJECTION_FUND_CAPS names no caps for "usdc" \\(${r.usdc}\\)`));
  env({ OBJECTION_FUND_CAPS: '{"xlm":{"perObjection":"500000000"}}' });
  await assert.rejects(route({ env: "testnet" }).run(), /OBJECTION_FUND_CAPS\["xlm"\] is invalid/);
  env({ OBJECTION_FUND_CAPS: '{"usdt":{"perObjection":"1","perDay":"1"}}' });
  await assert.rejects(route({ env: "testnet" }).run(), /names "usdt", which is no token in the local manifest/);
  assert.deepEqual(sends(), [], "nothing was sent by any of them");
  // Both named: each bond token gets its caps.
  env({ OBJECTION_FUND_CAPS: '{"xlm":{"perObjection":"500000000","perDay":"5000000000"},"usdc":{"perObjection":"10000000","perDay":"30000000"}}' });
  r = route({ env: "testnet", usdc: true });
  await r.run();
  assert.deepEqual(fundSends(r.c.objectionFund), [
    `send ${r.c.objectionFund} set_caps --token ${r.c.wNativeToken} --per_objection 500000000 --per_day 5000000000`,
    `send ${r.c.objectionFund} set_caps --token ${r.usdc} --per_objection 10000000 --per_day 30000000`,
  ]);
});

test("link checks the fund before sending: other escrows are refused, an operator who is the admin is refused outside local, none is a warning", async () => {
  env({ DISPUTE_BOND_FLOOR: "10000000" });
  let r = route();
  const other = cid();
  st.views[`${r.c.objectionFund} order_portal`] = other;
  save();
  await assert.rejects(r.run(), new RegExp(`link: ObjectionFund ${r.c.objectionFund} objects on .*${other}.*cannot be moved to new escrows`));
  assert.deepEqual(sends(), []);
  env({ ...TESTNET, OBJECTION_FUND_CAPS: '{"xlm":{"perObjection":"500000000","perDay":"5000000000"}}' });
  r = route({ env: "testnet", operator: DEP });
  await assert.rejects(r.run(), new RegExp(`must not be the admin \\(${DEP}\\)`));
  assert.deepEqual(sends(), []);
  // No operator: said, and the link goes on (the caps are still worth setting).
  r = route({ env: "testnet", operator: null });
  const [, lines] = await r.run();
  assert.ok(lines.some((l) => l.includes("[check] WARNING: ObjectionFund has no operator")));
  assert.equal(fundSends(r.c.objectionFund).length, 1);
});

test("link on a chain with no fund reads no caps and sends the fund nothing", async () => {
  env({ DISPUTE_BOND_FLOOR: "10000000", OBJECTION_FUND_CAPS: "not json" });
  const r = route({ fund: false });
  const [res, lines] = await r.run();
  assert.equal(res.fundTxs, 0);
  assert.ok(!lines.some((l) => l.includes("ObjectionFund") || l.includes("[caps]")));
  assert.ok(!calls().some((l) => l.includes(r.c.objectionFund)));
});

// ── the commands, as typed ─────────────────────────────────────────────

test("`deploy --fund` is the switch: the command creates the fund with it and none without; `brake remove-operator` is a verb", async () => {
  const { spawnSync } = await import("child_process");
  const cli = (args: string[]) => spawnSync("pnpm", ["-s", "exec", "tsx", "bin/cli.ts", ...args], {
    cwd: path.join(HERE, ".."), encoding: "utf8",
    env: { ...process.env, DEPLOY_ENV: "local", STELLAR_WASM_DIR: WASM, STELLAR_EVENT_VK: VK },
  });
  const run = (flags: string[]) => {
    const ids = freshIds();
    const out = path.join(tmp, `cli-${n++}.json`);
    st = fresh(ids);
    save();
    fs.rmSync(LOG, { force: true });
    const r = cli(["deploy", "--out", out, ...flags]);
    assert.equal(r.status, 0, r.stderr);
    return { out, ids, c: of(ids), made: created().filter((l) => l.startsWith("deploy objection_fund.wasm")), stdout: r.stdout };
  };
  const without = run([]);
  assert.deepEqual(without.made, []);
  assert.match(without.stdout, /\[skip\] ObjectionFund: not asked for/);
  const withFund = run(["--fund"]);
  assert.equal(withFund.made.length, 1);
  assert.equal(JSON.parse(fs.readFileSync(withFund.out, "utf8")).contracts.objectionFund.address, withFund.c.objectionFund);
  // The verb, on the manifest that run wrote.
  st = settled(withFund.ids, { operator: OPR });
  save();
  fs.rmSync(LOG, { force: true });
  const b = cli(["brake", "remove-operator", "--in", withFund.out]);
  assert.equal(b.status, 0, b.stderr);
  assert.deepEqual(sends(), [`send ${withFund.c.objectionFund} set_operator`]);
  // Naming a new operator is its own command; deploy on that manifest never does it.
  st = settled(withFund.ids, { operator: null });
  save();
  fs.rmSync(LOG, { force: true });
  const s1 = cli(["fund", "set-operator", "--operator", OPR, "--in", withFund.out]);
  assert.equal(s1.status, 0, s1.stderr);
  assert.deepEqual(sends(), [`send ${withFund.c.objectionFund} set_operator --operator "${OPR}"`]);
  for (const args of [["fund"], ["fund", "set-operator", "--in", withFund.out], ["fund", "set-operator", "--operator", OPR, "--bogus"], ["fund", "remove", "--operator", OPR]]) {
    const u = cli(args);
    assert.equal(u.status, 2, args.join(" "));
    assert.match(u.stderr, /Usage: stellar-deploy fund set-operator --operator/);
  }
  assert.deepEqual(sends().length, 1, "the refused forms sent nothing");
  // A verb it does not have is refused by name.
  const bad = cli(["brake", "remove-operators", "--in", withFund.out]);
  assert.notEqual(bad.status, 0);
  assert.match(bad.stderr, /unknown verb "remove-operators"; one of .*remove-operator/);
});
