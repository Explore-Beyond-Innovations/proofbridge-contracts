import { test, before, after } from "node:test";
import assert from "node:assert/strict";
import * as fs from "fs";
import * as os from "os";
import * as path from "path";
import { ethers } from "ethers";
import { readManifest } from "@proofbridge/deployment-manifest";
import { deployCore } from "../src/deploy-core.js";
import { deployTestTokens } from "../src/deploy-test-tokens.js";
import { fundBondTokens, fundCapsFromEnv, fundCapsPlan, capsLine, link } from "../src/link.js";
import { handover } from "../src/handover.js";
import { brake } from "../src/brake.js";
import { timelockActivate, timelockStatus } from "../src/timelock.js";
import { attachContract } from "../src/artifacts.js";
import { checkFlags } from "../src/cli-args.js";
import { ADMIN_BEARING } from "../src/common.js";
import { PAUSABLE, REQUIRED_TIMELOCKED } from "../src/contracts-table.js";
import { A0, A1, K0, startAnvil, withEnv, type Anvil } from "./helpers/anvil.js";
import { writeVk } from "./helpers/vk.js";

// The objection fund through the tool's own entry points, on real Anvils: created only when asked
// for, kept once recorded, bound to its escrows, capped by link, and known to every admin command.
// The tests run in order and build on each other's chain state.

const A2 = "0x3C44CdDdB6a900fa2b585dd299e03d12FA4293BC";
const OUTSIDE = {
  ROUTE_MIN_WINDOW_S: "1500",
  ROUTE_BUFFER_S: "3600",
  DISPUTE_CHALLENGE_PERIOD_S: "3600",
  DISPUTE_BOND_FLOOR: "1000000000000000",
};
const CLEAN: Record<string, string | undefined> = {
  DEPLOY_ENV: undefined,
  ADMIN: undefined,
  DISPUTE_ARBITER: undefined,
  PROTOCOL_FEE_POOL: undefined,
  LP_FEE_BPS: undefined,
  PROTOCOL_FEE_BPS: undefined,
  EVENT_VK: undefined,
  STELLAR_EVENT_VK: undefined,
  LOCAL_EVM_CHAIN_IDS: undefined,
  OBJECTION_FUND_OPERATOR: undefined,
  OBJECTION_FUND_CAPS: undefined,
  DISPUTE_TOKEN_BONDS: undefined,
  ...Object.fromEntries(Object.keys(OUTSIDE).map((k) => [k, undefined])),
};
const FEES = { PROTOCOL_FEE_POOL: A1, LP_FEE_BPS: "30", PROTOCOL_FEE_BPS: "20" };

let a: Anvil; // 31337: the chain with the fund
let b: Anvil; // 1337: the peer, first without a fund
let s: Anvil; // Sepolia's id, for deploys outside local
const tmp = fs.mkdtempSync(path.join(os.tmpdir(), "evm-objection-fund-"));
const vkFile = writeVk(path.join(tmp, "bundle-vk.json"));
const NOVK = path.join(tmp, "no-vk");
let MA = "";
let MB = "";

const deploy = (n: Anvil, env: string, out: string, fund?: boolean) =>
  deployCore({ rpcUrl: n.url, privateKey: K0, env, manifestOut: path.join(tmp, out), ...(fund === undefined ? {} : { fund }) });
const local = <T>(fn: () => Promise<T>, extra: Record<string, string | undefined> = {}) => withEnv({ ...CLEAN, EVENT_VK: NOVK, ...extra }, fn);
const fundAt = (address: string, n: Anvil = a) => attachContract(address, "ObjectionFund", "ObjectionFund", new ethers.Wallet(K0, n.provider));
const fundOf = async (manifest: string, n: Anvil = a) => fundAt((await readManifest(manifest)).contracts.objectionFund!.address, n);
const capsOf = async (token: string) => (await (await fundOf(MA)).getFunction("caps")(token)).map((x: bigint) => x.toString());
const linkA = (localManifest = MA, peerManifest = MB) => link({ rpcUrl: a.url, privateKey: K0, localManifest, peerManifest });
const opts = (manifest: string, n: Anvil = a) => ({ rpcUrl: n.url, privateKey: K0, manifest });

/** A copy of a manifest with `edit` applied. */
function variant(src: string, name: string, edit: (m: any) => void): string {
  const m = JSON.parse(fs.readFileSync(src, "utf8"));
  edit(m);
  const out = path.join(tmp, name);
  fs.writeFileSync(out, JSON.stringify(m, null, 2));
  return out;
}
const testnet = (m: any) => {
  m.meta.env = "testnet";
};
async function refusesWithNoTx(n: Anvil, run: () => Promise<unknown>, re: RegExp) {
  const n0 = await n.nonce();
  await assert.rejects(run, re);
  assert.equal(await n.nonce(), n0, "nothing was sent");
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
const warpDay = async () => {
  await a.provider.send("evm_increaseTime", [86_400]);
  await a.provider.send("evm_mine", []);
};

before(async () => {
  [a, b, s] = await Promise.all([startAnvil(31337), startAnvil(1337), startAnvil(11155111)]);
  await local(async () => {
    MA = (await deploy(a, "local", "a.json", true)).manifestPath;
    MB = (await deploy(b, "local", "b.json")).manifestPath;
    await deployTestTokens({ rpcUrl: a.url, privateKey: K0, manifestOut: MA });
    await deployTestTokens({ rpcUrl: b.url, privateKey: K0, manifestOut: MB });
  });
});
after(() => {
  for (const n of [a, b, s]) n?.stop();
  fs.rmSync(tmp, { recursive: true, force: true });
});

test("the flag: deploy takes --fund, and no other command does", () => {
  checkFlags("deploy", ["--fund", "--out", "m.json"]);
  assert.throws(() => checkFlags("link", ["--peer", "p.json", "--fund"]), /link: unknown flag --fund/);
});

test("deploy --fund creates the fund for this run's two escrows and records it", async () => {
  const m = await readManifest(MA);
  const fund = await fundOf(MA);
  assert.ok(ethers.isAddress(m.contracts.objectionFund!.address));
  assert.equal(await fund.getFunction("i_adManager")(), m.contracts.adManager.address);
  assert.equal(await fund.getFunction("i_orderPortal")(), m.contracts.orderPortal.address);
  assert.equal(await fund.getFunction("admin")(), A0);
  // Local: the operator falls back to the deployer.
  assert.equal(await fund.getFunction("operator")(), A0);
});

test("without the flag no fund is created, and the run says so", async () => {
  assert.equal((await readManifest(MB)).contracts.objectionFund, undefined);
  let r: Awaited<ReturnType<typeof deploy>> | undefined;
  const n0 = await b.nonce();
  const lines = await printed(() => local(async () => void (r = await deploy(b, "local", "b.json"))));
  assert.equal(r!.contracts.objectionFund, undefined);
  assert.equal(await b.nonce(), n0, "nothing was sent");
  assert.deepEqual(lines.filter((l) => l.includes("ObjectionFund")), ["  [skip] ObjectionFund: not created (pass --fund to create it)"]);
  assert.equal((await readManifest(MB)).contracts.objectionFund, undefined);
});

test("a fund in the manifest is kept by a rerun without the flag, and nothing is sent", async () => {
  const before_ = (await readManifest(MA)).contracts.objectionFund!.address;
  const n0 = await a.nonce();
  const r = await local(() => deploy(a, "local", "a.json"));
  assert.equal(r.contracts.objectionFund, before_);
  assert.equal((await readManifest(MA)).contracts.objectionFund!.address, before_);
  assert.equal(await a.nonce(), n0);
  // ...and by one with it: the flag never makes a second fund.
  assert.equal((await local(() => deploy(a, "local", "a.json", true))).contracts.objectionFund, before_);
  assert.equal(await a.nonce(), n0);
});

test("a fund that names other escrows is refused by deploy and by link, before anything is sent", async () => {
  // A second stack on the same chain, with its own fund.
  const other = await local(() => deploy(a, "local", "a2.json", true));
  const swapped = variant(MA, "a-swapped.json", (m) => {
    m.contracts.objectionFund = JSON.parse(fs.readFileSync(other.manifestPath, "utf8")).contracts.objectionFund;
  });
  const re = /the ObjectionFund at 0x[0-9a-fA-F]{40} was created for AdManager 0x[0-9a-fA-F]{40} and OrderPortal 0x[0-9a-fA-F]{40}, not this manifest's .*A fund cannot be moved to new escrows/;
  await refusesWithNoTx(a, () => local(() => deployCore({ rpcUrl: a.url, privateKey: K0, env: "local", manifestOut: swapped })), re);
  await refusesWithNoTx(a, () => local(() => linkA(swapped)), re);
  // An entry that is no fund at all is named as such.
  const notFund = variant(MA, "a-notfund.json", (m) => {
    m.contracts.objectionFund = m.contracts.merkleManager;
  });
  await refusesWithNoTx(a, () => local(() => deployCore({ rpcUrl: a.url, privateKey: K0, env: "local", manifestOut: notFund })), /is recorded as the ObjectionFund and does not answer as one/);
});

test("outside local the operator must be named and must not be the admin; without a fund it is not read", async () => {
  const outside = { ...CLEAN, ...FEES, DISPUTE_ARBITER: A1, EVENT_VK: vkFile };
  await withEnv(outside, () => refusesWithNoTx(s, () => deploy(s, "testnet", "s.json", true), /OBJECTION_FUND_OPERATOR is unset for DEPLOY_ENV=testnet/));
  await withEnv({ ...outside, OBJECTION_FUND_OPERATOR: A0 }, () =>
    refusesWithNoTx(s, () => deploy(s, "testnet", "s.json", true), /OBJECTION_FUND_OPERATOR must not be the admin/),
  );
  await withEnv({ ...outside, OBJECTION_FUND_OPERATOR: "0xnope" }, () =>
    refusesWithNoTx(s, () => deploy(s, "testnet", "s.json", true), /not an address: 0xnope \(OBJECTION_FUND_OPERATOR\)/),
  );
  // No flag, no fund in the manifest: the setting is not asked for.
  const plain = await withEnv(outside, () => deploy(s, "testnet", "s.json"));
  assert.equal(plain.contracts.objectionFund, undefined);
  // Now the fund exists in no manifest yet; adding it asks for the operator again.
  const made = await withEnv({ ...outside, OBJECTION_FUND_OPERATOR: A1 }, () => deploy(s, "testnet", "s.json", true));
  assert.equal(await fundAt(made.contracts.objectionFund!, s).getFunction("operator")(), A1);
  // Once it is in the manifest a rerun without the flag still reads the setting, and refuses without it.
  await withEnv(outside, () => refusesWithNoTx(s, () => deploy(s, "testnet", "s.json"), /OBJECTION_FUND_OPERATOR is unset/));
  // A different operator in the setting is named on chain, at once.
  await withEnv({ ...outside, OBJECTION_FUND_OPERATOR: A2 }, () => deploy(s, "testnet", "s.json"));
  assert.equal(await fundAt(made.contracts.objectionFund!, s).getFunction("operator")(), A2);
});

test("OBJECTION_FUND_CAPS is checked before anything is sent", () => {
  assert.deepEqual(fundCapsFromEnv({}), {});
  assert.deepEqual(fundCapsFromEnv({ OBJECTION_FUND_CAPS: '{"native":{"perObjection":"5","perDay":"50"}}' }), { native: { perObjection: "5", perDay: "50" } });
  assert.throws(() => fundCapsFromEnv({ OBJECTION_FUND_CAPS: "{" }), /not JSON/);
  assert.throws(() => fundCapsFromEnv({ OBJECTION_FUND_CAPS: "[]" }), /must be an object keyed by pairKey/);
  assert.throws(() => fundCapsFromEnv({ OBJECTION_FUND_CAPS: '{"pb":{"perObjection":5,"perDay":"50"}}' }), /"pb"\] is invalid \(perObjection is not a decimal string\)/);
  assert.throws(() => fundCapsFromEnv({ OBJECTION_FUND_CAPS: '{"pb":{"perObjection":"0","perDay":"50"}}' }), /perObjection is zero/);
  assert.throws(() => fundCapsFromEnv({ OBJECTION_FUND_CAPS: '{"pb":{"perObjection":"51","perDay":"50"}}' }), /perObjection is above perDay/);
  assert.throws(() => fundCapsFromEnv({ OBJECTION_FUND_CAPS: '{"pb":{"perObjection":"5"}}' }), /fields perObjection/);
  assert.throws(() => fundCapsFromEnv({ OBJECTION_FUND_CAPS: '{"pb":{"perObjection":"5","perDay":"50","x":1}}' }), /fields perDay,perObjection,x/);
  assert.throws(() => fundCapsFromEnv({ OBJECTION_FUND_CAPS: `{"pb":{"perObjection":"5","perDay":"${1n << 128n}"}}` }), /does not fit the contract's uint128/);
});

test("the bond tokens of a route, and their caps: named, a local default, or a refusal outside local", () => {
  const pb = { pairKey: "pb", address: A1, native: false, decimals: 6, minBond: "0" };
  const eth = { pairKey: "eth", address: "0xEeeeeEeeeEeEeeEeEeEeeEEEeeeeEeeeeeeeEEeE", native: true, decimals: 18, minBond: "0" };
  // No bond config: every bond on the route is the flat floor, in the chain's own coin.
  assert.deepEqual(fundBondTokens([pb, eth], "7"), [{ key: "native", token: ethers.ZeroAddress, decimals: 18, oneBond: "7" }]);
  // A token with a config posts in itself; a native-coin route with one still posts native.
  const tokens = fundBondTokens([{ ...pb, minBond: "1000" }, { ...eth, minBond: "90" }], "7");
  assert.deepEqual(tokens, [
    { key: "native", token: ethers.ZeroAddress, decimals: 18, oneBond: "90" },
    { key: "pb", token: A1, decimals: 6, oneBond: "1000" },
  ]);
  assert.deepEqual(fundBondTokens([{ ...pb, minBond: "1000" }], "7").map((t) => t.key), ["pb"]);
  assert.deepEqual(fundBondTokens([], "7"), []);

  // Local: one bond per objection, ten a day; a named entry wins.
  const plan = fundCapsPlan(tokens, { pb: { perObjection: "2000", perDay: "9000" } }, "local");
  assert.deepEqual(plan.map((p) => [p.key, p.caps, p.source]), [
    ["native", { perObjection: "90", perDay: "900" }, "local default"],
    ["pb", { perObjection: "2000", perDay: "9000" }, "override"],
  ]);
  assert.deepEqual(plan.map(capsLine), [
    "  [caps] native: 90 per objection, 900 per day (raw), local default",
    "  [caps] pb: 2000 per objection, 9000 per day (raw), override",
  ]);
  // Outside local there is no default.
  assert.throws(() => fundCapsPlan(tokens, {}, "testnet"), /OBJECTION_FUND_CAPS has no caps for "native", "pb".*Nothing was sent/);
  assert.throws(() => fundCapsPlan(tokens, { native: { perObjection: "1", perDay: "1" } }, "mainnet"), /has no caps for "pb", and a bond on this route can be posted in it/);
  assert.equal(fundCapsPlan(tokens, { native: { perObjection: "1", perDay: "1" }, pb: { perObjection: "1", perDay: "1" } }, "mainnet").length, 2);
});

test("link sets the caps of the route's bond token, and a second run sends nothing", async () => {
  assert.deepEqual(await capsOf(ethers.ZeroAddress), ["0", "0"]);
  const lines = await printed(() => local(() => linkA()));
  // Local: the flat floor (1) per objection, ten a day.
  assert.deepEqual(await capsOf(ethers.ZeroAddress), ["1", "10"]);
  assert.ok(lines.includes("  [caps] native: 1 per objection, 10 per day (raw), local default"), lines.join("\n"));
  // The fund holds nothing yet: link says so and sends it no money.
  assert.ok(lines.some((l) => l.startsWith("  [fund] native: balance 0.0 (0 raw): WARNING, under one bond (1 raw)")), lines.join("\n"));
  assert.equal(await a.provider.getBalance((await readManifest(MA)).contracts.objectionFund!.address), 0n);
  // Caps are not recorded in the manifest: the chain is the source.
  assert.ok(!fs.readFileSync(MA, "utf8").includes("perObjection"));

  const n0 = await a.nonce();
  const again = await printed(() => local(() => linkA()));
  assert.equal(await a.nonce(), n0, "nothing was sent");
  assert.ok(again.includes('  [skip] ObjectionFund.setCaps("native") already set'), again.join("\n"));
});

test("named caps are set; the local default never replaces caps already on chain", async () => {
  await local(() => linkA(), { OBJECTION_FUND_CAPS: '{"native":{"perObjection":"5","perDay":"50"}}' });
  assert.deepEqual(await capsOf(ethers.ZeroAddress), ["5", "50"]);
  const n0 = await a.nonce();
  const lines = await printed(() => local(() => linkA()));
  assert.equal(await a.nonce(), n0);
  assert.deepEqual(await capsOf(ethers.ZeroAddress), ["5", "50"]);
  assert.ok(lines.some((l) => l.startsWith('  [keep] ObjectionFund.caps("native") is set on chain (perObjection=5 perDay=50)')), lines.join("\n"));

  // A route whose bond is in the order's own token: that token gets caps too.
  const pb = (await readManifest(MA)).tokens.find((t) => t.pairKey === "pb")!.address;
  await local(() => linkA(), {
    DISPUTE_TOKEN_BONDS: '{"pb":{"minBond":"1000","bondBps":100}}',
    OBJECTION_FUND_CAPS: '{"pb":{"perObjection":"4000","perDay":"8000"}}',
  });
  assert.deepEqual(await capsOf(pb), ["4000", "8000"]);
  assert.deepEqual(await capsOf(ethers.ZeroAddress), ["5", "50"], "native was not named: kept");
});

test("outside local link refuses a bond token with no caps, and an operator who is the admin, before anything is sent", async () => {
  const la = variant(MA, "a-testnet.json", testnet);
  const lb = variant(MB, "b-testnet.json", testnet);
  // The fund was created locally, so its operator is still the deployer, who is the admin.
  await refusesWithNoTx(a, () => withEnv({ ...CLEAN, ...OUTSIDE }, () => linkA(la, lb)), /the ObjectionFund's operator 0x[0-9a-fA-F]{40} is its admin/);
  await local(() => deploy(a, "local", "a.json"), { OBJECTION_FUND_OPERATOR: A1 });
  assert.equal(await (await fundOf(MA)).getFunction("operator")(), A1);

  // Outside local every routed token has a bond config, so three bond tokens: the coin, xlm and pb.
  await refusesWithNoTx(a, () => withEnv({ ...CLEAN, ...OUTSIDE }, () => linkA(la, lb)), /OBJECTION_FUND_CAPS has no caps for "native", "xlm".*Nothing was sent/);
  const some = '{"native":{"perObjection":"5000000000000000","perDay":"50000000000000000"},"pb":{"perObjection":"4000","perDay":"8000"}}';
  await refusesWithNoTx(a, () => withEnv({ ...CLEAN, ...OUTSIDE, OBJECTION_FUND_CAPS: some }, () => linkA(la, lb)), /OBJECTION_FUND_CAPS has no caps for "xlm"/);
});

test("timelock activate outside local: works with no fund, and activates the fund when there is one", async () => {
  const noFund = variant(MB, "b-activate.json", testnet);
  const r = await timelockActivate(opts(noFund, b));
  assert.equal(r.activated.includes("ObjectionFund"), false);
  assert.equal(r.activated.length, REQUIRED_TIMELOCKED.length);
  assert.ok((await readManifest(noFund)).timelock?.activatedAt, "a chain with no fund is activated and recorded");

  const withFund = variant(MA, "a-activate.json", testnet);
  const r2 = await timelockActivate(opts(withFund));
  assert.ok(r2.activated.includes("ObjectionFund"), r2.activated.join(", "));
  assert.equal(await (await fundOf(MA)).getFunction("timelockActive")(), true);
  assert.equal((await timelockStatus(opts(withFund))).ObjectionFund, true);
  // A required contract missing is still refused.
  const missing = variant(MA, "a-missing.json", (m) => {
    testnet(m);
    delete m.contracts.blsKeyRegistry;
  });
  await assert.rejects(() => timelockActivate(opts(missing)), /has no BLSKeyRegistry; nothing was sent/);
});

test("a fund added to an activated chain is activated in the same run", async () => {
  fs.copyFileSync(path.join(tmp, "b-activate.json"), path.join(tmp, "b-late.json"));
  const m = JSON.parse(fs.readFileSync(path.join(tmp, "b-late.json"), "utf8"));
  m.meta.env = "local";
  fs.writeFileSync(path.join(tmp, "b-late.json"), JSON.stringify(m));
  const r = await local(() => deploy(b, "local", "b-late.json", true));
  assert.deepEqual(r.activatedNow, ["ObjectionFund"]);
  assert.equal(await fundAt(r.contracts.objectionFund!, b).getFunction("timelockActive")(), true);
});

test("once the delay is on, a raise is proposed and runs after 24 hours; a lowering is instant", async () => {
  const raise = { OBJECTION_FUND_CAPS: '{"native":{"perObjection":"6","perDay":"60"}}' };
  const first = await local(() => linkA(), raise);
  assert.deepEqual(first.pending.map((p) => [p.label, p.fn, p.proposedNow]), [["ObjectionFund", "setCaps", true]]);
  assert.deepEqual(await capsOf(ethers.ZeroAddress), ["5", "50"], "nothing changed yet");
  const early = await local(() => linkA(), raise);
  assert.deepEqual(early.pending.map((p) => p.proposedNow), [false]);
  await warpDay();
  const later = await local(() => linkA(), raise);
  assert.equal(later.pending.length, 0);
  assert.deepEqual(await capsOf(ethers.ZeroAddress), ["6", "60"]);

  const lower = await local(() => linkA(), { OBJECTION_FUND_CAPS: '{"native":{"perObjection":"2","perDay":"60"}}' });
  assert.equal(lower.pending.length, 0, "a lowering is never proposed");
  assert.deepEqual(await capsOf(ethers.ZeroAddress), ["2", "60"]);
});

test("brake: all-stop pauses the fund when there is one and passes over it when there is none", async () => {
  const none = await brake({ ...opts(MB, b), verb: "all-stop" });
  assert.equal(none.sent, PAUSABLE.length - 1);
  const all = await printed(async () => assert.equal((await brake({ ...opts(MA), verb: "all-stop" })).sent, PAUSABLE.length));
  assert.ok(all.some((l) => l.includes("ObjectionFund.pause()")), all.join("\n"));
  assert.equal(await (await fundOf(MA)).getFunction("paused")(), true);
  assert.equal((await brake({ ...opts(MA), verb: "all-stop" })).sent, 0, "a rerun has nothing to pull");
  // Asked for by name on a chain without one, it is an error, not a silent pass.
  await assert.rejects(() => brake({ ...opts(MB, b), verb: "pause", contract: "ObjectionFund" }), /the manifest has no ObjectionFund/);
});

test("brake remove-operator removes the operator at once, also with the delay on", async () => {
  const fund = await fundOf(MA);
  assert.equal(await fund.getFunction("operator")(), A1);
  const r = await brake({ ...opts(MA), verb: "remove-operator" });
  assert.equal(r.sent, 1);
  assert.equal(await fund.getFunction("operator")(), ethers.ZeroAddress);
  assert.equal((await brake({ ...opts(MA), verb: "remove-operator" })).sent, 0, "a rerun has nothing to pull");
  await assert.rejects(() => brake({ ...opts(MB, b), verb: "remove-operator" }), /the manifest has no ObjectionFund/);
  // Link says the fund cannot object, and still runs.
  const lines = await printed(() => local(() => linkA()));
  assert.ok(lines.some((l) => l.includes("the ObjectionFund has no operator")), lines.join("\n"));
});

test("handover nominates on the fund with the rest, and not on a chain without one", async () => {
  const r = await handover({ ...opts(MA), to: A2 });
  assert.ok(r.nominated.includes("ObjectionFund"), r.nominated.join(", "));
  assert.equal(r.nominated.length, ADMIN_BEARING.length);
  assert.equal(await (await fundOf(MA)).getFunction("pendingAdmin")(), A2);
  const v = await handover({ ...opts(MA), verify: true });
  assert.ok(v.outstanding.includes("ObjectionFund"));

  const r2 = await handover({ ...opts(MB, b), to: A2 });
  assert.equal(r2.nominated.includes("ObjectionFund"), false);
  assert.equal(r2.nominated.length, ADMIN_BEARING.length - 1);
});
