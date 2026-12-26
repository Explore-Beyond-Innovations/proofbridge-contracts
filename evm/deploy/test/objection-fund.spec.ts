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
import { fundSetOperator } from "../src/fund.js";
import { calldataOf, type BatchFile } from "../src/safe-batch.js";
import { proposalId, timelockActivate, timelockStatus } from "../src/timelock.js";
import { attachContract } from "../src/artifacts.js";
import { checkFlags } from "../src/cli-args.js";
import { ADMIN_BEARING } from "../src/common.js";
import { ALL_STOP, PAUSABLE, REQUIRED_TIMELOCKED } from "../src/contracts-table.js";
import { A0, A1, K0, startAnvil, withEnv, type Anvil } from "./helpers/anvil.js";
import { writeVk } from "./helpers/vk.js";

// The objection fund through the tool's own entry points, on real Anvils: created only when asked
// for, kept once recorded, bound to its escrows, capped by link, and known to every admin command.
// The tests run in order and build on each other's chain state.

const A2 = "0x3C44CdDdB6a900fa2b585dd299e03d12FA4293BC";
const K2 = "0x5de4111afa1a4b94908f83103eb1f1706367c2e68ca870fc3fb9a804cdab365a";
const A3 = "0x90F79bf6EB2c4f870365E785982E1f101E93b906";
const NOTE = (onChain: string, setting: string) =>
  `  [note] ObjectionFund: the operator on chain is ${onChain}, OBJECTION_FUND_OPERATOR is ${setting}. ` +
  "deploy does not change the operator of a fund it did not create; use `fund set-operator --operator <address>`";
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

// A proposal made in the same second as a lowering is void on chain, so the tests step past it.
const warpMinute = async () => {
  await a.provider.send("evm_increaseTime", [60]);
  await a.provider.send("evm_mine", []);
};
const capsEnv = (perObjection: string, perDay: string) => ({ OBJECTION_FUND_CAPS: JSON.stringify({ native: { perObjection, perDay } }) });
/** The fund on chain a as `key` sees it, read uncached: ethers keeps a count for 250 ms. */
const fundAs = async (key: string) =>
  (await fundOf(MA)).connect(new ethers.Wallet(key, new ethers.JsonRpcProvider(a.url, undefined, { staticNetwork: true, cacheTimeout: -1 }))) as ethers.Contract;
const raiseOf = async (perObjection: bigint, perDay: bigint) => proposalId(await fundOf(MA), "setCaps", [ethers.ZeroAddress, perObjection, perDay]);
const etaOf = async (id: string) => BigInt(await (await fundOf(MA)).getFunction("timelockEta")(id));
const sentOnA = async () => Number(await a.provider.send("eth_getTransactionCount", [A0, "latest"]));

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

test("deploy names the operator only when it creates the fund: required and checked there, never changed on a rerun", async () => {
  const outside = { ...CLEAN, ...FEES, DISPUTE_ARBITER: A1, EVENT_VK: vkFile };
  await withEnv(outside, () => refusesWithNoTx(s, () => deploy(s, "testnet", "s.json", true), /OBJECTION_FUND_OPERATOR is unset for DEPLOY_ENV=testnet/));
  await withEnv({ ...outside, OBJECTION_FUND_OPERATOR: A0 }, () =>
    refusesWithNoTx(s, () => deploy(s, "testnet", "s.json", true), /OBJECTION_FUND_OPERATOR must not be the admin/),
  );
  await withEnv({ ...outside, OBJECTION_FUND_OPERATOR: "0xnope" }, () =>
    refusesWithNoTx(s, () => deploy(s, "testnet", "s.json", true), /not an address: 0xnope \(OBJECTION_FUND_OPERATOR\)/),
  );
  await withEnv({ ...outside, OBJECTION_FUND_OPERATOR: ethers.ZeroAddress }, () =>
    refusesWithNoTx(s, () => deploy(s, "testnet", "s.json", true), /OBJECTION_FUND_OPERATOR is the zero address: a fund is created with an operator/),
  );
  // No flag, no fund in the manifest: the setting is not asked for.
  const plain = await withEnv(outside, () => deploy(s, "testnet", "s.json"));
  assert.equal(plain.contracts.objectionFund, undefined);
  // Now the fund exists in no manifest yet; adding it asks for the operator again.
  const made = await withEnv({ ...outside, OBJECTION_FUND_OPERATOR: A1 }, () => deploy(s, "testnet", "s.json", true));
  assert.equal(await fundAt(made.contracts.objectionFund!, s).getFunction("operator")(), A1);
  const operator = () => fundAt(made.contracts.objectionFund!, s).getFunction("operator")();
  const notes = (lines: string[]) => lines.filter((l) => l.includes("[note] ObjectionFund"));

  // The fund is reused from here on. Without the setting a rerun is not refused and says nothing.
  let n0 = await s.nonce();
  assert.deepEqual(notes(await printed(() => withEnv(outside, () => deploy(s, "testnet", "s.json")))), []);
  assert.equal(await s.nonce(), n0, "nothing was sent");
  // A different key in the setting is not named: one note, nothing sent, the operator as it was.
  for (const flag of [undefined, true]) {
    const lines = await printed(() => withEnv({ ...outside, OBJECTION_FUND_OPERATOR: A2 }, () => deploy(s, "testnet", "s.json", flag)));
    assert.deepEqual(notes(lines), [NOTE(A1, A2)]);
    assert.equal(await s.nonce(), n0, "nothing was sent");
    assert.equal(await operator(), A1);
  }
  // A setting the creating run would refuse (the admin) is only noted on a reuse.
  assert.deepEqual(notes(await printed(() => withEnv({ ...outside, OBJECTION_FUND_OPERATOR: A0 }, () => deploy(s, "testnet", "s.json")))), [NOTE(A1, A0)]);
  // The setting matching the chain: no note.
  assert.deepEqual(notes(await printed(() => withEnv({ ...outside, OBJECTION_FUND_OPERATOR: A1.toLowerCase() }, () => deploy(s, "testnet", "s.json")))), []);
  assert.equal(await s.nonce(), n0, "nothing was sent");
});

test("fund set-operator names the operator at once; refusals come before anything is sent", async () => {
  const S = path.join(tmp, "s.json");
  const fund = await fundOf(S, s);
  const set = (operator: string | undefined, manifest = S, n: Anvil = s) => fundSetOperator({ ...opts(manifest, n), operator });
  await refusesWithNoTx(s, () => set(undefined), /fund set-operator: --operator is required/);
  await refusesWithNoTx(s, () => set("0xnope"), /fund set-operator: not an address: 0xnope \(--operator\)/);
  await refusesWithNoTx(s, () => set(ethers.ZeroAddress), /the zero address names nobody; to remove the operator use `brake remove-operator`/);
  // Chain b has no fund.
  await refusesWithNoTx(b, () => set(A2, MB, b), /the manifest has no ObjectionFund/);
  // Outside local the fund's own admin is refused, in any letter case.
  await refusesWithNoTx(s, () => set(A0.toLowerCase()), /is the fund's admin \(or its nominated admin\); the key that objects must not be able to withdraw/);
  assert.equal(await fund.getFunction("operator")(), A1);

  // Read uncached: ethers keeps a count for 250 ms, too long across a send.
  const count = async () => Number(await s.provider.send("eth_getTransactionCount", [A0, "latest"]));
  const n0 = await count();
  const r = await set(A2);
  assert.equal(r.sent, 1);
  assert.equal(await count(), n0 + 1, "one transaction");
  assert.equal(await fund.getFunction("operator")(), A2);
  // Already the operator: skipped.
  let again: Awaited<ReturnType<typeof set>> | undefined;
  const lines = await printed(async () => void (again = await set(A2.toLowerCase())));
  assert.equal(again!.sent, 0);
  assert.equal(await count(), n0 + 1, "nothing was sent");
  assert.deepEqual(lines.filter((l) => l.includes("ObjectionFund")), [`  [skip] ObjectionFund.setOperator already ${A2}`]);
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
  // A local deploy rerun with another key in the setting does not change it either.
  const rerun = await printed(() => local(() => deploy(a, "local", "a.json"), { OBJECTION_FUND_OPERATOR: A1 }));
  assert.ok(rerun.includes(NOTE(A0, A1)), rerun.join("\n"));
  assert.equal(await (await fundOf(MA)).getFunction("operator")(), A0);
  assert.equal((await fundSetOperator({ ...opts(MA), operator: A1 })).sent, 1);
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

test("a change that raises one cap and lowers the other waits like a raise, either way round", async () => {
  await warpMinute();
  // From 2 and 60: per objection up, per day down.
  const up = await local(() => linkA(), capsEnv("3", "50"));
  assert.deepEqual(up.pending.map((p) => [p.fn, p.proposedNow]), [["setCaps", true]]);
  assert.deepEqual(await capsOf(ethers.ZeroAddress), ["2", "60"], "nothing changed yet");
  // Per objection down, per day up.
  const down = await local(() => linkA(), capsEnv("1", "70"));
  assert.deepEqual(down.pending.map((p) => [p.fn, p.proposedNow]), [["setCaps", true]]);
  assert.deepEqual(await capsOf(ethers.ZeroAddress), ["2", "60"], "nothing changed yet");
  await warpDay();
  assert.equal((await local(() => linkA(), capsEnv("1", "70"))).pending.length, 0);
  assert.deepEqual(await capsOf(ethers.ZeroAddress), ["1", "70"]);
});

test("a corrected raise cancels the mistyped one, so nobody can run it later", async () => {
  await warpMinute();
  const typo = await raiseOf(80n, 800n);
  await local(() => linkA(), capsEnv("80", "800"));
  assert.notEqual(await etaOf(typo.id), 0n, "the mistyped raise is waiting");

  const n0 = await sentOnA();
  let fix: Awaited<ReturnType<typeof linkA>> | undefined;
  const lines = await printed(() => local(async () => void (fix = await linkA()), capsEnv("8", "80")));
  assert.equal(await sentOnA(), n0 + 2, "the cancel and the new proposal");
  assert.equal(await etaOf(typo.id), 0n, "the mistyped raise is cancelled");
  assert.deepEqual(fix!.pending.map((p) => [p.fn, p.args.slice(1), p.proposedNow]), [["setCaps", ["8", "80"], true]]);
  assert.ok(lines.some((l) => l.includes("[cancel] WARNING") && l.includes("perObjection=80 perDay=800") && l.includes(typo.id)), lines.join("\n"));
  assert.ok(lines.some((l) => l.includes(`ObjectionFund.cancelAction(${typo.id})`)), lines.join("\n"));

  await warpDay();
  const stranger = await fundAs(K2);
  await assert.rejects(() => stranger.getFunction("setCaps").staticCall(ethers.ZeroAddress, 80n, 800n), "a stranger cannot run the mistyped raise");
  assert.equal((await local(() => linkA(), capsEnv("8", "80"))).pending.length, 0);
  assert.deepEqual(await capsOf(ethers.ZeroAddress), ["8", "80"]);

  // A raise proposed by hand is cancelled too, also when the caps on chain are already the wanted ones.
  const byHand = await raiseOf(90n, 900n);
  await (await (await fundAs(K0)).getFunction("proposeAction")(byHand.data)).wait();
  const again = await printed(() => local(() => linkA(), capsEnv("8", "80")));
  assert.equal(await etaOf(byHand.id), 0n);
  assert.ok(again.includes('  [skip] ObjectionFund.setCaps("native") already set'), again.join("\n"));
  // Nothing waiting: a rerun sends nothing.
  const n1 = await sentOnA();
  await local(() => linkA(), capsEnv("8", "80"));
  assert.equal(await sentOnA(), n1, "nothing was sent");
});

test("a raise that waits while another one runs is not void: only a lowering voids", async () => {
  await warpMinute();
  await local(() => linkA(), capsEnv("9", "90"));
  const other = await raiseOf(8n, 85n);
  await (await (await fundAs(K0)).getFunction("proposeAction")(other.data)).wait();
  await warpDay();
  // Anyone runs the other raise: caps are set, and no brake was pulled.
  await (await (await fundAs(K2)).getFunction("setCaps")(ethers.ZeroAddress, 8n, 85n)).wait();
  assert.deepEqual(await capsOf(ethers.ZeroAddress), ["8", "85"]);
  const lines = await printed(async () => assert.equal((await local(() => linkA(), capsEnv("9", "90"))).pending.length, 0));
  assert.ok(!lines.some((l) => l.includes("[void]")), lines.join("\n"));
  assert.deepEqual(await capsOf(ethers.ZeroAddress), ["9", "90"]);
});

test("a raise voided by a lowering made elsewhere is cancelled and proposed again, and then runs", async () => {
  await warpMinute();
  const raise = await raiseOf(10n, 100n);
  await local(() => linkA(), capsEnv("10", "100"));
  const firstEta = await etaOf(raise.id);
  assert.notEqual(firstEta, 0n);
  // The admin lowers the caps by hand: on chain that voids the waiting raise, which keeps its id.
  await warpMinute();
  await (await (await fundAs(K0)).getFunction("setCaps")(ethers.ZeroAddress, 7n, 70n)).wait();
  await warpMinute();

  let r: Awaited<ReturnType<typeof linkA>> | undefined;
  const lines = await printed(() => local(async () => void (r = await linkA()), capsEnv("10", "100")));
  assert.ok(lines.some((l) => l.includes("[void]") && l.includes("can never run") && l.includes("cancelling it and proposing it again")), lines.join("\n"));
  assert.deepEqual(r!.pending.map((p) => [p.fn, p.proposedNow]), [["setCaps", true]], "proposed again by this run");
  assert.ok((await etaOf(raise.id)) > firstEta, "a new 24 hours");
  await warpDay();
  assert.equal((await local(() => linkA(), capsEnv("10", "100"))).pending.length, 0);
  assert.deepEqual(await capsOf(ethers.ZeroAddress), ["10", "100"]);
});

test("brake: all-stop leaves the fund running, and says so; pause by name still stops it", async () => {
  const LEFT = "  [skip] ObjectionFund is left running on purpose, so it can still object to a refund; `brake pause --contract ObjectionFund` pauses it by name";
  assert.deepEqual(PAUSABLE.filter((n) => !ALL_STOP.includes(n)), ["ObjectionFund"]);
  // No fund on this chain: nothing is said about one.
  const none = await printed(async () => assert.equal((await brake({ ...opts(MB, b), verb: "all-stop" })).sent, ALL_STOP.length));
  assert.ok(!none.some((l) => l.includes("ObjectionFund")), none.join("\n"));
  const all = await printed(async () => assert.equal((await brake({ ...opts(MA), verb: "all-stop" })).sent, ALL_STOP.length));
  assert.deepEqual(all.filter((l) => l.includes("ObjectionFund")), [LEFT]);
  const m = await readManifest(MA);
  for (const key of ["adManager", "orderPortal", "blsKeyRegistry"] as const) {
    const c = new ethers.Contract(m.contracts[key]!.address, ["function paused() view returns (bool)"], a.provider);
    assert.equal(await c.getFunction("paused")(), true, `${key} is paused`);
  }
  assert.equal(await (await fundOf(MA)).getFunction("paused")(), false, "the fund still runs");
  assert.equal((await brake({ ...opts(MA), verb: "all-stop" })).sent, 0, "a rerun has nothing to pull");
  // By name the fund is paused like any other.
  assert.equal((await brake({ ...opts(MA), verb: "pause", contract: "ObjectionFund" })).sent, 1);
  assert.equal(await (await fundOf(MA)).getFunction("paused")(), true);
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

test("after the brake a deploy rerun with the old key in the setting puts nothing back; fund set-operator names the new key", async () => {
  const fund = await fundOf(MA);
  const n0 = await a.nonce();
  const lines = await printed(() => local(() => deploy(a, "local", "a.json", true), { OBJECTION_FUND_OPERATOR: A1 }));
  assert.equal(await a.nonce(), n0, "nothing was sent");
  assert.equal(await fund.getFunction("operator")(), ethers.ZeroAddress);
  assert.ok(lines.includes(NOTE("none (the zero address)", A1)), lines.join("\n"));

  // On a local stack the admin may be the operator. The fund's delay is on: naming is still instant.
  assert.equal(await fund.getFunction("timelockActive")(), true);
  const local_ = await fundSetOperator({ ...opts(MA), operator: A0 });
  assert.equal(local_.sent, 1);
  assert.equal(await fund.getFunction("operator")(), A0);
  assert.equal((await fundSetOperator({ ...opts(MA), operator: A3 })).sent, 1);
  assert.equal(await fund.getFunction("operator")(), A3);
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

test("after a handover fund set-operator is written as a batch for the admin, and that batch names the operator", async () => {
  // The nominee of the test above takes the fund once its 24 hours are over.
  const fund = await fundOf(MA);
  await warpDay();
  const admin2 = new ethers.Wallet(K2, new ethers.JsonRpcProvider(a.url, undefined, { staticNetwork: true, cacheTimeout: -1 }));
  await (await admin2.sendTransaction({ to: await fund.getAddress(), data: fund.interface.encodeFunctionData("acceptAdmin") })).wait();
  assert.equal(await fund.getFunction("admin")(), A2);

  const batches = path.join(tmp, "batches");
  const n0 = await a.nonce();
  const r = await withEnv({ EVM_BATCH_DIR: batches }, () => fundSetOperator({ ...opts(MA), operator: A1 }));
  assert.equal(r.sent, 0);
  assert.equal(await a.nonce(), n0, "nothing was sent");
  assert.deepEqual(r.acting.described.map((d) => [d.label, d.fn, d.args]), [["ObjectionFund", "setOperator", [A1]]]);
  assert.equal(await fund.getFunction("operator")(), A3, "not changed yet");
  assert.equal(r.acting.batchFiles.length, 1);
  const batch = JSON.parse(fs.readFileSync(r.acting.batchFiles[0]!, "utf8")) as BatchFile;
  assert.equal(batch.meta.createdFromSafeAddress, A2);
  assert.deepEqual(batch.transactions.map((t) => [t.to, t.contractMethod?.name]), [[await fund.getAddress(), "setOperator"]]);
  await (await admin2.sendTransaction({ to: batch.transactions[0]!.to, data: calldataOf(batch.transactions[0]!) })).wait();
  assert.equal(await fund.getFunction("operator")(), A1);
  // The refusals read the chain's admin, not the signer: local allows it, so only the skip is checked here.
  assert.equal((await withEnv({ EVM_BATCH_DIR: batches }, () => fundSetOperator({ ...opts(MA), operator: A1 }))).acting.described.length, 0);
});

test("under a multisig admin the cancel of a wrong raise, and of a voided one, go into its batch", async () => {
  const admin2 = await fundAs(K2);
  const send = async (calls: { to: string; data: string }[]) => {
    for (const c of calls) await (await (admin2.runner as ethers.Wallet).sendTransaction({ to: c.to, data: c.data })).wait();
  };
  const run = (env: Record<string, string>) => withEnv({ EVM_BATCH_DIR: path.join(tmp, "batches") }, () => local(() => linkA(), env));
  const [o, d] = (await capsOf(ethers.ZeroAddress)).map(BigInt) as [bigint, bigint];
  const typo = await raiseOf(o + 10n, d + 100n);
  const want = await raiseOf(o + 1n, d + 10n);
  const wanted = capsEnv((o + 1n).toString(), (d + 10n).toString());
  await warpMinute();
  await (await admin2.getFunction("proposeAction")(typo.data)).wait();

  // The signer is not the fund's admin: the cancel and the right proposal are written, nothing is sent.
  const n0 = await sentOnA();
  const r = await run(wanted);
  assert.equal(await sentOnA(), n0, "nothing was sent");
  assert.deepEqual(r.described.map((x) => [x.label, x.fn, x.args]), [
    ["ObjectionFund", "cancelAction", [typo.id]],
    ["ObjectionFund", "proposeAction", [want.data]],
  ]);
  assert.notEqual(await etaOf(typo.id), 0n, "not cancelled yet");
  await send(r.described);
  assert.equal(await etaOf(typo.id), 0n);
  assert.notEqual(await etaOf(want.id), 0n);

  // The admin lowers by hand (the same values count): the waiting raise is void.
  await warpMinute();
  await (await admin2.getFunction("setCaps")(ethers.ZeroAddress, o, d)).wait();
  await warpMinute();
  let again: Awaited<ReturnType<typeof run>> | undefined;
  const lines = await printed(async () => void (again = await run(wanted)));
  assert.ok(lines.some((l) => l.includes("[void]")), lines.join("\n"));
  assert.deepEqual(again!.described.map((x) => [x.fn, x.args]), [
    ["cancelAction", [want.id]],
    ["proposeAction", [want.data]],
  ]);
  await send(again!.described);
  const waiting = await run(wanted);
  assert.equal(waiting.described.length, 0);
  assert.deepEqual(waiting.pending.map((p) => [p.fn, p.proposedNow]), [["setCaps", false]]);
});

test("on a chain already handed over, deploy --fund refuses the admin, or its nominee, as the operator", async () => {
  const outside = { ...CLEAN, ...FEES, DISPUTE_ARBITER: A1, EVENT_VK: vkFile, EVM_BATCH_DIR: path.join(tmp, "batches-h") };
  const H = (await withEnv(outside, () => deploy(s, "testnet", "h.json"))).manifestPath;
  const withOperator = (operator: string) => withEnv({ ...outside, OBJECTION_FUND_OPERATOR: operator }, () => deploy(s, "testnet", "h.json", true));
  const re = /OBJECTION_FUND_OPERATOR 0x[0-9a-fA-F]{40} is the admin \(or the nominated admin\) of this chain's contracts.*Nothing was sent/;
  // Nominated, not yet accepted: the fund would be nominated to it with the rest.
  await handover({ ...opts(H, s), to: A2 });
  await refusesWithNoTx(s, () => withOperator(A2), re);
  // Accepted and recorded: the deployer is no longer the admin, the multisig is.
  const nominee = new ethers.Wallet(K2, new ethers.JsonRpcProvider(s.url, undefined, { staticNetwork: true, cacheTimeout: -1 }));
  const m = (await readManifest(H)) as unknown as { contracts: Record<string, { address: string } | undefined> };
  for (const [key] of ADMIN_BEARING) {
    const at = m.contracts[key]?.address;
    if (at) await (await nominee.sendTransaction({ to: at, data: ethers.id("acceptAdmin()").slice(0, 10), gasLimit: 500_000 })).wait();
  }
  await handover({ ...opts(H, s), verify: true });
  assert.equal((await readManifest(H)).admin?.current, A2);
  await refusesWithNoTx(s, () => withOperator(A2.toLowerCase()), re);
  // The chain is read, not only the record: a manifest that still names the deployer is refused the same.
  const stale = variant(H, "h-stale.json", (x) => {
    x.admin = { current: A0 };
  });
  await refusesWithNoTx(s, () => withEnv({ ...outside, OBJECTION_FUND_OPERATOR: A2 }, () => deploy(s, "testnet", "h-stale.json", true)), re);
  // Another key is accepted, and the fund is created with it.
  const made = await withOperator(A1);
  assert.equal(await fundAt(made.contracts.objectionFund!, s).getFunction("operator")(), A1);
});

test("handover --to refuses the fund's operator outside local, before anything is sent", async () => {
  const H = path.join(tmp, "h.json");
  const fund = await fundOf(H, s);
  assert.equal(await fund.getFunction("operator")(), A1);
  assert.equal(await fund.getFunction("admin")(), A0, "the new fund is still the deployer's");
  const re = /handover: --to 0x[0-9a-fA-F]{40} is the ObjectionFund's operator; the key that objects must not be able to withdraw.*Nothing was sent/;
  // A batch dir of its own: if the refusal is ever lost, the batch must not land in the working directory.
  const to = (address: string) => withEnv({ EVM_BATCH_DIR: path.join(tmp, "batches-h") }, () => handover({ ...opts(H, s), to: address }));
  await refusesWithNoTx(s, () => to(A1), re);
  await refusesWithNoTx(s, () => to(A1.toLowerCase()), re);
  assert.equal(await fund.getFunction("pendingAdmin")(), ethers.ZeroAddress);
  // Any other address is nominated as before.
  const r = await handover({ ...opts(H, s), to: A2 });
  assert.deepEqual(r.nominated, ["ObjectionFund"]);
  // The other way round: the nominated admin cannot be named operator while it waits to accept.
  await refusesWithNoTx(s, () => fundSetOperator({ ...opts(H, s), operator: A2 }), /is the fund's admin \(or its nominated admin\)/);
  // Local keeps its freedom: there one key may hold both.
  const L = path.join(tmp, "b-late.json");
  assert.equal((await fundSetOperator({ ...opts(L, b), operator: A3 })).sent, 1);
  const l = await handover({ ...opts(L, b), to: A3 });
  assert.ok(l.nominated.includes("ObjectionFund"), l.nominated.join(", "));
});
