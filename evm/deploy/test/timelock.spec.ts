import { test, before, after } from "node:test";
import assert from "node:assert/strict";
import * as fs from "fs";
import * as os from "os";
import * as path from "path";
import { ethers } from "ethers";
import { readManifest } from "@proofbridge/deployment-manifest";
import { deployCore, feeConfigFromEnv } from "../src/deploy-core.js";
import { bondLine, routeBondPlan, routeBondsFor, tokenBondsFromEnv } from "../src/link.js";
import { TIMELOCK_CONTRACTS, timelockActivate, timelockCancel, timelockExecute, timelockPropose, timelockStatus } from "../src/timelock.js";
import { attachContract } from "../src/artifacts.js";
import { A0, A1, K0, startAnvil, withEnv, type Anvil } from "./helpers/anvil.js";

// #586: the fee at deploy, and the 24-hour delay as the CLI drives it, on a real Anvil.

const CLEAN: Record<string, string | undefined> = {
  DEPLOY_ENV: undefined,
  DISPUTE_ARBITER: undefined,
  PROTOCOL_FEE_POOL: undefined,
  LP_FEE_BPS: undefined,
  PROTOCOL_FEE_BPS: undefined,
  STELLAR_EVENT_VK: undefined,
  LOCAL_EVM_CHAIN_IDS: undefined,
};

let a: Anvil;
const tmp = fs.mkdtempSync(path.join(os.tmpdir(), "evm-timelock-"));
let M = "";

before(async () => {
  a = await startAnvil(31337);
  await withEnv({ ...CLEAN, EVENT_VK: path.join(tmp, "no-vk") }, async () => {
    M = (await deployCore({ rpcUrl: a.url, privateKey: K0, env: "local", manifestOut: path.join(tmp, "a.json") })).manifestPath;
  });
});
after(() => {
  a?.stop();
  fs.rmSync(tmp, { recursive: true, force: true });
});

const adManager = async () => {
  const m = await readManifest(M);
  return attachContract(m.contracts.adManager.address, "AdManager", "AdManager", new ethers.Wallet(K0, a.provider));
};
const opts = () => ({ rpcUrl: a.url, privateKey: K0, manifest: M });
const warpDay = async (extra = 0) => {
  await a.provider.send("evm_increaseTime", [86_400 + extra]);
  await a.provider.send("evm_mine", []);
};

test("a local deploy sets the launch fee, paid to the deployer, and records it", async () => {
  const [pool, lp, protocol] = await (await adManager()).getFunction("feeConfig")();
  assert.equal(String(pool).toLowerCase(), A0.toLowerCase());
  assert.equal(Number(lp), 30);
  assert.equal(Number(protocol), 20);
  assert.deepEqual((await readManifest(M)).feeConfig, { pool: A0, lpBps: 30, protocolBps: 20 });
});

test("outside local every fee value is required, and each is capped at 1%", () => {
  assert.throws(() => feeConfigFromEnv("testnet", A0, {}), /PROTOCOL_FEE_POOL is unset/);
  assert.throws(() => feeConfigFromEnv("testnet", A0, { PROTOCOL_FEE_POOL: A1, PROTOCOL_FEE_BPS: "20" }), /LP_FEE_BPS is unset/);
  assert.throws(() => feeConfigFromEnv("local", A0, { LP_FEE_BPS: "101" }), /at most 100/);
  assert.deepEqual(feeConfigFromEnv("testnet", A0, { PROTOCOL_FEE_POOL: A1, LP_FEE_BPS: "30", PROTOCOL_FEE_BPS: "0" }), {
    pool: A1,
    lpBps: 30,
    protocolBps: 0,
  });
});

test("DISPUTE_TOKEN_BONDS is checked with the contract's rules before anything is sent", () => {
  assert.deepEqual(tokenBondsFromEnv({}), {});
  assert.deepEqual(tokenBondsFromEnv({ DISPUTE_TOKEN_BONDS: '{"usdc":{"minBond":"1000000","bondBps":50}}' }), {
    usdc: { minBond: "1000000", bondBps: 50 },
  });
  assert.throws(() => tokenBondsFromEnv({ DISPUTE_TOKEN_BONDS: "{" }), /not JSON/);
  assert.throws(() => tokenBondsFromEnv({ DISPUTE_TOKEN_BONDS: '{"usdc":{"minBond":"0","bondBps":50}}' }), /at least 1/);
  assert.throws(() => tokenBondsFromEnv({ DISPUTE_TOKEN_BONDS: '{"usdc":{"minBond":"1","bondBps":501}}' }), /0\.\.500/);
});

test("every routed token gets a bond config outside local: named, or 1% with 10 whole units in its own decimals", () => {
  const usdc6 = { pairKey: "usdc", kind: "ERC20", decimals: 6 };
  const usdc7 = { pairKey: "usdc7", kind: "ERC20", decimals: 7 };
  const eth = { pairKey: "eth", kind: "NATIVE", decimals: 18 };
  assert.deepEqual(routeBondsFor([usdc6, usdc7], {}, "testnet"), {
    usdc: { minBond: "10000000", bondBps: 100 },
    usdc7: { minBond: "100000000", bondBps: 100 },
  });
  // A named entry wins over the default.
  assert.deepEqual(routeBondsFor([usdc6], { usdc: { minBond: "5", bondBps: 7 } }, "testnet"), { usdc: { minBond: "5", bondBps: 7 } });
  // Local keeps the flat floor unless a route is named.
  assert.deepEqual(routeBondsFor([usdc6, eth], {}, "local"), {});
  assert.deepEqual(routeBondsFor([usdc6], { usdc: { minBond: "5", bondBps: 7 } }, "local"), { usdc: { minBond: "5", bondBps: 7 } });
  // The chain's own coin has its own default minimum: 0.005 whole coins, in wei, as a native order posts it.
  assert.deepEqual(routeBondsFor([usdc6, eth], {}, "testnet"), {
    usdc: { minBond: "10000000", bondBps: 100 },
    eth: { minBond: "5000000000000000", bondBps: 100 },
  });
  // Named wins for the native coin too.
  assert.deepEqual(routeBondsFor([eth], { eth: { minBond: "1", bondBps: 100 } }, "mainnet"), { eth: { minBond: "1", bondBps: 100 } });
  // Outside local no routed token is left without a config.
  assert.equal(routeBondPlan([usdc6, usdc7, eth], {}, "testnet").length, 3);
  // The printed line: rate, minimum in whole and raw units, and where it came from.
  const lines = routeBondPlan([usdc6, eth, usdc7], { usdc7: { minBond: "25000000", bondBps: 50 } }, "testnet").map(bondLine);
  assert.deepEqual(lines, [
    "  [bond] usdc: 100 bps, minimum 10 (10000000 raw), default",
    "  [bond] eth: 100 bps, minimum 0.005 (5000000000000000 raw), native default",
    "  [bond] usdc7: 50 bps, minimum 2.5 (25000000 raw), override",
  ]);
});

const STRANGER = "0x59c6995e998f97a5a0044966f0945389dc9e86dae88c7a8412f4603b6b78690d";

test("activate refuses a non-local manifest missing a contract, before anything is sent", async () => {
  const m = JSON.parse(fs.readFileSync(M, "utf8"));
  m.meta.env = "testnet";
  delete m.contracts.blsKeyRegistry;
  const partial = path.join(tmp, "partial.json");
  fs.writeFileSync(partial, JSON.stringify(m));
  await assert.rejects(() => timelockActivate({ ...opts(), manifest: partial }), /testnet manifest .* has no BLSKeyRegistry; nothing was sent/);
  assert.equal(Boolean(await (await adManager()).getFunction("timelockActive")()), false, "nothing was activated");
});

test("a signer that is not the admin gets a batch for the admin, and nothing is sent", async () => {
  const batches = path.join(tmp, "batches");
  const n = await a.provider.getTransactionCount(new ethers.Wallet(STRANGER).address);
  const r = await withEnv({ EVM_BATCH_DIR: batches }, () => timelockActivate({ ...opts(), privateKey: STRANGER }));
  const m = await readManifest(M);
  assert.equal(r.acting.described.length, Object.values(TIMELOCK_CONTRACTS).filter((k) => m.contracts[k]).length);
  assert.ok(r.acting.described.length > 0);
  assert.equal(await a.provider.getTransactionCount(new ethers.Wallet(STRANGER).address), n);
  assert.equal(fs.readdirSync(batches).length, 1);
  assert.equal(Boolean(await (await adManager()).getFunction("timelockActive")()), false);
  assert.equal((await readManifest(M)).timelock, undefined, "a described activation is not recorded");
});

test("a partial activation fails loudly, naming every contract still in setup", async () => {
  // The last entry (BLSKeyRegistry) names the AdManager: its activation reverts, the AdManager's being done.
  const m = JSON.parse(fs.readFileSync(M, "utf8"));
  m.contracts.blsKeyRegistry = m.contracts.adManager;
  const twice = path.join(tmp, "twice.json");
  fs.writeFileSync(twice, JSON.stringify(m));
  await assert.rejects(() => timelockActivate({ ...opts(), manifest: twice }), /timelock activate: BLSKeyRegistry failed to activate/);
  assert.equal((await readManifest(twice)).timelock, undefined, "the manifest does not record a partial activation");
});

test("once the delay is on, a re-run proposes; after 24 hours a re-run executes", async () => {
  await timelockActivate(opts());
  const status = await timelockStatus(opts());
  for (const on of Object.values(status)) assert.equal(on, true, "every contract with the delay is on");
  assert.ok((await readManifest(M)).timelock?.activatedAt, "the manifest records the activation");

  const redeploy = () =>
    withEnv({ ...CLEAN, EVENT_VK: path.join(tmp, "no-vk"), LP_FEE_BPS: "10" }, () =>
      deployCore({ rpcUrl: a.url, privateKey: K0, env: "local", manifestOut: M }),
    );
  const first = await redeploy();
  assert.equal(first.pending.length, 1, "the fee change is proposed, not sent");
  assert.equal(first.pending[0]!.fn, "setFeeBps");
  assert.equal(Number((await (await adManager()).getFunction("feeConfig")())[1]), 30, "nothing changed yet");

  const early = await redeploy();
  assert.equal(early.pending.length, 1, "still waiting: re-proposing is not attempted");
  assert.equal(early.pending[0]!.proposedNow, false);

  await warpDay();
  const later = await redeploy();
  assert.equal(later.pending.length, 0, "the ripe proposal ran");
  assert.equal(Number((await (await adManager()).getFunction("feeConfig")())[1]), 10);
  assert.equal((await readManifest(M)).feeConfig?.lpBps, 10);
});

test("propose, early execute refused, cancel, and execute after the delay", async () => {
  const call = { ...opts(), contract: "AdManager" as const, fn: "setFeeBps", args: [5, 5] };
  const { id } = await timelockPropose(call);
  await assert.rejects(() => timelockExecute(call), /executable from/);
  await timelockCancel(call);
  assert.equal(BigInt(await (await adManager()).getFunction("timelockEta")(id)), 0n);
  await warpDay();
  await assert.rejects(() => timelockExecute(call), /no pending proposal/);

  await timelockPropose(call);
  await warpDay();
  // Anyone may execute: the stranger's key runs it.
  await timelockExecute({ ...call, privateKey: STRANGER });
  const [, lp, protocol] = await (await adManager()).getFunction("feeConfig")();
  assert.equal(Number(lp), 5);
  assert.equal(Number(protocol), 5);
});

test("a contract deployed into an activated chain is activated in the same run", async () => {
  const original = fs.readFileSync(M, "utf8");
  const run = () =>
    withEnv({ ...CLEAN, EVENT_VK: path.join(tmp, "no-vk"), LP_FEE_BPS: "5", PROTOCOL_FEE_BPS: "5" }, () =>
      deployCore({ rpcUrl: a.url, privateKey: K0, env: "local", manifestOut: M }),
    );
  // §17: a new dispute module cannot be linked to an activated AdManager, so the run stops.
  const noDm = JSON.parse(original);
  delete noDm.contracts.disputeManager;
  fs.writeFileSync(M, JSON.stringify(noDm));
  await assert.rejects(run, /setDisputeManager is fixed at activation/);

  const m = JSON.parse(original);
  // The registry and the verifier that reads it go together: a new registry under the old verifier is a split.
  delete m.contracts.blsKeyRegistry;
  delete m.contracts.counterpartyVerifier;
  fs.writeFileSync(M, JSON.stringify(m));
  const r = await run();
  assert.deepEqual(r.activatedNow, ["BLSKeyRegistry"]);
  // The new registry is proposed on the AdManager under the long delay, and the run prints the contract's own time.
  const now = BigInt((await a.provider.send("eth_getBlockByNumber", ["latest", false])).timestamp);
  const waits = Object.fromEntries(r.pending.filter((p) => p.proposedNow).map((p) => [p.fn, BigInt(p.eta) - now]));
  assert.ok(waits.setKeyRegistry !== undefined, `setKeyRegistry was proposed (${Object.keys(waits).join(", ")})`);
  assert.ok(waits.setKeyRegistry! > 7n * 86_400n - 120n && waits.setKeyRegistry! <= 7n * 86_400n, `7 days, got ${waits.setKeyRegistry}`);
  const reg = attachContract(r.contracts.blsKeyRegistry, "BLSKeyRegistry", "BLSKeyRegistry", new ethers.Wallet(K0, a.provider));
  assert.equal(Boolean(await reg.getFunction("timelockActive")()), true, "the new BLSKeyRegistry is under the delay");
  const status = await timelockStatus(opts());
  for (const [name, on] of Object.entries(status)) assert.equal(on, true, `${name} is in setup on an activated chain`);
});

// Step 5: the tools print the contract's own ready time, so a 7-day setter is never shown as 24 hours.
test("a root verifier change waits 7 days, a fee change 24 hours; each ready time is the contract's own", async () => {
  // Raw, not through ethers' 250 ms block cache.
  const blockTime = async () => BigInt((await a.provider.send("eth_getBlockByNumber", ["latest", false])).timestamp);
  const verifier = { ...opts(), contract: "AdManager", fn: "setRootVerifier", args: ["4242", A1, ethers.ZeroHash, "0x"] };
  const fee = { ...opts(), contract: "AdManager", fn: "setFeeBps", args: ["7", "7"] };
  const long = await timelockPropose(verifier);
  assert.equal(long.eta - (await blockTime()), 7n * 86_400n, "7 days");
  const short = await timelockPropose(fee);
  assert.equal(short.eta - (await blockTime()), 86_400n, "24 hours");

  await warpDay();
  await timelockExecute(fee);
  await assert.rejects(() => timelockExecute(verifier), /AdManager\.setRootVerifier is executable from/);
  await a.provider.send("evm_increaseTime", [6 * 86_400 - 60]);
  await a.provider.send("evm_mine", []);
  await assert.rejects(() => timelockExecute(verifier), /executable from/);
  await a.provider.send("evm_increaseTime", [60]);
  await a.provider.send("evm_mine", []);
  await timelockExecute({ ...verifier, privateKey: STRANGER });
  assert.equal(String(await (await adManager()).getFunction("rootVerifier")(4242n)).toLowerCase(), A1.toLowerCase());
});
