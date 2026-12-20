import { test, before, after } from "node:test";
import assert from "node:assert/strict";
import * as fs from "fs";
import * as os from "os";
import * as path from "path";
import { ethers } from "ethers";
import { readManifest } from "@proofbridge/deployment-manifest";
import { deployCore } from "../src/deploy-core.js";
import { assertForfeits, forfeitsFromEnv } from "../src/deploy-env.js";
import { attachContract } from "../src/artifacts.js";
import { K0, startAnvil, withEnv, type Anvil } from "./helpers/anvil.js";

// Forfeit rulings are fixed when the dispute module is deployed; the CLI deploys them off unless told otherwise.

const CLEAN: Record<string, string | undefined> = {
  DEPLOY_ENV: undefined,
  ANCHOR_PUBLISHER: undefined,
  DISPUTE_ARBITER: undefined,
  DISPUTE_FEE_POOL: undefined,
  DISPUTE_FORFEITS: undefined,
  PROTOCOL_FEE_POOL: undefined,
  LP_FEE_BPS: undefined,
  PROTOCOL_FEE_BPS: undefined,
  STELLAR_EVENT_VK: undefined,
  LOCAL_EVM_CHAIN_IDS: undefined,
};

let a: Anvil;
const tmp = fs.mkdtempSync(path.join(os.tmpdir(), "evm-forfeits-"));

before(async () => {
  a = await startAnvil(31337);
});
after(() => {
  a?.stop();
  fs.rmSync(tmp, { recursive: true, force: true });
});

const deploy = (file: string, vars: Record<string, string | undefined> = {}) =>
  withEnv({ ...CLEAN, EVENT_VK: path.join(tmp, "no-vk"), ...vars }, async () =>
    (await deployCore({ rpcUrl: a.url, privateKey: K0, env: "local", manifestOut: path.join(tmp, file) })).manifestPath,
  );
const forfeitsOf = async (manifest: string) => {
  const m = await readManifest(manifest);
  const dm = attachContract(m.contracts.disputeManager!.address, "DisputeManager", "DisputeManager", new ethers.Wallet(K0, a.provider));
  return (await dm.getFunction("forfeitsEnabled")()) as boolean;
};

test("DISPUTE_FORFEITS is on, off or unset", () => {
  assert.equal(forfeitsFromEnv({}), false);
  assert.equal(forfeitsFromEnv({ DISPUTE_FORFEITS: "" }), false);
  assert.equal(forfeitsFromEnv({ DISPUTE_FORFEITS: "off" }), false);
  assert.equal(forfeitsFromEnv({ DISPUTE_FORFEITS: "on" }), true);
  assert.throws(() => forfeitsFromEnv({ DISPUTE_FORFEITS: "true" }), /DISPUTE_FORFEITS=true is not on or off/);
});

test("a module whose value differs from the run is refused, naming both", () => {
  assertForfeits(false, false, "0xdm");
  assertForfeits(true, true, "0xdm");
  assert.throws(() => assertForfeits(false, true, "0xdm"), /0xdm has forfeits off but this run asks for on/);
  assert.throws(() => assertForfeits(true, false, "0xdm"), /0xdm has forfeits on but this run asks for off/);
});

test("a deploy with nothing set leaves forfeits off, and a later run cannot turn them on", async () => {
  const m = await deploy("off.json");
  assert.equal(await forfeitsOf(m), false);
  await assert.rejects(deploy("off.json", { DISPUTE_FORFEITS: "on" }), /has forfeits off but this run asks for on/);
  assert.equal(await forfeitsOf(m), false);
  await deploy("off.json");
});

test("DISPUTE_FORFEITS=on deploys a module with forfeits on", async () => {
  const m = await deploy("on.json", { DISPUTE_FORFEITS: "on" });
  assert.equal(await forfeitsOf(m), true);
  await assert.rejects(deploy("on.json"), /has forfeits on but this run asks for off/);
});

// CR111-1: a reused module whose value differs from the run is refused before the first transaction, so a
// manifest missing RootAnchor/Registrar does not get them deployed and then orphaned. Proven by the sender
// nonce not moving: drop the early check and the run deploys two contracts before the late check refuses.
test("CR111-1: a reused module missing RootAnchor/Registrar is refused with nothing sent", async () => {
  const file = "orphan.json";
  await deploy(file); // a full deploy, forfeits off
  const mPath = path.join(tmp, file);
  const j = JSON.parse(fs.readFileSync(mPath, "utf8"));
  delete j.contracts.rootAnchor;
  delete j.contracts.registrar;
  fs.writeFileSync(mPath, JSON.stringify(j, null, 2));
  const deployer = new ethers.Wallet(K0).address;
  const before = await a.provider.getTransactionCount(deployer);
  await assert.rejects(deploy(file, { DISPUTE_FORFEITS: "on" }), /has forfeits off but this run asks for on/);
  assert.equal(await a.provider.getTransactionCount(deployer), before, "nothing sent: no RootAnchor/Registrar orphaned");
});
