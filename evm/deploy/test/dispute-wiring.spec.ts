import { test, before, after } from "node:test";
import assert from "node:assert/strict";
import * as fs from "fs";
import * as os from "os";
import * as path from "path";
import { ethers } from "ethers";
import { readManifest } from "@proofbridge/deployment-manifest";
import { deployCore } from "../src/deploy-core.js";
import { link } from "../src/link.js";
import { attachContract } from "../src/artifacts.js";
import { K0, startAnvil, withEnv, type Anvil } from "./helpers/anvil.js";

// The dispute module is wired to both escrows at deploy, both ways each: each escrow takes objections
// to its own refund request. `link` checks the four edges before it sets the route's dispute params.

const CLEAN: Record<string, string | undefined> = {
  DEPLOY_ENV: undefined,
  DISPUTE_ARBITER: undefined,
  DISPUTE_FORFEITS: undefined,
  PROTOCOL_FEE_POOL: undefined,
  LP_FEE_BPS: undefined,
  PROTOCOL_FEE_BPS: undefined,
  EVENT_VK: undefined,
  STELLAR_EVENT_VK: undefined,
  LOCAL_EVM_CHAIN_IDS: undefined,
};

let a: Anvil; // 31337
let b: Anvil; // 1337, the link's peer
const tmp = fs.mkdtempSync(path.join(os.tmpdir(), "evm-dispute-wiring-"));
let MA = "";
let MB = "";

before(async () => {
  [a, b] = await Promise.all([startAnvil(31337), startAnvil(1337)]);
  await withEnv({ ...CLEAN, EVENT_VK: path.join(tmp, "no-vk") }, async () => {
    MA = (await deployCore({ rpcUrl: a.url, privateKey: K0, env: "local", manifestOut: path.join(tmp, "a.json") })).manifestPath;
    MB = (await deployCore({ rpcUrl: b.url, privateKey: K0, env: "local", manifestOut: path.join(tmp, "b.json") })).manifestPath;
  });
});
after(() => {
  a?.stop();
  b?.stop();
  fs.rmSync(tmp, { recursive: true, force: true });
});

const wallet = () => new ethers.Wallet(K0, a.provider);
const at = (address: string, name: string) => attachContract(address, name, name, wallet());

test("deploy wires the module to both escrows, both ways, and names the arbiter", async () => {
  const m = await readManifest(MA);
  const dmAddr = m.contracts.disputeManager!.address;
  const dm = at(dmAddr, "DisputeManager");
  for (const [name, addr] of [
    ["AdManager", m.contracts.adManager.address],
    ["OrderPortal", m.contracts.orderPortal.address],
  ] as const) {
    assert.equal(String(await at(addr, name).getFunction("disputeManager")()).toLowerCase(), dmAddr.toLowerCase(), `${name} → module`);
    assert.equal(await dm.getFunction("isEscrow")(addr), true, `module → ${name}`);
  }
  assert.equal(String(await dm.getFunction("arbiter")()).toLowerCase(), wallet().address.toLowerCase());
});

test("the module has no forfeit switch and no fee pool, and DISPUTE_FORFEITS is ignored", async () => {
  const m = await readManifest(MA);
  const dmAddr = m.contracts.disputeManager!.address;
  for (const sig of ["forfeitsEnabled()", "protocolFeePool()"]) {
    await assert.rejects(a.provider.call({ to: dmAddr, data: ethers.id(sig).slice(0, 10) }), undefined, sig);
  }
  const n0 = await a.nonce();
  await withEnv({ ...CLEAN, EVENT_VK: path.join(tmp, "no-vk"), DISPUTE_FORFEITS: "on" }, () =>
    deployCore({ rpcUrl: a.url, privateKey: K0, env: "local", manifestOut: MA }),
  );
  assert.equal(await a.nonce(), n0, "a re-run with the retired variable set sends nothing");
});

// Drop the OrderPortal from the loop in link's wiring check and this turns red.
test("link refuses a module that no longer allows the OrderPortal, before any dispute setting is sent", async () => {
  const m = await readManifest(MA);
  const dm = at(m.contracts.disputeManager!.address, "DisputeManager");
  const snapshot = await a.provider.send("evm_snapshot", []);
  try {
    await (await dm.getFunction("setEscrow")(m.contracts.orderPortal.address, false)).wait();
    const period0 = String(await dm.getFunction("disputeParams")(1337n));
    await withEnv({ ...CLEAN }, async () => {
      await assert.rejects(
        link({ rpcUrl: a.url, privateKey: K0, localManifest: MA, peerManifest: MB }),
        /the dispute module 0x[0-9a-fA-F]{40} and the OrderPortal 0x[0-9a-fA-F]{40} are not wired both ways \(escrow → module true, module → escrow false\)/,
      );
    });
    // The check sits after the route's clocks and before the module's own settings.
    assert.equal(String(await dm.getFunction("disputeParams")(1337n)), period0, "no dispute setting was sent");
  } finally {
    await a.provider.send("evm_revert", [snapshot]);
  }
});

test("link sets the two-field clock on both escrows and records it", async () => {
  await withEnv({ ...CLEAN }, async () => {
    await link({ rpcUrl: a.url, privateKey: K0, localManifest: MA, peerManifest: MB });
  });
  const m = await readManifest(MA);
  assert.deepEqual(m.routeTiming["1337"], { minWindow: "1500", buffer: "3600" });
  for (const [name, addr] of [
    ["AdManager", m.contracts.adManager.address],
    ["OrderPortal", m.contracts.orderPortal.address],
  ] as const) {
    const escrow = at(addr, name);
    const version = await escrow.getFunction("timingVersion")(1337n);
    const cur = await escrow.getFunction("routeTimingAt")(1337n, version);
    assert.deepEqual([cur.length, BigInt(cur[0]), BigInt(cur[1])], [2, 1500n, 3600n], name);
  }
});
