import { test, before, after } from "node:test";
import assert from "node:assert/strict";
import * as fs from "fs";
import * as os from "os";
import * as path from "path";
import { ethers } from "ethers";
import { deployCore } from "../src/deploy-core.js";
import { link } from "../src/link.js";
import { K0, startAnvil, withEnv, type Anvil } from "./helpers/anvil.js";

// `link` itself, on two real Anvils with real deploys: removing a route check from the link path
// turns these red. The checks run before anything is sent, so a refusal must leave the nonce alone.

const CLOCKS = {
  ROUTE_MIN_WINDOW_S: "1500",
  ROUTE_BUFFER_S: "3600",
  ROUTE_MARGIN_S: "1500",
  ROUTE_CLAIM_STAGGER_S: "0",
  DISPUTE_CHALLENGE_PERIOD_S: "3600",
  DISPUTE_BOND_FLOOR: "1000000000000000", // the minimum outside local (0.001 ETH)
};
const CLEAN: Record<string, string | undefined> = {
  DEPLOY_ENV: undefined,
  DISPUTE_ARBITER: undefined,
  DISPUTE_FEE_POOL: undefined,
  EVENT_VK: undefined,
  STELLAR_EVENT_VK: undefined,
  LOCAL_EVM_CHAIN_IDS: undefined,
  ...Object.fromEntries(Object.keys(CLOCKS).map((k) => [k, undefined])),
};

let a: Anvil; // 31337
let b: Anvil; // 1337
const tmp = fs.mkdtempSync(path.join(os.tmpdir(), "evm-link-callsites-"));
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

/** A copy of a manifest with `edit` applied, so each case starts from the real deploy. */
function variant(src: string, name: string, edit: (m: any) => void): string {
  const m = JSON.parse(fs.readFileSync(src, "utf8"));
  edit(m);
  const out = path.join(tmp, name);
  fs.writeFileSync(out, JSON.stringify(m, null, 2));
  return out;
}
const linkA = (localManifest: string, peerManifest: string) =>
  link({ rpcUrl: a.url, privateKey: K0, localManifest, peerManifest });
async function refusesWithNoTx(run: () => Promise<unknown>, re: RegExp) {
  const n0 = await a.nonce();
  await assert.rejects(run, re);
  assert.equal(await a.nonce(), n0, "nothing was sent");
}
const testnet = (m: any) => {
  m.meta.env = "testnet";
};

test("A-6: link refuses a peer deployed for another env, or against another VK", async () => {
  await withEnv({ ...CLEAN }, async () => {
    const peerEnv = variant(MB, "b-env.json", testnet);
    await refusesWithNoTx(() => linkA(MA, peerEnv), /cannot span environments/);
    const localVk = variant(MA, "a-vk.json", (m) => (m.meta.vkSha256 = "0x" + "ab".repeat(32)));
    const peerVk = variant(MB, "b-vk.json", (m) => (m.meta.vkSha256 = "0x" + "cd".repeat(32)));
    await refusesWithNoTx(() => linkA(localVk, peerVk), /refuse each other's proofs/);
  });
});

test("link refuses a margin above half the buffer before anything is sent", async () => {
  await withEnv({ ...CLEAN, ...CLOCKS, ROUTE_MARGIN_S: "1801" }, async () => {
    await refusesWithNoTx(() => linkA(MA, MB), /ROUTE_MARGIN_S=1801 exceeds half of ROUTE_BUFFER_S=3600/);
  });
});

// RouteClock: the margin has a floor in the contract; link refuses below it before anything is sent.
test("link refuses a margin under the floor before anything is sent", async () => {
  await withEnv({ ...CLEAN, ...CLOCKS, ROUTE_MARGIN_S: "1499" }, async () => {
    await refusesWithNoTx(() => linkA(MA, MB), /ROUTE_MARGIN_S=1499 is under the 1500s floor/);
  });
});

const noModule = (m: any) => {
  delete m.contracts.disputeManager;
  m.disputeParams = {};
};

test("a route with no DisputeManager on either side links (older manifests); the clocks are still set", async () => {
  await withEnv({ ...CLEAN }, async () => {
    const r = await linkA(variant(MA, "a-nodm.json", noModule), variant(MB, "b-nodm.json", noModule));
    assert.equal(r.peerChainId, "1337");
  });
});

test("the dispute bond floor is required outside local; a local route links on the default and quotes it", async () => {
  const localT = variant(MA, "a-floor.json", testnet);
  const peerT = variant(MB, "b-floor.json", testnet);
  const { DISPUTE_BOND_FLOOR: _floor, ...noFloor } = CLOCKS;
  await withEnv({ ...CLEAN, ...noFloor }, async () => {
    await refusesWithNoTx(() => linkA(localT, peerT), /DISPUTE_BOND_FLOOR is unset for env=testnet/);
  });
  // Local: no DISPUTE_* variable at all, and the route ends up with the smallest legal floor.
  await withEnv({ ...CLEAN }, async () => {
    await linkA(MA, MB);
  });
  const dm = JSON.parse(fs.readFileSync(MA, "utf8")).contracts.disputeManager.address;
  const quote = new ethers.Contract(dm, ["function bondFor(uint256) view returns (uint256)"], new ethers.JsonRpcProvider(a.url));
  assert.equal(await quote.bondFor(1337n), 1n);
});
