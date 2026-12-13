import { test, before, after } from "node:test";
import assert from "node:assert/strict";
import * as fs from "fs";
import * as os from "os";
import * as path from "path";
import { deployCore } from "../src/deploy-core.js";
import { contractFactory, runtimeCodeOf } from "../src/artifacts.js";
import { assertVerifierCode } from "../src/vk.js";
import { ethers } from "ethers";
import { artifactsDir } from "../src/common.js";
import { A0, A1, K0, startAnvil, withEnv, type Anvil } from "./helpers/anvil.js";

// The checks are pinned as pure functions elsewhere; these drive `deployCore` itself on a real
// Anvil, so removing a call from the deploy path turns them red.

// Every variable deployCore reads that could leak in from the shell, cleared per test.
const CLEAN: Record<string, string | undefined> = {
  DEPLOY_ENV: undefined,
  ADMIN: undefined,
  ANCHOR_PUBLISHER: undefined,
  ANCHOR_THRESHOLD: undefined,
  DISPUTE_ARBITER: undefined,
  DISPUTE_FEE_POOL: undefined,
  PROTOCOL_FEE_POOL: undefined,
  LP_FEE_BPS: undefined,
  PROTOCOL_FEE_BPS: undefined,
  EVENT_VK: undefined,
  STELLAR_EVENT_VK: undefined,
  LOCAL_EVM_CHAIN_IDS: undefined,
  TESTNET_EVM_CHAIN_IDS: undefined,
  MAINNET_EVM_CHAIN_IDS: undefined,
};

let local: Anvil; // 31337
let sepolia: Anvil; // Sepolia's id, so a testnet env passes the chain-id check
const tmp = fs.mkdtempSync(path.join(os.tmpdir(), "evm-callsites-"));
const vkFile = path.join(tmp, "vk");
fs.writeFileSync(vkFile, "a vk");

before(async () => {
  [local, sepolia] = await Promise.all([startAnvil(31337), startAnvil(11155111)]);
});
after(() => {
  local?.stop();
  sepolia?.stop();
  fs.rmSync(tmp, { recursive: true, force: true });
});

const deploy = (a: Anvil, env: string, out: string) =>
  deployCore({ rpcUrl: a.url, privateKey: K0, env, manifestOut: path.join(tmp, out) });

async function refusesWithNoTx(a: Anvil, run: () => Promise<unknown>, re: RegExp) {
  const n0 = await a.nonce();
  await assert.rejects(run, re);
  assert.equal(await a.nonce(), n0, "nothing was sent");
}

test("A-4: DEPLOY_ENV=testnet on a local chain is refused before anything is sent", async () => {
  await withEnv({ ...CLEAN, ANCHOR_PUBLISHER: A1, DISPUTE_ARBITER: A1, DISPUTE_FEE_POOL: A1, EVENT_VK: vkFile }, () =>
    refusesWithNoTx(local, () => deploy(local, "testnet", "a4.json"), /DEPLOY_ENV=testnet but the RPC is chain 31337, which is a local chain/),
  );
});

test("A-4: DEPLOY_ENV=local on a testnet chain id is refused before anything is sent", async () => {
  await withEnv({ ...CLEAN, EVENT_VK: vkFile }, () =>
    refusesWithNoTx(sepolia, () => deploy(sepolia, "local", "a4l.json"), /DEPLOY_ENV=local but the RPC is chain 11155111, which is a testnet chain/),
  );
});

test("A-8: outside local the deployer may not be the anchor notary", async () => {
  await withEnv({ ...CLEAN, ANCHOR_PUBLISHER: `${A1},${A0}`, DISPUTE_ARBITER: A1, DISPUTE_FEE_POOL: A1, EVENT_VK: vkFile }, () =>
    refusesWithNoTx(sepolia, () => deploy(sepolia, "testnet", "a8.json"), /ANCHOR_PUBLISHER names the deployer/),
  );
});

/** #586: the fee values a non-local deploy must name. */
const FEES = { PROTOCOL_FEE_POOL: A1, LP_FEE_BPS: "30", PROTOCOL_FEE_BPS: "20" };

test("#586: a testnet deploy without the fee values is refused before the first contract", async () => {
  await withEnv(
    { ...CLEAN, ANCHOR_PUBLISHER: A1, DISPUTE_ARBITER: A1, DISPUTE_FEE_POOL: A1, EVENT_VK: path.join(tmp, "no-vk") },
    () => refusesWithNoTx(sepolia, () => deploy(sepolia, "testnet", "fee.json"), /PROTOCOL_FEE_POOL is unset/),
  );
});

test("vkRecord: a testnet deploy without the VK file is refused before the first contract", async () => {
  await withEnv(
    { ...CLEAN, ...FEES, ANCHOR_PUBLISHER: A1, DISPUTE_ARBITER: A1, DISPUTE_FEE_POOL: A1, EVENT_VK: path.join(tmp, "no-vk") },
    () => refusesWithNoTx(sepolia, () => deploy(sepolia, "testnet", "vk.json"), /VK file is missing/),
  );
});

// The env comes from the option, not only from DEPLOY_ENV: vkRecord must be handed the resolved one.
test("vkRecord: the resolved env decides, not process.env (local via the option, DEPLOY_ENV unset)", async () => {
  await withEnv({ ...CLEAN, DEPLOY_ENV: undefined, EVENT_VK: path.join(tmp, "no-vk") }, async () => {
    const r = await deploy(local, "local", "vk-local.json");
    assert.ok(fs.existsSync(r.manifestPath));
  });
});

// A-3: the reused Verifier's code is compared with what the bundle's creation code yields.
test("a reused Verifier is compared with the chain, byte for byte, immutables included", async () => {
  await withEnv({ ...CLEAN, EVENT_VK: vkFile }, async () => {
    const r = await deploy(local, "local", "reuse.json");
    const verifier = r.contracts.verifier;
    // Same bundle: the rerun reuses it.
    await deploy(local, "local", "reuse.json");

    // The same runtime with one immutable (`n`) changed: what a masked compare let through.
    const code = await local.provider.getCode(verifier);
    const tampered = withImmutableChanged(code);
    await local.provider.send("anvil_setCode", [verifier, tampered]);
    await refusesWithNoTx(local, () => deploy(local, "local", "reuse.json"), /not this bundle's Verifier/);

    // Another contract altogether at the recorded address.
    await local.provider.send("anvil_setCode", [verifier, await local.provider.getCode(r.contracts.poseidon2Yul)]);
    await refusesWithNoTx(local, () => deploy(local, "local", "reuse.json"), /not this bundle's Verifier/);
  });
});

test("runtimeCodeOf matches a real Verifier deploy, and not one with an altered immutable", async () => {
  const signer = new ethers.Wallet(K0, local.provider);
  const c = await contractFactory("Verifier", "HonkVerifier", signer).deploy();
  await c.waitForDeployment();
  const onChain = await local.provider.getCode(await c.getAddress());
  const expected = await runtimeCodeOf(local.provider, "Verifier", "HonkVerifier");
  assert.equal(onChain, expected);
  assertVerifierCode("t", onChain, expected);
  assert.throws(() => assertVerifierCode("t", withImmutableChanged(onChain), expected), /not this bundle's Verifier/);
  assert.throws(() => assertVerifierCode("t", "0x", expected), /no code at the reused verifier address/);
});

// The artifact records where the immutables sit; flip the low byte of the first.
function withImmutableChanged(code: string): string {
  const art = JSON.parse(fs.readFileSync(path.join(artifactsDir(), "Verifier.sol", "HonkVerifier.json"), "utf8"));
  const refs = Object.values(art.deployedBytecode.immutableReferences as Record<string, { start: number }[]>)[0];
  const at = 2 + (refs[0].start + 31) * 2;
  const b = parseInt(code.slice(at, at + 2), 16) ^ 1;
  return code.slice(0, at) + b.toString(16).padStart(2, "0") + code.slice(at + 2);
}

// The escrows are MerkleManager managers from deploy; the Registrar waits for the T3 flip.
test("deploy makes the escrows MerkleManager managers and not the Registrar", async () => {
  await withEnv({ ...CLEAN, EVENT_VK: vkFile }, async () => {
    const r = await deploy(local, "local", "managers.json");
    const mm = new ethers.Contract(r.contracts.merkleManager, ["function isManager(address) view returns (bool)", "function isEscrowAppender(address) view returns (bool)"], local.provider);
    assert.equal(await mm.isManager(r.contracts.adManager), true, "AdManager");
    assert.equal(await mm.isManager(r.contracts.orderPortal), true, "OrderPortal");
    assert.equal(await mm.isManager(r.contracts.registrar), false, "Registrar is not a manager in T2");
    // #586 D3: the escrows are escrow appenders, which only the delayed setter can remove.
    assert.equal(await mm.isEscrowAppender(r.contracts.adManager), true, "AdManager is an escrow appender");
    assert.equal(await mm.isEscrowAppender(r.contracts.orderPortal), true, "OrderPortal is an escrow appender");
  });
});

// §17: deploy wires both dispute edges during setup; once the module is activated, a missing edge
// can never be set, so the run stops instead of proposing it.
test("deploy wires the dispute links; an activated module missing one stops the run", async () => {
  await withEnv({ ...CLEAN, EVENT_VK: vkFile }, async () => {
    const r = await deploy(local, "local", "dispute-links.json");
    const fresh = new ethers.JsonRpcProvider(local.url, undefined, { staticNetwork: true, cacheTimeout: -1 });
    const signer = new ethers.Wallet(K0, fresh);
    const am = new ethers.Contract(r.contracts.adManager, ["function disputeManager() view returns (address)"], local.provider);
    const dm = new ethers.Contract(
      r.contracts.disputeManager,
      ["function isEscrow(address) view returns (bool)", "function activateTimelock()", "function setEscrow(address,bool)"],
      signer,
    );
    assert.equal(String(await am.disputeManager()).toLowerCase(), String(r.contracts.disputeManager).toLowerCase());
    assert.equal(await dm.isEscrow(r.contracts.adManager), true);
    await (await dm.activateTimelock()).wait();
    await (await dm.setEscrow(r.contracts.adManager, false)).wait();
    await assert.rejects(() => deploy(local, "local", "dispute-links.json"), /setEscrow is fixed at activation/);
  });
});

// A manifest written before the manager list: the rerun stops up front, not mid-run.
test("a reused MerkleManager without isManager is refused before anything is sent", async () => {
  await withEnv({ ...CLEAN, EVENT_VK: vkFile }, async () => {
    const r = await deploy(local, "local", "old-mm.json");
    // Bytecode with no `isManager` at the recorded address stands in for a pre-manager-list MerkleManager.
    await local.provider.send("anvil_setCode", [r.contracts.merkleManager, await local.provider.getCode(r.contracts.wNativeToken)]);
    await refusesWithNoTx(local, () => deploy(local, "local", "old-mm.json"), /this manifest's MerkleManager predates the manager list; deploy fresh/);
  });
});

// A mixed manifest: the escrows and the Registrar are bound to their own MerkleManager.
test("a manifest whose escrows are bound to another MerkleManager is refused before anything is sent", async () => {
  await withEnv({ ...CLEAN, EVENT_VK: vkFile }, async () => {
    await deploy(local, "local", "mixed-a.json");
    const b = await deploy(local, "local", "mixed-b.json");
    const file = path.join(tmp, "mixed-a.json");
    const m = JSON.parse(fs.readFileSync(file, "utf8"));
    m.contracts.merkleManager.address = b.contracts.merkleManager;
    m.contracts.merkleManager.addressBytes32 = ethers.zeroPadValue(b.contracts.merkleManager.toLowerCase(), 32);
    fs.writeFileSync(file, JSON.stringify(m, null, 2));
    await refusesWithNoTx(local, () => deploy(local, "local", "mixed-a.json"), /AdManager at 0x[0-9a-fA-F]{40} is bound to MerkleManager .*deploy fresh rather than mixing/);
  });
});
