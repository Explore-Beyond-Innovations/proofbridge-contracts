import { test, before, after } from "node:test";
import assert from "node:assert/strict";
import * as fs from "fs";
import * as os from "os";
import * as path from "path";
import { deployCore } from "../src/deploy-core.js";
import { contractFactory, runtimeCodeOf } from "../src/artifacts.js";
import { assertVerifierCode, groth16VkSha256, readGroth16Vk } from "../src/vk.js";
import { ethers } from "ethers";
import { A0, A1, K0, startAnvil, withEnv, type Anvil } from "./helpers/anvil.js";
import { PARITY, writeVk } from "./helpers/vk.js";

// The checks are pinned as pure functions elsewhere; these drive `deployCore` itself on a real
// Anvil, so removing a call from the deploy path turns them red.

// Every variable deployCore reads that could leak in from the shell, cleared per test.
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
  TESTNET_EVM_CHAIN_IDS: undefined,
  MAINNET_EVM_CHAIN_IDS: undefined,
};

let local: Anvil; // 31337
let sepolia: Anvil; // Sepolia's id, so a testnet env passes the chain-id check
const tmp = fs.mkdtempSync(path.join(os.tmpdir(), "evm-callsites-"));
const vkFile = writeVk(path.join(tmp, "bundle-vk.json"));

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
  await withEnv({ ...CLEAN, DISPUTE_ARBITER: A1, EVENT_VK: vkFile }, () =>
    refusesWithNoTx(local, () => deploy(local, "testnet", "a4.json"), /DEPLOY_ENV=testnet but the RPC is chain 31337, which is a local chain/),
  );
});

test("A-4: DEPLOY_ENV=local on a testnet chain id is refused before anything is sent", async () => {
  await withEnv({ ...CLEAN, EVENT_VK: vkFile }, () =>
    refusesWithNoTx(sepolia, () => deploy(sepolia, "local", "a4l.json"), /DEPLOY_ENV=local but the RPC is chain 11155111, which is a testnet chain/),
  );
});

/** #586: the fee values a non-local deploy must name. */
const FEES = { PROTOCOL_FEE_POOL: A1, LP_FEE_BPS: "30", PROTOCOL_FEE_BPS: "20" };

test("#586: a testnet deploy without the fee values is refused before the first contract", async () => {
  await withEnv(
    { ...CLEAN, DISPUTE_ARBITER: A1, EVENT_VK: path.join(tmp, "no-vk") },
    () => refusesWithNoTx(sepolia, () => deploy(sepolia, "testnet", "fee.json"), /PROTOCOL_FEE_POOL is unset/),
  );
});

test("vkRecord: a testnet deploy without the VK file is refused before the first contract", async () => {
  await withEnv(
    { ...CLEAN, ...FEES, DISPUTE_ARBITER: A1, EVENT_VK: path.join(tmp, "no-vk") },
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
test("a reused Verifier is compared with the chain, byte for byte", async () => {
  await withEnv({ ...CLEAN, EVENT_VK: vkFile }, async () => {
    const r = await deploy(local, "local", "reuse.json");
    const verifier = r.contracts.verifier;
    // Same bundle: the rerun reuses it.
    await deploy(local, "local", "reuse.json");

    // One byte of the baked VK changed: another key, the same contract otherwise.
    const code = await local.provider.getCode(verifier);
    const at = code.indexOf(PARITY.vk_soroban.alpha.slice(0, 16));
    assert.ok(at > 0, "the VK is in the code");
    const tampered = code.slice(0, at) + (code[at] === "0" ? "1" : "0") + code.slice(at + 1);
    await local.provider.send("anvil_setCode", [verifier, tampered]);
    await refusesWithNoTx(local, () => deploy(local, "local", "reuse.json"), /not this bundle's Verifier/);

    // C97-2: the UltraHonk verifier at the recorded address.
    await local.provider.send("anvil_setCode", [verifier, await runtimeCodeOf(local.provider, "Verifier", "HonkVerifier")]);
    await refusesWithNoTx(local, () => deploy(local, "local", "reuse.json"), /not this bundle's Verifier/);
  });
});

test("runtimeCodeOf matches a real Verifier deploy", async () => {
  const signer = new ethers.Wallet(K0, local.provider);
  const c = await contractFactory("EventsGroth16Verifier", "EventsGroth16Verifier", signer).deploy();
  await c.waitForDeployment();
  const onChain = await local.provider.getCode(await c.getAddress());
  const expected = await runtimeCodeOf(local.provider, "EventsGroth16Verifier", "EventsGroth16Verifier");
  assert.equal(onChain, expected);
  assertVerifierCode("t", onChain, expected);
  assert.throws(() => assertVerifierCode("t", "0x", expected), /no code at the reused verifier address/);
});

// C97-2: the deployed verifier is the Groth16 one with the bundle's VK; a real proof verifies on it.
test("a fresh deploy's verifier accepts the parity proofs and refuses a tampered one; the manifest records the Groth16 VK hash", async () => {
  await withEnv({ ...CLEAN, EVENT_VK: vkFile }, async () => {
    const r = await deploy(local, "local", "groth16.json");
    const m = JSON.parse(fs.readFileSync(r.manifestPath, "utf8"));
    assert.equal(m.meta.vkSha256, groth16VkSha256(readGroth16Vk(vkFile)));
    assert.equal(await local.provider.getCode(r.contracts.verifier), await runtimeCodeOf(local.provider, "EventsGroth16Verifier", "EventsGroth16Verifier"));
    const v = new ethers.Contract(r.contracts.verifier, ["function verify(bytes,bytes32[]) view returns (bool)"], local.provider);
    for (const p of PARITY.proofs) {
      const inputs = p.public_inputs.map((x: string) => "0x" + x);
      assert.equal(await v.verify("0x" + p.proof, inputs), true, p.name);
    }
    const p = PARITY.proofs[0];
    const wrong = [...p.public_inputs.map((x: string) => "0x" + x)];
    wrong[1] = ethers.zeroPadValue("0x01", 32);
    assert.equal(await v.verify("0x" + p.proof, wrong), false, "another order hash");
  });
});

// B3-3: the manifest's VK hash must be the VK the bundle's verifier bakes.
test("a VK file the bundle's verifier does not bake is refused before anything is sent", async () => {
  const other = writeVk(path.join(tmp, "unbaked-vk.json"), { ...PARITY.vk_soroban, alpha: PARITY.vk_soroban.alpha.slice(0, -2) + "00" });
  await withEnv({ ...CLEAN, EVENT_VK: other }, () =>
    refusesWithNoTx(local, () => deploy(local, "local", "other-vk.json"), /does not bake this VK file \(ALPHA differs\)/),
  );
  // An UltraHonk vk (binary) is not a Groth16 VK.
  const honk = path.join(tmp, "honk-vk");
  fs.writeFileSync(honk, Buffer.from([0, 0, 0, 1, 2, 3]));
  await withEnv({ ...CLEAN, EVENT_VK: honk }, () => refusesWithNoTx(local, () => deploy(local, "local", "honk-vk.json"), /is not a Groth16 VK/));
});

// C97-3: a stale hasher entry (a BN254 one on the 2026-10-24 manifests) is refused before anything is sent.
test("a reused hasher that is not the bundle's BLS12-381 Poseidon2 is refused before anything is sent", async () => {
  await withEnv({ ...CLEAN, EVENT_VK: vkFile }, async () => {
    const r = await deploy(local, "local", "hasher.json");
    await deploy(local, "local", "hasher.json");
    // Any other code at the recorded address stands in for the BN254 hasher.
    await local.provider.send("anvil_setCode", [r.contracts.poseidon2Yul, await local.provider.getCode(r.contracts.wNativeToken)]);
    await refusesWithNoTx(local, () => deploy(local, "local", "hasher.json"), /Poseidon2Yul: the reused contract is not this bundle's BLS12-381 Poseidon2 hasher/);
  });
});

// B3-5: the escrows keep their verifier; a manifest naming another one is a mixed stack.
test("a manifest whose escrows check proofs with another verifier is refused before anything is sent", async () => {
  await withEnv({ ...CLEAN, EVENT_VK: vkFile }, async () => {
    await deploy(local, "local", "mixv-a.json");
    const b = await deploy(local, "local", "mixv-b.json");
    const file = path.join(tmp, "mixv-a.json");
    const m = JSON.parse(fs.readFileSync(file, "utf8"));
    m.contracts.verifier.address = b.contracts.verifier;
    m.contracts.verifier.addressBytes32 = ethers.zeroPadValue(b.contracts.verifier.toLowerCase(), 32);
    fs.writeFileSync(file, JSON.stringify(m, null, 2));
    await refusesWithNoTx(local, () => deploy(local, "local", "mixv-a.json"), /AdManager at 0x[0-9a-fA-F]{40} checks proofs with verifier .*deploy a fresh stack rather than mixing/);
  });
});

// The escrows are MerkleManager managers from deploy.
test("deploy makes the escrows MerkleManager managers", async () => {
  await withEnv({ ...CLEAN, EVENT_VK: vkFile }, async () => {
    const r = await deploy(local, "local", "managers.json");
    const mm = new ethers.Contract(r.contracts.merkleManager, ["function isManager(address) view returns (bool)", "function isEscrowAppender(address) view returns (bool)"], local.provider);
    assert.equal(await mm.isManager(r.contracts.adManager), true, "AdManager");
    assert.equal(await mm.isManager(r.contracts.orderPortal), true, "OrderPortal");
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

// A tree that does not start with the genesis entry: no unlock on its routes could link to an accepted root.
test("a reused MerkleManager without the genesis entry is refused before anything is sent", async () => {
  await withEnv({ ...CLEAN, EVENT_VK: vkFile }, async () => {
    const r = await deploy(local, "local", "no-genesis.json");
    // rootHistory (slot 11) at width 1: any other root stands in for a tree that began with a real order.
    const slot = ethers.keccak256(ethers.AbiCoder.defaultAbiCoder().encode(["uint256", "uint256"], [1, 11]));
    await local.provider.send("anvil_setStorageAt", [r.contracts.merkleManager, slot, ethers.zeroPadValue("0x01", 32)]);
    await refusesWithNoTx(local, () => deploy(local, "local", "no-genesis.json"), /this manifest's MerkleManager predates the genesis entry; deploy fresh/);
  });
});

// A mixed manifest: the escrows are bound to their own MerkleManager.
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
