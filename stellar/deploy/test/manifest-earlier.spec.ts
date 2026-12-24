import { test, after } from "node:test";
import assert from "node:assert/strict";
import * as fs from "fs";
import * as os from "os";
import * as path from "path";
import { randomBytes } from "crypto";
import { Keypair, StrKey } from "@stellar/stellar-sdk";
import { buildManifest, earlierInUse, readManifest, writeManifest } from "../src/manifest.js";

// What an earlier deploy left in use stays in the manifest: agent-account code that accounts
// created before a redeploy still run, and contracts a later deploy replaced. `rent` pays for both.

const tmp = fs.mkdtempSync(path.join(os.tmpdir(), "stellar-earlier-"));
after(() => fs.rmSync(tmp, { recursive: true, force: true }));
const FILE = path.join(tmp, "1000001.json");
const cid = () => StrKey.encodeContract(randomBytes(32));
const hash = () => randomBytes(32).toString("hex");
const DEP = Keypair.random().publicKey();
const contracts = () => ({
  verifier: cid(), merkleManager: cid(), wNativeToken: cid(), adManager: cid(), orderPortal: cid(),
  blsKeyRegistry: cid(), counterpartyVerifier: cid(), disputeManager: cid(),
});
type Contracts = ReturnType<typeof contracts>;

/** One deploy: built over what is in the file (as `deploy` does), written, and read back. */
async function deploy(c: Contracts, agentAccount: string | undefined) {
  const previous = fs.existsSync(FILE) ? await readManifest(FILE) : null;
  const m = buildManifest({ chainName: "s", chainId: 1000001n, env: "local", commit: "unknown", deployer: DEP, contracts: c, tokens: [], previous, ...(agentAccount ? { wasmHashes: { agentAccount } } : {}) });
  await writeManifest(FILE, m);
  return readManifest(FILE);
}

test("a redeploy with different agent-account code leaves both hashes in the manifest after a write and a read; none is repeated, none is dropped", async () => {
  fs.rmSync(FILE, { force: true });
  const c = contracts();
  const [a, b, d] = [hash(), hash(), hash()];
  const first = await deploy(c, a);
  assert.equal(first.wasmHashes?.agentAccount, a);
  assert.equal(first.wasmHashes?.agentAccountEarlier, undefined, "nothing earlier yet");
  const second = await deploy(c, b);
  assert.equal(second.wasmHashes?.agentAccount, b);
  assert.deepEqual(second.wasmHashes?.agentAccountEarlier, [a]);
  // The same code again changes nothing.
  assert.deepEqual((await deploy(c, b)).wasmHashes, second.wasmHashes);
  const third = await deploy(c, d);
  assert.deepEqual(third.wasmHashes?.agentAccountEarlier, [a, b]);
  // Back to the first code: it is today's again, and stays listed with the rest.
  const back = await deploy(c, a);
  assert.equal(back.wasmHashes?.agentAccount, a);
  assert.deepEqual(back.wasmHashes?.agentAccountEarlier, [a, b, d]);
  // And forward again: the code being left is already listed, so it is not listed twice.
  assert.deepEqual((await deploy(c, b)).wasmHashes?.agentAccountEarlier, [a, b, d]);
  assert.equal(back.replacedContracts, undefined, "no contract was replaced");
});

test("a contract replaced by a later deploy stays listed with its name and address; the list only grows", async () => {
  fs.rmSync(FILE, { force: true });
  const c1 = contracts();
  await deploy(c1, hash());
  const c2 = { ...c1, adManager: cid(), orderPortal: cid() };
  const second = await deploy(c2, undefined);
  assert.deepEqual(second.replacedContracts?.map((r) => [r.name, r.address]), [["adManager", c1.adManager], ["orderPortal", c1.orderPortal]]);
  assert.ok(second.replacedContracts!.every((r) => !Number.isNaN(Date.parse(r.replacedAt))));
  assert.equal(second.contracts.adManager.address, c2.adManager);
  // A run that replaces nothing keeps the list as it is.
  assert.deepEqual((await deploy(c2, undefined)).replacedContracts, second.replacedContracts);
  // Back to the first pair and forward again: each address is listed once.
  const backAgain = await deploy(c1, undefined);
  assert.deepEqual(backAgain.replacedContracts?.map((r) => r.address), [c1.adManager, c1.orderPortal, c2.adManager, c2.orderPortal]);
  assert.deepEqual((await deploy(c2, undefined)).replacedContracts, backAgain.replacedContracts);
  // A third deploy replaces the ad-manager again, and everything else.
  const c3 = contracts();
  const third = await deploy(c3, undefined);
  assert.deepEqual(third.replacedContracts?.slice(0, 4), backAgain.replacedContracts, "the earlier entries are kept as they were");
  assert.deepEqual(third.replacedContracts?.map((r) => r.address).sort(), [c1.adManager, c1.orderPortal, ...Object.values(c2)].sort());
  assert.equal(new Set(third.replacedContracts!.map((r) => r.address)).size, third.replacedContracts!.length, "each once");
});

test("a manifest written before the lists existed still loads, and a deploy over it that changes nothing adds neither list", async () => {
  fs.rmSync(FILE, { force: true });
  const c = contracts();
  const agent = hash();
  const old = await deploy(c, agent);
  assert.equal("replacedContracts" in old, false);
  assert.equal("agentAccountEarlier" in (old.wasmHashes ?? {}), false);
  const again = await deploy(c, agent);
  assert.equal("replacedContracts" in again, false);
  assert.deepEqual(again.wasmHashes, { agentAccount: agent });
  // No earlier manifest at all: nothing to carry.
  assert.deepEqual(earlierInUse(null, { agentAccount: agent, contracts: {} }, "2027-01-01T00:00:00.000Z"), { agentAccountEarlier: [], replacedContracts: [] });
});

test("an earlier manifest with no agent-account code, or a placeholder for a contract, adds nothing for it", async () => {
  fs.rmSync(FILE, { force: true });
  const c = contracts();
  const first = await deploy(c, undefined);
  const withPlaceholder = { ...first, contracts: { ...first.contracts, disputeManager: { address: "PENDING", addressBytes32: "PENDING" } } };
  const kept = earlierInUse(withPlaceholder as typeof first, { agentAccount: hash(), contracts: { ...Object.fromEntries(Object.entries(c).map(([k, address]) => [k, { address }])), disputeManager: { address: cid() } } }, "2027-01-01T00:00:00.000Z");
  assert.deepEqual(kept, { agentAccountEarlier: [], replacedContracts: [] });
});
