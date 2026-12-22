// #464/#465: the deploy CLI never leaves an escrow and a peer's verifier on different key registries,
// and a switch to a new registry moves the verifiers first. Driven with a fake chain.
import { test } from "node:test";
import assert from "node:assert/strict";
import * as fs from "fs";
import * as path from "path";
import { fileURLToPath } from "url";
import { allPeers, assertOneRegistry, checkPeers, switchKeyRegistry, verifierPath, verifierRegistry, verifierSample, type EscrowWiring } from "../src/one-registry.ts";
import { EVM_MAX_BUFFER_S, EVM_MIN_BUFFER_S } from "../src/link.ts";

const A = "0x1111111111111111111111111111111111111111";
const B = "0x2222222222222222222222222222222222222222";
const V_A = "0xaaaa00000000000000000000000000000000000a";
const V_B = "0xbbbb00000000000000000000000000000000000b";
const ZERO = "0x0000000000000000000000000000000000000000";

/** A fake chain: verifiers → registries, escrows' per-peer wiring, and a log of every write. */
function chain(opts: { wired: Record<string, string>; registries: Record<string, string>; sticky?: boolean; described?: boolean; unlisted?: boolean }) {
  const log: string[] = [];
  const escrows: EscrowWiring[] = ["AdManager", "OrderPortal"].map((name) => ({
    name,
    rootVerifier: async (peer: string) => opts.wired[`${name}:${peer}`] ?? ZERO,
    setRootVerifier: async (peer: string, v: string) => {
      log.push(`${name}.setRootVerifier(${peer})`);
      if (opts.described) return false;
      if (!opts.sticky) opts.wired[`${name}:${peer}`] = v; // sticky: the write "succeeds" but nothing changes
      return true;
    },
    // #466: every chain wired on this escrow, as `wiredChains()` reports it (unlisted: pre-#466 bytecode).
    wiredChains: async () => {
      if (opts.unlisted) throw new Error("execution reverted");
      return Object.keys(opts.wired).filter((k) => k.startsWith(`${name}:`)).map((k) => k.split(":")[1]);
    },
  }));
  const registryOf = async (v: string) => {
    const r = opts.registries[v.toLowerCase()];
    if (!r) throw new Error("execution reverted"); // does not answer registry()
    return r;
  };
  return { escrows, registryOf, log };
}

test("one registry passes, whatever the letter case", () => {
  assertOneRegistry("0xAbC0000000000000000000000000000000000001", "0xabc0000000000000000000000000000000000001", "deploy");
});

test("46-4: a verifier that does not answer registry() is named", async () => {
  const c = chain({ wired: {}, registries: {} });
  await assert.rejects(verifierRegistry(c.registryOf, V_A, "link"), /link: the verifier 0xaaaa.* does not answer registry\(\)/);
});

test("46-2: a peer whose verifier reads another registry fails the run, naming the escrow and the peer", async () => {
  const c = chain({ wired: { "AdManager:31337": V_A }, registries: { [V_A]: A } });
  await assert.rejects(
    checkPeers({ escrows: c.escrows, peers: ["31337"], escrowRegistry: B, registryOf: c.registryOf, where: "link" }),
    /link: AdManager peer 31337: registry split/,
  );
});

test("46-2: an unwired peer is not a split", async () => {
  const c = chain({ wired: {}, registries: {} });
  await checkPeers({ escrows: c.escrows, peers: ["31337"], escrowRegistry: B, registryOf: c.registryOf, where: "link" });
});

test("a switch moves every wired peer to the new verifier before the registry, and leaves no split", async () => {
  const c = chain({
    wired: { "AdManager:31337": V_A, "OrderPortal:31337": V_A, "AdManager:1000001": ZERO },
    registries: { [V_A]: A, [V_B]: B },
  });
  await switchKeyRegistry({
    escrows: c.escrows,
    peers: ["31337", "1000001"],
    newRegistry: B,
    newVerifier: V_B,
    registryOf: c.registryOf,
    setKeyRegistry: async () => {
      c.log.push("setKeyRegistry");
      return true;
    },
  });
  assert.deepEqual(c.log, ["AdManager.setRootVerifier(31337)", "OrderPortal.setRootVerifier(31337)", "setKeyRegistry"]);
});

test("a switch whose re-point did not take is caught by the read-back", async () => {
  const c = chain({ wired: { "AdManager:31337": V_A }, registries: { [V_A]: A, [V_B]: B }, sticky: true });
  await assert.rejects(
    switchKeyRegistry({
      escrows: c.escrows,
      peers: ["31337"],
      newRegistry: B,
      newVerifier: V_B,
      registryOf: c.registryOf,
      setKeyRegistry: async () => true,
    }),
    /deploy: AdManager peer 31337: registry split/,
  );
});

test("a switch to a verifier on another registry writes nothing", async () => {
  const c = chain({ wired: { "AdManager:31337": V_A }, registries: { [V_A]: A, [V_B]: A } });
  await assert.rejects(
    switchKeyRegistry({
      escrows: c.escrows,
      peers: ["31337"],
      newRegistry: B,
      newVerifier: V_B,
      registryOf: c.registryOf,
      setKeyRegistry: async () => true,
    }),
    /deploy: registry split/,
  );
  assert.deepEqual(c.log, []);
});

test("a switch the admin has to send is described, not read back", async () => {
  const c = chain({ wired: { "AdManager:31337": V_A }, registries: { [V_A]: A, [V_B]: B }, described: true });
  await switchKeyRegistry({
    escrows: c.escrows,
    peers: ["31337"],
    newRegistry: B,
    newVerifier: V_B,
    registryOf: c.registryOf,
    setKeyRegistry: async () => false,
  });
});

// #466: a verifier wired by hand for a peer the manifest never recorded is checked too.
test("466: a hand-wired peer outside the manifest is found and its split refused", async () => {
  const c = chain({ wired: { "AdManager:31338": V_A, "AdManager:999": V_B }, registries: { [V_A]: A, [V_B]: B } });
  const peers = await allPeers(["31338"], c.escrows, "deploy");
  assert.deepEqual(peers.sort(), ["31338", "999"]);
  await assert.rejects(
    checkPeers({ escrows: c.escrows, peers, escrowRegistry: A, registryOf: c.registryOf, where: "deploy" }),
    /deploy: AdManager peer 999: registry split/,
  );
});

// #467 (47-1): a timeout or rate limit reading the list must not pass the hand-wired split on 999.
test("467: an escrow whose list cannot be read fails the run", async () => {
  const c = chain({ wired: { "AdManager:999": V_B }, registries: { [V_B]: B }, unlisted: true });
  await assert.rejects(allPeers(["31338"], c.escrows, "deploy"), /deploy: cannot read AdManager\.wiredChains\(\)/);
});

// The sample a new verifier is checked against: read per escrow and peer, none when unset.
test("the verifier sample is read per escrow and peer; unset means none; a bad value is refused", () => {
  const root = `0x${"ab".repeat(32)}`;
  const vars = { VERIFIER_SAMPLE_ADMANAGER_31337: `${root}:0x0102`, VERIFIER_SAMPLE_ORDERPORTAL_31337: "nonsense" };
  assert.deepEqual(verifierSample("AdManager", 31337n, vars), [root, "0x0102"]);
  assert.deepEqual(verifierSample("AdManager", "999", vars), [`0x${"00".repeat(32)}`, "0x"]);
  assert.throws(() => verifierSample("OrderPortal", "31337", vars), /VERIFIER_SAMPLE_ORDERPORTAL_31337 must be/);
});

// Unset is the long path and the tool says so; a zero root set by hand would take it unsaid, so it is refused.
test("an unset sample is the long path, a set one the short path, and the tool names which", () => {
  const root = `0x${"ab".repeat(32)}`;
  const [unset] = verifierSample("AdManager", "1", {});
  assert.match(verifierPath(unset), /^no sample: the long path, 7 days/);
  const [given] = verifierSample("AdManager", "1", { VERIFIER_SAMPLE_ADMANAGER_1: `${root}:0x01` });
  assert.match(verifierPath(given), /^sample given: 24 hours if the route is paused, 7 days if it is live/);
  assert.throws(
    () => verifierSample("AdManager", "1", { VERIFIER_SAMPLE_ADMANAGER_1: `0x${"00".repeat(32)}:0x01` }),
    /the sample root is zero, which means no sample/,
  );
});

// The wait's floor and ceiling the link tool refuses at are RouteClock's, not a second copy that can drift.
test("the link tool's wait limits are route-clock.json's", () => {
  const file = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "../../../route-clock/route-clock.json");
  const clock = JSON.parse(fs.readFileSync(file, "utf8"));
  assert.equal(EVM_MIN_BUFFER_S, BigInt(clock.chains.evm.MIN_BUFFER));
  assert.equal(EVM_MAX_BUFFER_S, BigInt(clock.shared.MAX_BUFFER));
});
