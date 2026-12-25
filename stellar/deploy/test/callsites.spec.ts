import { test, after } from "node:test";
import assert from "node:assert/strict";
import * as fs from "fs";
import * as os from "os";
import * as path from "path";
import { randomBytes } from "crypto";
import { spawnSync } from "child_process";
import { createRequire } from "module";
import { Keypair, StrKey } from "@stellar/stellar-sdk";
import { appendersAtDeploy, deployCore, GENESIS_ROOT } from "../src/deploy-core.js";
import { sampleFlags } from "../src/escrow-chain.js";
import { link } from "../src/link.js";
import { buildManifest, readManifest as readManifestFile } from "../src/manifest.js";
import { Acting, NETWORK_PASSPHRASES } from "../src/stellar-cli.js";
import { wasmSha256 } from "../src/wasm-reuse.js";
import { stellarRoot } from "../src/common.js";
import { groth16VkSha256, parseGroth16Vk } from "../src/vk.js";

// The checks are pinned as pure functions elsewhere; these drive `deployCore` and `link` with a fake
// `stellar` on PATH (test/helpers/fake-stellar), so removing a call from either path turns them red.
// The fake answers `network info` and `keys address` only: any other call is how far a run got.

const FAKE_DIR = path.join(path.dirname(new URL(import.meta.url).pathname), "helpers", "fake-stellar");
const tmp = fs.mkdtempSync(path.join(os.tmpdir(), "stellar-callsites-"));
after(() => fs.rmSync(tmp, { recursive: true, force: true }));

const DEPLOYER = Keypair.random().publicKey();
const OTHER = Keypair.random().publicKey();
const contractId = () => StrKey.encodeContract(randomBytes(32));
// the bundle's Groth16 VK: the parity file's, the key the verifier tests use
const PARITY = JSON.parse(fs.readFileSync(path.join(stellarRoot(), "..", "test-vectors", "groth16", "parity.json"), "utf8"));
const vkFile = path.join(tmp, "bundle-vk.json");
fs.writeFileSync(vkFile, JSON.stringify(PARITY.vk_soroban));
// the bundle's wasm: the two contracts whose reuse is hash-checked, and the rest for the one case
// that drives a fresh deploy to its manifest (every other case stops before they are reached)
const wasmDirPath = path.join(tmp, "wasm");
fs.mkdirSync(wasmDirPath);
const BUNDLE_WASM = [
  "groth16_verifier.wasm",
  "merkle_manager.wasm",
  "ad_manager.wasm",
  "order_portal.wasm",
  "bls_key_registry.wasm",
  "counterparty_verifier.wasm",
  "dispute_manager.wasm",
  "agent_account.wasm",
];
for (const w of BUNDLE_WASM) fs.writeFileSync(path.join(wasmDirPath, w), `${w} v2`);
const BUNDLE_HASHES = {
  blsKeyRegistry: wasmSha256(path.join(wasmDirPath, "bls_key_registry.wasm")),
  counterpartyVerifier: wasmSha256(path.join(wasmDirPath, "counterparty_verifier.wasm")),
};

const CLOCKS = {
  ROUTE_MIN_WINDOW_S: "300",
  ROUTE_BUFFER_S: "3600",
  DISPUTE_CHALLENGE_PERIOD_S: "3600",
  DISPUTE_BOND_FLOOR: "10000000", // the minimum outside local (1 XLM)
};
const CLEAN: Record<string, string | undefined> = {
  DEPLOY_ENV: undefined,
  STELLAR_NETWORK: undefined,
  STELLAR_CHAIN_ID: undefined,
  STELLAR_EVENT_VK: undefined,
  DISPUTE_ARBITER: undefined,
  PROTOCOL_FEE_POOL: undefined,
  LP_FEE_BPS: undefined,
  PROTOCOL_FEE_BPS: undefined,
  FAKE_STELLAR_PASSPHRASE: undefined,
  FAKE_STELLAR_KEYS_ENV: undefined,
  FAKE_STELLAR_IDS: undefined,
  FAKE_STELLAR_VIEWS: undefined,
  STELLAR_ALLOW_WASM_MISMATCH: undefined,
  ...Object.fromEntries(Object.keys(CLOCKS).map((k) => [k, undefined])),
};

let n = 0;
/** Run `fn` with the fake CLI on PATH and these env entries; returns the CLI calls it made. */
async function withFake(vars: Record<string, string | undefined>, fn: () => Promise<unknown>): Promise<string[]> {
  const log = path.join(tmp, `calls-${n++}.log`);
  fs.writeFileSync(log, "");
  const all = { ...CLEAN, ...vars, FAKE_STELLAR_LOG: log, FAKE_STELLAR_ADDRESS: DEPLOYER, PATH: `${FAKE_DIR}:${process.env.PATH}` };
  const saved: Record<string, string | undefined> = {};
  for (const [k, v] of Object.entries(all)) {
    saved[k] = process.env[k];
    if (v === undefined) delete process.env[k];
    else process.env[k] = v;
  }
  try {
    await fn();
  } finally {
    for (const [k, v] of Object.entries(saved)) {
      if (v === undefined) delete process.env[k];
      else process.env[k] = v;
    }
  }
  return fs.readFileSync(log, "utf8").split("\n").filter(Boolean);
}
const sent = (calls: string[]) => calls.filter((c) => /^contract (deploy|upload|asset)|--send yes/.test(c));
const deploy = (env: string, out: string, extra: { allowWasmMismatch?: boolean } = {}) =>
  deployCore({ env, manifestOut: path.join(tmp, out), wasmDir: wasmDirPath, ...extra });
const NAMED = {
  DISPUTE_ARBITER: OTHER,
  STELLAR_EVENT_VK: vkFile,
  // #586: the fee values a non-local deploy must name.
  PROTOCOL_FEE_POOL: OTHER,
  LP_FEE_BPS: "30",
  PROTOCOL_FEE_BPS: "20",
};
/** What `console.warn` printed while `fn` ran. */
async function warnedDuring(fn: () => Promise<unknown>): Promise<string[]> {
  const lines: string[] = [];
  const orig = console.warn;
  console.warn = (...a: unknown[]) => {
    lines.push(a.map(String).join(" "));
  };
  try {
    await fn();
  } finally {
    console.warn = orig;
  }
  return lines;
}
// Past the registry-env and wasm checks on a reused manifest, the deploy's next read is who holds admin.
const PAST_WASM_CHECKS = /fake stellar: no answer for contract invoke .* -- get_admin/;

// ── deploy ─────────────────────────────────────────────────────────────

test("A-4: a local deploy asks the `local` profile's RPC for its passphrase first, then goes on", async () => {
  const calls = await withFake({ FAKE_STELLAR_PASSPHRASE: NETWORK_PASSPHRASES.local, STELLAR_EVENT_VK: vkFile }, () =>
    assert.rejects(deploy("local", "l.json"), /fake stellar: no answer for contract deploy/),
  );
  assert.equal(calls[0], "network info --network local --output json");
});

test("A-4: STELLAR_NETWORK is required outside local (no testnet default)", async () => {
  const calls = await withFake({ ...NAMED, STELLAR_CHAIN_ID: "1000002", FAKE_STELLAR_PASSPHRASE: NETWORK_PASSPHRASES.testnet }, () =>
    assert.rejects(deploy("testnet", "t.json"), /STELLAR_NETWORK is unset for DEPLOY_ENV=testnet/),
  );
  assert.deepEqual(calls, []);
});

test("A-4: DEPLOY_ENV=local against a testnet RPC is refused before anything is sent", async () => {
  const calls = await withFake({ STELLAR_NETWORK: "testnet", FAKE_STELLAR_PASSPHRASE: NETWORK_PASSPHRASES.testnet, STELLAR_EVENT_VK: vkFile }, () =>
    assert.rejects(deploy("local", "l2.json"), /DEPLOY_ENV=local but STELLAR_NETWORK=testnet is on testnet, not the local network/),
  );
  assert.deepEqual(calls, ["network info --network testnet --output json"]);
});

test("A-4: DEPLOY_ENV=testnet against a mainnet RPC, or one that does not answer, is refused", async () => {
  const env = { ...NAMED, STELLAR_NETWORK: "pubnet", STELLAR_CHAIN_ID: "1000002" };
  let calls = await withFake({ ...env, FAKE_STELLAR_PASSPHRASE: NETWORK_PASSPHRASES.mainnet }, () =>
    assert.rejects(deploy("testnet", "t2.json"), /is on mainnet, not the testnet network/),
  );
  assert.deepEqual(sent(calls), []);
  calls = await withFake(env, () => assert.rejects(deploy("testnet", "t3.json"), /could not ask the RPC of STELLAR_NETWORK=pubnet/));
  assert.deepEqual(sent(calls), []);
});

test("A-7: the chain id is checked at the deploy entry point", async () => {
  await withFake({ ...NAMED, STELLAR_NETWORK: "testnet", STELLAR_CHAIN_ID: "1000001", FAKE_STELLAR_PASSPHRASE: NETWORK_PASSPHRASES.testnet }, () =>
    assert.rejects(deploy("testnet", "c.json"), /DEPLOY_ENV=testnet uses STELLAR_CHAIN_ID 1000002/),
  );
});
test("vkRecord: outside local a missing VK is refused before anything is sent", async () => {
  const calls = await withFake(
    { ...NAMED, STELLAR_EVENT_VK: path.join(tmp, "no-vk"), STELLAR_NETWORK: "testnet", STELLAR_CHAIN_ID: "1000002", FAKE_STELLAR_PASSPHRASE: NETWORK_PASSPHRASES.testnet },
    () => assert.rejects(deploy("testnet", "vk.json"), /VK file is missing/),
  );
  assert.deepEqual(sent(calls), []);
});

test("D3: a reused key registry created for another env is refused before anything is sent", async () => {
  const out = "reuse-env.json";
  manifest(out, 1000003n, "local");
  const LOCAL = { FAKE_STELLAR_PASSPHRASE: NETWORK_PASSPHRASES.local, STELLAR_EVENT_VK: vkFile };
  let calls = await withFake({ ...LOCAL, FAKE_STELLAR_KEYS_ENV: "testnet" }, () =>
    assert.rejects(deploy("local", out), /reused BLSKeyRegistry was created for "testnet", not DEPLOY_ENV=local/),
  );
  assert.deepEqual(sent(calls), []);
  assert.ok(calls.some((c) => / -- keys_env$/.test(c)), "the registry was asked");
  // the same registry, created for local: the deploy goes past the check (to the next read)
  calls = await withFake({ ...LOCAL, FAKE_STELLAR_KEYS_ENV: "local" }, () =>
    assert.rejects(deploy("local", out), /fake stellar: no answer for contract invoke .* -- (?!keys_env)/),
  );
  assert.deepEqual(sent(calls), []);
});

// A reused key registry or counterparty verifier is compared with the bundle's wasm before anything
// is sent: a storage-shape change leaves old slots undecodable, and the admin upgrade keeps storage.
test("a reused key registry deployed from other wasm is refused before anything is sent", async () => {
  const out = "reuse-wasm.json";
  manifest(out, 1000003n, "local", { wasmHashes: { blsKeyRegistry: "1".repeat(64) } });
  const LOCAL = { FAKE_STELLAR_PASSPHRASE: NETWORK_PASSPHRASES.local, STELLAR_EVENT_VK: vkFile, FAKE_STELLAR_KEYS_ENV: "local" };
  const calls = await withFake(LOCAL, () =>
    assert.rejects(deploy("local", out), new RegExp(`BLSKeyRegistry: the reused contract was deployed from wasm 1{64}, but this bundle's wasm hashes to ${BUNDLE_HASHES.blsKeyRegistry}`)),
  );
  assert.deepEqual(sent(calls), []);
});

test("a reused counterparty verifier deployed from other wasm is refused before anything is sent", async () => {
  const out = "reuse-wasm-v.json";
  manifest(out, 1000003n, "local", { wasmHashes: { counterpartyVerifier: "2".repeat(64) } });
  const LOCAL = { FAKE_STELLAR_PASSPHRASE: NETWORK_PASSPHRASES.local, STELLAR_EVENT_VK: vkFile, FAKE_STELLAR_KEYS_ENV: "local" };
  const calls = await withFake(LOCAL, () =>
    assert.rejects(deploy("local", out), /CounterpartyVerifier: the reused contract was deployed from wasm 2{64}/),
  );
  assert.deepEqual(sent(calls), []);
});

test("a manifest from before the wasm hash was recorded refuses to reuse, saying why", async () => {
  const out = "reuse-wasm-old.json";
  manifest(out, 1000003n, "local", { wasmHashes: null });
  const LOCAL = { FAKE_STELLAR_PASSPHRASE: NETWORK_PASSPHRASES.local, STELLAR_EVENT_VK: vkFile, FAKE_STELLAR_KEYS_ENV: "local" };
  const calls = await withFake(LOCAL, () =>
    assert.rejects(deploy("local", out), /BLSKeyRegistry: the manifest records no wasm hash for the reused contract.*manifests from before the hash was recorded.*pass --allow-wasm-mismatch to this one run/),
  );
  assert.deepEqual(sent(calls), []);
});

test("on local, STELLAR_ALLOW_WASM_MISMATCH=1 (or the option) reuses past a mismatch or a missing record, as a warning; a matching record passes on its own", async () => {
  const out = "reuse-wasm-ok.json";
  manifest(out, 1000003n, "local", { wasmHashes: { blsKeyRegistry: "1".repeat(64), counterpartyVerifier: undefined } });
  const LOCAL = { FAKE_STELLAR_PASSPHRASE: NETWORK_PASSPHRASES.local, STELLAR_EVENT_VK: vkFile, FAKE_STELLAR_KEYS_ENV: "local" };
  let calls: string[] = [];
  const warned = await warnedDuring(async () => {
    calls = await withFake({ ...LOCAL, STELLAR_ALLOW_WASM_MISMATCH: "1" }, () => assert.rejects(deploy("local", out), PAST_WASM_CHECKS));
  });
  assert.deepEqual(sent(calls), []);
  // the override is announced as a warning, once up front and once per contract it skipped
  assert.ok(warned.some((l) => /WASM MISMATCH OVERRIDE ON/.test(l)), `banner in ${JSON.stringify(warned)}`);
  assert.ok(warned.some((l) => /BLSKeyRegistry wasm NOT CHECKED: override on \(recorded 1{64}\)/.test(l)), `registry line in ${JSON.stringify(warned)}`);
  assert.ok(warned.some((l) => /CounterpartyVerifier wasm NOT CHECKED: override on \(recorded none\)/.test(l)), `verifier line in ${JSON.stringify(warned)}`);
  calls = await withFake(LOCAL, () => assert.rejects(deploy("local", out, { allowWasmMismatch: true }), PAST_WASM_CHECKS));
  assert.deepEqual(sent(calls), []);
  // the bundle's own hashes recorded: no override needed, and nothing warned
  const ok = "reuse-wasm-match.json";
  manifest(ok, 1000003n, "local");
  const quiet = await warnedDuring(async () => {
    calls = await withFake(LOCAL, () => assert.rejects(deploy("local", ok), PAST_WASM_CHECKS));
  });
  assert.deepEqual(sent(calls), []);
  assert.ok(!quiet.some((l) => /WASM MISMATCH|NOT CHECKED/.test(l)), `no override warning in ${JSON.stringify(quiet)}`);
  // the manifest round-trips the two hashes through the schema (a stripped field would read as "no record")
  const back = JSON.parse(fs.readFileSync(path.join(tmp, ok), "utf8")) as { wasmHashes?: Record<string, string> };
  assert.deepEqual(back.wasmHashes, BUNDLE_HASHES);
});

test("the env override is exactly \"1\": \"true\", \"yes\" and \"0\" still refuse a mismatch", async () => {
  const out = "reuse-wasm-not-one.json";
  manifest(out, 1000003n, "local", { wasmHashes: { blsKeyRegistry: "1".repeat(64) } });
  const LOCAL = { FAKE_STELLAR_PASSPHRASE: NETWORK_PASSPHRASES.local, STELLAR_EVENT_VK: vkFile, FAKE_STELLAR_KEYS_ENV: "local" };
  for (const v of ["true", "yes", "0"]) {
    const calls = await withFake({ ...LOCAL, STELLAR_ALLOW_WASM_MISMATCH: v }, () =>
      assert.rejects(deploy("local", out), /BLSKeyRegistry: the reused contract was deployed from wasm 1{64}/, `STELLAR_ALLOW_WASM_MISMATCH=${v}`),
    );
    assert.deepEqual(sent(calls), []);
  }
});

// Env files are sourced with `set -a` by the deploy orchestrator, so a variable left in one would
// carry into every later run on a real network: outside local the override is the flag of one run.
test("outside local STELLAR_ALLOW_WASM_MISMATCH is ignored and said so; the flag (the option) is the override there", async () => {
  const out = "reuse-wasm-testnet.json";
  manifest(out, 1000002n, "testnet", { wasmHashes: { blsKeyRegistry: "1".repeat(64) } });
  const T = { ...NAMED, STELLAR_NETWORK: "testnet", STELLAR_CHAIN_ID: "1000002", FAKE_STELLAR_PASSPHRASE: NETWORK_PASSPHRASES.testnet, FAKE_STELLAR_KEYS_ENV: "testnet" };
  let calls: string[] = [];
  let warned = await warnedDuring(async () => {
    calls = await withFake({ ...T, STELLAR_ALLOW_WASM_MISMATCH: "1" }, () =>
      assert.rejects(deploy("testnet", out), /BLSKeyRegistry: the reused contract was deployed from wasm 1{64}.*pass --allow-wasm-mismatch to this one run/),
    );
  });
  assert.deepEqual(sent(calls), []);
  assert.ok(warned.some((l) => /STELLAR_ALLOW_WASM_MISMATCH is set but ignored for DEPLOY_ENV=testnet.*--allow-wasm-mismatch/.test(l)), `ignored line in ${JSON.stringify(warned)}`);
  assert.ok(!warned.some((l) => /OVERRIDE ON/.test(l)), "no override banner: the variable did not count");
  // the flag's option: past the check to the next read, with the banner
  warned = await warnedDuring(async () => {
    calls = await withFake(T, () => assert.rejects(deploy("testnet", out, { allowWasmMismatch: true }), PAST_WASM_CHECKS));
  });
  assert.deepEqual(sent(calls), []);
  assert.ok(warned.some((l) => /WASM MISMATCH OVERRIDE ON/.test(l)), `banner in ${JSON.stringify(warned)}`);
  assert.ok(warned.some((l) => /BLSKeyRegistry wasm NOT CHECKED: override on/.test(l)), `registry line in ${JSON.stringify(warned)}`);
});

// The flag itself, through bin/cli.ts: the one override an operator has on a real network.
test("`deploy --allow-wasm-mismatch` is the CLI's override; the env variable on the command's environment is not", () => {
  const out = "reuse-wasm-cli.json";
  manifest(out, 1000002n, "testnet", { wasmHashes: { blsKeyRegistry: "1".repeat(64) } });
  const pkgRoot = path.resolve(FAKE_DIR, "..", "..", "..");
  const tsxCli = createRequire(import.meta.url).resolve("tsx/cli");
  const env = {
    ...process.env,
    ...Object.fromEntries(Object.entries(CLEAN).filter(([, v]) => v !== undefined)),
    ...NAMED,
    DEPLOY_ENV: "testnet",
    STELLAR_NETWORK: "testnet",
    STELLAR_CHAIN_ID: "1000002",
    STELLAR_WASM_DIR: wasmDirPath,
    FAKE_STELLAR_PASSPHRASE: NETWORK_PASSPHRASES.testnet,
    FAKE_STELLAR_KEYS_ENV: "testnet",
    FAKE_STELLAR_ADDRESS: DEPLOYER,
    PATH: `${FAKE_DIR}:${process.env.PATH}`,
  };
  for (const k of Object.keys(CLEAN)) if (!(k in env) || env[k] === undefined) delete env[k];
  const run = (args: string[], extra: Record<string, string>) =>
    spawnSync(process.execPath, [tsxCli, "bin/cli.ts", "deploy", "--out", path.join(tmp, out), ...args], { cwd: pkgRoot, env: { ...env, ...extra }, encoding: "utf8" });
  // the variable alone: refused on the mismatch, and the CLI says the variable did not count
  let r = run([], { STELLAR_ALLOW_WASM_MISMATCH: "1" });
  assert.equal(r.status, 1, r.stdout + r.stderr);
  assert.match(r.stderr, /STELLAR_ALLOW_WASM_MISMATCH is set but ignored for DEPLOY_ENV=testnet/);
  assert.match(r.stderr, /BLSKeyRegistry: the reused contract was deployed from wasm 1{64}/);
  // the flag: past the check to the next read
  r = run(["--allow-wasm-mismatch"], {});
  assert.equal(r.status, 1, r.stdout + r.stderr);
  assert.match(r.stderr, /WASM MISMATCH OVERRIDE ON/);
  assert.match(r.stderr, /no answer for contract invoke .* -- get_admin/);
});

// A fresh deploy must write the hashes it will be checked against next time: without them the next
// run refuses to reuse a registry that is this bundle's.
test("a fresh deploy records the bundle's registry, verifier and agent-account wasm hashes; the next run reuses them with no override", async () => {
  const out = "fresh.json";
  const ids = path.join(tmp, "fresh-ids.txt");
  fs.writeFileSync(ids, [...BUNDLE_WASM, "native"].map((w) => `${w} ${contractId()}`).join("\n") + "\n");
  const LOCAL = { FAKE_STELLAR_PASSPHRASE: NETWORK_PASSPHRASES.local, STELLAR_EVENT_VK: vkFile };
  const calls = await withFake({ ...LOCAL, FAKE_STELLAR_IDS: ids }, () => deploy("local", out));
  assert.ok(calls.some((c) => /^contract deploy --wasm \S*bls_key_registry\.wasm /.test(c)), "the registry was deployed");
  assert.ok(calls.some((c) => /^contract deploy --wasm \S*counterparty_verifier\.wasm /.test(c)), "the verifier was deployed");
  // C97-2: the proof verifier is the Groth16 one, constructed with the bundle's VK as data; no UltraHonk verifier.
  const vd = calls.filter((c) => /^contract deploy --wasm \S*groth16_verifier\.wasm /.test(c));
  assert.equal(vd.length, 1, "the Groth16 verifier was deployed once");
  const arg = vd[0].split(" -- --vk ")[1];
  assert.equal(groth16VkSha256(parseGroth16Vk(JSON.parse(arg))), groth16VkSha256(parseGroth16Vk(PARITY.vk_soroban)), "with the bundle's VK");
  assert.ok(!calls.some((c) => /\/verifier\.wasm /.test(c)), "no UltraHonk verifier");
  // #586: the launch fee, the pool (the deployer's account, as 32 bytes) before the bps.
  const poolHex = Buffer.from(StrKey.decodeEd25519PublicKey(DEPLOYER)).toString("hex");
  const poolAt = calls.findIndex((c) => c.includes(`--send yes -- set_protocol_fee_pool --pool ${poolHex}`));
  const bpsAt = calls.findIndex((c) => c.includes("--send yes -- set_fee_bps --lp_bps 30 --protocol_bps 20"));
  assert.ok(poolAt >= 0 && bpsAt > poolAt, "the fee pool, then the fee bps, were set");
  // the dispute module takes an admin and the bond's token, nothing else: no forfeit switch, no fee pool
  // Each of them is given its admin (or registry) in the call that creates it, and no separate
  // setup call is ever sent: a stranger has no moment to name themselves admin.
  const idOf = (w: string) => fs.readFileSync(ids, "utf8").split("\n").find((l) => l.startsWith(`${w} `))!.split(" ")[1]!;
  const created = (w: string) => calls.filter((c) => new RegExp(`^contract deploy --wasm \\S*/${w} `).test(c));
  const escrowArgs = ` -- --admin ${DEPLOYER} --verifier ${idOf("groth16_verifier.wasm")} --merkle_manager ${idOf("merkle_manager.wasm")} --w_native_token ${idOf("native")} --chain_id 1000001`;
  const wantArgs: Record<string, string> = {
    "merkle_manager.wasm": ` -- --admin ${DEPLOYER}`,
    "ad_manager.wasm": escrowArgs,
    "order_portal.wasm": escrowArgs,
    "bls_key_registry.wasm": ` -- --admin ${DEPLOYER} --chain_id 1000001 --deploy_env local`,
    "counterparty_verifier.wasm": ` -- --registry ${idOf("bls_key_registry.wasm")}`,
    "dispute_manager.wasm": ` -- --admin ${DEPLOYER} --w_native ${idOf("native")}`,
  };
  for (const [w, args] of Object.entries(wantArgs)) {
    const c = created(w);
    assert.equal(c.length, 1, `${w} was created once`);
    assert.ok(c[0]!.endsWith(args), `${w} was created with${args}, got: ${c[0]}`);
  }
  assert.deepEqual(calls.filter((c) => / -- initialize( |$)/.test(c)), [], "no separate setup call");
  assert.ok(!calls.some((c) => /--forfeits|forfeits_enabled/.test(c)), "no forfeit switch");
  assert.equal(calls.filter((c) => /set_protocol_fee_pool/.test(c)).length, 1, "the only fee pool is the ad-manager's");
  // both escrows are wired to the module, both ways
  const [dmId, adId, opId] = [idOf("dispute_manager.wasm"), idOf("ad_manager.wasm"), idOf("order_portal.wasm")];
  for (const escrow of [adId, opId]) {
    assert.ok(calls.some((c) => c.includes(`--id ${escrow} `) && c.includes(`--send yes -- set_dispute_manager --manager ${dmId}`)), `escrow ${escrow} → module`);
    assert.ok(calls.some((c) => c.includes(`--id ${dmId} `) && c.includes(`--send yes -- set_escrow --escrow ${escrow} --allowed true`)), `module → escrow ${escrow}`);
  }
  const back = JSON.parse(fs.readFileSync(path.join(tmp, out), "utf8")) as { wasmHashes?: Record<string, string>; feeConfig?: unknown };
  assert.deepEqual(back.feeConfig, { pool: DEPLOYER, lpBps: 30, protocolBps: 20 });
  assert.equal((back as { meta?: { vkSha256?: string } }).meta?.vkSha256, groth16VkSha256(parseGroth16Vk(PARITY.vk_soroban)), "the Groth16 VK hash");
  assert.deepEqual(back.wasmHashes, { ...BUNDLE_HASHES, agentAccount: wasmSha256(path.join(wasmDirPath, "agent_account.wasm")) });
  // the manifest it wrote: both reused under the same bundle, past the checks to the next read, no override
  const again = await withFake({ ...LOCAL, FAKE_STELLAR_KEYS_ENV: "local" }, () => assert.rejects(deploy("local", out), PAST_WASM_CHECKS));
  assert.deepEqual(sent(again), []);
});

// What an earlier deploy left in use stays in the manifest, so `rent` still pays for it.
test("a deploy over an earlier manifest keeps its agent-account code and the contracts it replaces, in the file it writes", async () => {
  const out = "replaced.json";
  const LOCAL = { FAKE_STELLAR_PASSPHRASE: NETWORK_PASSPHRASES.local, STELLAR_EVENT_VK: vkFile };
  const idsFile = (name: string) => {
    const file = path.join(tmp, name);
    fs.writeFileSync(file, [...BUNDLE_WASM, "native"].map((w) => `${w} ${contractId()}`).join("\n") + "\n");
    return file;
  };
  await withFake({ ...LOCAL, FAKE_STELLAR_IDS: idsFile("replaced-ids-1.txt") }, () => deploy("local", out));
  const first = JSON.parse(fs.readFileSync(path.join(tmp, out), "utf8"));
  assert.equal(first.replacedContracts, undefined);
  assert.equal(first.wasmHashes.agentAccountEarlier, undefined);
  // A later bundle: other agent-account code, and every contract deployed anew over the same file.
  const laterWasm = path.join(tmp, "wasm-later");
  fs.cpSync(wasmDirPath, laterWasm, { recursive: true });
  fs.writeFileSync(path.join(laterWasm, "agent_account.wasm"), "agent_account.wasm v3");
  await withFake({ ...LOCAL, FAKE_STELLAR_IDS: idsFile("replaced-ids-2.txt") }, () =>
    deployCore({ env: "local", manifestOut: path.join(tmp, out), wasmDir: laterWasm, reuseExisting: false }));
  const second = await readManifestFile(path.join(tmp, out));
  assert.equal(second.wasmHashes?.agentAccount, wasmSha256(path.join(laterWasm, "agent_account.wasm")));
  assert.deepEqual(second.wasmHashes?.agentAccountEarlier, [first.wasmHashes.agentAccount]);
  const was = Object.entries(first.contracts as Record<string, { address: string }>).map(([name, c]) => `${name} ${c.address}`).sort();
  assert.deepEqual(second.replacedContracts?.map((r) => `${r.name} ${r.address}`).sort(), was, "every contract the first deploy named");
  assert.ok(Object.values(second.contracts).every((c) => !was.some((w) => w.endsWith(` ${c!.address}`))), "and none of them is today's");
});

// C-27: what a failed run created is in no manifest; the note beside the manifest names it.
test("a deploy that fails halfway leaves a note of every contract it created, and a finished one removes it", async () => {
  const out = "halfway.json";
  const note = path.join(tmp, "halfway.deployed-this-run.txt");
  const LOCAL = { FAKE_STELLAR_PASSPHRASE: NETWORK_PASSPHRASES.local, STELLAR_EVENT_VK: vkFile };
  const ids = path.join(tmp, "halfway-ids.txt");
  const all = [...BUNDLE_WASM, "native"].map((w) => `${w} ${contractId()}`);
  // No id for the dispute module: its creation fails, after the seven before it.
  fs.writeFileSync(ids, all.filter((l) => !l.startsWith("dispute_manager.wasm ")).join("\n") + "\n");
  await withFake({ ...LOCAL, FAKE_STELLAR_IDS: ids }, () => assert.rejects(deploy("local", out)));
  const idOf = (w: string) => all.find((l) => l.startsWith(`${w} `))!.split(" ")[1]!;
  assert.deepEqual(fs.readFileSync(note, "utf8").split("\n").filter((l) => l && !l.startsWith("#")), [
    `Verifier ${idOf("groth16_verifier.wasm")}`,
    `MerkleManager ${idOf("merkle_manager.wasm")}`,
    `wNativeToken ${idOf("native")}`,
    `AdManager ${idOf("ad_manager.wasm")}`,
    `OrderPortal ${idOf("order_portal.wasm")}`,
    `BLSKeyRegistry ${idOf("bls_key_registry.wasm")}`,
    `CounterpartyVerifier ${idOf("counterparty_verifier.wasm")}`,
  ]);
  assert.ok(!fs.existsSync(path.join(tmp, out)), "no manifest was written");
  fs.writeFileSync(ids, all.join("\n") + "\n");
  await withFake({ ...LOCAL, FAKE_STELLAR_IDS: ids }, () => deploy("local", out));
  assert.ok(!fs.existsSync(note), "the note is removed once the manifest holds them");
});

// B3-4/B3-5: a reused manifest whose chain answers every admin read; the verifier step is the one under test.
function reusedViews(file: string, over: { getVk?: unknown; escrowVerifier?: string; oldDisputeModule?: boolean; rootAtWidth1?: string } = {}): string {
  const m = JSON.parse(fs.readFileSync(path.join(tmp, file), "utf8"));
  const views = path.join(tmp, `${file}.views`);
  const cfg = { admin: DEPLOYER, verifier: over.escrowVerifier ?? m.contracts.verifier.address };
  fs.writeFileSync(views, [
    `get_admin "${DEPLOYER}"`,
    `admin "${DEPLOYER}"`,
    `get_config ${JSON.stringify(cfg)}`,
    `timelock_active false`,
    `get_vk ${JSON.stringify(over.getVk ?? PARITY.vk_soroban)}`,
    ...(over.oldDisputeModule ? [] : [`extension_window [0,0]`]),
    `get_root_at_index ${JSON.stringify(over.rootAtWidth1 ?? GENESIS_ROOT)}`,
  ].join("\n") + "\n");
  return views;
}
const REUSE = { FAKE_STELLAR_PASSPHRASE: NETWORK_PASSPHRASES.local, STELLAR_EVENT_VK: vkFile, FAKE_STELLAR_KEYS_ENV: "local" };

test("a reused UltraHonk verifier (get_vk answers bytes) is refused before anything is sent", async () => {
  const out = "reuse-honk.json";
  manifest(out, 1000003n, "local");
  const calls = await withFake({ ...REUSE, FAKE_STELLAR_VIEWS: reusedViews(out, { getVk: "ab".repeat(1000) }) }, () =>
    assert.rejects(deploy("local", out), /Verifier: the reused verifier's get_vk is not a Groth16 VK/),
  );
  assert.deepEqual(sent(calls), []);
});

test("a reused Groth16 verifier holding another VK is refused before anything is sent; the bundle's VK goes past", async () => {
  const out = "reuse-vk.json";
  manifest(out, 1000003n, "local");
  const other = { ...PARITY.vk_soroban, alpha: PARITY.vk_soroban.ic[1] };
  let calls = await withFake({ ...REUSE, FAKE_STELLAR_VIEWS: reusedViews(out, { getVk: other }) }, () =>
    assert.rejects(deploy("local", out), /the reused verifier checks proofs against VK/),
  );
  assert.deepEqual(sent(calls), []);
  calls = await withFake({ ...REUSE, FAKE_STELLAR_VIEWS: reusedViews(out) }, () =>
    assert.rejects(deploy("local", out), (e: Error) => !/get_vk|against VK|checks proofs with/.test(e.message)),
  );
  assert.ok(calls.some((c) => / -- get_vk$/.test(c)), "the chain was asked");
  assert.deepEqual(sent(calls), []);
});

test("a reused escrow that checks proofs with another verifier is refused before anything is sent", async () => {
  const out = "reuse-mixv.json";
  manifest(out, 1000003n, "local");
  const calls = await withFake({ ...REUSE, FAKE_STELLAR_VIEWS: reusedViews(out, { escrowVerifier: contractId() }) }, () =>
    assert.rejects(deploy("local", out), /AdManager C[A-Z0-9]+ checks proofs with verifier C[A-Z0-9]+, not the manifest's .*deploy a fresh stack rather than mixing/),
  );
  assert.deepEqual(sent(calls), []);
});


// A module from before the dispute became an extension cannot serve this bundle's escrows; name it
// and say to deploy a new one, rather than let a filing fail later.
test("a reused dispute module from before this bundle (no extension_window) says to deploy a new one; a current one goes past", async () => {
  const out = "reuse-old-module.json";
  manifest(out, 1000003n, "local");
  const old = reusedViews(out, { oldDisputeModule: true });
  const calls = await withFake({ ...REUSE, FAKE_STELLAR_VIEWS: old }, () =>
    assert.rejects(deploy("local", out), /DisputeManager \S+ has no extension_window \(a module from before this bundle\?\); deploy a new module/),
  );
  assert.deepEqual(sent(calls), []);
  assert.ok(calls.some((c) => / -- extension_window --order_hash 0{64}$/.test(c)), "the chain was asked, before any send");
  const current = await withFake({ ...REUSE, FAKE_STELLAR_VIEWS: reusedViews(out) }, () =>
    assert.rejects(deploy("local", out), (e: Error) => !/extension_window/.test(e.message)),
  );
  assert.deepEqual(sent(current), []);
});

// A tree from before the genesis entry has another first root: no unlock could link back to it.
test("a reused MerkleManager whose first root is not the genesis root says to deploy fresh; one that has it goes past", async () => {
  const out = "reuse-old-tree.json";
  manifest(out, 1000003n, "local");
  for (const first of ["00".repeat(32), "ab".repeat(32)]) {
    const calls = await withFake({ ...REUSE, FAKE_STELLAR_VIEWS: reusedViews(out, { rootAtWidth1: first }) }, () =>
      assert.rejects(deploy("local", out), /this manifest's MerkleManager predates the genesis entry; deploy fresh \(MerkleManager C[A-Z0-9]+ has root/),
    );
    assert.deepEqual(sent(calls), []);
    assert.ok(calls.some((c) => / -- get_root_at_index --leaf_index 1$/.test(c)), "the chain was asked, before any send");
  }
  const current = await withFake({ ...REUSE, FAKE_STELLAR_VIEWS: reusedViews(out) }, () =>
    assert.rejects(deploy("local", out), (e: Error) => !/genesis entry/.test(e.message)),
  );
  assert.ok(current.some((c) => / -- get_root_at_index --leaf_index 1$/.test(c)));
  assert.deepEqual(sent(current), []);
});

// The CLI's copy of the genesis root is the contracts' own.
test("the genesis root the deploy checks is the one in the contracts", () => {
  const rs = fs.readFileSync(path.join(stellarRoot(), "lib/proofbridge-core/src/genesis.rs"), "utf8");
  const body = rs.slice(rs.indexOf("pub const GENESIS_ROOT"));
  const bytes = [...body.slice(0, body.indexOf("];")).matchAll(/0x([0-9a-f]{2})/g)].map((m) => m[1]).join("");
  assert.equal(bytes.length, 64);
  assert.equal(GENESIS_ROOT, bytes);
});

// ── link ───────────────────────────────────────────────────────────────

function manifest(
  file: string,
  chainId: bigint,
  env: string,
  opts: {
    disputeManager?: boolean;
    vk?: string;
    wasmHashes?: { blsKeyRegistry?: string; counterpartyVerifier?: string } | null;
    tokens?: { pairKey: string; kind: "NATIVE" | "SAC" | "SEP41"; decimals: number }[];
  } = {},
): string {
  const m = buildManifest({
    chainName: `c-${chainId}`,
    chainId,
    env,
    commit: "unknown",
    deployer: DEPLOYER,
    vk: opts.vk ? { vkSha256: opts.vk } : undefined,
    // recorded as the bundle's unless a case says otherwise (null: a manifest from before the record)
    wasmHashes: opts.wasmHashes === null ? undefined : { ...BUNDLE_HASHES, ...opts.wasmHashes },
    contracts: {
      verifier: contractId(),
      merkleManager: contractId(),
      wNativeToken: contractId(),
      adManager: contractId(),
      orderPortal: contractId(),
      blsKeyRegistry: contractId(),
      counterpartyVerifier: contractId(),
      ...(opts.disputeManager === false ? {} : { disputeManager: contractId() }),
    },
    tokens: (opts.tokens ?? []).map((t) => ({ ...t, symbol: t.pairKey.toUpperCase(), name: t.pairKey, contractId: contractId() })),
  });
  const out = path.join(tmp, file);
  fs.writeFileSync(out, JSON.stringify(m, null, 2));
  return out;
}
const TESTNET = { ...CLOCKS, STELLAR_NETWORK: "testnet", FAKE_STELLAR_PASSPHRASE: NETWORK_PASSPHRASES.testnet };
const linkT = (localManifest: string, peerManifest: string) =>
  link({ localManifest, peerManifest, localChainId: 1000002n });
// Past every route check, the first thing link does is read the chain; the fake has no answer.
const PAST_CHECKS = /fake stellar: no answer for contract invoke/;

test("A-4: link checks the network against the manifest's env before any call", async () => {
  const local = manifest("lnk-l.json", 1000002n, "testnet");
  const calls = await withFake({ ...CLOCKS, STELLAR_NETWORK: "testnet", FAKE_STELLAR_PASSPHRASE: NETWORK_PASSPHRASES.local }, () =>
    assert.rejects(linkT(local, manifest("lnk-p.json", 11155111n, "testnet")), /DEPLOY_ENV=testnet but STELLAR_NETWORK=testnet is on local, not the testnet network/),
  );
  assert.deepEqual(calls, ["network info --network testnet --output json"]);
});

test("A-6: link refuses a peer deployed for another env, or against another VK", async () => {
  const local = manifest("c-l.json", 1000002n, "testnet", { vk: "0x" + "ab".repeat(32) });
  await withFake(TESTNET, () =>
    assert.rejects(linkT(local, manifest("c-p1.json", 11155111n, "mainnet")), /cannot span environments/),
  );
  await withFake(TESTNET, () =>
    assert.rejects(
      linkT(local, manifest("c-p2.json", 11155111n, "testnet", { vk: "0x" + "cd".repeat(32) })),
      /refuse each other's proofs/,
    ),
  );
});

test("the dispute bond floor is required outside local; a local route goes past the checks without it", async () => {
  const { DISPUTE_BOND_FLOOR: _floor, ...noFloor } = TESTNET;
  const local = manifest("f-l.json", 1000002n, "testnet");
  const peer = manifest("f-p.json", 11155111n, "testnet");
  const calls = await withFake(noFloor, () =>
    assert.rejects(linkT(local, peer), /DISPUTE_BOND_FLOOR is unset for env=testnet/),
  );
  assert.deepEqual(sent(calls), []);
  const localL = manifest("f-ll.json", 1000002n, "local");
  const peerL = manifest("f-lp.json", 11155111n, "local");
  await withFake({ STELLAR_NETWORK: "local", FAKE_STELLAR_PASSPHRASE: NETWORK_PASSPHRASES.local }, () =>
    assert.rejects(linkT(localL, peerL), PAST_CHECKS),
  );
});

test("link refuses a wait over the ceiling before anything is sent", async () => {
  const local = manifest("m-l.json", 1000002n, "testnet");
  const peer = manifest("m-p.json", 11155111n, "testnet");
  const calls = await withFake({ ...TESTNET, ROUTE_BUFFER_S: "86401" }, () =>
    assert.rejects(linkT(local, peer), /ROUTE_BUFFER_S=86401 is over the 86400s ceiling/),
  );
  assert.deepEqual(sent(calls), []);
});

test("link refuses a wait under the floor before anything is sent", async () => {
  const local = manifest("m-l.json", 1000002n, "testnet");
  const peer = manifest("m-p.json", 11155111n, "testnet");
  const calls = await withFake({ ...TESTNET, ROUTE_BUFFER_S: "3599" }, () =>
    assert.rejects(linkT(local, peer), /ROUTE_BUFFER_S=3599 is under the 3600s floor/),
  );
  assert.deepEqual(sent(calls), []);
});

test("the retired clocks are not read: ROUTE_MARGIN_S and ROUTE_CLAIM_STAGGER_S change nothing", async () => {
  const local = manifest("m-l.json", 1000002n, "testnet");
  const peer = manifest("m-p.json", 11155111n, "testnet");
  await withFake({ ...TESTNET, ROUTE_MARGIN_S: "1", ROUTE_CLAIM_STAGGER_S: "999999" }, () =>
    assert.rejects(linkT(local, peer), PAST_CHECKS),
  );
});

test("deploy makes the escrows, and nothing else, MerkleManager managers", async () => {
  const c = { adManager: contractId(), orderPortal: contractId() };
  assert.deepEqual(appendersAtDeploy(c), [c.adManager, c.orderPortal]);
});

// ── the route bond's start values ──────────────────────────────────────

test("outside local every routed token gets a bond config, printed before anything is sent: XLM its own default, an override wins", async () => {
  const xlm = [{ pairKey: "xlm", kind: "NATIVE" as const, decimals: 7 }];
  const usdc = [{ pairKey: "usdc", kind: "SEP41" as const, decimals: 6 }];
  const peerOf = (file: string, tokens: typeof xlm | typeof usdc) => manifest(file, 11155111n, "testnet", { tokens });
  const printed = async (env: Record<string, string>, run: () => Promise<unknown>): Promise<string[]> => {
    const lines: string[] = [];
    const log = console.log;
    console.log = (...a: unknown[]) => void lines.push(a.join(" "));
    try {
      await withFake(env, () => assert.rejects(run(), PAST_CHECKS));
    } finally {
      console.log = log;
    }
    return lines.filter((l) => l.includes("[bond]"));
  };
  // XLM, nothing named: the native default, and link goes on.
  assert.deepEqual(
    await printed(TESTNET, () => linkT(manifest("b-l1.json", 1000002n, "testnet", { tokens: xlm }), peerOf("b-p1.json", xlm))),
    ["  [bond] xlm: 100 bps, minimum 50 (500000000 raw), native default"],
  );
  // Named: the override.
  assert.deepEqual(
    await printed({ ...TESTNET, DISPUTE_TOKEN_BONDS: '{"xlm":{"minBond":"100000000","bondBps":25}}' }, () =>
      linkT(manifest("b-l2.json", 1000002n, "testnet", { tokens: xlm }), peerOf("b-p2.json", xlm)),
    ),
    ["  [bond] xlm: 25 bps, minimum 10 (100000000 raw), override"],
  );
  // A token with decimals takes the default.
  assert.deepEqual(
    await printed(TESTNET, () => linkT(manifest("b-l3.json", 1000002n, "testnet", { tokens: usdc }), peerOf("b-p3.json", usdc))),
    ["  [bond] usdc: 100 bps, minimum 10 (10000000 raw), default"],
  );
  // A token the peer does not route is not a route: no bond for it.
  assert.deepEqual(
    await printed(TESTNET, () => linkT(manifest("b-l4.json", 1000002n, "testnet", { tokens: xlm }), peerOf("b-p4.json", usdc))),
    [],
  );
  // Local keeps the flat floor.
  assert.deepEqual(
    await printed({ STELLAR_NETWORK: "local", FAKE_STELLAR_PASSPHRASE: NETWORK_PASSPHRASES.local }, () =>
      linkT(manifest("b-l5.json", 1000002n, "local", { tokens: xlm }), manifest("b-p5.json", 11155111n, "local", { tokens: xlm })),
    ),
    [],
  );
});

// ── the delay a proposal waits is the contract's own answer ────────────

test("a call under the delay prints when it can run, from the contract's own eta", async () => {
  const id = contractId();
  const lines: string[] = [];
  const log = console.log;
  console.log = (...a: unknown[]) => void lines.push(a.join(" "));
  try {
    for (const [eta, want] of [
      [1_900_000_000, "executable from 2030-03-17T17:46:40.000Z"],
      [1_900_000_000 + 15 * 86_400, "executable from 2030-04-01T17:46:40.000Z"],
    ] as const) {
      const views = path.join(tmp, `eta-${eta}.views`);
      fs.writeFileSync(views, `timelock_eta ${eta}\n`);
      lines.length = 0;
      const calls = await withFake({ FAKE_STELLAR_VIEWS: views }, async () => {
        const acting = new Acting([], "wire", [id]);
        const args = ["--chain_id", "11155111", "--module", id, ...sampleFlags("AdManager", "11155111", {})];
        assert.equal(acting.call(id, "AdManager", "set_root_verifier", args, "AdManager.set_root_verifier(11155111)"), false);
        assert.equal(acting.pending.length, 1);
      });
      assert.deepEqual(sent(calls), [], "nothing is sent while the proposal waits");
      assert.ok(lines.some((l) => l.includes("[pending] AdManager.set_root_verifier(11155111)") && l.endsWith(want)), JSON.stringify(lines));
      assert.ok(!lines.some((l) => /24 hours/.test(l)), "no fixed delay is printed");
    }
  } finally {
    console.log = log;
  }
});
