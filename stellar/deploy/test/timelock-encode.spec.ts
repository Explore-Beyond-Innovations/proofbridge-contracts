import { test } from "node:test";
import { createHash } from "node:crypto";
import { readFileSync } from "node:fs";
import { xdr } from "@stellar/stellar-sdk";
import assert from "node:assert/strict";
import { encodeCall, flagsToNamed, namedToFlags, TIMELOCK_CONTRACTS, TIMELOCKED_SETTERS } from "../src/timelock.js";
import { feeConfigFromEnv } from "../src/deploy-core.js";
import {
  bondLine,
  DEFAULT_BOND_BPS,
  DEFAULT_MIN_BOND_UNITS,
  DEFAULT_NATIVE_MIN_BOND,
  routeBondPlan,
  routeBondsFor,
  STELLAR_MAX_BUFFER_S,
  STELLAR_MIN_BUFFER_S,
  tokenBondsFromEnv,
} from "../src/link.js";
import { sampleFlags, samplePath } from "../src/escrow-chain.js";
import { Acting } from "../src/stellar-cli.js";

// #586: the CLI's proposal encoder against the ids the contract computes, pinned on the Rust side in
// lib/proofbridge-core/src/timelock_test.rs. One call per argument type: a drift in either encoder
// (a field order, an integer width, an address form) turns one of these red.

const ACCOUNT = "GARCEIRCEIRCEIRCEIRCEIRCEIRCEIRCEIRCEIRCEIRCEIRCEIRCFRVX";
const CONTRACT = "CAIRCEIRCEIRCEIRCEIRCEIRCEIRCEIRCEIRCEIRCEIRCEIRCEIRDB3V";

test("proposal ids match the contract's for every argument type", () => {
  assert.equal(
    encodeCall("DisputeManager", "set_dispute_params", { chain_id: "1000002", params: { challenge_period: 7200, bond_floor: "1000" } }).id,
    "66d8a158ae74a6c625d65297d0808577d1b4be0dd2edbc2d5d9a95d811f488b3",
  );
  assert.equal(
    encodeCall("AdManager", "set_chain", { order_chain_id: "7777", order_portal: "42".repeat(32) }).id,
    "e0bfc09fd7d4d14b64ca54e572e655222bc7b80a05b3dbf392b39179008b3bff",
  );
  assert.equal(encodeCall("AdManager", "set_fee_bps", { lp_bps: 30, protocol_bps: 20 }).id, "ea4f2da6bd9ea0128b70c3fdbf92fbc3d68a95b770fe1c9669119282f772b275");
  assert.equal(
    encodeCall("AdManager", "set_route_timing", {
      chain_id: "7777",
      timing: JSON.stringify({ min_window: 0, buffer: 1800 }),
    }).id,
    "7a23f608aca3244991c2656aa9f69dddbcb7ac8965251b32d36c268df93c024d",
  );
  assert.equal(
    encodeCall("DisputeManager", "set_bond_config", { token: CONTRACT, peer_chain_id: "1000002", config: { min_bond: "1000000", bond_bps: 50 } }).id,
    "dd1faec679716838e42560f4a0f81347ce0473b32a32b84ef05d97af0178db82",
  );
  assert.equal(encodeCall("MerkleManager", "set_manager", { manager: ACCOUNT, status: "true" }).id, "8d7bff83e54b34b14f272be202c745d99bad76ccb3645eb8bd7e5c763aa2498e");
  // A root verifier goes in with a sample: none (the zero root, no bytes) as link sends it, and a real one.
  for (const escrow of ["AdManager", "OrderPortal"]) {
    assert.equal(
      encodeCall(escrow, "set_root_verifier", flagsToNamed(["--chain_id", "7777", "--module", CONTRACT, ...sampleFlags(escrow, "7777", {})])).id,
      "ee4dda58acd03ae44c1b97696073e536138ec2c901c67b1cb4c8b0a66c87b62a",
    );
    assert.equal(
      encodeCall(escrow, "set_root_verifier", { chain_id: "7777", module: CONTRACT, sample_root: "0x" + "42".repeat(32), sample_envelope: "0x01abcd" }).id,
      "e7c2e81013a922a5cfc37bb6443051cd2e2c9aa7ecc23c0c87d8483e6314ca02",
    );
  }
});

test("the sample a verifier goes in with is set per escrow and per peer, and is the zero root with no bytes when unset", () => {
  const none = ["--sample_root", "00".repeat(32), "--sample_envelope", ""];
  assert.deepEqual(sampleFlags("AdManager", "31337", {}), none);
  const vars = { VERIFIER_SAMPLE_ADMANAGER_31337: "0x" + "42".repeat(32) + ":0x01ABCD" };
  assert.deepEqual(sampleFlags("AdManager", "31337", vars), ["--sample_root", "42".repeat(32), "--sample_envelope", "01abcd"]);
  // Another escrow, or another peer, reads its own variable: this one is not theirs.
  assert.deepEqual(sampleFlags("OrderPortal", "31337", vars), none);
  assert.deepEqual(sampleFlags("AdManager", "31338", vars), none);
  // Without 0x, as the Stellar CLI writes hex.
  assert.deepEqual(sampleFlags("OrderPortal", "7", { VERIFIER_SAMPLE_ORDERPORTAL_7: "42".repeat(32) + ":01" }), ["--sample_root", "42".repeat(32), "--sample_envelope", "01"]);
  for (const bad of ["42:01", "42".repeat(32), "42".repeat(32) + ":abc", "42".repeat(32) + ":zz", "42".repeat(32) + " 01"]) {
    assert.throws(() => sampleFlags("AdManager", "31337", { VERIFIER_SAMPLE_ADMANAGER_31337: bad }), /VERIFIER_SAMPLE_ADMANAGER_31337 must be <32-byte root hex>:<envelope hex>/, bad);
  }
  assert.throws(
    () => encodeCall("AdManager", "set_root_verifier", { chain_id: "1", module: CONTRACT, sample_root: "00".repeat(32), sample_envelope: "zz" }),
    /must be hex bytes/,
  );
  assert.throws(() => encodeCall("AdManager", "set_root_verifier", { chain_id: "1", module: CONTRACT }), /needs --sample_root/);
});

// The two global names are gone. Left set, they are refused with the new names, never ignored.
test("an old global sample variable is refused, naming the per-escrow ones", () => {
  const root = "42".repeat(32);
  for (const vars of [
    { ROOT_VERIFIER_SAMPLE_ROOT: root, ROOT_VERIFIER_SAMPLE_ENVELOPE: "01" },
    { ROOT_VERIFIER_SAMPLE_ROOT: root },
    { ROOT_VERIFIER_SAMPLE_ENVELOPE: "01" },
    // Even beside the new one: the operator has two answers written down.
    { ROOT_VERIFIER_SAMPLE_ROOT: root, VERIFIER_SAMPLE_ORDERPORTAL_31337: root + ":01" },
  ]) {
    assert.throws(
      () => sampleFlags("OrderPortal", "31337", vars),
      (e: Error) =>
        /no longer read/.test(e.message) && Object.keys(vars).filter((k) => k.startsWith("ROOT_")).every((k) => e.message.includes(k)) &&
        /VERIFIER_SAMPLE_ADMANAGER_<peer> or VERIFIER_SAMPLE_ORDERPORTAL_<peer> = <root hex>:<envelope hex> \(here VERIFIER_SAMPLE_ORDERPORTAL_31337\)/.test(e.message),
      JSON.stringify(vars),
    );
  }
  // Set but empty is unset.
  assert.equal(sampleFlags("AdManager", "1", { ROOT_VERIFIER_SAMPLE_ROOT: "", ROOT_VERIFIER_SAMPLE_ENVELOPE: "" })[3], "");
});

// Unset is the long path and the tool says so; a zero root with an envelope would take it unsaid, so it is refused.
test("an unset sample is the long path, a set one the short path, and the tool names which", () => {
  assert.match(samplePath(sampleFlags("AdManager", "1", {})), /^no sample: the long path, 7 days/);
  const given = sampleFlags("AdManager", "1", { VERIFIER_SAMPLE_ADMANAGER_1: "42".repeat(32) + ":01" });
  assert.match(samplePath(given), /^sample given: 24 hours if the route is paused, 7 days if it is live/);
  assert.throws(() => sampleFlags("AdManager", "1", { VERIFIER_SAMPLE_ADMANAGER_1: "00".repeat(32) + ":01" }), /the sample root is zero, which means no sample/);
  assert.throws(() => sampleFlags("AdManager", "1", { VERIFIER_SAMPLE_ADMANAGER_1: "00".repeat(32) + ":" }), /which means no sample/);
});

// The wait's limits are repeated in the CLI (the bundle ships without the file): held to the source.
test("the route wait's floor and ceiling are route-clock.json's", () => {
  const clock = JSON.parse(readFileSync(new URL("../../../route-clock/route-clock.json", import.meta.url), "utf8"));
  assert.equal(STELLAR_MIN_BUFFER_S, BigInt(clock.chains.stellar.MIN_BUFFER));
  assert.equal(STELLAR_MAX_BUFFER_S, BigInt(clock.shared.MAX_BUFFER));
});

test("the CLI's flag form round-trips into the encoder", () => {
  const flags = ["--lp_bps", "30", "--protocol_bps", "20"];
  assert.deepEqual(flagsToNamed(flags), { lp_bps: "30", protocol_bps: "20" });
  assert.deepEqual(namedToFlags({ lp_bps: "30", protocol_bps: "20" }), flags);
  assert.equal(encodeCall("AdManager", "set_fee_bps", flagsToNamed(flags)).id, "ea4f2da6bd9ea0128b70c3fdbf92fbc3d68a95b770fe1c9669119282f772b275");
});

test("an unknown setter, a missing argument, or short bytes are refused", () => {
  assert.throws(() => encodeCall("AdManager", "pause", {}), /not a timelocked setter/);
  assert.throws(() => encodeCall("AdManager", "set_fee_bps", { lp_bps: 30 }), /needs --protocol_bps/);
  assert.throws(() => encodeCall("AdManager", "set_chain", { order_chain_id: "1", order_portal: "ab" }), /32 bytes of hex/);
});

test("every setter link and deploy send is in the encoder's table", () => {
  for (const fn of ["set_chain", "set_root_verifier", "set_route_timing", "set_token_route", "set_key_registry", "set_protocol_fee_pool", "set_fee_bps"]) {
    assert.ok(TIMELOCKED_SETTERS.AdManager![fn], `AdManager.${fn}`);
  }
  for (const fn of ["set_dispute_params", "set_arbiter", "set_bond_config"]) {
    assert.ok(TIMELOCKED_SETTERS.DisputeManager![fn], `DisputeManager.${fn}`);
  }
  for (const fn of ["set_manager"]) assert.ok(TIMELOCKED_SETTERS.MerkleManager![fn], `MerkleManager.${fn}`);
  for (const fn of ["set_position_guards"]) {
    assert.ok(TIMELOCKED_SETTERS.BLSKeyRegistry![fn], `BLSKeyRegistry.${fn}`);
  }
});

// §17: fixed at activation (no proposal can run them) or gone, so the encoder refuses them.
test("setup-only setters and the removed registry upgrade are not proposable", () => {
  assert.throws(() => encodeCall("AdManager", "set_dispute_manager", { manager: CONTRACT }), /not a timelocked setter/);
  assert.throws(() => encodeCall("DisputeManager", "set_escrow", { escrow: CONTRACT, allowed: "true" }), /not a timelocked setter/);
  assert.throws(() => encodeCall("MerkleManager", "set_escrow_appender", { escrow: CONTRACT, enabled: "true" }), /not a timelocked setter/);
  assert.throws(() => encodeCall("BLSKeyRegistry", "upgrade", { new_wasm_hash: "00".repeat(32) }), /not a timelocked setter/);
});

// The notary is retired: its contract and every setter that wired it are gone from the contracts.
test("the retired notary setters are not proposable, and the RootAnchor is not a timelock contract", () => {
  assert.throws(() => encodeCall("AdManager", "set_root_anchor", { anchor: CONTRACT }), /not a timelocked setter/);
  assert.throws(() => encodeCall("OrderPortal", "set_root_anchor", { anchor: CONTRACT }), /not a timelocked setter/);
  assert.throws(() => encodeCall("RootAnchor", "set_anchor_delay", { source_chain_id: "1", delay: "60" }), /not a timelocked setter/);
  assert.throws(
    () => encodeCall("BLSKeyRegistry", "set_proof_registration", { anchor: CONTRACT, verifier: CONTRACT, sources: "[]", enabled: "true" }),
    /not a timelocked setter/,
  );
  assert.deepEqual(Object.keys(TIMELOCK_CONTRACTS), ["AdManager", "OrderPortal", "MerkleManager", "DisputeManager", "BLSKeyRegistry", "ObjectionFund"]);
  // The fund's gated set (objection-fund lib.rs): a withdrawal, and caps (which wait only when raised).
  assert.deepEqual(Object.keys(TIMELOCKED_SETTERS.ObjectionFund!).sort(), ["set_caps", "withdraw"]);
  assert.deepEqual(Object.keys(TIMELOCKED_SETTERS).sort(), Object.keys(TIMELOCK_CONTRACTS).sort());
});

test("outside local every fee value is required; the pool is an account; each bps is at most 100", () => {
  assert.throws(() => feeConfigFromEnv("testnet", ACCOUNT, {}), /PROTOCOL_FEE_POOL is unset/);
  assert.throws(() => feeConfigFromEnv("local", ACCOUNT, { PROTOCOL_FEE_POOL: CONTRACT }), /must be a Stellar account/);
  assert.throws(() => feeConfigFromEnv("local", ACCOUNT, { PROTOCOL_FEE_BPS: "101" }), /at most 100/);
  assert.deepEqual(feeConfigFromEnv("local", ACCOUNT, {}), { pool: ACCOUNT, lpBps: 30, protocolBps: 20 });
});

test("DISPUTE_TOKEN_BONDS is checked with the contract's rules", () => {
  assert.deepEqual(tokenBondsFromEnv({ DISPUTE_TOKEN_BONDS: '{"usdc":{"minBond":"10000000","bondBps":50}}' }), {
    usdc: { minBond: "10000000", bondBps: 50 },
  });
  assert.throws(() => tokenBondsFromEnv({ DISPUTE_TOKEN_BONDS: '{"usdc":{"minBond":"1","bondBps":501}}' }), /0\.\.500/);
});

test("the route bond's start values: 1% and 10 whole units in the token's own decimals, outside local", () => {
  assert.equal(DEFAULT_BOND_BPS, 100);
  assert.equal(DEFAULT_MIN_BOND_UNITS, 10n);
  const usdc = { pairKey: "usdc", kind: "SEP41", decimals: 6 };
  const sac = { pairKey: "eurc", kind: "SAC", decimals: 7 };
  const wide = { pairKey: "dai", kind: "SEP41", decimals: 18 };
  const xlm = { pairKey: "xlm", kind: "NATIVE", decimals: 7 };
  assert.deepEqual(routeBondsFor([usdc, sac, wide], {}, "testnet"), {
    usdc: { minBond: "10000000", bondBps: 100 },
    eurc: { minBond: "100000000", bondBps: 100 },
    dai: { minBond: "10000000000000000000", bondBps: 100 },
  });
  assert.deepEqual(routeBondsFor([usdc], {}, "mainnet"), { usdc: { minBond: "10000000", bondBps: 100 } });
  // A named entry wins, for any kind.
  const named = { usdc: { minBond: "5", bondBps: 7 }, xlm: { minBond: "100000000", bondBps: 100 } };
  assert.deepEqual(routeBondsFor([usdc, xlm], named, "testnet"), named);
  // The native coin has its own default: 50 XLM, not the 10 units a stablecoin gets.
  assert.deepEqual(DEFAULT_NATIVE_MIN_BOND, { amount: "50", decimals: 7 });
  assert.deepEqual(routeBondsFor([usdc, xlm], {}, "testnet"), {
    usdc: { minBond: "10000000", bondBps: 100 },
    xlm: { minBond: "500000000", bondBps: 100 },
  });
  assert.deepEqual(routeBondsFor([xlm], {}, "mainnet"), { xlm: { minBond: "500000000", bondBps: 100 } });
  // Where each one came from, and the printed line.
  const plan = routeBondPlan([usdc, xlm, wide], { dai: { minBond: "2500000000000000000", bondBps: 7 } }, "testnet");
  assert.deepEqual(plan.map((b) => b.source), ["default", "native default", "override"]);
  assert.deepEqual(plan.map(bondLine), [
    "  [bond] usdc: 100 bps, minimum 10 (10000000 raw), default",
    "  [bond] xlm: 100 bps, minimum 50 (500000000 raw), native default",
    "  [bond] dai: 7 bps, minimum 2.5 (2500000000000000000 raw), override",
  ]);
  // An override on the native coin wins over its default.
  assert.deepEqual(routeBondPlan([xlm], { xlm: named.xlm }, "testnet"), [
    { pairKey: "xlm", config: named.xlm, decimals: 7, source: "override" },
  ]);
  // Local keeps the flat floor unless a pair is named.
  assert.deepEqual(routeBondsFor([usdc, xlm], {}, "local"), {});
  assert.deepEqual(routeBondsFor([usdc, xlm], { usdc: named.usdc }, "local"), { usdc: named.usdc });
});

// The args the CLI hands propose_action are the same list the id hashes, hex-encoded.
test("argsXdr is hex of the hashed argument list", () => {
  const enc = encodeCall("AdManager", "set_fee_bps", { lp_bps: 30, protocol_bps: 20 });
  assert.match(enc.argsXdr, /^[0-9a-f]+$/);
  const keyed = xdr.ScVal.scvVec([xdr.ScVal.scvSymbol("set_fee_bps"), xdr.ScVal.fromXDR(enc.argsXdr, "hex")]);
  assert.equal(createHash("sha256").update(keyed.toXDR()).digest("hex"), enc.id);
});

test("a setup-only setter on an activated contract stops the run before any call", () => {
  const acting = new Acting([], "wire", [CONTRACT]);
  assert.throws(
    () => acting.setupOnly(CONTRACT, "DisputeManager", "set_escrow", ["--escrow", CONTRACT, "--allowed", "true"], "DisputeManager.set_escrow"),
    /set_escrow is fixed at activation/,
  );
});
