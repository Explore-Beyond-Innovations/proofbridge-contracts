import { test } from "node:test";
import assert from "node:assert/strict";
import * as fs from "fs";
import * as os from "os";
import * as path from "path";
import { assertBakesVk, assertBundleCode, assertReusedVk, eip2537VkConstants, groth16VkSha256, parseGroth16Vk, readGroth16Vk, sha256Hex, vkRecord, assertVerifierCode } from "../src/vk.js";
import { evmRoot } from "../src/common.js";
import { PARITY, writeVk } from "./helpers/vk.js";

// C-20: a reused verifier checking proofs against another VK makes one chain refuse every proof.
test("a reused verifier with another VK is refused; the same VK, or nothing to compare, passes", () => {
  const a = sha256Hex(Buffer.from("vk-a"));
  const b = sha256Hex(Buffer.from("vk-b"));
  assert.throws(() => assertReusedVk("Verifier", a, b), /checks proofs against VK/);
  assert.throws(() => assertReusedVk("Verifier", a, a, b), /checks proofs against VK/, "the chain's answer wins over the manifest");
  assert.equal(assertReusedVk("Verifier", a, b, a), "match", "the chain's answer wins over a stale record");
  assert.equal(assertReusedVk("Verifier", a, a), "match");
  assert.equal(assertReusedVk("Verifier", a, undefined), "unknown");
  assert.equal(assertReusedVk("Verifier", undefined, a), "unknown");
});

test("the record hashes the VK file's points and takes a well-formed CIRCUITS_COMMIT", () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "vk-"));
  const f = writeVk(path.join(dir, "vk.json"));
  const v = PARITY.vk_soroban;
  assert.deepEqual(vkRecord(f, "testnet", { CIRCUITS_COMMIT: "2d9791e6" }), {
    vkSha256: sha256Hex(Buffer.from(v.alpha + v.beta + v.gamma + v.delta + v.ic.join(""), "hex")),
    circuitsCommit: "2d9791e6",
  });
  // A-3: a missing file refuses (it used to record nothing and erase the manifest's hash).
  assert.throws(() => vkRecord(path.join(dir, "missing"), "testnet", { CIRCUITS_COMMIT: "not a sha" }), /VK file is missing/);
  assert.deepEqual(vkRecord(path.join(dir, "missing"), "local", {}), {}, "a local stack may run without built circuits");
  // The resolved env decides, not a stray DEPLOY_ENV in the process environment.
  assert.throws(() => vkRecord(path.join(dir, "missing"), "mainnet", { DEPLOY_ENV: "local" }), /VK file is missing/);
  assert.equal(vkRecord(f, "local", { CIRCUITS_COMMIT: "not a sha" }).circuitsCommit, undefined, "a malformed commit is dropped");
  fs.rmSync(dir, { recursive: true });
});

// A-3: the chain's code is the fact; the manifest's hash is only a claim. Nothing is masked.
test("a reused Verifier must carry exactly the bundle's runtime code", () => {
  assertVerifierCode("t", "0xAABB", "aabb");
  assert.throws(() => assertVerifierCode("t", "0xaabb", "0xaabc"), /not this bundle's Verifier/);
  assert.throws(() => assertVerifierCode("t", "0x", "0xaabb"), /no code at the reused verifier address/);
  assert.throws(() => assertVerifierCode("t", "0xaabb", "0x"), /produced no runtime code/);
  // An immutable is part of the code: a different value is a different verifier.
  assert.throws(() => assertVerifierCode("t", "0x11" + "ab".repeat(32) + "22", "0x11" + "ac".repeat(32) + "22"), /not this bundle's Verifier/);
});

test("a missing VK file refuses instead of recording nothing", () => {
  assert.throws(() => vkRecord("/nonexistent/vk", "testnet", {}), /VK file is missing/);
});


// B3-2: the hash is over the points, not the file's text, so Soroban's get_vk answer hashes the same.
test("the Groth16 VK hash ignores the JSON's layout and 0x prefixes; a malformed VK is refused", () => {
  const v = PARITY.vk_soroban;
  const h = groth16VkSha256(parseGroth16Vk(v));
  const reshaped = { ic: v.ic.map((p: string) => "0x" + p.toUpperCase()), delta: v.delta, gamma: v.gamma, beta: v.beta, alpha: "0x" + v.alpha };
  assert.equal(groth16VkSha256(parseGroth16Vk(reshaped)), h);
  assert.notEqual(groth16VkSha256(parseGroth16Vk({ ...v, ic: v.ic.slice(0, -1) })), h, "IC is hashed");
  assert.throws(() => parseGroth16Vk({ ...v, ic: [] }), /not a Groth16 VK/);
  assert.throws(() => parseGroth16Vk({ ...v, beta: v.alpha }), /beta is not a 192-byte hex point/);
  assert.throws(() => parseGroth16Vk({ ...v, alpha: "c0" + v.alpha.slice(2) }), /compressed or the point at infinity/);
  assert.throws(() => parseGroth16Vk("an ultrahonk vk"), /not a Groth16 VK/);
});

// B3-3: the EIP-2537 form (negations included) is what the generator writes into EventsGroth16Vk.sol.
test("the VK file's EIP-2537 constants are exactly EventsGroth16Vk.sol's", () => {
  const sol = fs.readFileSync(path.join(evmRoot(), "src", "verifiers", "EventsGroth16Vk.sol"), "utf8");
  const c = eip2537VkConstants(parseGroth16Vk(PARITY.vk_soroban));
  for (const name of ["ALPHA", "NEG_BETA", "NEG_GAMMA", "NEG_DELTA", "IC"]) {
    const m = sol.match(new RegExp(`bytes internal constant ${name} = hex"([0-9a-f]+)"`));
    assert.equal(c[name], m?.[1], name);
  }
  const code = "0x6080" + Object.values(c).join("aa") + "00";
  assertBakesVk("t", code, parseGroth16Vk(PARITY.vk_soroban));
  assert.throws(() => assertBakesVk("t", code.replace(c.NEG_DELTA, c.NEG_GAMMA), parseGroth16Vk(PARITY.vk_soroban)), /NEG_DELTA differs/);
});

test("a reused contract must carry the bundle's code", () => {
  assertBundleCode("t", "hasher", "0xAA", "aa");
  assert.throws(() => assertBundleCode("t", "hasher", "0xab", "0xaa"), /not this bundle's hasher/);
  assert.throws(() => assertBundleCode("t", "hasher", "0x", "0xaa"), /no code at the reused address/);
});

test("readGroth16Vk names the bundle path when the file is not JSON", () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "vk-"));
  const f = path.join(dir, "vk");
  fs.writeFileSync(f, Buffer.from([1, 2, 3]));
  assert.throws(() => readGroth16Vk(f), /events-groth16\/target\/vk\.json/);
  fs.rmSync(dir, { recursive: true });
});
