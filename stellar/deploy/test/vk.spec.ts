import { test } from "node:test";
import assert from "node:assert/strict";
import * as fs from "fs";
import * as os from "os";
import * as path from "path";
import { assertReusedVk, groth16VkSha256, onChainVkSha256, parseGroth16Vk, sha256Hex, vkConstructorArg, vkRecord } from "../src/vk.js";
import { stellarRoot } from "../src/common.js";

const PARITY = JSON.parse(fs.readFileSync(path.join(stellarRoot(), "..", "test-vectors", "groth16", "parity.json"), "utf8"));
const V = PARITY.vk_soroban;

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
  const f = path.join(dir, "vk.json");
  fs.writeFileSync(f, JSON.stringify(V, null, 2));
  assert.deepEqual(vkRecord(f, "testnet", { CIRCUITS_COMMIT: "2d9791e6" }), {
    vkSha256: sha256Hex(Buffer.from(V.alpha + V.beta + V.gamma + V.delta + V.ic.join(""), "hex")),
    circuitsCommit: "2d9791e6",
  });
  assert.equal(vkRecord(f, "testnet", { CIRCUITS_COMMIT: "not a sha" }).circuitsCommit, undefined, "a malformed commit is dropped");
  // Outside local a missing VK refuses: the manifest would record no hash and A-6's compare would skip.
  assert.throws(() => vkRecord(path.join(dir, "missing"), "testnet", {}), /VK file is missing/);
  assert.throws(() => vkRecord(path.join(dir, "missing"), "mainnet", { DEPLOY_ENV: "local" }), /VK file is missing/, "the resolved env decides");
  assert.deepEqual(vkRecord(path.join(dir, "missing"), "local", {}), {}, "a local stack may run without built circuits");
  fs.rmSync(dir, { recursive: true });
});

// B3-2: the file and the chain's get_vk answer hash the same points, whatever the JSON's layout.
test("the Groth16 VK hash is over the points; the chain's answer hashes the same; a malformed VK is refused", () => {
  const h = groth16VkSha256(parseGroth16Vk(V));
  assert.equal(onChainVkSha256("t", JSON.parse(vkConstructorArg(parseGroth16Vk(V)))), h, "what the constructor is given is what get_vk returns");
  assert.equal(groth16VkSha256(parseGroth16Vk({ ...V, alpha: "0x" + V.alpha.toUpperCase() })), h);
  assert.notEqual(groth16VkSha256(parseGroth16Vk({ ...V, ic: V.ic.slice(1) })), h, "IC is hashed");
  assert.throws(() => parseGroth16Vk({ ...V, gamma: V.alpha }), /gamma is not a 192-byte hex point/);
  assert.throws(() => parseGroth16Vk({ ...V, ic: [] }), /not a Groth16 VK/);
  assert.throws(() => onChainVkSha256("t", "ab".repeat(1000)), /get_vk is not a Groth16 VK/, "an UltraHonk verifier answers bytes");
  assert.throws(() => onChainVkSha256("t", null), /get_vk is not a Groth16 VK/, "no VK stored");
});

test("an UltraHonk vk file is not a Groth16 VK", () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "vk-"));
  const f = path.join(dir, "vk");
  fs.writeFileSync(f, Buffer.from([0, 0, 0, 1, 2]));
  assert.throws(() => vkRecord(f, "testnet", {}), /is not a Groth16 VK.*events-groth16\/target\/vk\.json/);
  fs.rmSync(dir, { recursive: true });
});
