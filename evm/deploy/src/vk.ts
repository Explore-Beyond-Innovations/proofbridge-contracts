import * as fs from "fs";
import { createHash } from "crypto";
import type { DeployEnv } from "./deploy-env.js";

// The EVM verifier bakes the event-circuit VK in; the Soroban verifier is handed it at deploy. If a
// reused verifier checks against another VK than the bundle's, one chain refuses every proof, and
// nothing says why until a settlement fails. So each manifest records the VK's hash (and the circuits
// commit it came from), and a reuse compares it.

export function sha256Hex(bytes: Uint8Array): string {
  return "0x" + createHash("sha256").update(bytes).digest("hex");
}

/** The Groth16 VK file (`events-groth16/target/vk.json`): raw uncompressed BLS12-381 points, hex. */
export interface Groth16Vk {
  alpha: string;
  beta: string;
  gamma: string;
  delta: string;
  ic: string[];
}

const G1 = 96;
const G2 = 192;
// BLS12-381 base field modulus.
const P = 0x1a0111ea397fe69a4b1ba7b6434bacd764774b84f38512bf6730d2a0f6b0f6241eabfffeb153ffffb9feffffffffaaabn;

function point(v: unknown, len: number, what: string): Buffer {
  const h = typeof v === "string" ? v.replace(/^0x/, "") : "";
  if (!/^[0-9a-fA-F]*$/.test(h) || h.length !== len * 2) throw new Error(`${what} is not a ${len}-byte hex point`);
  const b = Buffer.from(h, "hex");
  // Uncompressed, not infinity: the flag bits are clear.
  if ((b[0] & 0xe0) !== 0) throw new Error(`${what} is compressed or the point at infinity`);
  return b;
}

/** Parses a Groth16 VK (the file, or Soroban's `get_vk` answer); throws on anything else, an UltraHonk vk included. */
export function parseGroth16Vk(raw: unknown): Groth16Vk {
  const o = raw as Record<string, unknown> | null;
  if (!o || typeof o !== "object" || !Array.isArray(o.ic) || o.ic.length === 0) {
    throw new Error("not a Groth16 VK: expected {alpha, beta, gamma, delta, ic[]}");
  }
  const hex = (b: Buffer) => b.toString("hex");
  return {
    alpha: hex(point(o.alpha, G1, "alpha")),
    beta: hex(point(o.beta, G2, "beta")),
    gamma: hex(point(o.gamma, G2, "gamma")),
    delta: hex(point(o.delta, G2, "delta")),
    ic: o.ic.map((p, i) => hex(point(p, G1, `ic[${i}]`))),
  };
}

export function readGroth16Vk(file: string): Groth16Vk {
  let raw: unknown;
  try {
    raw = JSON.parse(fs.readFileSync(file, "utf8"));
  } catch {
    throw new Error(`${file} is not a Groth16 VK (JSON); point EVENT_VK at the bundle's proof_circuits/events-groth16/target/vk.json`);
  }
  return parseGroth16Vk(raw);
}

/** The VK hash: sha256(alpha || beta || gamma || delta || ic[0..n]) over the raw points, the bytes Soroban holds. */
export function groth16VkSha256(vk: Groth16Vk): string {
  return sha256Hex(Buffer.from(vk.alpha + vk.beta + vk.gamma + vk.delta + vk.ic.join(""), "hex"));
}

const pad64 = (fp: string) => "0".repeat(32) + fp;
const negFp = (fp: string) => {
  const y = BigInt("0x" + fp);
  return (y === 0n ? 0n : P - y).toString(16).padStart(96, "0");
};
const g1Eip = (h: string) => pad64(h.slice(0, 96)) + pad64(h.slice(96));
// raw G2 is x.c1 || x.c0 || y.c1 || y.c0; EIP-2537 is x.c0 || x.c1 || y.c0 || y.c1, y negated here
const negG2Eip = (h: string) => {
  const [x1, x0, y1, y0] = [0, 1, 2, 3].map((i) => h.slice(i * 96, (i + 1) * 96));
  return [x0, x1, negFp(y0), negFp(y1)].map(pad64).join("");
};

/** The VK as `EventsGroth16Vk.sol` bakes it: EIP-2537 encoded, beta, gamma and delta negated. */
export function eip2537VkConstants(vk: Groth16Vk): Record<string, string> {
  return {
    ALPHA: g1Eip(vk.alpha),
    NEG_BETA: negG2Eip(vk.beta),
    NEG_GAMMA: negG2Eip(vk.gamma),
    NEG_DELTA: negG2Eip(vk.delta),
    IC: vk.ic.map(g1Eip).join(""),
  };
}

/** B3-3: the bundle's verifier code must carry the VK file's constants, or the recorded hash is not what it checks. */
export function assertBakesVk(label: string, deployedCode: string, vk: Groth16Vk): void {
  const code = deployedCode.toLowerCase();
  for (const [name, hex] of Object.entries(eip2537VkConstants(vk))) {
    if (!code.includes(hex)) {
      throw new Error(`${label}: the bundle's verifier does not bake this VK file (${name} differs); the VK file and the EVM artefacts come from different builds`);
    }
  }
}

export interface VkRecord {
  vkSha256?: string;
  circuitsCommit?: string;
}

/** The VK's hash, and CIRCUITS_COMMIT when the bundle fetch exported it. */
export function vkRecord(vkFile: string | undefined, deployEnv: DeployEnv, env: NodeJS.ProcessEnv = process.env): VkRecord {
  const rec: VkRecord = {};
  // A-3: a deploy without the VK file cannot compare a reused verifier, and recording nothing would
  // erase the manifest's hash on the next write. The bundle fetch guarantees the file outside local;
  // refuse without it there. A local stack (Anvil, the e2e harnesses) may run without built circuits.
  if (!vkFile || !fs.existsSync(vkFile)) {
    if (deployEnv === "local") {
      console.warn(`[vk] no VK file at ${vkFile ?? "<unset>"} — local deploy, the manifest records no VK hash`);
    } else {
      throw new Error(`the event-circuit VK file is missing (${vkFile ?? "unset"}); point EVENT_VK at the bundle's proof_circuits/events-groth16/target/vk.json`);
    }
  } else {
    rec.vkSha256 = groth16VkSha256(readGroth16Vk(vkFile));
  }
  const c = env.CIRCUITS_COMMIT;
  if (c && /^[0-9a-f]{7,40}$/.test(c)) rec.circuitsCommit = c;
  return rec;
}

/**
 * A reused verifier must check proofs against the VK this deploy carries. `onChain` is the fact where
 * the chain can answer (Soroban `get_vk`); otherwise `recorded` is the manifest's claim.
 */
export function assertReusedVk(
  label: string,
  current: string | undefined,
  recorded: string | undefined,
  onChain?: string,
): "match" | "unknown" {
  const have = onChain ?? recorded;
  if (!current || !have) return "unknown";
  if (have.toLowerCase() !== current.toLowerCase()) {
    throw new Error(
      `${label}: the reused verifier checks proofs against VK ${have}, but this bundle's VK is ${current}. ` +
        `One chain would refuse every proof. Each escrow keeps its verifier for life: deploy a fresh stack or use the bundle it was built from.`,
    );
  }
  return "match";
}

/**
 * A-3: on EVM the chain CAN answer whether a reused Verifier is the bundle's. `expected` is the
 * runtime code the bundle's creation code yields (see `runtimeCodeOf`); every byte must match,
 * immutables included. A match with no recorded VK hash is then safe to record.
 */
export function assertVerifierCode(label: string, onChainCode: string, expected: string): void {
  const norm = (h: string) => h.toLowerCase().replace(/^0x/, "");
  const chain = norm(onChainCode);
  if (chain === "") throw new Error(`${label}: no code at the reused verifier address`);
  if (norm(expected) === "") throw new Error(`${label}: the bundle's Verifier creation code produced no runtime code`);
  if (chain !== norm(expected)) {
    throw new Error(
      `${label}: the reused verifier's code is not this bundle's Verifier. It was deployed from another build (another VK or compiler); ` +
        `deploy a fresh stack (the escrows keep their verifier for life) or use the bundle it was built from.`,
    );
  }
}

/** A reused contract other than the verifier must carry exactly the bundle's runtime code. */
export function assertBundleCode(label: string, what: string, onChainCode: string, expected: string): void {
  const norm = (h: string) => h.toLowerCase().replace(/^0x/, "");
  if (norm(onChainCode) === "") throw new Error(`${label}: no code at the reused address`);
  if (norm(onChainCode) !== norm(expected)) {
    throw new Error(`${label}: the reused contract is not this bundle's ${what} (another build, e.g. a BN254 hasher); deploy a fresh stack.`);
  }
}
