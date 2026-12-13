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

/** The Groth16 VK (`events-groth16/target/vk.json`, and Soroban's `get_vk` answer): raw uncompressed points, hex. */
export interface Groth16Vk {
  alpha: string;
  beta: string;
  gamma: string;
  delta: string;
  ic: string[];
}

function point(v: unknown, len: number, what: string): Buffer {
  const h = typeof v === "string" ? v.replace(/^0x/, "") : "";
  if (!/^[0-9a-fA-F]*$/.test(h) || h.length !== len * 2) throw new Error(`${what} is not a ${len}-byte hex point`);
  const b = Buffer.from(h, "hex");
  // Uncompressed, not infinity: the flag bits are clear.
  if ((b[0] & 0xe0) !== 0) throw new Error(`${what} is compressed or the point at infinity`);
  return b;
}

/** Parses a Groth16 VK; throws on anything else, an UltraHonk vk or verifier answer included. */
export function parseGroth16Vk(raw: unknown): Groth16Vk {
  const o = raw as Record<string, unknown> | null;
  if (!o || typeof o !== "object" || !Array.isArray(o.ic) || o.ic.length === 0) {
    throw new Error("not a Groth16 VK: expected {alpha, beta, gamma, delta, ic[]}");
  }
  const hex = (b: Buffer) => b.toString("hex");
  return {
    alpha: hex(point(o.alpha, 96, "alpha")),
    beta: hex(point(o.beta, 192, "beta")),
    gamma: hex(point(o.gamma, 192, "gamma")),
    delta: hex(point(o.delta, 192, "delta")),
    ic: o.ic.map((p, i) => hex(point(p, 96, `ic[${i}]`))),
  };
}

export function readGroth16Vk(file: string): Groth16Vk {
  let raw: unknown;
  try {
    raw = JSON.parse(fs.readFileSync(file, "utf8"));
  } catch {
    throw new Error(`${file} is not a Groth16 VK (JSON); point STELLAR_EVENT_VK at the bundle's proof_circuits/events-groth16/target/vk.json`);
  }
  return parseGroth16Vk(raw);
}

/** The VK hash: sha256(alpha || beta || gamma || delta || ic[0..n]) over the raw points, as the verifier stores them. */
export function groth16VkSha256(vk: Groth16Vk): string {
  return sha256Hex(Buffer.from(vk.alpha + vk.beta + vk.gamma + vk.delta + vk.ic.join(""), "hex"));
}

/** The `--vk` constructor argument of `groth16-verifier`: the struct as the CLI parses it. */
export function vkConstructorArg(vk: Groth16Vk): string {
  return JSON.stringify(vk);
}

/** B3-4: a reused verifier's `get_vk` answer must be a Groth16 VK; anything else (an UltraHonk verifier) is refused. */
export function onChainVkSha256(label: string, held: unknown): string {
  try {
    return groth16VkSha256(parseGroth16Vk(held));
  } catch (err) {
    throw new Error(`${label}: the reused verifier's get_vk is not a Groth16 VK (${(err as Error).message}); it is not this bundle's verifier. Deploy a fresh stack.`);
  }
}

export interface VkRecord {
  vkSha256?: string;
  circuitsCommit?: string;
}

/** The VK's hash, and CIRCUITS_COMMIT when the bundle fetch exported it. */
export function vkRecord(vkFile: string | undefined, deployEnv: DeployEnv, env: NodeJS.ProcessEnv = process.env): VkRecord {
  const rec: VkRecord = {};
  // Without the file the manifest records no hash, and link's VK compare (A-6) has nothing to compare.
  // A local stack may run without built circuits; everywhere else the bundle carries the file.
  if (!vkFile || !fs.existsSync(vkFile)) {
    if (deployEnv !== "local") {
      throw new Error(`the event-circuit VK file is missing (${vkFile ?? "unset"}); point STELLAR_EVENT_VK at the bundle's proof_circuits/events-groth16/target/vk.json`);
    }
    console.warn(`[vk] no VK file at ${vkFile ?? "<unset>"} — local deploy, the manifest records no VK hash`);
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
