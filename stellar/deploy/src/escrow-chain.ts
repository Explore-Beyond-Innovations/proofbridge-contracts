// #466: the one-registry steps' view of a live chain, through the Stellar CLI. Reads and writes
// only: every decision lives in `one-registry.ts`, where the specs drive it with a fake chain.
import type { Acting } from "./stellar-cli.js";
import type { EscrowChain } from "./one-registry.js";

/**
 * The sample a verifier is put in with, as CLI flags: `ROOT_VERIFIER_SAMPLE_ROOT` (32 bytes of hex,
 * a root a past trade paid under) and `ROOT_VERIFIER_SAMPLE_ENVELOPE` (hex, that trade's envelope).
 * Unset means no sample: the zero root, which takes the long path (7 days once the timelock is active).
 */
export function sampleFlags(vars: Record<string, string | undefined> = process.env): string[] {
  const root = (vars.ROOT_VERIFIER_SAMPLE_ROOT ?? "").replace(/^0x/, "") || "00".repeat(32);
  const envelope = (vars.ROOT_VERIFIER_SAMPLE_ENVELOPE ?? "").replace(/^0x/, "");
  if (!/^[0-9a-fA-F]{64}$/.test(root)) throw new Error("ROOT_VERIFIER_SAMPLE_ROOT must be 32 bytes of hex");
  if (!/^([0-9a-fA-F]{2})*$/.test(envelope)) throw new Error("ROOT_VERIFIER_SAMPLE_ENVELOPE must be hex bytes");
  // A zero root is how the contract reads "no sample": an envelope with it would take the long path unsaid.
  if (/^0+$/.test(root) && (envelope !== "" || (vars.ROOT_VERIFIER_SAMPLE_ROOT ?? "") !== "")) {
    throw new Error("ROOT_VERIFIER_SAMPLE_ROOT is zero or unset, which means no sample; unset both variables for the long path");
  }
  return ["--sample_root", root, "--sample_envelope", envelope];
}

/** Which wait a verifier being put in takes, in words, for the line the tools print before sending it. */
export function samplePath(flags: string[]): string {
  return /^0+$/.test(flags[1] ?? "")
    ? "no sample: the long path, 7 days once the timelock is active, and no sample check"
    : "sample given: 24 hours if the route is paused, 7 days if it is live; refused if the verifier does not accept it";
}

export function stellarEscrowChain(
  acting: Acting,
  readView: (contractId: string, fn: string, args?: string[]) => unknown,
): EscrowChain {
  return {
    rootVerifier: (escrow, peer) =>
      (readView(escrow, "root_verifier", ["--chain_id", peer]) as string | null) ?? null,
    wiredChains: (escrow) => (readView(escrow, "wired_chains") as (string | number)[]).map(String),
    registryOf: (verifier) => readView(verifier, "registry") as string,
    keyRegistry: (adManager) => String(readView(adManager, "key_registry")),
    setRootVerifier: (escrow, name, peer, verifier) => {
      const sample = sampleFlags();
      console.log(`  [verifier] ${name} peer ${peer}: ${samplePath(sample)}`);
      return acting.call(escrow, name, "set_root_verifier", ["--chain_id", peer, "--module", verifier, ...sample],
        `${name}.set_root_verifier(${peer}, ${verifier})`);
    },
    setKeyRegistry: (adManager, registry) =>
      acting.call(adManager, "AdManager", "set_key_registry", ["--registry", registry],
        `AdManager.set_key_registry(${registry})`),
  };
}
