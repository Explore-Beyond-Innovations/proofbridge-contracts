// #466: the one-registry steps' view of a live chain, through the Stellar CLI. Reads and writes
// only: every decision lives in `one-registry.ts`, where the specs drive it with a fake chain.
import type { Acting } from "./stellar-cli.js";
import type { EscrowChain } from "./one-registry.js";

/** The two global settings this CLI once read. A sample belongs to one escrow and one peer. */
const OLD_SAMPLE_VARS = ["ROOT_VERIFIER_SAMPLE_ROOT", "ROOT_VERIFIER_SAMPLE_ENVELOPE"];

/**
 * The sample a verifier is put in with, as CLI flags. Read from
 * `VERIFIER_SAMPLE_<ADMANAGER|ORDERPORTAL>_<peer>` as `<root>:<envelope hex>` (the EVM CLI's form;
 * `0x` is optional): a root this escrow already paid a trade under for `peer`, and that unlock's
 * envelope. Unset means no sample: the zero root, which takes the long path (7 days once the
 * timelock is active).
 */
export function sampleFlags(escrow: string, peer: string, vars: Record<string, string | undefined> = process.env): string[] {
  const name = `VERIFIER_SAMPLE_${escrow.toUpperCase()}_${peer}`;
  // Refused, not ignored: an operator who set an old name expects the 24-hour path.
  const old = OLD_SAMPLE_VARS.filter((k) => (vars[k] ?? "") !== "");
  if (old.length > 0) {
    throw new Error(
      `${old.join(" and ")} ${old.length > 1 ? "are" : "is"} no longer read: a sample is set per escrow and per peer, ` +
        `as VERIFIER_SAMPLE_ADMANAGER_<peer> or VERIFIER_SAMPLE_ORDERPORTAL_<peer> = <root hex>:<envelope hex> (here ${name}). Unset the old variable`,
    );
  }
  const v = vars[name];
  if (v === undefined || v === "") return ["--sample_root", "00".repeat(32), "--sample_envelope", ""];
  const m = /^(?:0x)?([0-9a-fA-F]{64}):(?:0x)?((?:[0-9a-fA-F]{2})*)$/.exec(v);
  if (!m) throw new Error(`${name} must be <32-byte root hex>:<envelope hex>, e.g. abc...:0123...`);
  // A zero root is how the contract reads "no sample": refuse it here, or the long path is taken unsaid.
  if (/^0+$/.test(m[1]!)) throw new Error(`${name}: the sample root is zero, which means no sample; unset the variable for the long path`);
  return ["--sample_root", m[1]!.toLowerCase(), "--sample_envelope", m[2]!.toLowerCase()];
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
      const sample = sampleFlags(name, peer);
      console.log(`  [verifier] ${name} peer ${peer}: ${samplePath(sample)}`);
      return acting.call(escrow, name, "set_root_verifier", ["--chain_id", peer, "--module", verifier, ...sample],
        `${name}.set_root_verifier(${peer}, ${verifier})`);
    },
    setKeyRegistry: (adManager, registry) =>
      acting.call(adManager, "AdManager", "set_key_registry", ["--registry", registry],
        `AdManager.set_key_registry(${registry})`),
  };
}
