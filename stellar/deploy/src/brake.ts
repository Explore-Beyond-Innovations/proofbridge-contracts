import { scValToNative } from "@stellar/stellar-sdk";
import { readManifest } from "@proofbridge/deployment-manifest";
import { readInstance, readView, type Acting } from "./stellar-cli.js";
import { actingFor, TIMELOCK_CONTRACTS } from "./timelock.js";

/**
 * The instant brakes, operated by hand (the EVM twin is evm/deploy/src/brake.ts). Sent when the
 * source account is the admin; under a multi-signer admin, written as numbered unsigned
 * transactions for it (exit 2). A "raise" that is not one (the contract would put it under the
 * delay) is refused before anything is sent or written.
 */

export const BRAKE_VERBS = [
  "pause",
  "unwire",
  "disallow-escrow",
  "remove-manager",
  "revoke-anchor",
  "raise-anchor-delay",
  "proof-registration-off",
  "cancel",
  "all-stop",
] as const;
export type BrakeVerb = (typeof BRAKE_VERBS)[number];
type Label = keyof typeof TIMELOCK_CONTRACTS;

/** The root anchor's `PAUSE_WINDOW`: no new pause for this long after one ends. */
const ANCHOR_PAUSE_WINDOW = 259_200n;

const PAUSABLE = ["AdManager", "OrderPortal", "RootAnchor", "BLSKeyRegistry"] as const;

export interface StellarBrakeOptions {
  manifest: string;
  verb: BrakeVerb;
  contract?: string;
  peer?: string;
  escrow?: string;
  account?: string;
  chain?: string;
  root?: string;
  delay?: string;
  id?: string;
}

interface Pull {
  label: Label;
  id: string;
  fn: string;
  args: string[];
}

function need(v: string | undefined, flag: string, verb: string): string {
  if (v === undefined || v === "") throw new Error(`brake ${verb}: ${flag} is required`);
  return v;
}

const hex32 = (v: string, flag: string, verb: string): string => {
  const h = v.replace(/^0x/, "");
  if (!/^[0-9a-fA-F]{64}$/.test(h)) throw new Error(`brake ${verb}: ${flag} must be 32 bytes of hex, got ${v}`);
  return h;
};

export async function stellarBrake(opts: StellarBrakeOptions): Promise<{ sent: number; acting: Acting }> {
  if (!BRAKE_VERBS.includes(opts.verb)) throw new Error(`brake: unknown verb "${opts.verb}"; one of ${BRAKE_VERBS.join(", ")}`);
  const m = await readManifest(opts.manifest);
  if (m.chain.kind !== "STELLAR") throw new Error(`brake: ${opts.manifest} is not a Stellar manifest`);
  const idOf = (label: Label): string => {
    const id = m.contracts[TIMELOCK_CONTRACTS[label]]?.address;
    if (!id) throw new Error(`brake: the manifest has no ${label}`);
    return id;
  };
  const v = opts.verb;
  const pulls: Pull[] = [];
  const skip = (line: string) => console.log(`  [skip] ${line}`);
  // Alone it is an error; in all-stop the other contracts must still be stopped.
  const cooling = (readyAt: bigint) => {
    const line = `RootAnchor is NOT paused and cannot be until ${new Date(Number(readyAt) * 1000).toISOString()} (3 days after its last pause ended); use revoke-anchor for a bad root`;
    if (v !== "all-stop") throw new Error(`brake ${v}: ${line}. Nothing was sent or written`);
    console.log(`  [WARNING] ${line}`);
  };
  const pause = (label: Label) => {
    const id = idOf(label);
    if (label === "RootAnchor") {
      const until = BigInt(String(readView(id, "paused_until")));
      const now = BigInt(Math.floor(Date.now() / 1000));
      if (now < until) return skip("RootAnchor is already paused");
      if (until > 0n && now < until + ANCHOR_PAUSE_WINDOW) return cooling(until + ANCHOR_PAUSE_WINDOW);
      pulls.push({ label, id, fn: "pause", args: [] });
      return;
    }
    const paused = readInstance(id).get("paused");
    if (paused?.type === "scvBool" && paused.b) skip(`${label} is already paused`);
    else pulls.push({ label, id, fn: "pause", args: [] });
  };

  switch (v) {
    case "pause": {
      const name = need(opts.contract, "--contract", v);
      if (!(PAUSABLE as readonly string[]).includes(name)) throw new Error(`brake pause: --contract is one of ${PAUSABLE.join(", ")}`);
      pause(name as Label);
      break;
    }
    case "all-stop":
      for (const label of PAUSABLE) pause(label);
      break;
    case "unwire": {
      const peer = need(opts.peer, "--peer", v);
      for (const label of ["AdManager", "OrderPortal"] as const) {
        const id = idOf(label);
        if (readView(id, "root_verifier", ["--chain_id", peer]) === null) skip(`${label} has no root verifier for ${peer}`);
        else pulls.push({ label, id, fn: "unset_root_verifier", args: ["--chain_id", peer] });
      }
      break;
    }
    case "disallow-escrow": {
      const escrow = need(opts.escrow, "--escrow", v);
      const id = idOf("DisputeManager");
      if (readView(id, "is_escrow", ["--escrow", escrow]) !== true) skip(`DisputeManager does not allow ${escrow}`);
      else pulls.push({ label: "DisputeManager", id, fn: "set_escrow", args: ["--escrow", escrow, "--allowed", "false"] });
      break;
    }
    case "remove-manager": {
      const account = need(opts.account, "--account", v);
      const id = idOf("MerkleManager");
      if (readView(id, "is_escrow_appender", ["--addr", account]) === true) {
        throw new Error(`brake remove-manager: ${account} is an escrow appender, fixed at activation; pause the escrow instead`);
      }
      if (readView(id, "is_manager", ["--addr", account]) !== true) skip(`${account} is not a MerkleManager manager`);
      else pulls.push({ label: "MerkleManager", id, fn: "set_manager", args: ["--manager", account, "--status", "false"] });
      break;
    }
    case "revoke-anchor": {
      const root = hex32(need(opts.root, "--root", v), "--root", v);
      pulls.push({ label: "RootAnchor", id: idOf("RootAnchor"), fn: "revoke_anchor", args: ["--source_chain_id", need(opts.chain, "--chain", v), "--root", root] });
      break;
    }
    case "raise-anchor-delay": {
      const chain = need(opts.chain, "--chain", v);
      const want = BigInt(need(opts.delay, "--delay", v));
      const id = idOf("RootAnchor");
      const cur = BigInt(String(readView(id, "anchor_delay", ["--source_chain_id", chain])));
      // The contract treats `>=` as the brake; anything lower is a proposal under the delay.
      if (want < cur) {
        throw new Error(`brake ${v}: anchor_delay(${chain}) is ${cur}; ${want} is a lowering, which waits the 24-hour delay (use \`timelock propose\`). Nothing was sent or written`);
      }
      if (want === cur) skip(`RootAnchor.anchor_delay(${chain}) is already ${cur}`);
      else pulls.push({ label: "RootAnchor", id, fn: "set_anchor_delay", args: ["--source_chain_id", chain, "--delay", want.toString()] });
      break;
    }
    case "proof-registration-off": {
      const id = idOf("BLSKeyRegistry");
      const reg = readInstance(id).get("proofreg");
      const cfg = reg ? (scValToNative(reg) as { anchor: string; verifier: string; sources: bigint[]; enabled: boolean }) : undefined;
      if (!cfg?.enabled) skip("BLSKeyRegistry proof registration is already off");
      else {
        // Only the flag changes: the wiring is passed back as it stands.
        const [anchor, verifier] = [String(cfg.anchor), String(cfg.verifier)];
        const sources = JSON.stringify(cfg.sources.map((s) => s.toString()));
        pulls.push({ label: "BLSKeyRegistry", id, fn: "set_proof_registration", args: ["--anchor", anchor, "--verifier", verifier, "--sources", sources, "--enabled", "false"] });
      }
      break;
    }
    case "cancel": {
      const name = need(opts.contract, "--contract", v);
      if (!(name in TIMELOCK_CONTRACTS)) throw new Error(`brake cancel: --contract is one of ${Object.keys(TIMELOCK_CONTRACTS).join(", ")}`);
      const pid = hex32(need(opts.id, "--id", v), "--id", v);
      const id = idOf(name as Label);
      if (Number(readView(id, "timelock_eta", ["--id", pid])) === 0) skip(`${name} has no live proposal ${pid}`);
      else pulls.push({ label: name as Label, id, fn: "cancel_action", args: ["--id", pid] });
      break;
    }
  }

  const acting = actingFor(pulls.map((p) => ({ label: p.label, id: p.id })), `brake-${v}`);
  let sent = 0;
  for (const p of pulls) {
    if (acting.call(p.id, p.label, p.fn, p.args, `${p.label}.${p.fn}(${p.args.join(" ")})`, true)) sent++;
  }
  acting.report(true);
  if (pulls.length === 0) console.log(`[brake] ${v}: nothing to pull`);
  return { sent, acting };
}
