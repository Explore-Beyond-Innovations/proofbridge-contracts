import { ethers } from "ethers";
import type { Acting } from "./common.js";
import { actingFor, openChain, TIMELOCK_CONTRACTS, type TimelockContract, type TimelockOptions } from "./timelock.js";

/**
 * The instant brakes, operated by hand: each one de-trusts or stops something and runs without the
 * 24-hour delay. Sent when the signer is the admin; under a Safe admin, written as one Safe
 * Transaction Builder batch (exit 2). A brake that would not be one on chain (a lowering, which
 * the contract routes into the delay) is refused before anything is sent or written.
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

const PAUSABLE = ["AdManager", "OrderPortal", "RootAnchor", "BLSKeyRegistry"] as const;

export interface BrakeOptions extends TimelockOptions {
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
  name: TimelockContract;
  c: ethers.Contract;
  fn: string;
  args: unknown[];
}

function need(v: string | undefined, flag: string, verb: string): string {
  if (v === undefined || v === "") throw new Error(`brake ${verb}: ${flag} is required`);
  return v;
}

export async function brake(opts: BrakeOptions): Promise<{ sent: number; acting: Acting }> {
  if (!BRAKE_VERBS.includes(opts.verb)) throw new Error(`brake: unknown verb "${opts.verb}"; one of ${BRAKE_VERBS.join(", ")}`);
  const { nonces, contractOf, me } = await openChain(opts);
  const v = opts.verb;
  const pulls: Pull[] = [];
  const skip = (line: string) => console.log(`  [skip] ${line}`);
  // Alone it is an error; in all-stop the other contracts must still be stopped.
  const cooling = (readyAt: bigint) => {
    const line = `RootAnchor is NOT paused and cannot be until ${new Date(Number(readyAt) * 1000).toISOString()} (3 days after its last pause ended); use revoke-anchor for a bad root`;
    if (v !== "all-stop") throw new Error(`brake ${v}: ${line}. Nothing was sent or written`);
    console.log(`  [WARNING] ${line}`);
  };

  const pause = async (name: TimelockContract) => {
    const c = contractOf(name);
    if (await c.getFunction("paused")()) return skip(`${name} is already paused`);
    const until = name === "RootAnchor" ? BigInt(await c.getFunction("pausedUntil")()) : 0n;
    if (until > 0n) {
      const readyAt = until + BigInt(await c.getFunction("PAUSE_WINDOW")());
      const now = BigInt((await c.runner!.provider!.getBlock("latest"))!.timestamp);
      if (now < readyAt) return cooling(readyAt);
    }
    pulls.push({ name, c, fn: "pause", args: [] });
  };

  switch (v) {
    case "pause": {
      const name = need(opts.contract, "--contract", v);
      if (!(PAUSABLE as readonly string[]).includes(name)) throw new Error(`brake pause: --contract is one of ${PAUSABLE.join(", ")}`);
      await pause(name as TimelockContract);
      break;
    }
    case "all-stop":
      for (const name of PAUSABLE) await pause(name);
      break;
    case "unwire": {
      const peer = BigInt(need(opts.peer, "--peer", v));
      for (const name of ["AdManager", "OrderPortal"] as const) {
        const c = contractOf(name);
        if (String(await c.getFunction("rootVerifier")(peer)) === ethers.ZeroAddress) skip(`${name} has no root verifier for ${peer}`);
        else pulls.push({ name, c, fn: "setRootVerifier", args: [peer, ethers.ZeroAddress] });
      }
      break;
    }
    case "disallow-escrow": {
      const escrow = ethers.getAddress(need(opts.escrow, "--escrow", v));
      const c = contractOf("DisputeManager");
      if (!(await c.getFunction("isEscrow")(escrow))) skip(`DisputeManager does not allow ${escrow}`);
      else pulls.push({ name: "DisputeManager", c, fn: "setEscrow", args: [escrow, false] });
      break;
    }
    case "remove-manager": {
      const account = ethers.getAddress(need(opts.account, "--account", v));
      const c = contractOf("MerkleManager");
      if (await c.getFunction("isEscrowAppender")(account)) {
        throw new Error(`brake remove-manager: ${account} is an escrow appender, fixed at activation; pause the escrow instead`);
      }
      if (!(await c.getFunction("isManager")(account))) skip(`${account} is not a MerkleManager manager`);
      else pulls.push({ name: "MerkleManager", c, fn: "setManager", args: [account, false] });
      break;
    }
    case "revoke-anchor": {
      const root = need(opts.root, "--root", v);
      if (!ethers.isHexString(root, 32)) throw new Error(`brake revoke-anchor: --root must be 32 bytes of hex, got ${root}`);
      pulls.push({ name: "RootAnchor", c: contractOf("RootAnchor"), fn: "revokeAnchor", args: [BigInt(need(opts.chain, "--chain", v)), root] });
      break;
    }
    case "raise-anchor-delay": {
      const chain = BigInt(need(opts.chain, "--chain", v));
      const want = BigInt(need(opts.delay, "--delay", v));
      const c = contractOf("RootAnchor");
      const cur = BigInt(await c.getFunction("anchorDelay")(chain));
      // The contract treats `>=` as the brake; anything lower is a proposal under the delay.
      if (want < cur) {
        throw new Error(`brake ${v}: anchorDelay(${chain}) is ${cur}; ${want} is a lowering, which waits the 24-hour delay (use \`timelock propose\`). Nothing was sent or written`);
      }
      if (want === cur) skip(`RootAnchor.anchorDelay(${chain}) is already ${cur}`);
      else pulls.push({ name: "RootAnchor", c, fn: "setAnchorDelay", args: [chain, want] });
      break;
    }
    case "proof-registration-off": {
      const c = contractOf("BLSKeyRegistry");
      if (!(await c.getFunction("proofRegistrationEnabled")())) skip("BLSKeyRegistry proof registration is already off");
      else {
        // Only the flag changes: the wiring is passed back as it stands.
        const anchor = await c.getFunction("rootAnchor")();
        const verifier = await c.getFunction("proofVerifier")();
        const sources = [...(await c.getFunction("proofSources")())].map((x) => BigInt(x));
        pulls.push({ name: "BLSKeyRegistry", c, fn: "setProofRegistration", args: [anchor, verifier, sources, false] });
      }
      break;
    }
    case "cancel": {
      const name = need(opts.contract, "--contract", v);
      if (!(name in TIMELOCK_CONTRACTS)) throw new Error(`brake cancel: --contract is one of ${Object.keys(TIMELOCK_CONTRACTS).join(", ")}`);
      const id = need(opts.id, "--id", v);
      if (!ethers.isHexString(id, 32)) throw new Error(`brake cancel: --id must be 32 bytes of hex, got ${id}`);
      const c = contractOf(name as TimelockContract);
      if (BigInt(await c.getFunction("timelockEta")(id)) === 0n) skip(`${name} has no live proposal ${id}`);
      else pulls.push({ name: name as TimelockContract, c, fn: "cancelAction", args: [id] });
      break;
    }
  }

  const acting = await actingFor(pulls.map((p) => p.c), me, nonces, `brake-${v}`);
  let sent = 0;
  for (const p of pulls) {
    const line = `${p.name}.${p.fn}(${p.args.map(String).join(", ")})`;
    if (await acting.call(p.c, p.name, p.fn, p.args, line, true)) sent++;
  }
  acting.report();
  if (pulls.length === 0) console.log(`[brake] ${v}: nothing to pull`);
  return { sent, acting };
}
