import { ethers } from "ethers";
import type { Acting } from "./common.js";
import { ALL_STOP, PAUSABLE, REQUIRED_TIMELOCKED } from "./contracts-table.js";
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
  "remove-operator",
  "cancel",
  "all-stop",
] as const;
export type BrakeVerb = (typeof BRAKE_VERBS)[number];

export interface BrakeOptions extends TimelockOptions {
  verb: BrakeVerb;
  contract?: string;
  peer?: string;
  escrow?: string;
  account?: string;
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
  const { nonces, contractOf, me, manifest } = await openChain(opts);
  const v = opts.verb;
  const pulls: Pull[] = [];
  const skip = (line: string) => console.log(`  [skip] ${line}`);

  const pause = async (name: TimelockContract) => {
    const c = contractOf(name);
    if (await c.getFunction("paused")()) skip(`${name} is already paused`);
    else pulls.push({ name, c, fn: "pause", args: [] });
  };

  switch (v) {
    case "pause": {
      const name = need(opts.contract, "--contract", v);
      if (!(PAUSABLE as readonly string[]).includes(name)) throw new Error(`brake pause: --contract is one of ${PAUSABLE.join(", ")}`);
      await pause(name as TimelockContract);
      break;
    }
    case "all-stop":
      for (const name of PAUSABLE) {
        // An optional contract this chain does not have is not a failure; a required one still is.
        if (!REQUIRED_TIMELOCKED.includes(name) && !manifest.contracts[TIMELOCK_CONTRACTS[name]]) continue;
        // Refunds still finalize under all-stop, so what objects to them is left running.
        if (!ALL_STOP.includes(name)) {
          skip(`${name} is left running on purpose, so it can still object to a refund; \`brake pause --contract ${name}\` pauses it by name`);
          continue;
        }
        await pause(name);
      }
      break;
    case "unwire": {
      const peer = BigInt(need(opts.peer, "--peer", v));
      for (const name of ["AdManager", "OrderPortal"] as const) {
        const c = contractOf(name);
        if (String(await c.getFunction("rootVerifier")(peer)) === ethers.ZeroAddress) skip(`${name} has no root verifier for ${peer}`);
        else pulls.push({ name, c, fn: "setRootVerifier", args: [peer, ethers.ZeroAddress, ethers.ZeroHash, "0x"] });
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
    case "remove-operator": {
      // The answer to a stolen operator key: nobody can make the fund object until one is named again.
      const c = contractOf("ObjectionFund");
      if (String(await c.getFunction("operator")()) === ethers.ZeroAddress) skip("ObjectionFund has no operator");
      else pulls.push({ name: "ObjectionFund", c, fn: "setOperator", args: [ethers.ZeroAddress] });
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
