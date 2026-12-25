#!/usr/bin/env -S tsx
// Test-only (fund-check.sh): the steps of one objection that need the order itself, on the order
// chain. The order comes from the file scripts/sample-trade.ts --hold-order-unlock wrote.
//
//   tsx scripts/fund-objection.ts <step> --rpc <url> --manifest <file> --held <file> --key <key> [--bond <wei>] [--bond-token <addr>]
//
//   request  the bridger asks for the deposit back (claimRefund)
//   quote    prints the bond the route asks for this order: "<token> <amount>"
//   object   the key tells the fund to object (objectOrder) with --bond
//   unlock   the held payout is sent
//   status   prints the order's status on the portal
// Each sending step prints "ok", or the name of the error the contract refused with (exit 1).

import * as fs from "fs";
import { ethers } from "ethers";
import { readManifest } from "@proofbridge/deployment-manifest";
import { getAbi } from "../src/artifacts.js";

function flag(name: string, optional = false): string {
  const i = process.argv.indexOf(name);
  const v = i === -1 ? undefined : process.argv[i + 1];
  if (!v && !optional) throw new Error(`fund-objection: ${name} is required`);
  return v ?? "";
}

/** The custom error a call was refused with, by name, looked up in every contract the call can reach. */
function refusal(err: unknown, abis: ethers.Interface[]): string {
  const e = err as { data?: string; info?: { error?: { data?: string } }; shortMessage?: string };
  const data = e.data ?? e.info?.error?.data;
  if (data && data !== "0x") {
    for (const i of abis) {
      const parsed = i.parseError(data);
      if (parsed) return `${parsed.name}(${parsed.args.map(String).join(", ")})`;
    }
    return `unknown error ${data.slice(0, 10)}`;
  }
  return e.shortMessage ?? String(err);
}

async function main(): Promise<void> {
  const step = process.argv[2];
  const provider = new ethers.JsonRpcProvider(flag("--rpc"), undefined, { staticNetwork: true, cacheTimeout: -1 });
  const m = await readManifest(flag("--manifest"));
  const held = JSON.parse(fs.readFileSync(flag("--held"), "utf8")) as { orderHash: string; order: Record<string, string>; unlock: unknown[] };
  const signer = step === "quote" || step === "status" ? provider : new ethers.Wallet(flag("--key"), provider);
  const at = (key: "orderPortal" | "objectionFund" | "disputeManager", artifact: string) =>
    new ethers.Contract(m.contracts[key]!.address, getAbi(artifact, artifact), signer);
  const portal = at("orderPortal", "OrderPortal");
  const fund = at("objectionFund", "ObjectionFund");
  const dm = at("disputeManager", "DisputeManager");
  const abis = [fund.interface, portal.interface, dm.interface];
  const send = async (c: ethers.Contract, fn: string, args: unknown[]) => {
    try {
      // Simulated first, so a refusal is read by name; then sent.
      await c.getFunction(fn).staticCall(...args);
      await (await c.getFunction(fn)(...args)).wait();
      console.log("ok");
    } catch (err) {
      console.log(refusal(err, abis));
      process.exit(1);
    }
  };

  switch (step) {
    case "quote": {
      const [token, bond] = await dm.getFunction("routeBond")(held.order.adChainId, ethers.dataSlice(held.order.orderChainToken!, 12), held.order.amount);
      console.log(`${token} ${bond}`);
      return;
    }
    case "status":
      console.log(String((await portal.getFunction("orders")(held.orderHash))[0]));
      return;
    case "request":
      return send(portal, "claimRefund", [held.order]);
    case "object":
      return send(fund, "objectOrder", [held.order, ethers.id("fund-check: paid on the other chain"), flag("--bond-token", true) || ethers.ZeroAddress, flag("--bond")]);
    case "unlock":
      return send(portal, "unlock", held.unlock);
    default:
      throw new Error("fund-objection: request | quote | object | unlock | status");
  }
}

main().catch((err) => {
  console.error(err);
  process.exit(1);
});
