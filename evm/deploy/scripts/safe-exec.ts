#!/usr/bin/env -S tsx
// Test-only (handover-check.sh): run a Safe Transaction Builder batch through a real Safe, as the
// app would: one MultiSendCallOnly delegatecall, signed by the given owners. Not part of the CLI.
//
//   tsx scripts/safe-exec.ts --rpc <url> --safe <addr> --batch <file> --owners <key,key,...> --sender <key> [--nonce <n>]
//
// --nonce signs for that Safe nonce instead of the current one (a stale signature).
// --direct makes a one-call batch the Safe's own call (operation 0), not a MultiSend of one.
// --sign-batch <file> signs that other batch's transaction and submits the signatures with --batch's
// (signatures made for something else).
// Exit 0 when executed, 1 when the Safe refuses (its GSxxx code is printed).

import * as fs from "fs";
import { ethers } from "ethers";
import { calldataOf, type BatchFile } from "../src/safe-batch.js";

const MULTISEND_CALL_ONLY = "0x9641d764fc13c8B624c04430C7356C1C7C8102e2";
const SAFE_ABI = [
  "function nonce() view returns (uint256)",
  "function getTransactionHash(address to, uint256 value, bytes data, uint8 operation, uint256 safeTxGas, uint256 baseGas, uint256 gasPrice, address gasToken, address refundReceiver, uint256 _nonce) view returns (bytes32)",
  "function execTransaction(address to, uint256 value, bytes data, uint8 operation, uint256 safeTxGas, uint256 baseGas, uint256 gasPrice, address gasToken, address payable refundReceiver, bytes signatures) payable returns (bool)",
];

function flag(name: string, optional = false): string {
  const i = process.argv.indexOf(name);
  const v = i === -1 ? undefined : process.argv[i + 1];
  if (!v && !optional) throw new Error(`safe-exec: ${name} is required`);
  return v ?? "";
}

async function main(): Promise<void> {
  const provider = new ethers.JsonRpcProvider(flag("--rpc"), undefined, { staticNetwork: true, cacheTimeout: -1 });
  const batch = JSON.parse(fs.readFileSync(flag("--batch"), "utf8")) as BatchFile;
  const safe = new ethers.Contract(flag("--safe"), SAFE_ABI, new ethers.Wallet(flag("--sender"), provider));
  const owners = flag("--owners").split(",").map((k) => new ethers.SigningKey(k));

  const direct = process.argv.includes("--direct");
  const argsOf = (b: BatchFile) => {
    if (direct) {
      if (b.transactions.length !== 1) throw new Error("safe-exec: --direct takes a batch of one call");
      const tx = b.transactions[0]!;
      return [tx.to, BigInt(tx.value), calldataOf(tx), 0, 0n, 0n, 0n, ethers.ZeroAddress, ethers.ZeroAddress] as const;
    }
    const packed = ethers.concat(
      b.transactions.map((tx) => {
        const data = calldataOf(tx);
        return ethers.solidityPacked(["uint8", "address", "uint256", "uint256", "bytes"], [0, tx.to, BigInt(tx.value), ethers.dataLength(data), data]);
      }),
    );
    const data = new ethers.Interface(["function multiSend(bytes transactions)"]).encodeFunctionData("multiSend", [packed]);
    return [MULTISEND_CALL_ONLY, 0n, data, 1, 0n, 0n, 0n, ethers.ZeroAddress, ethers.ZeroAddress] as const;
  };
  const args = argsOf(batch);
  const nonce = flag("--nonce", true) || (await safe.getFunction("nonce")());
  const signBatch = flag("--sign-batch", true);
  const signed = signBatch ? argsOf(JSON.parse(fs.readFileSync(signBatch, "utf8")) as BatchFile) : args;
  const hash: string = await safe.getFunction("getTransactionHash")(...signed, nonce);
  console.log(`[safe-exec] signing Safe transaction hash ${hash} (nonce ${nonce})`);

  // The Safe wants signatures sorted by owner address, each r ‖ s ‖ v.
  const sigs = owners
    .map((k) => ({ owner: ethers.computeAddress(k.publicKey).toLowerCase(), sig: k.sign(hash).serialized }))
    .sort((x, y) => (x.owner < y.owner ? -1 : 1))
    .map((s) => s.sig);
  const signatures = ethers.concat(sigs);

  try {
    await safe.getFunction("execTransaction").staticCall(...args, signatures);
  } catch (err) {
    const raw = (err as { data?: string }).data ?? "";
    let reason = (err as { shortMessage?: string }).shortMessage ?? String(err);
    try {
      reason = ethers.AbiCoder.defaultAbiCoder().decode(["string"], ethers.dataSlice(raw, 4))[0];
    } catch {
      // not an Error(string)
    }
    console.log(`[safe-exec] refused: ${reason}`);
    process.exit(1);
  }
  const receipt = await (await safe.getFunction("execTransaction")(...args, signatures)).wait();
  console.log(`[safe-exec] executed ${batch.transactions.length} call(s) with ${owners.length} signature(s) in block ${receipt?.blockNumber}`);
}

main().catch((err) => {
  console.error(err);
  process.exit(1);
});
