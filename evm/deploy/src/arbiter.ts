import * as fs from "fs";
import * as path from "path";
import { ethers } from "ethers";
import { readManifest } from "@proofbridge/deployment-manifest";
import { requireEnv } from "./common.js";
import { getAbi } from "./artifacts.js";
import { manifestPath } from "./manifest.js";
import { batchChecksum, batchDir, buildBatch, calldataOf, earlierBatches, writeBatch, type BatchFile } from "./safe-batch.js";

/**
 * The arbiter's answer, prepared for a committee Safe to sign.
 *
 * A dispute is an objection to a refund request, and the arbiter answers one fact: was the person
 * asking for the refund already paid on the other chain? The arbiter is a Safe (4 of 7); a member's
 * vote is a signature on one of the files this writes. Nothing is sent and no key is read: the
 * command reads the chain, refuses an answer that cannot land, and writes one Safe Transaction
 * Builder file per answer, each with a plain-text summary of what is being signed.
 */

/** The arbiter's one call, and the number each answer is on chain (`Dispute.Outcome`). A rename is made here. */
export const RESOLVE_FN = "resolveDispute";
export const ANSWERS = {
  yes: { outcome: 2, name: "TradeProceeds", words: "YES: the person asking for the refund was already paid on the other chain. The refund is held back and the objector gets the extension to complete the trade." },
  no: { outcome: 1, name: "MutualRefund", words: "NO: the person asking for the refund was not paid on the other chain. The refund goes ahead." },
} as const;
export type Answer = keyof typeof ANSWERS;

export interface ArbiterOptions {
  rpcUrl?: string;
  /** Path to this chain's manifest. Defaults to deployments/<chainId>.json. */
  manifest?: string;
}

export interface AnswerOptions extends ArbiterOptions {
  order: string;
  answer: Answer | "both";
  /** The committee Safe the files are for. Must be the arbiter the chain names. */
  committee: string;
  /** The Safe nonce the files are for. Default: the Safe's current nonce. */
  nonce?: bigint;
}

/** What the chain says about one order's dispute and the arbiter. */
export interface DisputeState {
  chainId: bigint;
  disputeManager: string;
  arbiter: string;
  initiator: string;
  ruling: number;
  /** The end of the arbiter's time, unix seconds. */
  periodEnds: bigint;
  /** The latest block's timestamp. */
  now: bigint;
}

/** The committee as a Safe, when it answers as one. */
export interface SafePolicy {
  threshold: bigint;
  owners: string[];
  nonce: bigint;
  version: string;
}

const SAFE_ABI = [
  "function getThreshold() view returns (uint256)",
  "function getOwners() view returns (address[])",
  "function nonce() view returns (uint256)",
  "function VERSION() view returns (string)",
];

const same = (a: string, b: string) => a.toLowerCase() === b.toLowerCase();
const iso = (s: bigint) => new Date(Number(s) * 1000).toISOString();

function left(seconds: bigint): string {
  const s = Number(seconds);
  return `${Math.floor(s / 3600)} h ${Math.floor((s % 3600) / 60)} min`;
}

export function orderHashOf(v: string): string {
  if (!ethers.isHexString(v, 32)) throw new Error(`arbiter: --order must be 32 bytes of hex (0x…), got ${v}`);
  return v.toLowerCase();
}

async function open(opts: ArbiterOptions) {
  const provider = new ethers.JsonRpcProvider(opts.rpcUrl ?? requireEnv("EVM_RPC_URL"), undefined, { staticNetwork: true, cacheTimeout: -1 });
  const chainId = (await provider.getNetwork()).chainId;
  const file = opts.manifest ?? manifestPath(chainId);
  const manifest = await readManifest(file);
  if (manifest.chain.kind !== "EVM" || BigInt(manifest.chain.chainId) !== chainId) {
    throw new Error(`arbiter: ${file} is for ${manifest.chain.kind} chain ${manifest.chain.chainId}, connected to ${chainId}`);
  }
  const entry = manifest.contracts.disputeManager;
  if (!entry) throw new Error("arbiter: the manifest has no DisputeManager");
  const dm = new ethers.Contract(entry.address, getAbi("DisputeManager", "DisputeManager"), provider);
  return { provider, chainId, dm, chainName: manifest.chain.name };
}

export async function readDispute(dm: ethers.Contract, provider: ethers.Provider, chainId: bigint, order: string): Promise<DisputeState> {
  const d = await dm.getFunction("disputes")(order);
  return {
    chainId,
    disputeManager: await dm.getAddress(),
    arbiter: String(await dm.getFunction("arbiter")()),
    initiator: String(d.initiator),
    ruling: Number(d.ruling),
    periodEnds: BigInt(d.challengeDeadline),
    now: BigInt((await provider.getBlock("latest"))!.timestamp),
  };
}

/** Why an answer for `order` from `committee` cannot land, or undefined when it can. Each line is one fact read from the chain. */
export function whyNot(s: DisputeState, committee: string, order: string): string | undefined {
  if (s.arbiter === ethers.ZeroAddress) return "no arbiter is named on this DisputeManager: none was set, or the arbiter was suspended; no answer can land";
  if (!same(s.arbiter, committee)) return `the arbiter on chain is ${s.arbiter}, not the committee wallet ${ethers.getAddress(committee)}`;
  if (s.initiator === ethers.ZeroAddress) return `no dispute is open for order ${order}`;
  if (s.ruling !== 0) {
    const was = Object.entries(ANSWERS).find(([, a]) => a.outcome === s.ruling)?.[0] ?? `outcome ${s.ruling}`;
    return `the dispute on order ${order} is already answered (${was}); there is one answer per dispute`;
  }
  if (s.now >= s.periodEnds) return `the dispute period for order ${order} ended at ${iso(s.periodEnds)}; an answer can no longer land`;
  return undefined;
}

async function safePolicy(provider: ethers.Provider, committee: string): Promise<SafePolicy | undefined> {
  const safe = new ethers.Contract(committee, SAFE_ABI, provider);
  try {
    return {
      threshold: BigInt(await safe.getFunction("getThreshold")()),
      owners: [...(await safe.getFunction("getOwners")())].map(String),
      nonce: BigInt(await safe.getFunction("nonce")()),
      version: String(await safe.getFunction("VERSION")()),
    };
  } catch {
    return undefined; // not a Safe: the file still stands, without a Safe transaction hash
  }
}

/** The one Safe version these files are prepared for: the batch-of-one hash depends on its MultiSendCallOnly. */
export const SAFE_VERSION = "1.4.1";

/** Why a Safe of this version cannot be served, or undefined when it can. */
export function safeVersionRefusal(version: string): string | undefined {
  return version === SAFE_VERSION
    ? undefined
    : `the committee Safe reports version ${version || "(none)"}; this tool prepares answers for Safe v${SAFE_VERSION} only (another version wraps a batch in a different contract, so a wallet would show a hash this tool cannot print)`;
}

/** Safe v1.4.1's canonical MultiSendCallOnly: what Safe{Wallet} delegatecalls for a Transaction Builder batch. */
export const MULTISEND_CALL_ONLY = "0x9641d764fc13c8B624c04430C7356C1C7C8102e2";

/** One call wrapped as the Transaction Builder's batch of one: a delegatecall to `MultiSendCallOnly.multiSend`. */
export function asMultiSend(to: string, data: string): string {
  const packed = ethers.solidityPacked(["uint8", "address", "uint256", "uint256", "bytes"], [0, to, 0n, ethers.dataLength(data), data]);
  return new ethers.Interface(["function multiSend(bytes transactions)"]).encodeFunctionData("multiSend", [packed]);
}

/** The hash a Safe owner signs (no gas refund), as `Safe.getTransactionHash` computes it. `operation` 0 is the Safe's own call, 1 a delegatecall. */
export function safeTxHash(chainId: bigint, safe: string, to: string, data: string, nonce: bigint, operation = 0): string {
  return ethers.TypedDataEncoder.hash(
    { chainId, verifyingContract: safe },
    {
      SafeTx: [
        { name: "to", type: "address" },
        { name: "value", type: "uint256" },
        { name: "data", type: "bytes" },
        { name: "operation", type: "uint8" },
        { name: "safeTxGas", type: "uint256" },
        { name: "baseGas", type: "uint256" },
        { name: "gasPrice", type: "uint256" },
        { name: "gasToken", type: "address" },
        { name: "refundReceiver", type: "address" },
        { name: "nonce", type: "uint256" },
      ],
    },
    { to, value: 0n, data, operation, safeTxGas: 0n, baseGas: 0n, gasPrice: 0n, gasToken: ethers.ZeroAddress, refundReceiver: ethers.ZeroAddress, nonce },
  );
}

/** What a batch file asks the Safe to do, read back out of the file itself. */
export interface DecodedAnswer {
  committee: string;
  chainId: bigint;
  to: string;
  data: string;
  order: string;
  answer: Answer;
}

/** Read a file as an arbiter answer: one call, `resolveDispute`, with a yes or a no. Anything else is refused. */
export function decodeAnswer(batch: BatchFile): DecodedAnswer {
  if (batch.meta.checksum !== batchChecksum(batch)) throw new Error("arbiter: the file's checksum does not match its contents; it was changed after it was written");
  if (batch.transactions.length !== 1) throw new Error(`arbiter: an answer file holds one call, this one holds ${batch.transactions.length}`);
  const tx = batch.transactions[0]!;
  if (BigInt(tx.value) !== 0n) throw new Error(`arbiter: an answer sends no value, this file sends ${tx.value}`);
  const data = calldataOf(tx);
  const iface = new ethers.Interface(getAbi("DisputeManager", "DisputeManager"));
  const fragment = iface.getFunction(RESOLVE_FN)!;
  if (ethers.dataSlice(data, 0, 4) !== fragment.selector) throw new Error(`arbiter: the file's call is not ${RESOLVE_FN} (selector ${ethers.dataSlice(data, 0, 4)})`);
  const [order, outcome] = iface.decodeFunctionData(fragment, data);
  const answer = (Object.keys(ANSWERS) as Answer[]).find((a) => ANSWERS[a].outcome === Number(outcome));
  if (!answer) throw new Error(`arbiter: outcome ${outcome} is neither yes nor no`);
  const committee = batch.meta.createdFromSafeAddress;
  if (!committee) throw new Error("arbiter: the file does not say which Safe it is for");
  return { committee, chainId: BigInt(batch.chainId), to: ethers.getAddress(tx.to), data, order: String(order).toLowerCase(), answer };
}

/** The plain-text account of one answer file: what a member is asked to sign. */
export function summary(d: DecodedAnswer, s: DisputeState, chainName: string, policy: SafePolicy | undefined, nonce: bigint | undefined, file?: string): string {
  const a = ANSWERS[d.answer];
  const lines = [
    `ProofBridge arbiter answer: ${d.answer.toUpperCase()}`,
    "",
    "The question: was the person asking for the refund already paid on the other chain?",
    `This file answers ${a.words}`,
    "",
    `Chain:        ${chainName} (EVM chain id ${d.chainId})`,
    `Contract:     DisputeManager ${d.to}`,
    `Function:     ${RESOLVE_FN}(bytes32 orderHash, uint8 outcome)`,
    `  orderHash:  ${d.order}`,
    `  outcome:    ${a.outcome} (${a.name})`,
    `Call data:    ${d.data}`,
    `Signed by:    the committee Safe ${ethers.getAddress(d.committee)}` + (policy ? ` (${policy.threshold} of ${policy.owners.length} owners)` : " (not readable as a Safe)"),
    `Objection by: ${s.initiator}`,
    `Dispute period ends: ${iso(s.periodEnds)} (unix ${s.periodEnds}), ${s.now < s.periodEnds ? `${left(s.periodEnds - s.now)} from the latest block` : "already over"}`,
    "  The answer must be executed before that time. After it, it can no longer land.",
  ];
  if (policy && nonce !== undefined) {
    lines.push(
      `Safe nonce:   ${nonce}` + (nonce === policy.nonce ? " (the Safe's current nonce)" : ` (the Safe is at ${policy.nonce}: nonce(s) ${policy.nonce}..${nonce - 1n} must be executed first)`),
      `Safe transaction hash: ${safeTxHash(d.chainId, d.committee, d.to, d.data, nonce)}`,
      "  The hash a signer's wallet shows when the Safe makes this call itself at that nonce.",
      `Safe transaction hash, as a batch of one: ${safeTxHash(d.chainId, d.committee, MULTISEND_CALL_ONLY, asMultiSend(d.to, d.data), nonce, 1)}`,
      `  The hash when the wallet wraps the call in MultiSendCallOnly ${MULTISEND_CALL_ONLY} (Safe v${SAFE_VERSION}).`,
      "  The wallet must show one of these two. Either covers the chain, the Safe, the contract, the order",
      "  hash, the answer and the nonce: a signature on it is no use for the other answer, another order,",
      "  another Safe or another chain.",
    );
  }
  if (file) lines.push(`File:         ${path.basename(file)}`);
  return lines.join("\n") + "\n";
}

export interface WrittenAnswer {
  answer: Answer;
  file: string;
  summaryFile: string;
  summary: string;
}

/**
 * Prepare the committee's answer file(s) for one order. Throws, writing nothing, when the answer
 * cannot land: no arbiter or a suspended one, an arbiter that is not `committee`, no open dispute,
 * a dispute already answered, a period that is over, or a call the chain itself refuses.
 */
export async function arbiterAnswer(opts: AnswerOptions): Promise<WrittenAnswer[]> {
  if (opts.answer !== "both" && !(opts.answer in ANSWERS)) throw new Error(`arbiter: --answer is yes, no or both, got "${opts.answer}"`);
  const order = orderHashOf(opts.order);
  if (!ethers.isAddress(opts.committee)) throw new Error(`arbiter: --committee is not an address: ${opts.committee}`);
  const committee = ethers.getAddress(opts.committee);
  const { provider, chainId, dm, chainName } = await open(opts);
  const state = await readDispute(dm, provider, chainId, order);
  const refusal = whyNot(state, committee, order);
  if (refusal) throw new Error(`arbiter: ${refusal}; nothing was written`);

  const policy = await safePolicy(provider, committee);
  if (!policy) console.warn(`[arbiter] WARNING: ${committee} does not answer as a Safe (no owners, threshold or nonce); no Safe transaction hash can be given`);
  const wrongVersion = policy && safeVersionRefusal(policy.version);
  if (wrongVersion) throw new Error(`arbiter: ${wrongVersion}; nothing was written`);
  const nonce = opts.nonce ?? policy?.nonce;
  if (policy && nonce !== undefined && nonce < policy.nonce) {
    throw new Error(`arbiter: the Safe is already at nonce ${policy.nonce}; a file for nonce ${nonce} can never be executed; nothing was written`);
  }
  const answers: Answer[] = opts.answer === "both" ? ["yes", "no"] : [opts.answer];
  const fragment = dm.interface.getFunction(RESOLVE_FN)!;
  const createdAt = Date.now();
  const built = [];
  for (const answer of answers) {
    const args = [order, ANSWERS[answer].outcome];
    // The chain's own word, last: the call, made by the committee now, must not revert.
    try {
      await provider.call({ from: committee, to: state.disputeManager, data: dm.interface.encodeFunctionData(fragment, args) });
    } catch (err) {
      throw new Error(`arbiter: the chain refuses ${RESOLVE_FN}(${order}, ${answer}) from ${committee}: ${(err as { shortMessage?: string }).shortMessage ?? err}; nothing was written`);
    }
    const batch = buildBatch({
      chainId,
      safe: committee,
      name: `ProofBridge arbiter answer ${answer.toUpperCase()} for order ${order}`,
      description: `${RESOLVE_FN}(${order}, ${ANSWERS[answer].outcome} = ${ANSWERS[answer].name}). ${ANSWERS[answer].words}`,
      calls: [{ to: state.disputeManager, fragment, args }],
      createdAt,
    });
    built.push({ answer, batch });
  }

  const earlier = earlierBatches(committee, chainId);
  if (earlier.length > 0) {
    console.warn(
      `[arbiter] WARNING: ${batchDir()} already holds ${earlier.length} file(s) for ${committee}: ${earlier.join(", ")}. ` +
        "Files for the same Safe nonce compete: executing one makes the others unusable.",
    );
  }
  const out: WrittenAnswer[] = [];
  for (const { answer, batch } of built) {
    const file = writeBatch(batch, `arbiter-${answer}-${order.slice(2, 10)}`);
    // The summary is read back from the file, so it describes what was written.
    const text = summary(decodeAnswer(JSON.parse(fs.readFileSync(file, "utf8")) as BatchFile), state, chainName, policy, nonce, file);
    const summaryFile = file.replace(/\.safe-batch\.json$/, ".summary.txt");
    fs.writeFileSync(summaryFile, text);
    out.push({ answer, file, summaryFile, summary: text });
    console.log(`\n[arbiter] ${answer.toUpperCase()} file for the committee: ${file}\n${text}`);
  }
  if (out.length === 2) {
    console.log(
      "[arbiter] Two files, one per answer. Each member signs the ONE they agree with. Both are for the same Safe nonce:\n" +
        "  the first to collect the threshold's signatures is executed (by anyone), and the other can then never be executed. Delete it.",
    );
  }
  return out;
}

/** A member's check of a file they were sent: what it does, read from the file, and whether it can still land. Sends nothing. */
export async function arbiterInspect(opts: ArbiterOptions & { file: string; nonce?: bigint }): Promise<{ summary: string; refusal?: string }> {
  const d = decodeAnswer(JSON.parse(fs.readFileSync(opts.file, "utf8")) as BatchFile);
  const { provider, chainId, dm, chainName } = await open(opts);
  if (d.chainId !== chainId) throw new Error(`arbiter: the file is for chain ${d.chainId}, connected to ${chainId}`);
  if (!same(d.to, await dm.getAddress())) throw new Error(`arbiter: the file calls ${d.to}, which is not the manifest's DisputeManager ${await dm.getAddress()}`);
  const state = await readDispute(dm, provider, chainId, d.order);
  const policy = await safePolicy(provider, d.committee);
  const text = summary(d, state, chainName, policy, opts.nonce ?? policy?.nonce, opts.file);
  const refusal = whyNot(state, d.committee, d.order);
  console.log(text);
  console.log(refusal ? `[arbiter] THIS FILE CANNOT LAND: ${refusal}` : "[arbiter] this answer can still land.");
  return { summary: text, refusal };
}
