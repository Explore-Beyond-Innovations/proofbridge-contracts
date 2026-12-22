import * as fs from "fs";
import * as path from "path";
import { StrKey, xdr } from "@stellar/stellar-sdk";
import { readManifest } from "@proofbridge/deployment-manifest";
import { batchOptions, cliRunner, ledgerTime, network, readView } from "./stellar-cli.js";
import { DEFAULT_MAX_FEE_STROOPS, decodeEnvelope, prepareXdrBatch, unsentFiles, type SigningPolicy, type XdrCall, type XdrRunner } from "./xdr-batch.js";

/**
 * The arbiter's answer, prepared for a multi-signer committee account to sign (the EVM twin is
 * evm/deploy/src/arbiter.ts).
 *
 * A dispute is an objection to a refund request, and the arbiter answers one fact: was the person
 * asking for the refund already paid on the other chain? The arbiter is a classic account with 7
 * signers and a threshold of 4; a member's vote is a signature on one of the files this writes.
 * Nothing is sent and no key is read. Each file is an unsigned transaction from the committee
 * account, made by the admin flow's builder (xdr-batch.ts), so it is simulated and checked the same
 * way. Both answers carry the SAME sequence number: the first to land uses it up.
 */

/** The arbiter's one call, its argument names, and the number each answer is on chain (`DisputeOutcome`). A rename is made here. */
export const RESOLVE_FN = "resolve_dispute";
export const ARG_ORDER = "order_hash";
export const ARG_OUTCOME = "outcome";
export const ANSWERS = {
  yes: { outcome: 2, name: "TradeProceeds", words: "YES: the person asking for the refund was already paid on the other chain. The refund is held back and the objector gets the extension to complete the trade." },
  no: { outcome: 1, name: "MutualRefund", words: "NO: the person asking for the refund was not paid on the other chain. The refund goes ahead." },
} as const;
export type Answer = keyof typeof ANSWERS;

export interface AnswerOptions {
  manifest: string;
  order: string;
  answer: Answer | "both";
  /** The committee account (G…) the files are for. Must be the arbiter the chain names. */
  committee: string;
}

/** What the chain says about one order's dispute and the arbiter. */
export interface DisputeState {
  disputeManager: string;
  arbiter: string | null;
  initiator: string | null;
  ruling: number;
  /** The end of the arbiter's time, unix seconds. */
  periodEnds: bigint;
  /** The latest ledger's close time. */
  now: bigint;
}

const iso = (s: bigint) => new Date(Number(s) * 1000).toISOString();

function left(seconds: bigint): string {
  const s = Number(seconds);
  return `${Math.floor(s / 3600)} h ${Math.floor((s % 3600) / 60)} min`;
}

export function orderHashOf(v: string): string {
  const h = v.replace(/^0x/, "").toLowerCase();
  if (!/^[0-9a-f]{64}$/.test(h)) throw new Error(`arbiter: --order must be 32 bytes of hex, got ${v}`);
  return h;
}

async function disputeManagerOf(manifest: string): Promise<{ id: string; chainName: string; chainId: string }> {
  const m = await readManifest(manifest);
  if (m.chain.kind !== "STELLAR") throw new Error(`arbiter: ${manifest} is not a Stellar manifest`);
  const id = m.contracts.disputeManager?.address;
  if (!id) throw new Error("arbiter: the manifest has no DisputeManager");
  return { id, chainName: m.chain.name, chainId: String(m.chain.chainId) };
}

/** The outcome as the CLI prints it: the number, or the variant's name. */
function rulingOf(v: unknown): number {
  if (typeof v === "number") return v;
  if (v === "None" || v === undefined || v === null) return 0;
  const named = Object.values(ANSWERS).find((a) => a.name === v);
  if (named) return named.outcome;
  const n = Number(v);
  return Number.isInteger(n) ? n : -1; // another outcome (a forfeit): answered, by neither yes nor no
}

export function readDispute(disputeManager: string, order: string): DisputeState {
  const arbiter = readView(disputeManager, "get_arbiter") as string | null;
  const d = readView(disputeManager, "get_dispute", [`--${ARG_ORDER}`, order]) as { initiator?: string; ruling?: unknown; challenge_deadline?: string | number } | null;
  return {
    disputeManager,
    arbiter: arbiter ?? null,
    initiator: d?.initiator ?? null,
    ruling: d ? rulingOf(d.ruling) : 0,
    periodEnds: d ? BigInt(String(d.challenge_deadline ?? 0)) : 0n,
    now: ledgerTime(),
  };
}

/** Why an answer for `order` from `committee` cannot land, or undefined when it can. Each line is one fact read from the chain. */
export function whyNot(s: DisputeState, committee: string, order: string): string | undefined {
  if (!s.arbiter) return "no arbiter is named on this DisputeManager: none was set, or the arbiter was suspended; no answer can land";
  if (s.arbiter !== committee) return `the arbiter on chain is ${s.arbiter}, not the committee account ${committee}`;
  if (!s.initiator) return `no dispute is open for order ${order}`;
  if (s.ruling !== 0) {
    const was = Object.entries(ANSWERS).find(([, a]) => a.outcome === s.ruling)?.[0] ?? `outcome ${s.ruling}`;
    return `the dispute on order ${order} is already answered (${was}); there is one answer per dispute`;
  }
  if (s.now >= s.periodEnds) return `the dispute period for order ${order} ended at ${iso(s.periodEnds)}; an answer can no longer land`;
  return undefined;
}

/** What an answer file asks the committee account to do, read back out of the envelope itself. */
export interface DecodedAnswer {
  committee: string;
  disputeManager: string;
  order: string;
  answer: Answer;
  sequence: bigint;
  maxTime: bigint | undefined;
  fee: number;
  signatures: number;
}

/** Read an envelope as an arbiter answer: one `resolve_dispute` call from its source, yes or no, covered by the envelope's signatures alone. */
export function decodeAnswer(envelope: string): DecodedAnswer {
  const d = decodeEnvelope(envelope);
  if (d.ops !== 1 || d.type !== "invokeHostFunction" || !d.contractId) throw new Error(`arbiter: an answer file holds one contract call, this one holds ${d.ops} operation(s) of type ${d.type}`);
  if (d.fn !== RESOLVE_FN) throw new Error(`arbiter: the file's call is ${d.fn}, not ${RESOLVE_FN}`);
  if (d.opSource && d.opSource !== d.source) throw new Error(`arbiter: the operation is from ${d.opSource}, not the transaction's source ${d.source}`);
  const other = d.auth.filter((k) => k !== "sorobanCredentialsSourceAccount");
  if (other.length > 0 || d.authRoots.length > 1 || d.authRoots.some((r) => r.contractId !== d.contractId || r.fn !== d.fn || r.args !== d.args || r.subInvocations.length > 0)) {
    throw new Error("arbiter: the file authorizes more than the one call it makes");
  }
  const args = xdr.ScVal.fromXdr(d.args!, "base64");
  const [order, outcome] = args.type === "scvVec" ? (args.vec ?? []) : [];
  if (order?.type !== "scvBytes" || order.bytes.toBytes().length !== 32 || outcome?.type !== "scvU32") throw new Error(`arbiter: the file's arguments are not (${ARG_ORDER}: 32 bytes, ${ARG_OUTCOME}: u32)`);
  const answer = (Object.keys(ANSWERS) as Answer[]).find((a) => ANSWERS[a].outcome === outcome.u32);
  if (!answer) throw new Error(`arbiter: outcome ${outcome.u32} is neither yes nor no`);
  const env = xdr.TransactionEnvelope.fromXdr(envelope, "base64");
  return {
    committee: d.source,
    disputeManager: d.contractId,
    order: Buffer.from(order.bytes.toBytes()).toString("hex"),
    answer,
    sequence: d.sequence,
    maxTime: d.maxTime,
    fee: d.fee,
    signatures: env.type === "envelopeTypeTx" ? env.v1.signatures.length : 0,
  };
}

/** The plain-text account of one answer file: what a member is asked to sign. */
export function summary(d: DecodedAnswer, s: DisputeState, where: { network: string; chainName: string; chainId: string }, hash: string, policy: SigningPolicy | undefined, accountSeq: bigint, file?: string): string {
  const a = ANSWERS[d.answer];
  const signers = policy ? ` (threshold ${policy.threshold}, ${policy.weights.length} signer(s) of weight ${[...new Set(policy.weights)].join("/")})` : "";
  const lines = [
    `ProofBridge arbiter answer: ${d.answer.toUpperCase()}`,
    "",
    "The question: was the person asking for the refund already paid on the other chain?",
    `This file answers ${a.words}`,
    "",
    `Chain:        ${where.chainName} (Stellar, chain id ${where.chainId}, network profile "${where.network}")`,
    `Contract:     DisputeManager ${d.disputeManager}`,
    `Function:     ${RESOLVE_FN}(${ARG_ORDER}: BytesN<32>, ${ARG_OUTCOME}: DisputeOutcome)`,
    `  ${ARG_ORDER}: ${d.order}`,
    `  ${ARG_OUTCOME}:    ${a.outcome} (${a.name})`,
    `Signed by:    the committee account ${d.committee}${signers}`,
    `Objection by: ${s.initiator ?? "(no dispute)"}`,
    `Dispute period ends: ${iso(s.periodEnds)} (unix ${s.periodEnds}), ${s.now < s.periodEnds ? `${left(s.periodEnds - s.now)} from the latest ledger` : "already over"}`,
    `Sequence number: ${d.sequence}` + (d.sequence === accountSeq + 1n ? " (the committee account's next)" : ` (the committee account is at ${accountSeq})`),
    `File expires: ${d.maxTime === undefined ? "never (no maxTime)" : `${iso(d.maxTime)} (unix ${d.maxTime})`}`,
    `Most it can cost the committee account: ${d.fee / 1e7} XLM`,
    `Transaction hash: ${hash}`,
    "  This is the hash a signer's device shows. It covers the network, the committee account, the",
    "  sequence number, the expiry, the contract, the order hash and the answer: a signature on it is",
    "  no use for the other answer, another order, another account or another network.",
    `Signatures in the file: ${d.signatures}`,
  ];
  if (file) lines.push(`File:         ${path.basename(file)}`);
  return lines.join("\n") + "\n";
}

export interface WrittenAnswer {
  answer: Answer;
  file: string;
  summaryFile: string;
  summary: string;
  sequence: bigint;
  hash: string;
}

/** What the members do with the files, printed after them. */
function signingSteps(written: WrittenAnswer[], net: string, policy?: SigningPolicy): string {
  const count = policy && policy.weights.every((w) => w === 1) ? policy.threshold : undefined;
  const lines = [
    written.length === 2
      ? "  Two files, one per answer, with the SAME sequence number. Each member signs the ONE they agree with."
      : "  One file. A member who agrees signs it.",
    `  A file needs exactly the threshold's signatures${count ? ` (${count})` : ""}: one fewer is tx_bad_auth, one extra is tx_bad_auth_extra.`,
    "  Each signer appends a signature and passes the file on:",
  ];
  for (const w of written) {
    const base = w.file.replace(/\.xdr$/, "");
    lines.push(`  ${path.basename(w.file)}  sequence ${w.sequence}  hash ${w.hash}`);
    for (let i = 1; i <= (count ?? 1); i++) lines.push(`    stellar tx sign --sign-with-ledger --network ${net} ${i === 1 ? w.file : `${base}.sig${i - 1}.xdr`} > ${base}.sig${i}.xdr`);
    if (count === undefined) lines.push(`    repeat with the next signer until the signatures' weight reaches the medium threshold${policy ? ` (${policy.threshold})` : ""}`);
    lines.push(`    stellar tx send --network ${net} ${count ? `${base}.sig${count}.xdr` : "<the last signed file>"}`);
  }
  if (written.length === 2) lines.push("  Once one of them is sent, the other can never land (its sequence number is used). Delete it.");
  return lines.join("\n");
}

/**
 * Prepare the committee's answer file(s) for one order. Throws, writing nothing, when the answer
 * cannot land: no arbiter or a suspended one, an arbiter that is not `committee`, no open dispute,
 * a dispute already answered, a period that is over, or a call the chain's simulation refuses.
 */
export async function arbiterAnswer(opts: AnswerOptions, runner: XdrRunner = cliRunner()): Promise<WrittenAnswer[]> {
  if (opts.answer !== "both" && !(opts.answer in ANSWERS)) throw new Error(`arbiter: --answer is yes, no or both, got "${opts.answer}"`);
  const order = orderHashOf(opts.order);
  if (!StrKey.isValidEd25519PublicKey(opts.committee)) {
    throw new Error(`arbiter: --committee must be a G… account (the transaction's source), got ${opts.committee}`);
  }
  const { id, chainName, chainId } = await disputeManagerOf(opts.manifest);
  const state = readDispute(id, order);
  const refusal = whyNot(state, opts.committee, order);
  if (refusal) throw new Error(`arbiter: ${refusal}; nothing was written`);

  const batch = batchOptions();
  const now = Date.now();
  // The file expires with the dispute period: after it the answer could only fail, and burn the sequence number.
  const untilPeriodEnds = Number(state.periodEnds - 1n) - Math.floor(now / 1000);
  if (untilPeriodEnds <= 0) throw new Error(`arbiter: the dispute period ends at ${iso(state.periodEnds)}, which this machine's clock says is past; nothing was written`);
  const validForS = Math.min(untilPeriodEnds, batch.validForS);
  const answers: Answer[] = opts.answer === "both" ? ["yes", "no"] : [opts.answer];
  const tag = `arbiter-${order.slice(0, 8)}`;
  // Files already waiting from the committee account hold its next sequence number.
  if (batch.sequenceFrom === undefined) {
    const waiting = unsentFiles(batch.root, opts.committee, runner.accountSeq(opts.committee), BigInt(Math.floor(now / 1000)));
    if (waiting.length > 0) {
      throw new Error(
        `arbiter: ${waiting.length} transaction(s) from ${opts.committee} in ${batch.root} are not sent yet (${waiting.map((f) => path.relative(batch.root, f)).join(", ")}). ` +
          "If they are this dispute's, use them. If they will never be sent, delete them. For another dispute, pass --sequence-from <n>: " +
          "the same number competes with them (the first to land makes the others unusable), the next number can only land after one of them has; nothing was written",
      );
    }
  }
  // Each answer is prepared on its own, so every one of them takes the account's next sequence number.
  const prepared = answers.map((answer) => {
    const call: XdrCall = { label: "DisputeManager", contractId: id, fn: RESOLVE_FN, args: [`--${ARG_ORDER}`, order, `--${ARG_OUTCOME}`, String(ANSWERS[answer].outcome)] };
    try {
      const p = prepareXdrBatch([call], opts.committee, tag, runner, { ...batch, validForS, now });
      return { answer, dir: p.dir, envelope: p.envelopes[0]! };
    } catch (err) {
      // The CLI's stderr carries the chain's reason (a contract error number); its message only repeats the command line.
      const e = err as { message?: string; stderr?: unknown };
      const why = typeof e.stderr === "string" && e.stderr.trim() ? (e.stderr.match(/error: .*/)?.[0] ?? e.stderr.trim()) : (e.message ?? String(err));
      throw new Error(`arbiter: ${RESOLVE_FN}(${order}, ${answer}) from ${opts.committee} could not be prepared: the chain refuses it (${why}); nothing was written`);
    }
  });

  const policy = runner.signingPolicy?.(opts.committee);
  const accountSeq = runner.accountSeq(opts.committee);
  const dir = prepared[0]!.dir;
  fs.mkdirSync(dir, { recursive: true });
  const out: WrittenAnswer[] = prepared.map(({ answer, envelope }) => {
    const file = path.join(dir, `${answer}-DisputeManager-${RESOLVE_FN}.xdr`);
    fs.writeFileSync(file, envelope.simulated + "\n");
    // The summary is read back from the file, so it describes what was written.
    const text = summary(decodeAnswer(fs.readFileSync(file, "utf8").trim()), state, { network: runner.network, chainName, chainId }, envelope.hash, policy, accountSeq, file);
    const summaryFile = file.replace(/\.xdr$/, ".summary.txt");
    fs.writeFileSync(summaryFile, text);
    console.log(`\n[arbiter] ${answer.toUpperCase()} file for the committee: ${file}\n${text}`);
    return { answer, file, summaryFile, summary: text, sequence: envelope.sequence, hash: envelope.hash };
  });
  console.log(`[arbiter] signing:\n${signingSteps(out, runner.network, policy)}`);
  return out;
}

/** A member's check of a file they were sent: what it does, read from the file, and whether it can still land. Sends nothing. */
export async function arbiterInspect(opts: { manifest: string; file: string }, runner: XdrRunner = cliRunner()): Promise<{ summary: string; refusal?: string }> {
  const envelope = fs.readFileSync(opts.file, "utf8").trim();
  const d = decodeAnswer(envelope);
  const { id, chainName, chainId } = await disputeManagerOf(opts.manifest);
  if (d.disputeManager !== id) throw new Error(`arbiter: the file calls ${d.disputeManager}, which is not the manifest's DisputeManager ${id}`);
  const state = readDispute(id, d.order);
  const accountSeq = runner.accountSeq(d.committee);
  const text = summary(d, state, { network: network(), chainName, chainId }, runner.hash(envelope), runner.signingPolicy?.(d.committee), accountSeq, opts.file);
  let refusal = whyNot(state, d.committee, d.order);
  if (!refusal && d.sequence <= accountSeq) refusal = `its sequence number ${d.sequence} is used (the committee account is at ${accountSeq}): another transaction from the account landed first`;
  if (!refusal && d.sequence > accountSeq + 1n) refusal = `its sequence number ${d.sequence} is not the account's next (${accountSeq + 1n}): the transaction(s) before it must land first`;
  if (!refusal && d.maxTime === undefined) refusal = "the file has no expiry (maxTime): it could be sent after the dispute period, fail, and still use up the sequence number and the fee";
  if (!refusal && d.maxTime !== undefined && d.maxTime >= state.periodEnds) refusal = `the file expires at ${iso(d.maxTime)}, not before the dispute period ends (${iso(state.periodEnds)})`;
  if (!refusal && d.maxTime !== undefined && state.now > d.maxTime) refusal = `the file expired at ${iso(d.maxTime)}`;
  const maxFee = batchOptions().maxFeeStroops ?? DEFAULT_MAX_FEE_STROOPS;
  if (!refusal && d.fee > maxFee) refusal = `its fee of ${d.fee / 1e7} XLM is over the limit of ${maxFee / 1e7} XLM (STELLAR_MAX_FEE_STROOPS)`;
  console.log(text);
  console.log(refusal ? `[arbiter] THIS FILE CANNOT LAND: ${refusal}` : "[arbiter] this answer can still land.");
  return { summary: text, refusal };
}
