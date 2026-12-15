import * as fs from "fs";
import * as path from "path";
import { Address, StrKey, xdr } from "@stellar/stellar-sdk";

/**
 * Numbered unsigned transactions for an admin that is a multi-signer Stellar account.
 *
 * Each admin call becomes one envelope with the admin as source: built with `--build-only`, stamped
 * with its sequence number and a `maxTime`, then simulated (footprint, resource fee, auth). The
 * signers sign the files in order (`stellar tx sign` appends) and anyone sends them. Every file of
 * a batch shares the admin's sequence, so they are numbered and must be sent in order.
 */

export const DEFAULT_VALID_FOR_S = 7 * 24 * 60 * 60;

/** One admin call, in the `stellar contract invoke` flag form. */
export interface XdrCall {
  label: string;
  contractId: string;
  fn: string;
  args: string[];
}

/** What the batch needs from the network; the `stellar` CLI by default, a stand-in in tests. */
export interface XdrRunner {
  /** `stellar contract invoke --build-only`: the unsimulated envelope, base64. */
  buildOnly(call: XdrCall, source: string): string;
  /** `stellar tx simulate`: the assembled envelope, base64. */
  simulate(envelope: string, source: string): string;
  /** `stellar tx hash`: hex. */
  hash(envelope: string): string;
  /** The account's current sequence number. */
  accountSeq(source: string): bigint;
  /** The account's threshold and signer weights, for the printed signing steps; undefined if unreadable. */
  signingPolicy?(source: string): SigningPolicy | undefined;
  network: string;
}

export interface DecodedCall {
  source: string;
  sequence: bigint;
  /** The transaction's fee, in stroops: the most the source account can be charged. */
  fee: number;
  maxTime: bigint | undefined;
  ops: number;
  type: string;
  contractId?: string;
  fn?: string;
  args?: string;
  /** Each auth entry's credential kind, e.g. `sorobanCredentialsSourceAccount`. */
  auth: string[];
  /** Each auth entry's root invocation, and the calls under it. */
  authRoots: AuthRoot[];
  opSource?: string;
}

/** What one auth entry authorizes: its root call (`contractId`, `fn`, `args` as in `DecodedCall`), and each call under it. */
export interface AuthRoot {
  kind: string;
  contractId?: string;
  fn?: string;
  args?: string;
  subInvocations: string[];
}

function callOf(f: xdr.SorobanAuthorizedFunction): { kind: string; contractId?: string; fn?: string; args?: string } {
  if (f.type !== "sorobanAuthorizedFunctionTypeContractFn") return { kind: f.type };
  const ic = f.contractFn;
  return { kind: f.type, contractId: Address.fromScAddress(ic.contractAddress).toString(), fn: ic.functionName.toString(), args: xdr.ScVal.scvVec(ic.args).toXDR("base64") };
}

function describeCall(i: xdr.SorobanAuthorizedInvocation): string {
  const c = callOf(i.function);
  return c.contractId ? `${c.contractId}.${c.fn}` : c.kind;
}

function v1(envelope: string): xdr.TransactionV1Envelope {
  const env = xdr.TransactionEnvelope.fromXdr(envelope, "base64");
  if (env.type !== "envelopeTypeTx") throw new Error(`expected a v1 transaction envelope, got ${env.type}`);
  return env.v1;
}

function accountOf(m: xdr.MuxedAccount): string {
  if (m.type !== "keyTypeEd25519") throw new Error("a muxed source account is not supported");
  return StrKey.encodeEd25519PublicKey(m.ed25519.toBytes());
}

/** Set the envelope's sequence number and time bounds (`0..maxTime`). */
export function stampEnvelope(envelope: string, sequence: bigint, maxTime: bigint): string {
  const env = v1(envelope);
  const { tx } = env;
  const cond = xdr.Preconditions.precondTime(new xdr.TimeBounds({ minTime: 0n, maxTime }));
  const stamped = new xdr.Transaction({ sourceAccount: tx.sourceAccount, fee: tx.fee, seqNum: sequence, cond, memo: tx.memo, operations: tx.operations, ext: tx.ext });
  return xdr.TransactionEnvelope.envelopeTypeTx(new xdr.TransactionV1Envelope({ tx: stamped, signatures: env.signatures })).toXDR("base64");
}

export function decodeEnvelope(envelope: string): DecodedCall {
  const { tx } = v1(envelope);
  const { cond } = tx;
  const maxTime = cond.type === "precondTime" ? cond.timeBounds.maxTime : undefined;
  const ops = tx.operations;
  const out: DecodedCall = {
    source: accountOf(tx.sourceAccount),
    sequence: tx.seqNum,
    fee: Number(tx.fee),
    maxTime,
    ops: ops.length,
    type: ops[0]?.body.type ?? "none",
    auth: [],
    authRoots: [],
  };
  const op = ops[0];
  if (op?.sourceAccount) out.opSource = accountOf(op.sourceAccount);
  if (op && op.body.type === "invokeHostFunction") {
    const ihf = op.body.invokeHostFunctionOp;
    if (ihf.hostFunction.type === "hostFunctionTypeInvokeContract") {
      const ic = ihf.hostFunction.invokeContract;
      out.contractId = Address.fromScAddress(ic.contractAddress).toString();
      out.fn = ic.functionName.toString();
      out.args = xdr.ScVal.scvVec(ic.args).toXDR("base64");
    }
    out.auth = ihf.auth.map((a) => a.credentials.type);
    out.authRoots = ihf.auth.map((a) => ({ ...callOf(a.rootInvocation.function), subInvocations: a.rootInvocation.subInvocations.map(describeCall) }));
  }
  return out;
}

/**
 * The simulated envelope is what the signers will sign: it must still be the call that was built,
 * from the admin, at the stamped sequence and `maxTime`, with a fee under the limit and exactly one authorization, covered by
 * the envelope signature (`SourceAccount`), for that call and nothing under it. The signature covers
 * every SourceAccount entry, so an extra or wider one from the RPC would be signed unseen. Anything
 * else is refused, naming each difference.
 */
/** The most one admin transaction may charge unless the run says otherwise: 10 XLM. */
export const DEFAULT_MAX_FEE_STROOPS = 100_000_000;

const xlm = (stroops: number) => `${stroops / 1e7} XLM`;

export function checkSimulated(
  simulated: string,
  built: string,
  expect: { call: XdrCall; source: string; sequence: bigint; maxTime: bigint; maxFeeStroops?: number },
): void {
  const s = decodeEnvelope(simulated);
  const b = decodeEnvelope(built);
  const bad: string[] = [];
  if (s.ops !== 1 || s.type !== "invokeHostFunction") bad.push(`${s.ops} operation(s) of type ${s.type}, not one invokeHostFunction`);
  if (s.source !== expect.source) bad.push(`source ${s.source}, not the admin ${expect.source}`);
  if (s.opSource && s.opSource !== expect.source) bad.push(`operation source ${s.opSource}`);
  if (s.contractId !== expect.call.contractId) bad.push(`contract ${s.contractId}, not ${expect.call.contractId}`);
  if (s.fn !== expect.call.fn) bad.push(`function ${s.fn}, not ${expect.call.fn}`);
  if (s.args !== b.args) bad.push("arguments differ from the built call");
  if (s.sequence !== expect.sequence) bad.push(`sequence ${s.sequence}, not ${expect.sequence}`);
  if (s.maxTime !== expect.maxTime) bad.push(`maxTime ${s.maxTime ?? "unset"}, not ${expect.maxTime}`);
  // The fee is the simulation's, and the signers sign it with the rest.
  const maxFee = expect.maxFeeStroops ?? DEFAULT_MAX_FEE_STROOPS;
  if (s.fee > maxFee) bad.push(`fee ${s.fee} stroops (${xlm(s.fee)}), over the limit of ${maxFee} (${xlm(maxFee)}); set STELLAR_MAX_FEE_STROOPS if it is right`);
  const other = s.auth.filter((k) => k !== "sorobanCredentialsSourceAccount");
  if (other.length > 0) bad.push(`auth entries the envelope signature does not cover: ${other.join(", ")}`);
  if (s.authRoots.length !== 1) bad.push(`${s.authRoots.length} auth entries, not one`);
  for (const r of s.authRoots) {
    if (r.contractId !== expect.call.contractId || r.fn !== expect.call.fn || r.args !== b.args) {
      bad.push(`an auth entry for ${r.contractId ? `${r.contractId}.${r.fn}` : r.kind}${r.contractId === expect.call.contractId && r.fn === expect.call.fn ? " with other arguments" : ""}, not the built call`);
    }
    if (r.subInvocations.length > 0) bad.push(`an auth entry also covering ${r.subInvocations.join(", ")}`);
  }
  if (bad.length > 0) {
    throw new Error(`${expect.call.label}.${expect.call.fn}: the simulated transaction is not the one built (${bad.join("; ")}); nothing was written`);
  }
}

/** Envelopes under `dir` from `source` whose sequence the account has not reached: an unsent batch. */
export function unsentFiles(dir: string, source: string, accountSeq: bigint, nowS: bigint = BigInt(Math.floor(Date.now() / 1000))): string[] {
  if (!fs.existsSync(dir)) return [];
  const out: string[] = [];
  for (const sub of fs.readdirSync(dir)) {
    const d = path.join(dir, sub);
    if (!fs.statSync(d).isDirectory()) continue;
    for (const f of fs.readdirSync(d).filter((x) => x.endsWith(".xdr"))) {
      try {
        const c = decodeEnvelope(fs.readFileSync(path.join(d, f), "utf8").trim());
        // A file past its maxTime can never land, so it holds no sequence number.
        if (c.source === source && c.sequence > accountSeq && !(c.maxTime !== undefined && c.maxTime < nowS)) out.push(path.join(d, f));
      } catch {
        // not one of ours
      }
    }
  }
  return out.sort();
}

export function batchRoot(env: NodeJS.ProcessEnv = process.env): string {
  return env.STELLAR_BATCH_DIR ?? path.join(process.cwd(), "stellar-batches");
}

export interface WrittenBatch {
  dir: string;
  files: { file: string; sequence: bigint; hash: string }[];
}

/** Throws while an unsent batch from `source` is under `root`. A run for several accounts checks them all before writing any. */
export function refuseUnsent(root: string, source: string, accountSeq: bigint, now: number = Date.now()): void {
  const unsent = unsentFiles(root, source, accountSeq, BigInt(Math.floor(now / 1000)));
  if (unsent.length > 0) {
    throw new Error(
      `${unsent.length} transaction(s) from ${source} in ${root} are not sent yet (${unsent.map((f) => path.basename(f)).join(", ")}): ` +
        `send or discard them first, or pass --sequence-from <n> to build after them; nothing was written`,
    );
  }
}

/** A batch built and checked, with nothing on disk yet. */
export interface PreparedBatch {
  dir: string;
  envelopes: { call: XdrCall; sequence: bigint; simulated: string; hash: string }[];
}

type BatchOpts = { sequenceFrom?: bigint; validForS?: number; root?: string; now?: number; maxFeeStroops?: number };

/**
 * Build, stamp, simulate and check one transaction per call, all from `source`; writes nothing.
 * Refuses while an unsent batch from `source` is in the batch directory, unless `sequenceFrom` says
 * where this one starts. A run for several accounts prepares them all before writing any.
 */
export function prepareXdrBatch(calls: XdrCall[], source: string, tag: string, runner: XdrRunner, opts: BatchOpts = {}): PreparedBatch {
  const root = opts.root ?? batchRoot();
  const current = runner.accountSeq(source);
  if (opts.sequenceFrom === undefined) refuseUnsent(root, source, current, opts.now);
  const first = opts.sequenceFrom ?? current + 1n;
  const now = opts.now ?? Date.now();
  const maxTime = BigInt(Math.floor(now / 1000) + (opts.validForS ?? DEFAULT_VALID_FOR_S));
  const envelopes = calls.map((call, i) => {
    const sequence = first + BigInt(i);
    const built = stampEnvelope(runner.buildOnly(call, source), sequence, maxTime);
    const simulated = runner.simulate(built, source);
    checkSimulated(simulated, built, { call, source, sequence, maxTime, maxFeeStroops: opts.maxFeeStroops });
    return { call, sequence, simulated, hash: runner.hash(simulated) };
  });
  return { dir: path.join(root, `${tag}-${runner.network}-${now}`), envelopes };
}

/** Write a prepared batch: one numbered file per call. */
export function writePreparedBatch(p: PreparedBatch): WrittenBatch {
  fs.mkdirSync(p.dir, { recursive: true });
  const n = p.envelopes.length;
  const width = String(n).length < 2 ? 2 : String(n).length;
  const files = p.envelopes.map((e, i) => {
    const file = path.join(p.dir, `${String(i + 1).padStart(width, "0")}-${e.call.label}-${e.call.fn}.xdr`);
    fs.writeFileSync(file, e.simulated + "\n");
    return { file, sequence: e.sequence, hash: e.hash };
  });
  return { dir: p.dir, files };
}

/** `prepareXdrBatch`, then `writePreparedBatch`: nothing is written unless every call passed. */
export function writeXdrBatch(calls: XdrCall[], source: string, tag: string, runner: XdrRunner, opts: BatchOpts = {}): WrittenBatch {
  return writePreparedBatch(prepareXdrBatch(calls, source, tag, runner, opts));
}

/** What the admin's signatures have to add up to: its medium threshold, and every non-zero signer weight. */
export interface SigningPolicy {
  threshold: number;
  weights: number[];
}

/** The policy in `stellar ledger entry fetch account`'s entry; undefined if it is not there. */
export function signingPolicyOf(account: { thresholds?: string; signers?: { weight?: number }[] } | undefined): SigningPolicy | undefined {
  // Four bytes of hex: master weight, low, medium, high.
  if (!account?.thresholds || !/^[0-9a-f]{8}$/i.test(account.thresholds)) return undefined;
  const [master, , medium] = [...Buffer.from(account.thresholds, "hex")];
  const weights = [master!, ...(account.signers ?? []).map((s) => s.weight ?? 0)].filter((w) => w > 0);
  return { threshold: medium!, weights };
}

/**
 * What the signers do with a written batch, printed after it: one `tx sign` per signature when every
 * signer weighs 1, else one to repeat until the weights reach the threshold.
 */
export function signingInstructions(b: WrittenBatch, network: string, source: string, policy?: SigningPolicy): string {
  const count = policy && policy.weights.every((w) => w === 1) ? Math.max(policy.threshold, 1) : undefined;
  const lines = [
    `  ${b.files.length} unsigned transaction(s) from ${source} in ${b.dir}.`,
    "  They share the account's sequence: sign and send them in order, each with exactly the threshold's",
    "  signatures (one extra is tx_bad_auth_extra). Each signer appends a signature and passes the file on:",
  ];
  for (const f of b.files) {
    const base = f.file.replace(/\.xdr$/, "");
    const sign = (from: string, to: string) => `    stellar tx sign --sign-with-ledger --network ${network} ${from} > ${to}`;
    lines.push(`  ${path.basename(f.file)}  sequence ${f.sequence}  hash ${f.hash}`);
    for (let i = 1; i <= (count ?? 1); i++) lines.push(sign(i === 1 ? f.file : `${base}.sig${i - 1}.xdr`, `${base}.sig${i}.xdr`));
    if (count === undefined) lines.push(`    repeat with the next signer until the signatures' weight reaches the medium threshold${policy ? ` (${policy.threshold})` : ""}`);
    lines.push(`    stellar tx send --network ${network} ${count ? `${base}.sig${count}.xdr` : "<the last signed file>"}`);
  }
  return lines.join("\n");
}
