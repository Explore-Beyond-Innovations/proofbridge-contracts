import { xdr } from "@stellar/stellar-sdk";
import { readManifest, type ChainDeploymentManifest } from "@proofbridge/deployment-manifest";
import { latestLedger, network, redact, stellarQuiet } from "./stellar-cli.js";
import {
  NOMINAL_LEDGER_SECONDS, STROOPS_PER_XLM, codeEntries, entryState, feeCheck, feeLimitsFor, limitsFor, manifestContracts, nextStep,
  type ContractInUse, type EntryKind, type EntryState, type FeeLimits, type RentLimits,
} from "./rent-rules.js";

// The rules (which entries, when one is under the margin) have no chain access: a scheduled job shares them.
export * from "./rent-rules.js";

/**
 * Keeps the protocol's contracts and their code paid up.
 *
 * On Stellar a contract instance and its code are stored for a limited number of ledgers. When one
 * runs low, the next caller pays to extend it. When it runs out the entry is archived; the contract
 * is not blocked, the network restores the entry as part of the next call and that caller pays.
 * `rent status` reads how long every contract and every code entry behind them has left. `rent
 * extend` tops up the ones under the margin (restoring an archived one first) and reports what it paid.
 *
 * Extending and restoring are open to any account: the payer needs funds and nothing else. No
 * contract's admin is read or asked for.
 */

export interface RentRow {
  name: string;
  kind: EntryKind;
  /** The contract id (C…) or the code's hash (hex). */
  id: string;
  state: EntryState;
  /** The last ledger the entry is live in; 0 once the network has put it away. */
  liveUntil?: number;
  /** Ledgers left, counted from the ledger the read was made at. */
  left?: number;
  note?: string;
}

export interface LedgerClock {
  latest: number;
  secondsPerLedger: number;
  /** Ledgers the average was taken over; 0 when it could not be measured and 5 s is assumed. */
  measuredOver: number;
}

export interface RentOptions {
  manifest: string;
  targetDays?: number;
  marginDays?: number;
}

export interface RentExtendOptions extends RentOptions {
  /** Who pays: a `stellar keys` identity. A dry run takes a bare G… address. */
  payer: string;
  dryRun?: boolean;
  /** Stroops: the most one transaction, and the whole run, may cost. Default 150 and 500 XLM. */
  maxFeeStroops?: string | number | bigint;
  maxRunFeeStroops?: string | number | bigint;
}

export interface RentAction {
  name: string;
  kind: EntryKind;
  id: string;
  /** restore / extend: a transaction (in a dry run, one that would be sent). failed: why it was not done. */
  did: "restore" | "extend" | "failed";
  /** Set on a transaction that was not sent because its estimate (`refused`, stroops) was over a fee limit. */
  over?: "transaction" | "run";
  refused?: bigint;
  /** Stroops. `estimate` is the most the transaction may charge; `paid` is what it did charge. */
  estimate?: bigint;
  paid?: bigint;
  /** The rent part of `paid`. */
  rent?: bigint;
  tx?: string;
  leftBefore?: number;
  leftAfter?: number;
  note?: string;
}

export interface RentReport {
  rows: RentRow[];
  limits: RentLimits;
  clock: LedgerClock;
  /** True when every entry is at or past the margin. */
  safe: boolean;
}

export interface RentRun extends RentReport {
  dryRun: boolean;
  fees: FeeLimits;
  before: RentRow[];
  actions: RentAction[];
  paid: bigint;
  estimate: bigint;
}

export const xlm = (stroops: bigint): string => {
  const s = stroops < 0n ? -stroops : stroops;
  return `${stroops < 0n ? "-" : ""}${s / STROOPS_PER_XLM}.${(s % STROOPS_PER_XLM).toString().padStart(7, "0")}`;
};

const lastLine = (out: string): string => out.split("\n").filter((l) => l.trim()).pop()?.trim() ?? "";

/** Why a command failed, on one line: from the line that says "error" on (a failure may print many), or the last line. */
function why(err: unknown): string {
  const e = err as { stderr?: unknown; message?: string };
  const text = typeof e.stderr === "string" && e.stderr.trim() ? e.stderr.trim() : (e.message ?? String(err));
  const lines = text.split("\n").map((l) => l.trim()).filter(Boolean);
  const at = lines.findIndex((l) => /\berror\b/i.test(l));
  return redact(at === -1 ? lastLine(text) : lines.slice(at).join(" ")).slice(0, 300);
}

const days = (value: string | number | undefined): number | undefined => (value === undefined || value === "" ? undefined : Number(value));

/** The margin and the target in ledgers: the settings (flags, then the environment) against the network's own limits. */
export function rentLimits(o: Pick<RentOptions, "targetDays" | "marginDays">, env: NodeJS.ProcessEnv = process.env): RentLimits {
  const settings = JSON.parse(stellarQuiet(["network", "settings", "--network", network(), "--output", "json"])) as {
    updated_entry?: { state_archival?: { max_entry_ttl?: number; min_persistent_ttl?: number } }[];
  };
  const archival = settings.updated_entry?.find((e) => e.state_archival)?.state_archival;
  if (archival?.max_entry_ttl === undefined || archival.min_persistent_ttl === undefined) {
    throw new Error(`rent: the "${network()}" network did not give its entry life limits (network settings, state_archival)`);
  }
  return limitsFor(
    { targetDays: days(o.targetDays ?? env.STELLAR_RENT_TARGET_DAYS), marginDays: days(o.marginDays ?? env.STELLAR_RENT_MARGIN_DAYS) },
    { maxTtl: Number(archival.max_entry_ttl), minTtl: Number(archival.min_persistent_ttl) },
  );
}

/** The two fee limits of `rent extend`: the settings (flags, then the environment) or the defaults. */
export function rentFeeLimits(o: Pick<RentExtendOptions, "maxFeeStroops" | "maxRunFeeStroops">, env: NodeJS.ProcessEnv = process.env): FeeLimits {
  const from = (flag: string, name: string, given: unknown) => `the fee limit (${given === undefined ? name : flag})`;
  return feeLimitsFor(
    { perTx: o.maxFeeStroops ?? env.STELLAR_RENT_MAX_FEE_STROOPS, perRun: o.maxRunFeeStroops ?? env.STELLAR_RENT_MAX_RUN_FEE_STROOPS },
    {
      perTx: from("--max-fee-stroops", "STELLAR_RENT_MAX_FEE_STROOPS", o.maxFeeStroops),
      perRun: from("--max-run-fee-stroops", "STELLAR_RENT_MAX_RUN_FEE_STROOPS", o.maxRunFeeStroops),
    },
  );
}

/** The latest ledger and the real time a ledger takes, averaged over what the RPC still holds. */
export function ledgerClock(): LedgerClock {
  const nominal = (latest: number): LedgerClock => ({ latest, secondsPerLedger: NOMINAL_LEDGER_SECONDS, measuredOver: 0 });
  const seq = Number(latestLedger() ?? 0);
  try {
    const w = JSON.parse(stellarQuiet(["ledger", "fetch", String(seq), "--network", network(), "--output", "json"])) as Record<string, unknown>;
    const span = Number(w.latestLedger) - Number(w.oldestLedger);
    const seconds = Number(w.latestLedgerCloseTime) - Number(w.oldestLedgerCloseTime);
    // A short window says little: a handful of ledgers after a restart is not an average.
    if (!(span >= 100) || !(seconds > 0)) return nominal(seq);
    return { latest: seq, secondsPerLedger: seconds / span, measuredOver: span };
  } catch {
    return nominal(seq);
  }
}

interface Read {
  found: boolean;
  liveUntil: number;
  latest: number;
  /** A contract's code hash; undefined for a built-in token contract, which has no code entry. */
  wasm?: string;
}

/** One entry's life, as the RPC gives it. An entry the network has put away comes back with life 0. */
function readEntry(kind: EntryKind, id: string): Read {
  const key = kind === "contract" ? ["contract-data", "--contract", id, "--instance"] : ["contract-code", "--wasm-hash", id];
  const out = JSON.parse(stellarQuiet(["ledger", "entry", "fetch", ...key, "--network", network(), "--output", "json"])) as {
    entries?: { liveUntilLedgerSeq?: number; val?: { contract_data?: { val?: { contract_instance?: { executable?: { wasm?: unknown } | string } } } } }[];
    latestLedger?: number;
  };
  const latest = Number(out.latestLedger);
  if (!Number.isInteger(latest)) throw new Error("the RPC did not say which ledger it read at");
  const e = out.entries?.[0];
  if (!e) return { found: false, liveUntil: 0, latest };
  const exe = e.val?.contract_data?.val?.contract_instance?.executable;
  const wasm = typeof exe === "object" && typeof exe?.wasm === "string" ? exe.wasm : undefined;
  return { found: true, liveUntil: Number(e.liveUntilLedgerSeq ?? 0), latest, ...(wasm ? { wasm } : {}) };
}

function rowOf(name: string, kind: EntryKind, id: string, margin: number): { row: RentRow; wasm?: string } {
  let r: Read;
  try {
    r = readEntry(kind, id);
  } catch (err) {
    return { row: { name, kind, id, state: "unread", note: why(err) } };
  }
  const { state, left } = entryState(r.found ? r.liveUntil : undefined, r.latest, margin);
  if (state === "missing") return { row: { name, kind, id, state, note: `not on the "${network()}" network` } };
  return { row: { name, kind, id, state, liveUntil: r.liveUntil, left }, wasm: r.wasm };
}

/** A read-only call of a contract, from a public address: nothing is signed, so no key is needed. */
function view(m: ChainDeploymentManifest, contractId: string, fn: string, args: string[] = []): unknown {
  const out = stellarQuiet(["contract", "invoke", "--id", contractId, "--source-account", m.meta.deployer, "--network", network(), "--send", "no", "--", fn, ...args]);
  return JSON.parse(lastLine(out) || "null");
}

/**
 * The contracts the chain has in use, whatever the manifest says: the verifier each escrow holds
 * for each chain it is wired to, the ad-manager's key registry, and the registry of each of those
 * verifiers. A setter run through the 24-hour delay changes them and leaves the manifest as it was.
 * A read that fails comes back as an unread row, so the run is not reported as safe.
 */
function contractsInUse(m: ChainDeploymentManifest): { inUse: ContractInUse[]; unread: RentRow[] } {
  const inUse: ContractInUse[] = [];
  const unread: RentRow[] = [];
  const read = <T>(name: string, what: string, run: () => T): T | undefined => {
    try {
      return run();
    } catch (err) {
      unread.push({ name, kind: "contract", id: what, state: "unread", note: `${why(err)}; what it names is not known` });
      return undefined;
    }
  };
  const address = (v: unknown, what: string): string | null => {
    if (v === null) return null;
    if (typeof v !== "string" || !/^C[A-Z2-7]{55}$/.test(v)) throw new Error(`${what} answered ${JSON.stringify(v)}, not a contract id`);
    return v;
  };
  const verifiers = new Set<string>();
  for (const [label, escrow] of [["AdManager", m.contracts.adManager.address], ["OrderPortal", m.contracts.orderPortal.address]] as const) {
    const peers = read(`verifiers in use (${label})`, `${label}.wired_chains()`, () => (view(m, escrow, "wired_chains") as (string | number)[]).map(String));
    for (const peer of peers ?? []) {
      const what = `${label}.root_verifier(${peer})`;
      // No verifier is a paused route: nothing to keep alive for it, and not an error.
      const v = read(`verifier in use (${label}, peer ${peer})`, what, () => address(view(m, escrow, "root_verifier", ["--chain_id", peer]), what));
      if (!v) continue;
      inUse.push({ name: `verifier in use (${label}, peer ${peer})`, id: v });
      verifiers.add(v);
    }
  }
  const registry = read("key registry in use (AdManager)", "AdManager.key_registry()", () => address(view(m, m.contracts.adManager.address, "key_registry"), "AdManager.key_registry()"));
  if (registry) inUse.push({ name: "key registry in use (AdManager)", id: registry });
  for (const v of verifiers) {
    const what = `${v}.registry()`;
    const r = read("key registry of a verifier in use", what, () => address(view(m, v, "registry"), what));
    if (r) inUse.push({ name: "key registry of a verifier in use", id: r });
  }
  return { inUse, unread };
}

/**
 * Read every contract instance (the manifest's, and the ones the chain has in use), then every
 * distinct code entry behind them, plus the agent-account code that per-user contracts share (they
 * are not in the manifest; their code is).
 */
export function survey(m: ChainDeploymentManifest, margin: number): RentRow[] {
  const rows: RentRow[] = [];
  const wasmOf = new Map<string, string | undefined>();
  const { inUse, unread } = contractsInUse(m);
  for (const c of manifestContracts(m, inUse)) {
    const { row, wasm } = rowOf(c.name, "contract", c.id, margin);
    rows.push(row);
    wasmOf.set(c.id, wasm);
    if (row.state === "unread" || row.state === "missing") row.note = `${row.note}; its code entry is not known either`;
  }
  rows.push(...unread);
  for (const c of codeEntries(m, wasmOf, inUse)) rows.push(rowOf(c.name, "code", c.id, margin).row);
  return rows;
}

const isSafe = (rows: RentRow[]): boolean => rows.every((r) => r.state === "ok");

function assertStellar(m: ChainDeploymentManifest, path: string): void {
  if (m.chain.kind !== "STELLAR") throw new Error(`rent: ${path} is not a Stellar manifest`);
}

const realDays = (ledgers: number, c: LedgerClock) => ((ledgers * c.secondsPerLedger) / 86_400).toFixed(1);

function header(m: ChainDeploymentManifest, l: RentLimits, c: LedgerClock): string {
  const pace = c.measuredOver ? `${c.secondsPerLedger.toFixed(2)} s a ledger (measured over ${c.measuredOver} ledgers)` : `${NOMINAL_LEDGER_SECONDS} s a ledger (assumed; not measured)`;
  return [
    `[rent] chain ${m.chain.chainId} on "${network()}": ledger ${c.latest}, ${pace}`,
    `[rent] margin ${l.margin} ledgers (${realDays(l.margin, c)} days), target ${l.target} ledgers (${realDays(l.target, c)} days); ` +
      `the network's longest entry life is ${l.maxTtl} ledgers, a restored entry gets ${l.minTtl}`,
  ].join("\n");
}

const STATE_TEXT: Record<EntryState, string> = { ok: "ok", low: "LOW", archived: "ARCHIVED", missing: "MISSING", unread: "UNREAD" };

export function formatRows(rows: RentRow[], c: LedgerClock): string {
  const w = Math.max(5, ...rows.map((r) => r.name.length));
  const line = (r: RentRow) =>
    [
      `  ${r.name.padEnd(w)}`,
      r.kind.padEnd(8),
      STATE_TEXT[r.state].padEnd(8),
      (r.left === undefined ? "-" : String(r.left)).padStart(12),
      (r.left === undefined ? "-" : realDays(r.left, c)).padStart(7),
      ` ${r.id}${r.note ? `  (${r.note})` : ""}`,
    ].join(" ");
  return [`  ${"entry".padEnd(w)} ${"kind".padEnd(8)} ${"state".padEnd(8)} ${"ledgers left".padStart(12)} ${"days".padStart(7)}  id`, ...rows.map(line)].join("\n");
}

function verdict(rows: RentRow[], l: RentLimits): string {
  const bad = rows.filter((r) => r.state !== "ok");
  if (bad.length === 0) return `[rent] all ${rows.length} entries are at or past the margin`;
  return `[rent] ${bad.length} of ${rows.length} entries are NOT at the margin of ${l.margin} ledgers: ${bad.map((r) => `${r.name} (${STATE_TEXT[r.state]})`).join(", ")}`;
}

// Per-user contracts are created by their owners and are not in the manifest: not counted, not paid for.
const AGENT_NOTE = "[rent] per-user agent accounts are not listed in the manifest: they are not counted and not paid for here; the code they share is.";

/** `rent status`: how long every contract and code entry has left. Reads only; no key. */
export async function rentStatus(opts: RentOptions): Promise<RentReport> {
  const m = await readManifest(opts.manifest);
  assertStellar(m, opts.manifest);
  const limits = rentLimits(opts);
  const clock = ledgerClock();
  const rows = survey(m, limits.margin);
  console.log([header(m, limits, clock), formatRows(rows, clock), AGENT_NOTE, verdict(rows, limits)].join("\n"));
  return { rows, limits, clock, safe: isSafe(rows) };
}

interface Sent {
  estimate: bigint;
  paid?: bigint;
  rent?: bigint;
  tx?: string;
}

/** What a run may spend and what it has spent so far (stroops). */
interface Budget {
  limits: FeeLimits;
  spent: bigint;
}

/** A transaction whose estimate is over a fee limit: it was priced and not signed. */
class OverLimit extends Error {
  constructor(readonly estimate: bigint, readonly over: "transaction" | "run", limit: bigint, spent: bigint) {
    super(`may cost up to ${xlm(estimate)} XLM, over the limit of ${xlm(limit)} XLM for ${over === "transaction" ? "one transaction" : `the run (${xlm(spent)} XLM already spent)`}`);
  }
}

/**
 * One restore or extension as its own transaction: built, simulated (the fee it may charge at
 * most), checked against the fee limits, and unless this is a dry run signed by the payer and
 * sent. What was charged is read from the network's own result.
 */
function transact(verb: "restore" | "extend", row: RentRow, payer: string, dryRun: boolean, budget: Budget, ledgers?: number): Sent {
  const net = network();
  const built = lastLine(
    stellarQuiet([
      "contract", verb, row.kind === "contract" ? "--id" : "--wasm-hash", row.id,
      ...(verb === "extend" ? ["--ledgers-to-extend", String(ledgers)] : []),
      "--source-account", payer, "--network", net, "--build-only",
    ]),
  );
  const simulated = lastLine(stellarQuiet(["tx", "simulate", "--source-account", payer, "--network", net, built]));
  const env = xdr.TransactionEnvelope.fromXdr(simulated, "base64");
  if (env.type !== "envelopeTypeTx") throw new Error(`the simulated ${verb} is not a plain transaction (${env.type})`);
  const estimate = BigInt(env.v1.tx.fee);
  // The limit is on the estimate, before anything is signed. A dry run counts estimates.
  const fee = feeCheck(estimate, budget.spent, budget.limits);
  if (!fee.ok) throw new OverLimit(estimate, fee.over, fee.limit, budget.spent);
  budget.spent += estimate;
  if (dryRun) return { estimate };
  const signed = lastLine(stellarQuiet(["tx", "sign", "--sign-with-key", payer, "--network", net, simulated]));
  const out = JSON.parse(stellarQuiet(["tx", "send", "--network", net, signed])) as {
    status?: string;
    tx_hash?: string;
    result?: { fee_charged?: string | number };
    result_meta?: { v4?: { soroban_meta?: { ext?: { v1?: { rent_fee_charged?: string | number } } } } };
  };
  const charged = out.result?.fee_charged;
  // Counted at the estimate until the network says what it charged; a send that failed stays at the estimate.
  if (charged !== undefined) budget.spent += BigInt(charged) - estimate;
  // A transaction that was included and failed is charged and changes nothing.
  const cost = charged !== undefined ? ` (charged ${xlm(BigInt(charged))} XLM)` : "";
  if (out.status !== "SUCCESS") throw new Error(`the ${verb} transaction ${out.tx_hash ?? ""} ended as ${out.status ?? "unknown"}${cost}`);
  const rent = out.result_meta?.v4?.soroban_meta?.ext?.v1?.rent_fee_charged;
  return {
    estimate,
    tx: out.tx_hash,
    ...(charged !== undefined ? { paid: BigInt(charged) } : {}),
    ...(rent !== undefined ? { rent: BigInt(rent) } : {}),
  };
}

/** The payer's address and balance in stroops, or undefined when it cannot be read (the run goes on). */
function payerBalance(payer: string): { account: string; balance: bigint } | undefined {
  try {
    const out = JSON.parse(stellarQuiet(["ledger", "entry", "fetch", "account", "--account", payer, "--network", network(), "--output", "json"])) as {
      entries?: { val?: { account?: { account_id?: string; balance?: string | number } } }[];
    };
    const a = out.entries?.[0]?.val?.account;
    return a?.account_id && a.balance !== undefined ? { account: a.account_id, balance: BigInt(a.balance) } : undefined;
  } catch {
    return undefined;
  }
}

/**
 * Bring one entry to the target. An archived entry is restored first: an extension sent to an
 * archived entry is accepted by the network, charged, and changes nothing. The entry is read
 * again after every transaction; only that reading says the work is done.
 */
function topUp(row: RentRow, l: RentLimits, payer: string, dryRun: boolean, budget: Budget): RentAction[] {
  const base = { name: row.name, kind: row.kind, id: row.id };
  const actions: RentAction[] = [];
  let left = row.left ?? 0;
  const reread = () => rowOf(row.name, row.kind, row.id, l.margin).row;
  try {
    if (nextStep(row.state) === "restore") {
      const sent = transact("restore", row, payer, dryRun, budget);
      if (dryRun) {
        left = l.minTtl - 1;
        const more = left < l.margin ? `; then an extension to ${l.target}, which cannot be priced until the entry is back` : "";
        actions.push({ ...base, did: "restore", ...sent, leftBefore: 0, leftAfter: left, note: `a restored entry gets ${left} ledgers${more}` });
        return actions;
      }
      const now = reread();
      actions.push({ ...base, did: "restore", ...sent, leftBefore: 0, leftAfter: now.left });
      if (now.state === "archived" || now.left === undefined) throw new Error(`restore sent, and the entry reads as ${STATE_TEXT[now.state]} afterwards`);
      left = now.left;
    }
    if (left >= l.margin) return actions;
    const sent = transact("extend", row, payer, dryRun, budget, l.target);
    if (dryRun) {
      actions.push({ ...base, did: "extend", ...sent, leftBefore: left, leftAfter: l.target });
      return actions;
    }
    const now = reread();
    actions.push({ ...base, did: "extend", ...sent, leftBefore: left, leftAfter: now.left });
    if (now.state !== "ok") throw new Error(`extension sent, and the entry still reads as ${STATE_TEXT[now.state]} with ${now.left ?? "no"} ledgers left`);
  } catch (err) {
    if (err instanceof OverLimit) {
      actions.push({ ...base, did: "failed", over: err.over, refused: err.estimate, note: `${err.message}; nothing ${dryRun ? "would be" : "was"} sent for it` });
      return actions;
    }
    actions.push({ ...base, did: "failed", note: err instanceof Error && !("stderr" in err) ? redact(err.message).slice(0, 300) : why(err) });
  }
  return actions;
}

function actionLine(a: RentAction, dryRun: boolean): string {
  const what = `${a.name} (${a.kind} ${a.id})`;
  if (a.did === "failed") return `  [${a.over ? "REFUSED" : "FAILED"}]${a.over ? " " : "  "}${what}: ${a.note}`;
  const moved = `${a.leftBefore} -> ${a.leftAfter ?? "?"} ledgers left`;
  if (dryRun) return `  [dry-run] would ${a.did} ${what}: ${moved}, fee at most ${xlm(a.estimate ?? 0n)} XLM${a.note ? ` (${a.note})` : ""}`;
  const fee = a.paid === undefined ? "fee not reported" : `paid ${xlm(a.paid)} XLM${a.rent !== undefined ? ` (rent ${xlm(a.rent)})` : ""}`;
  return `  [${a.did}]${a.did === "extend" ? " " : ""} ${what}: ${moved}, ${fee}, estimate was ${xlm(a.estimate ?? 0n)}, tx ${a.tx ?? "?"}`;
}

/**
 * `rent extend`: restore what is archived and extend what is under the margin, one transaction per
 * entry, so one failure costs only that entry. An entry at or past the margin is not touched and
 * costs nothing. `safe` is read from the chain after the run, not from what was sent.
 */
export async function rentExtend(opts: RentExtendOptions): Promise<RentRun> {
  const dryRun = Boolean(opts.dryRun);
  // A bad limit stops the run here, before anything is read.
  const budget: Budget = { limits: rentFeeLimits(opts), spent: 0n };
  const m = await readManifest(opts.manifest);
  assertStellar(m, opts.manifest);
  const limits = rentLimits(opts);
  const clock = ledgerClock();
  const before = survey(m, limits.margin);
  console.log([header(m, limits, clock), formatRows(before, clock)].join("\n"));
  console.log(`[rent] fee limits: at most ${xlm(budget.limits.perTx)} XLM for one transaction, ${xlm(budget.limits.perRun)} XLM for the run`);
  const funds = payerBalance(opts.payer);
  if (funds) console.log(`[rent] payer ${funds.account} holds ${xlm(funds.balance)} XLM`);

  const actions: RentAction[] = [];
  for (const row of before) {
    const step = nextStep(row.state);
    if (step === "none") continue;
    const done: RentAction[] =
      step === "cannot"
        ? [{ name: row.name, kind: row.kind, id: row.id, did: "failed", note: `${STATE_TEXT[row.state]}: ${row.note}; nothing was sent for it` }]
        : topUp(row, limits, opts.payer, dryRun, budget);
    for (const a of done) console.log(actionLine(a, dryRun));
    actions.push(...done);
  }
  const sum = (pick: (a: RentAction) => bigint | undefined) => actions.reduce((t, a) => t + (pick(a) ?? 0n), 0n);
  const paid = sum((a) => a.paid);
  const estimate = sum((a) => a.estimate);
  const txs = actions.filter((a) => a.did !== "failed");
  const failed = actions.filter((a) => a.did === "failed" && !a.over).length;
  const over = actions.filter((a) => a.over).length;
  const overText = (verb: string) => (over ? `; ${over} transaction(s) over a fee limit ${verb} sent` : "");

  if (dryRun) {
    // A restore that leaves an entry under the margin is followed by an extension no simulation can price yet.
    const unpriced = txs.filter((a) => a.did === "restore" && (a.leftAfter ?? 0) < limits.margin).length;
    console.log(
      `[rent] dry run: nothing was sent. ${txs.length} transaction(s) would be sent, for at most ${xlm(estimate)} XLM in all` +
        " (the estimate is a ceiling; what is charged is usually well under it)" +
        (unpriced ? `; ${unpriced} restored entry(ies) then need an extension that is not in this figure` : "") +
        (failed ? `; ${failed} entry(ies) could not be priced` : "") +
        overText("would not be"),
    );
    console.log([AGENT_NOTE, verdict(before, limits)].join("\n"));
    return { rows: before, before, limits, clock, safe: isSafe(before), dryRun, fees: budget.limits, actions, paid, estimate };
  }
  const rows = txs.length || failed ? survey(m, limits.margin) : before;
  const after = funds && txs.length ? payerBalance(opts.payer) : undefined;
  const fell = funds && after ? `; the payer's balance went ${xlm(funds.balance)} -> ${xlm(after.balance)} XLM` : "";
  console.log(
    txs.length
      ? `[rent] sent ${txs.length} transaction(s), paid ${xlm(paid)} XLM in all (the estimates summed to ${xlm(estimate)})${fell}${overText("were not")}`
      : failed
        ? `[rent] no transaction went through${overText("were not")}; a FAILED line says what was tried for that entry`
        : over
          ? `[rent] no transaction was sent, nothing was paid${overText("were not")}`
          : "[rent] nothing to extend: no transaction was sent, nothing was paid",
  );
  if (txs.length || failed || over) console.log(formatRows(rows, clock));
  console.log([AGENT_NOTE, verdict(rows, limits)].join("\n"));
  return { rows, before, limits, clock, safe: isSafe(rows), dryRun, fees: budget.limits, actions, paid, estimate };
}
