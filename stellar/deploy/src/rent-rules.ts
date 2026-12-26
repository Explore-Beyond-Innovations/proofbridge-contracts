import type { ChainDeploymentManifest } from "@proofbridge/deployment-manifest";

/**
 * The rules of the rent job, with no chain access: which entries are kept alive, when an entry is
 * under the margin, and what one needs next. The `rent` command and a scheduled job share them, so
 * both act on the same entries at the same point. Nothing here runs a command or reads a network.
 */

/** A setting or an argument the rent job cannot use. The command exits 2 on it; nothing was checked. */
export class RentUsageError extends Error {}

/** The contracts count ledgers at 5 s each (17,280 a day); settings in days convert the same way. */
export const LEDGERS_PER_DAY = 17_280;
export const NOMINAL_LEDGER_SECONDS = 5;
export const DEFAULT_TARGET_DAYS = 120;
export const DEFAULT_MARGIN_DAYS = 60;

export type EntryKind = "contract" | "code";
/** ok: at or past the margin. low: under it. archived: out of life. missing: not on this chain. unread: the read failed. */
export type EntryState = "ok" | "low" | "archived" | "missing" | "unread";

export interface RentLimits {
  /** Ledgers: act on an entry with fewer than this left. */
  margin: number;
  /** Ledgers: what an extension brings an entry up to (the operation's `extendTo`). */
  target: number;
  /** The network's longest entry life and the life a restored entry gets, in ledgers. */
  maxTtl: number;
  minTtl: number;
}

export const STROOPS_PER_XLM = 10_000_000n;
/**
 * The most one transaction, and one whole run, may cost when no limit is given: 150 and 500 XLM.
 * Rent rises with the network's stored data, so a run that would pay more than this stops and asks.
 */
export const DEFAULT_MAX_FEE_STROOPS = 150n * STROOPS_PER_XLM;
export const DEFAULT_MAX_RUN_FEE_STROOPS = 500n * STROOPS_PER_XLM;

/** Stroops: the most one transaction may cost, and the most one run may cost in all. */
export interface FeeLimits {
  perTx: bigint;
  perRun: bigint;
}

/** A fee limit as it was given (a flag, the environment): a whole number of stroops above 0. */
export function stroopsValue(value: string | number | bigint, what: string): bigint {
  const text = String(value).trim();
  if (!/^[1-9]\d*$/.test(text)) throw new RentUsageError(`rent: ${what} must be a whole number of stroops above 0, got "${value}"`);
  return BigInt(text);
}

/** The two limits, each from what was given or its default. Unset and empty mean the default. */
export function feeLimitsFor(given: { perTx?: string | number | bigint; perRun?: string | number | bigint }, names = { perTx: "the limit for one transaction", perRun: "the limit for one run" }): FeeLimits {
  const one = (v: string | number | bigint | undefined, fallback: bigint, what: string) => (v === undefined || v === "" ? fallback : stroopsValue(v, what));
  return { perTx: one(given.perTx, DEFAULT_MAX_FEE_STROOPS, names.perTx), perRun: one(given.perRun, DEFAULT_MAX_RUN_FEE_STROOPS, names.perRun) };
}

/**
 * May this transaction be signed? `estimate` is the most it may charge (the simulated fee) and
 * `spent` what the run has cost so far. A fee equal to a limit passes; one stroop over does not.
 */
export function feeCheck(estimate: bigint, spent: bigint, l: FeeLimits): { ok: true } | { ok: false; over: "transaction" | "run"; limit: bigint } {
  if (estimate > l.perTx) return { ok: false, over: "transaction", limit: l.perTx };
  if (spent + estimate > l.perRun) return { ok: false, over: "run", limit: l.perRun };
  return { ok: true };
}

/** One entry to keep alive: a contract's instance (by contract id) or a code entry (by wasm hash, hex). */
export interface RentTarget {
  name: string;
  kind: EntryKind;
  id: string;
}

/**
 * The margin and the target in ledgers, from settings in days and the network's own limits
 * (`state_archival.max_entry_ttl` and `min_persistent_ttl`). An extension may ask for one ledger
 * less than the longest life and no more, so the target is held there; a margin the target cannot
 * clear is refused.
 */
export function limitsFor(days: { targetDays?: number; marginDays?: number }, net: { maxTtl: number; minTtl: number }): RentLimits {
  const check = (v: number | undefined, fallback: number, what: string): number => {
    if (v === undefined) return fallback;
    if (!Number.isFinite(v) || v <= 0) throw new RentUsageError(`rent: ${what} must be a number of days above 0, got "${v}"`);
    return v;
  };
  const targetDays = check(days.targetDays, DEFAULT_TARGET_DAYS, "the target (--target-days)");
  const marginDays = check(days.marginDays, DEFAULT_MARGIN_DAYS, "the margin (--margin-days)");
  const { maxTtl, minTtl } = net;
  if (!Number.isInteger(maxTtl) || !Number.isInteger(minTtl) || maxTtl < 2) throw new Error("rent: the network's entry life limits are not whole numbers of ledgers");
  const target = Math.min(Math.round(targetDays * LEDGERS_PER_DAY), maxTtl - 1);
  const margin = Math.round(marginDays * LEDGERS_PER_DAY);
  if (margin >= target) {
    throw new RentUsageError(
      `rent: the margin (${margin} ledgers, ${marginDays} days) must be under the target (${target} ledgers); ` +
        `this network's longest entry life is ${maxTtl} ledgers (${(maxTtl / LEDGERS_PER_DAY).toFixed(0)} days)`,
    );
  }
  return { margin, target, maxTtl, minTtl };
}

/**
 * Where an entry stands. `liveUntil` is the last ledger it is live in, as `getLedgerEntries` gives
 * it (0 once the network has put the entry away); `latest` is the ledger that read was made at;
 * `undefined` is an entry the network does not hold at all.
 */
export function entryState(liveUntil: number | undefined, latest: number, margin: number): { state: "ok" | "low" | "archived" | "missing"; left?: number } {
  if (liveUntil === undefined) return { state: "missing" };
  const left = liveUntil - latest;
  if (left < 0) return { state: "archived", left: 0 };
  return { state: left < margin ? "low" : "ok", left };
}

/**
 * What an entry needs next. An archived entry is restored first, then read again: an extension
 * sent to an archived entry is accepted, charged, and changes nothing.
 */
export function nextStep(state: EntryState): "none" | "extend" | "restore" | "cannot" {
  return state === "ok" ? "none" : state === "low" ? "extend" : state === "archived" ? "restore" : "cannot";
}

/**
 * Manifest key to printed name. Typed here, not read from contracts.ts: this module imports nothing
 * but a type, so a scheduled job can take it alone. A spec holds it to the table.
 */
export const CONTRACT_NAMES: Record<string, string> = {
  verifier: "Verifier", merkleManager: "MerkleManager", wNativeToken: "wNativeToken", adManager: "AdManager", orderPortal: "OrderPortal",
  blsKeyRegistry: "BLSKeyRegistry", counterpartyVerifier: "CounterpartyVerifier", disputeManager: "DisputeManager",
  objectionFund: "ObjectionFund",
};

/** A contract the chain says is in use (a verifier on a route, a key registry), found by reading the escrows. */
export interface ContractInUse {
  name: string;
  id: string;
}

/**
 * Every contract to keep alive, once each: the ones the manifest names (the protocol's own, the
 * tokens it trades, the ones a later deploy replaced), then `inUse`, read from the chain by the caller. A verifier or a key
 * registry put in use after the deploy is not in the manifest; only the chain names it.
 */
export function manifestContracts(m: ChainDeploymentManifest, inUse: readonly ContractInUse[] = []): RentTarget[] {
  const byId = new Map<string, string[]>();
  const add = (name: string, id: string | undefined) => {
    if (!id) return;
    if (!byId.has(id)) byId.set(id, []);
    byId.get(id)!.push(name);
  };
  for (const [key, c] of Object.entries(m.contracts)) add(CONTRACT_NAMES[key] ?? key, (c as { address?: string } | undefined)?.address);
  for (const t of m.tokens) add(`token ${t.symbol}`, t.address);
  // Contracts a later deploy replaced: orders opened on one may still be open.
  for (const r of m.replacedContracts ?? []) if (!byId.has(r.address)) add(`replaced ${CONTRACT_NAMES[r.name] ?? r.name}`, r.address);
  // One the manifest already names keeps its manifest name.
  const listed = new Set(byId.keys());
  for (const c of inUse) if (!listed.has(c.id) && !byId.get(c.id)?.includes(c.name)) add(c.name, c.id);
  return [...byId].map(([id, names]) => ({ id, kind: "contract" as const, name: names.join(" / ") }));
}

/**
 * The distinct code entries to keep alive: the code each contract runs (`wasmOf`: contract id to
 * the wasm hash in its instance entry; a built-in token contract has none) and the agent-account
 * code per-user contracts share, today's and every earlier one, which no listed contract runs.
 */
export function codeEntries(m: ChainDeploymentManifest, wasmOf: ReadonlyMap<string, string | undefined>, inUse: readonly ContractInUse[] = []): RentTarget[] {
  const code = new Map<string, string[]>();
  const uses = (hash: string, who: string) => {
    const h = hash.toLowerCase();
    if (!code.has(h)) code.set(h, []);
    if (!code.get(h)!.includes(who)) code.get(h)!.push(who);
  };
  for (const c of manifestContracts(m, inUse)) {
    const hash = wasmOf.get(c.id);
    if (hash) uses(hash, c.name);
  }
  const agent = m.wasmHashes?.agentAccount;
  if (agent) uses(agent, "the agent account (per-user contracts)");
  // Code earlier deploys installed: accounts created from it still run it.
  for (const h of m.wasmHashes?.agentAccountEarlier ?? []) uses(h, "earlier agent accounts (per-user contracts)");
  return [...code].map(([id, who]) => ({ id, kind: "code" as const, name: `code of ${who.join(" + ")}` }));
}
