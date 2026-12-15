import { stellarChainIdOrLocal } from "./deploy-env.js";
import { Address, StrKey } from "@stellar/stellar-sdk";
import { readManifest, type ChainDeploymentManifest } from "@proofbridge/deployment-manifest";
import { Acting, getAddress, readInstance, readView } from "./stellar-cli.js";
import { manifestPath, writeManifest } from "./manifest.js";

/**
 * The admin handover (#424), Stellar half.
 *
 * Every contract is initialized with the source account as its admin, because the wiring `deploy`
 * and `link` do afterwards is admin-only and the source account is what signs them. The real admin
 * is nominated last, here, over the two-step transfer every admin-bearing contract carries
 * (`transfer_admin` / `accept_admin`). Its only job is to accept.
 *
 * `handover --to <G...>` nominates on every admin-bearing contract the manifest names and records
 * the nomination. `handover --verify` reads the admin on each and records acceptance once every one
 * of them answers with the nominee.
 *
 * The contracts keep no pending-admin view; the nomination is read from each contract's instance
 * storage (`pendadm`, and the handover eta `tlhandov`), so a rerun skips what is already pending.
 * On a contract whose timelock is on, the nominee can accept only 24 hours after the first
 * nomination; the run prints when.
 *
 * Under a multi-signer admin the calls are written as numbered unsigned transactions for it (exit
 * 2): `--to` (hand on), `--withdraw` (`transfer_admin(<admin>)` on every pending nomination) and
 * `--accept` (the nominee's six `accept_admin`, refused while any is inside its delay).
 */

/** The contracts' handover delay once their timelock is on (`proofbridge-core::timelock::DELAY`). */
const HANDOVER_DELAY_MS = 24 * 60 * 60 * 1000;

/** Manifest key → how to read the admin. Each contract grew its view at a different time. */
export const ADMIN_BEARING = [
  { key: "merkleManager", label: "MerkleManager", view: "get_admin", field: null },
  { key: "adManager", label: "AdManager", view: "get_config", field: "admin" },
  { key: "orderPortal", label: "OrderPortal", view: "get_config", field: "admin" },
  { key: "blsKeyRegistry", label: "BLSKeyRegistry", view: "admin", field: null },
  { key: "rootAnchor", label: "RootAnchor", view: "admin", field: null },
  { key: "disputeManager", label: "DisputeManager", view: "get_admin", field: null },
] as const;

export type AdminBearingKey = (typeof ADMIN_BEARING)[number]["key"];

export interface StellarHandoverOptions {
  manifest?: string;
  chainId?: bigint;
  to?: string;
  verify?: boolean;
  withdraw?: boolean;
  accept?: boolean;
  /** The nominee `accept` acts for; default the one nominee pending on chain. */
  as?: string;
}

export interface StellarHandoverResult {
  nominated: string[];
  accepted: string[];
  outstanding: string[];
  /** Calls written as transaction files for a multisig to sign, not sent. */
  described: number;
}

/** A contract's pending nominee and, once its timelock is on, when it may accept (unix s). */
export function pendingOf(contractId: string): { pending?: string; eta?: bigint } {
  const inst = readInstance(contractId);
  const p = inst.get("pendadm");
  const e = inst.get("tlhandov");
  return {
    ...(p ? { pending: Address.fromScVal(p).toString() } : {}),
    ...(e?.type === "scvU64" ? { eta: e.u64 } : {}),
  };
}

export interface HeldAdmin {
  key: AdminBearingKey;
  label: string;
  address: string;
  admin: string;
}

/** Who a contract answers with. `Option<Address>` views print `null` before initialize. */
export function readAdmin(contractId: string, spec: (typeof ADMIN_BEARING)[number]): string {
  const v = readView(contractId, spec.view);
  const admin = spec.field ? (v as Record<string, unknown> | null)?.[spec.field] : v;
  if (typeof admin !== "string" || !admin.startsWith("G") && !admin.startsWith("C")) {
    throw new Error(`handover: ${spec.label} at ${contractId} did not answer ${spec.view} with an address: ${JSON.stringify(v)}`);
  }
  return admin;
}

/**
 * Who holds admin on the manifest's admin-bearing contracts (all six, or `keys` of them), read
 * from the chain. The one reader `deploy`, `link` and `handover` share.
 */
export function adminsOf(
  contracts: ChainDeploymentManifest["contracts"],
  keys: readonly AdminBearingKey[] = ADMIN_BEARING.map((s) => s.key),
): HeldAdmin[] {
  const held: HeldAdmin[] = [];
  for (const spec of ADMIN_BEARING) {
    if (!keys.includes(spec.key)) continue;
    const address = contracts[spec.key]?.address;
    if (!address) continue;
    held.push({ key: spec.key, label: spec.label, address, admin: readAdmin(address, spec) });
  }
  return held;
}

/** The contract ids among `held` whose admin is not `me`; logs them. Empty = the signer holds all. */
export function foreignAdmins(me: string, held: HeldAdmin[], command: string): string[] {
  const foreign = held.filter((h) => h.admin !== me);
  if (foreign.length > 0) {
    console.warn(
      `[${command}] the source account ${me} is not the admin of: ${foreign.map((h) => `${h.label} (admin ${h.admin})`).join(", ")}. ` +
        `Calls to those will be described, not sent.`,
    );
  }
  return foreign.map((h) => h.address);
}

type AdminBlock = NonNullable<ChainDeploymentManifest["admin"]>;

/**
 * The manifest's `admin` block, from what the chain answered (#424 H3): every reused contract
 * agreeing on one address makes it `current`, and if that is the recorded nominee the handover is
 * recorded as accepted. Disagreement keeps the old block, with a warning. Nothing reused means
 * everything deployed in this run has the source account as admin.
 */
export function adminBlockFromChain(
  existing: AdminBlock | undefined,
  held: HeldAdmin[],
  me: string,
  command: string,
): AdminBlock {
  if (held.length === 0) return existing ?? { current: me };
  const admins = new Set(held.map((h) => h.admin));
  if (admins.size !== 1) {
    console.warn(`[${command}] the reused contracts disagree about their admin; the manifest's admin block is left as it was`);
    return existing ?? { current: me };
  }
  const current = held[0]!.admin;
  if (existing?.current === current) return existing;
  if (existing?.pending === current) return { current, acceptedAt: new Date().toISOString() };
  return { current };
}

export async function handover(opts: StellarHandoverOptions): Promise<StellarHandoverResult> {
  const chainId = stellarChainIdOrLocal(opts.chainId);
  const path = opts.manifest ?? manifestPath(chainId);
  const manifest = await readManifest(path);
  if (manifest.chain.kind !== "STELLAR" || BigInt(manifest.chain.chainId) !== chainId) {
    throw new Error(`handover: ${path} is for ${manifest.chain.kind} chain ${manifest.chain.chainId}, expected STELLAR ${chainId}`);
  }
  const me = getAddress();

  // Read before anything is sent: the chain is the fact, the manifest is the record.
  const seen = adminsOf(manifest.contracts);
  if (seen.length === 0) throw new Error(`handover: ${path} names no admin-bearing contract`);

  if (opts.verify) return verify(manifest, path, seen, me);
  if (opts.accept) return accept(opts.as, seen, me);
  if (opts.withdraw) {
    const pending = seen.filter((s) => pendingOf(s.address).pending);
    const acting = new Acting(pending.filter((s) => s.admin !== me).map((s) => s.address), "handover-withdraw");
    for (const s of pending) acting.call(s.address, s.label, "transfer_admin", ["--to", s.admin], `${s.label}.transfer_admin(${s.admin}) (withdraw)`, true);
    acting.report(true);
    if (pending.length === 0) console.log("[stellar-handover] no contract has a pending nomination; nothing to withdraw");
    if (acting.described.length === 0 && manifest.admin?.pending) {
      manifest.admin = { current: manifest.admin.current };
      await writeManifest(path, manifest);
    }
    return { nominated: [], accepted: [], outstanding: [], described: acting.described.length };
  }

  const to = opts.to;
  if (!to) throw new Error("handover: --to <G...> is required (or --verify)");
  // An account (G…) or a contract (C…, a multisig): anything else is a typo nobody could accept
  // from, refused before a nomination is sent.
  if (!StrKey.isValidEd25519PublicKey(to) && !StrKey.isValidContract(to)) {
    throw new Error(`handover: --to ${to} is not a Stellar account or contract address; nothing was sent`);
  }
  if (to === me) throw new Error(`handover: --to ${to} is the source account; nothing to hand over`);

  const result: StellarHandoverResult = { nominated: [], accepted: [], outstanding: [], described: 0 };
  const todo: HeldAdmin[] = [];
  const replaced: string[] = [];
  for (const s of seen) {
    const pending = pendingOf(s.address).pending;
    if (s.admin === to) {
      console.log(`  [done] ${s.label}: admin is already ${to}`);
      result.accepted.push(s.label);
    } else if (pending === to) {
      console.log(`  [pending] ${s.label}: ${to} is nominated and has not accepted`);
      result.outstanding.push(s.label);
    } else {
      if (pending) replaced.push(`  [replace] ${s.label}: ${pending} → ${to}${readView(s.address, "timelock_active") === true ? "; the 24 h restarts" : ""}`);
      todo.push(s);
    }
  }

  // All or nothing: every admin is the source account or an admin on record (current, or the
  // recorded nominee once it has accepted somewhere) as a G-account, and their files are written
  // before the source account sends anything.
  const recorded = [manifest.admin?.current, manifest.admin?.pending].filter((x): x is string => !!x);
  const unexpected = todo.filter((s) => s.admin !== me && (!recorded.includes(s.admin) || !StrKey.isValidEd25519PublicKey(s.admin)));
  if (unexpected.length > 0) {
    throw new Error(
      `handover: ${unexpected.map((s) => `${s.label} at ${s.address}: admin ${s.admin}`).join("; ")} is neither the source account nor the recorded admin (${recorded.join(", ") || "none"}) as a G-account; nothing was sent`,
    );
  }
  for (const line of replaced) console.log(line);
  const theirs = todo.filter((s) => s.admin !== me);
  const acting = new Acting(theirs.map((s) => s.address), "handover");
  for (const s of theirs) acting.call(s.address, s.label, "transfer_admin", ["--to", to], `${s.label}.transfer_admin(${to})`, true);
  acting.report(true);
  result.described = acting.described.length;
  for (const s of todo.filter((t) => t.admin === me)) {
    acting.call(s.address, s.label, "transfer_admin", ["--to", to], `${s.label}.transfer_admin(${to})`, true);
    console.log(`  [nominate] ${s.label}.transfer_admin(${to})`);
    if (readView(s.address, "timelock_active") === true) {
      console.log(`  [delay] ${s.label}: the timelock is on; ${to} can accept 24 h after its first nomination (from about ${new Date(Date.now() + HANDOVER_DELAY_MS).toISOString()} if this is it)`);
    }
    result.nominated.push(s.label);
    result.outstanding.push(s.label);
  }

  // The nomination is recorded once the chain shows it: when this run sent every nomination itself,
  // or on the rerun after the admin's files are sent. A run that only wrote files records nothing.
  // After every contract has accepted, `current` is the nominee, and a rerun must not rewrite it
  // (#424 H2).
  const admins = new Set(seen.filter((s) => s.admin !== to).map((s) => s.admin));
  const unrecorded = todo.length === 0 && admins.size > 0 && manifest.admin?.pending !== to;
  if (result.described === 0 && (result.nominated.length > 0 || unrecorded)) {
    const onRecord = manifest.admin?.current;
    const current = admins.size === 1 ? [...admins][0]! : onRecord && admins.has(onRecord) ? onRecord : me;
    manifest.admin = { current, pending: to, nominatedAt: new Date().toISOString() };
    await writeManifest(path, manifest);
  }
  console.log(
    result.described > 0
      ? `[stellar-handover] ${result.described} nomination(s) written for the admin to sign; re-run \`handover --to ${to}\` once they are sent, to record it`
      : result.outstanding.length === 0
      ? `[stellar-handover] every contract already answers with ${to}; nothing nominated, manifest unchanged (run \`handover --verify\` to record it)`
      : `[stellar-handover] ${result.nominated.length} nominated, ${result.outstanding.length} awaiting accept_admin from ${to}. ` +
          `Run \`handover --verify\` once it has accepted.`,
  );
  return result;
}

/**
 * The nominee's `accept_admin` on every contract that nominated it: sent when the source account is
 * the nominee, else written as numbered transactions for it. Refused, with nothing sent or written,
 * while any contract has not nominated it or is still inside its handover delay.
 */
function accept(as: string | undefined, seen: HeldAdmin[], me: string): StellarHandoverResult {
  const pend = new Map(seen.map((s) => [s.address, pendingOf(s.address)]));
  const nominees = new Set([...pend.values()].map((p) => p.pending).filter((p): p is string => Boolean(p)));
  const nominee = as ?? (nominees.size === 1 ? [...nominees][0] : undefined);
  if (!nominee || (!StrKey.isValidEd25519PublicKey(nominee) && !StrKey.isValidContract(nominee))) {
    throw new Error(`handover --accept: no single nominee on record (pending on chain: ${[...nominees].join(", ") || "none"}); pass --as <G...>; nothing was sent`);
  }
  const now = BigInt(Math.floor(Date.now() / 1000));
  const result: StellarHandoverResult = { nominated: [], accepted: [], outstanding: [], described: 0 };
  const todo: HeldAdmin[] = [];
  const blocked: string[] = [];
  for (const s of seen) {
    const p = pend.get(s.address)!;
    if (s.admin === nominee) {
      console.log(`  [done] ${s.label}: admin is already ${nominee}`);
      result.accepted.push(s.label);
    } else if (p.pending !== nominee) {
      blocked.push(`${s.label} has not nominated ${nominee} (pending: ${p.pending ?? "none"})`);
    } else if (p.eta !== undefined && readView(s.address, "timelock_active") === true && p.eta > now) {
      blocked.push(`${s.label} can accept from ${new Date(Number(p.eta) * 1000).toISOString()}`);
    } else {
      todo.push(s);
    }
  }
  if (blocked.length > 0) throw new Error(`handover --accept: ${blocked.join("; ")}. Nothing was sent or written`);
  const acting = new Acting(nominee === me ? [] : todo.map((s) => s.address), "handover-accept", [], new Map(todo.map((s) => [s.address, nominee])));
  for (const s of todo) {
    if (acting.call(s.address, s.label, "accept_admin", [], `${s.label}.accept_admin() by ${nominee}`, true)) result.accepted.push(s.label);
    else result.outstanding.push(s.label);
  }
  acting.report(true);
  result.described = acting.described.length;
  console.log(
    result.described > 0
      ? `[stellar-handover] ${result.described} accept_admin transaction(s) written for ${nominee}; run \`handover --verify\` once they are sent`
      : `[stellar-handover] ${result.accepted.length} contract(s) answer with ${nominee}; run \`handover --verify\` to record it`,
  );
  return result;
}

async function verify(manifest: ChainDeploymentManifest, path: string, seen: HeldAdmin[], me: string): Promise<StellarHandoverResult> {
  const target = manifest.admin?.pending;
  const result: StellarHandoverResult = { nominated: [], accepted: [], outstanding: [], described: 0 };
  for (const s of seen) {
    const label = `${s.label} at ${s.address}`;
    if (target && s.admin === target) {
      console.log(`  [accepted] ${label}: admin is ${s.admin}`);
      result.accepted.push(s.label);
    } else if (s.admin === me) {
      console.log(`  [outstanding] ${label}: admin is still the source account${target ? `, ${target} has not accepted` : ""}`);
      result.outstanding.push(s.label);
    } else {
      console.log(`  [other] ${label}: admin is ${s.admin}`);
      result.outstanding.push(s.label);
    }
  }

  if (target && result.outstanding.length === 0) {
    manifest.admin = { current: target, acceptedAt: new Date().toISOString() };
    await writeManifest(path, manifest);
    console.log(`[stellar-handover] every contract answers with ${target}; recorded as current`);
  } else if (target) {
    console.log(`[stellar-handover] ${result.accepted.length} accepted, ${result.outstanding.length} outstanding; manifest unchanged`);
  } else {
    // A handover accepted before any run recorded its nominee: the chain agreeing on one new admin is the record.
    const admins = new Set(seen.map((s) => s.admin));
    const agreed = admins.size === 1 ? seen[0]!.admin : undefined;
    if (agreed && agreed !== manifest.admin?.current) {
      manifest.admin = { current: agreed, acceptedAt: new Date().toISOString() };
      await writeManifest(path, manifest);
      result.accepted = seen.map((s) => s.label);
      result.outstanding = [];
      console.log(`[stellar-handover] no nomination recorded, and every contract answers with ${agreed}; recorded as current`);
    } else {
      console.log(
        agreed
          ? `[stellar-handover] no nomination recorded; every contract answers with ${agreed}`
          : `[stellar-handover] no nomination recorded, and the contracts disagree about their admin`,
      );
    }
  }
  return result;
}
