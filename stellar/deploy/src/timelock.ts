import { createHash } from "crypto";
import { Address, nativeToScVal, xdr } from "@stellar/stellar-sdk";
import { readManifest, writeManifest, type ChainDeploymentManifest } from "@proofbridge/deployment-manifest";
import { Acting, getAddress, invokeContract, readPersistent, readView } from "./stellar-cli.js";
import { ADMIN_BEARING, readAdmin } from "./handover.js";
import { TIMELOCK_CONTRACTS, TIMELOCK_REQUIRED } from "./contracts.js";

export { TIMELOCK_CONTRACTS };

/**
 * The 24-hour admin delay (#586) on the Soroban side.
 *
 * A proposal is `propose_action(fn_name, args)` where `args` is the XDR of the call's argument list
 * (an `ScVal::Vec`, each argument with the setter's own type); the contract keys it by
 * `sha256(xdr((fn_name, args)))` and the setter, called later with exactly those arguments by anyone,
 * consumes it. This file is the encoder (which setter takes which types) and the commands
 * (`status`, `activate`, `propose`, `execute`, `cancel`). `deploy` and `link` use the encoder through
 * `Acting` to propose instead of send once a contract's delay is on. A proposal expires 14 days after
 * it ripens, and an admin handover voids the old admin's pending proposals; either way, propose again.
 */

type ArgType =
  | "u128"
  | "u64"
  | "u32"
  | "bool"
  | "bytes32"
  | "bytes"
  | "address"
  | { struct: Record<string, ArgType> }
  | { vec: ArgType };

const TIMING: ArgType = { struct: { min_window: "u64", buffer: "u64" } };

/**
 * A verifier can go in with a sample: a root a past trade paid under and that trade's envelope, which
 * the new verifier must accept. The zero root and no bytes mean no sample: the long path.
 */
const ROOT_VERIFIER_ARGS: [string, ArgType][] = [
  ["chain_id", "u128"],
  ["module", "address"],
  ["sample_root", "bytes32"],
  ["sample_envelope", "bytes"],
];

/** Every timelocked setter, by contract label, with its arguments in order. */
export const TIMELOCKED_SETTERS: Record<string, Record<string, [string, ArgType][]>> = {
  AdManager: {
    set_chain: [["order_chain_id", "u128"], ["order_portal", "bytes32"]],
    remove_chain: [["order_chain_id", "u128"]],
    set_root_verifier: ROOT_VERIFIER_ARGS,
    set_key_registry: [["registry", "address"]],
    set_route_timing: [["chain_id", "u128"], ["timing", TIMING]],
    set_token_route: [["ad_token", "bytes32"], ["order_token", "bytes32"], ["order_chain_id", "u128"]],
    remove_token_route: [["ad_token", "bytes32"], ["order_chain_id", "u128"]],
    set_protocol_fee_pool: [["pool", "bytes32"]],
    set_fee_bps: [["lp_bps", "u32"], ["protocol_bps", "u32"]],
  },
  OrderPortal: {
    set_chain: [["ad_chain_id", "u128"], ["ad_manager", "bytes32"]],
    remove_chain: [["ad_chain_id", "u128"]],
    set_root_verifier: ROOT_VERIFIER_ARGS,
    set_route_timing: [["chain_id", "u128"], ["timing", TIMING]],
    set_token_route: [["order_token", "bytes32"], ["ad_chain_id", "u128"], ["ad_token", "bytes32"]],
    remove_token_route: [["order_token", "bytes32"], ["ad_chain_id", "u128"]],
  },
  MerkleManager: {
    set_manager: [["manager", "address"], ["status", "bool"]],
  },
  DisputeManager: {
    set_dispute_params: [["chain_id", "u128"], ["params", { struct: { challenge_period: "u64", bond_floor: "u128" } }]],
    set_arbiter: [["arbiter", "address"]],
    set_bond_config: [["token", "address"], ["peer_chain_id", "u128"], ["config", { struct: { min_bond: "u128", bond_bps: "u32" } }]],
  },
  // Only the trust-granting direction waits; a revocation or tightening runs at once and voids a
  // pending loosening (#586 D5).
  BLSKeyRegistry: {
    set_position_guards: [["guards", { vec: "address" }]],
  },
  // Caps wait only when a number rises (a lowering is a brake); a withdrawal always waits.
  ObjectionFund: {
    set_caps: [["token", "address"], ["per_objection", "u128"], ["per_day", "u128"]],
    withdraw: [["token", "address"], ["to", "address"], ["amount", "u128"]],
  },
};

function toScVal(v: unknown, t: ArgType, where: string): xdr.ScVal {
  if (typeof t === "object" && "vec" in t) {
    const items = (typeof v === "string" ? JSON.parse(v) : v) as unknown[];
    if (!Array.isArray(items)) throw new Error(`timelock: ${where} must be a JSON array`);
    return xdr.ScVal.scvVec(items.map((x, i) => toScVal(x, t.vec, `${where}[${i}]`)));
  }
  if (typeof t === "object") {
    const obj = (typeof v === "string" ? JSON.parse(v) : v) as Record<string, unknown>;
    // A #[contracttype] struct is an ScMap keyed by field name, keys in order.
    const keys = Object.keys(t.struct).sort();
    return xdr.ScVal.scvMap(
      keys.map((k) => new xdr.ScMapEntry({ key: xdr.ScVal.scvSymbol(k), val: toScVal(obj[k], t.struct[k]!, `${where}.${k}`) })),
    );
  }
  switch (t) {
    case "u128":
    case "u64":
      return nativeToScVal(BigInt(String(v)), { type: t });
    case "u32":
      return xdr.ScVal.scvU32(Number(v));
    case "bool":
      return xdr.ScVal.scvBool(v === true || v === "true");
    case "bytes32": {
      const hex = String(v).replace(/^0x/, "");
      if (!/^[0-9a-fA-F]{64}$/.test(hex)) throw new Error(`timelock: ${where} must be 32 bytes of hex, got ${v}`);
      return xdr.ScVal.scvBytes(Buffer.from(hex, "hex"));
    }
    case "bytes": {
      const hex = String(v ?? "").replace(/^0x/, "");
      if (!/^([0-9a-fA-F]{2})*$/.test(hex)) throw new Error(`timelock: ${where} must be hex bytes, got ${v}`);
      return xdr.ScVal.scvBytes(Buffer.from(hex, "hex"));
    }
    case "address":
      return new Address(String(v)).toScVal();
  }
}

/** A setter call encoded as the contract keys it: its id, and the argument list's XDR to propose. */
export interface EncodedCall {
  /** `sha256(xdr((fn_name, args)))`, hex: the proposal id `timelock_eta` / `cancel_action` take. */
  id: string;
  /** The XDR of the argument list (`ScVal::Vec`), hex: `propose_action`'s `args`. */
  argsXdr: string;
}

/** Encode `label.fn(named)`, where `named` maps each argument name to its value (struct fields as an object or JSON). */
export function encodeCall(label: string, fn: string, named: Record<string, unknown>): EncodedCall {
  const spec = TIMELOCKED_SETTERS[label]?.[fn];
  if (!spec) throw new Error(`timelock: ${label}.${fn} is not a timelocked setter`);
  const args = spec.map(([name, t]) => {
    if (!(name in named)) throw new Error(`timelock: ${label}.${fn} needs --${name}`);
    return toScVal(named[name], t, `${label}.${fn} ${name}`);
  });
  const list = xdr.ScVal.scvVec(args);
  const keyed = xdr.ScVal.scvVec([xdr.ScVal.scvSymbol(fn), list]);
  return {
    id: createHash("sha256").update(keyed.toXDR()).digest("hex"),
    argsXdr: list.toXDR("hex"),
  };
}

/**
 * Whether a waiting proposal was voided: a brake on `(fn, what)` was pulled at or after it was made
 * (`timelock::gate_keyed`). It still holds its id, so it can never run and blocks proposing the same
 * call again until cancelled. The contracts keep no view for it: read from their storage.
 */
export function voidedByBrake(contractId: string, id: string, fn: string, what: xdr.ScVal): boolean {
  const entry = (name: string, key: Buffer) => readPersistent(contractId, xdr.ScVal.scvVec([xdr.ScVal.scvSymbol(name), xdr.ScVal.scvBytes(key)]));
  // The proposal is `(eta, epoch, proposed at)`; the brake is the time it was last pulled.
  const proposal = entry("tleta", Buffer.from(id, "hex"));
  const proposedAt = proposal?.type === "scvVec" ? proposal.vec?.[2] : undefined;
  const braked = entry("tlbrake", createHash("sha256").update(xdr.ScVal.scvVec([xdr.ScVal.scvSymbol(fn), what]).toXDR()).digest());
  if (proposedAt?.type !== "scvU64" || braked?.type !== "scvU64") return false;
  return braked.u64 !== 0n && proposedAt.u64 <= braked.u64;
}

/** `["--chain_id", "7", "--timing", "{...}"]` (the CLI's flag form) as `{ chain_id: "7", timing: "{...}" }`. */
export function flagsToNamed(args: string[]): Record<string, string> {
  const out: Record<string, string> = {};
  for (let i = 0; i < args.length; i += 2) {
    const k = args[i]!;
    if (!k.startsWith("--")) throw new Error(`timelock: expected a --flag, got ${k}`);
    out[k.slice(2)] = args[i + 1] ?? "";
  }
  return out;
}

/** The inverse: `{ chain_id: "7" }` as `["--chain_id", "7"]`, objects as JSON. */
export function namedToFlags(named: Record<string, unknown>): string[] {
  return Object.entries(named).flatMap(([k, v]) => [`--${k}`, typeof v === "string" ? v : JSON.stringify(v)]);
}

/** The contract ids among `contracts` whose delay is on. A pre-#586 contract has no view: not timelocked. */
export function timelockedOf(contracts: ChainDeploymentManifest["contracts"]): string[] {
  const out: string[] = [];
  for (const key of Object.values(TIMELOCK_CONTRACTS)) {
    const id = contracts[key]?.address;
    if (!id) continue;
    try {
      if (readView(id, "timelock_active") === true) out.push(id);
    } catch {
      // pre-#586 wasm
    }
  }
  return out;
}

export interface TimelockOptions {
  manifest: string;
}

export interface TimelockCallOptions extends TimelockOptions {
  contract: keyof typeof TIMELOCK_CONTRACTS;
  fn: string;
  /** Arguments by name, e.g. `{ "lp_bps": 30, "protocol_bps": 20 }`. */
  named: Record<string, unknown>;
}

/**
 * Admin calls are sent while the source account is the admin; on a contract whose admin is another
 * account (a multisig) they are written as numbered unsigned transactions for it (exit 2).
 */
export function actingFor(contracts: { label: string; id: string }[], tag: string): Acting {
  const me = getAddress();
  const foreign = contracts.filter((c) => {
    const spec = ADMIN_BEARING.find((s) => s.label === c.label);
    return spec ? readAdmin(c.id, spec) !== me : false;
  });
  return new Acting(foreign.map((c) => c.id), tag);
}

async function contractId(manifest: string, label: keyof typeof TIMELOCK_CONTRACTS): Promise<{ m: ChainDeploymentManifest; id: string }> {
  const m = await readManifest(manifest);
  if (m.chain.kind !== "STELLAR") throw new Error(`timelock: ${manifest} is not a Stellar manifest`);
  const id = m.contracts[TIMELOCK_CONTRACTS[label]]?.address;
  if (!id) throw new Error(`timelock: the manifest has no ${label}`);
  return { m, id };
}

/**
 * Whether each contract's delay is on. A contract still in setup on a chain the manifest records as
 * activated (a later deploy added it and it was never switched on) is flagged.
 */
export async function timelockStatus(opts: TimelockOptions): Promise<Record<string, boolean>> {
  const m = await readManifest(opts.manifest);
  const out: Record<string, boolean> = {};
  for (const [label, key] of Object.entries(TIMELOCK_CONTRACTS)) {
    const id = m.contracts[key]?.address;
    if (!id) continue;
    out[label] = readView(id, "timelock_active") === true;
    const flag = !out[label] && m.timelock ? "  <-- the chain is activated; run `timelock activate --confirm`" : "";
    console.log(`  ${label}: ${out[label] ? "delay on" : "setup (no delay)"}${flag}`);
  }
  return out;
}

/**
 * Switch the delay on, for good, on every contract that carries it (admin). Idempotent: a contract
 * already on is skipped. Outside local, a manifest missing any of them is refused before anything is
 * sent; the objection fund is the exception, activated when the chain has one. Throws (the CLI exits non-zero) naming every contract that failed to activate; the manifest
 * records the time only once every one of them is on.
 */
export async function timelockActivate(opts: TimelockOptions): Promise<{ activated: string[]; acting: Acting }> {
  const m = await readManifest(opts.manifest);
  if (m.meta.env !== "local") {
    const missing = TIMELOCK_REQUIRED.filter((label) => !m.contracts[TIMELOCK_CONTRACTS[label]]);
    if (missing.length > 0) {
      throw new Error(`timelock activate: the ${m.meta.env} manifest ${opts.manifest} has no ${missing.join(", ")}; nothing was sent`);
    }
  }
  const activated: string[] = [];
  const failed: string[] = [];
  const todo: { label: string; id: string }[] = [];
  for (const [label, key] of Object.entries(TIMELOCK_CONTRACTS)) {
    const id = m.contracts[key]?.address;
    if (!id) continue;
    if (readView(id, "timelock_active") === true) {
      console.log(`  [skip] ${label}: delay already on`);
      continue;
    }
    todo.push({ label, id });
  }
  const acting = actingFor(todo, "timelock");
  for (const { label, id } of todo) {
    try {
      if (acting.call(id, label, "activate_timelock", [], `${label}.activate_timelock()`, true)) activated.push(label);
    } catch (err) {
      failed.push(label);
      console.error(`  [timelock] ${label}.activate_timelock() failed: ${err}`);
    }
  }
  acting.report(true);
  if (failed.length > 0) {
    throw new Error(`timelock activate: ${failed.join(", ")} failed to activate and keep instant setters; fix and re-run`);
  }
  if (acting.described.length === 0 && !m.timelock) {
    m.timelock = { activatedAt: new Date().toISOString() };
    await writeManifest(opts.manifest, m);
  }
  return { activated, acting };
}

/**
 * #586: activate each of `deployed` (label to contract id) that carries the delay and is still in
 * setup. `deploy` calls it for what it added to a chain already activated.
 */
export function activateDeployed(deployed: Record<string, string>): string[] {
  const out: string[] = [];
  for (const label of Object.keys(TIMELOCK_CONTRACTS)) {
    const id = deployed[label];
    if (!id || readView(id, "timelock_active") === true) continue;
    invokeContract(id, "activate_timelock");
    out.push(label);
    console.log(`  [timelock] ${label}.activate_timelock() (the chain is activated)`);
  }
  return out;
}

export async function timelockPropose(opts: TimelockCallOptions): Promise<EncodedCall & { eta: number; acting: Acting }> {
  const { id } = await contractId(opts.manifest, opts.contract);
  const enc = encodeCall(opts.contract, opts.fn, opts.named);
  const acting = actingFor([{ label: opts.contract, id }], "timelock-propose");
  const sent = acting.call(id, opts.contract, "propose_action", ["--fn_name", opts.fn, "--args", enc.argsXdr], `${opts.contract}.propose_action(${opts.fn})  id ${enc.id}`, true);
  acting.report(true);
  const eta = sent ? Number(readView(id, "timelock_eta", ["--id", enc.id])) : 0;
  if (sent) console.log(`  [propose] ${opts.contract}.${opts.fn}  id ${enc.id}  from ${new Date(eta * 1000).toISOString()}`);
  return { ...enc, eta, acting };
}

/** Execute a ripe proposal (any source account): the setter itself, with exactly the proposed arguments. */
export async function timelockExecute(opts: TimelockCallOptions): Promise<EncodedCall> {
  const { id } = await contractId(opts.manifest, opts.contract);
  const enc = encodeCall(opts.contract, opts.fn, opts.named);
  if (Number(readView(id, "timelock_eta", ["--id", enc.id])) === 0) {
    throw new Error(`timelock: no pending proposal ${enc.id} for ${opts.contract}.${opts.fn}; propose it first`);
  }
  invokeContract(id, opts.fn, namedToFlags(opts.named));
  console.log(`  [execute] ${opts.contract}.${opts.fn}  id ${enc.id}`);
  return enc;
}

export async function timelockCancel(opts: TimelockCallOptions): Promise<EncodedCall & { acting: Acting }> {
  const { id } = await contractId(opts.manifest, opts.contract);
  const enc = encodeCall(opts.contract, opts.fn, opts.named);
  const acting = actingFor([{ label: opts.contract, id }], "timelock-cancel");
  acting.call(id, opts.contract, "cancel_action", ["--id", enc.id], `${opts.contract}.cancel_action(${enc.id})  (${opts.fn})`, true);
  acting.report(true);
  return { ...enc, acting };
}
