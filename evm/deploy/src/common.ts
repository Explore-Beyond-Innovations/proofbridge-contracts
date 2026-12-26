import { ethers } from "ethers";
import * as path from "path";
import { fileURLToPath } from "url";
import { batchDir, buildBatch, earlierBatches, writeBatch, type SafeCall } from "./safe-batch.js";
import { TIMELOCKED } from "./contracts-table.js";

export { ADMIN_BEARING, TIMELOCKED } from "./contracts-table.js";

/** Two addresses, or 32-byte paddings of them, compared without regard to case. */
export function sameAddress(a: unknown, b: unknown): boolean {
  return String(a).toLowerCase() === String(b).toLowerCase();
}

/** A node's refusal of a log query for its size: too many blocks, or too many results. */
export function rangeRefused(err: unknown): boolean {
  const e = err as { message?: string; info?: unknown; error?: unknown };
  return /range|limit|too (many|large|wide|big)|exceed|more than/i.test(`${e?.message ?? ""} ${JSON.stringify(e?.info ?? "")} ${JSON.stringify(e?.error ?? "")}`);
}

/** NATIVE_TOKEN_ADDRESS from contracts/evm/src/{OrderPortal,AdManager}.sol — native token sentinel. */
export const EVM_NATIVE_TOKEN_ADDRESS =
  "0xEeeeeEeeeEeEeeEeEeEeeEEEeeeeEeeeeeeeEEeE" as const;

/** Resolve `contracts/evm/` from anywhere inside `contracts/evm/deploy/`. */
export function evmRoot(): string {
  const here = path.dirname(fileURLToPath(import.meta.url));
  return path.resolve(here, "..", "..");
}

/** Foundry output dir. Defaults to contracts/evm/out; override via EVM_OUT_DIR (bundle). */
export function artifactsDir(): string {
  return process.env.EVM_OUT_DIR ?? path.join(evmRoot(), "out");
}

export function deploymentsDir(): string {
  return (
    process.env.EVM_DEPLOYMENTS_DIR ?? path.join(evmRoot(), "deployments")
  );
}

export function requireEnv(name: string): string {
  const v = process.env[name];
  if (!v) throw new Error(`env ${name} is required`);
  return v;
}

export function envOrDefault(name: string, fallback: string): string {
  const v = process.env[name];
  return v && v.length > 0 ? v : fallback;
}

/** Zero-pad a 20-byte EVM address to 32 bytes (`0x` + 64 hex). */
export function evmAddressToBytes32(addr: string): string {
  const clean = addr.replace(/^0x/i, "").toLowerCase();
  if (clean.length !== 40) {
    throw new Error(`expected 20-byte EVM address, got 0x${clean}`);
  }
  return "0x" + "0".repeat(24) + clean;
}

/** Local nonce counter seeded from `pending` — sidesteps ethers' `latest`-based race on shared-key wallets. */
export class NonceTracker {
  private counter = 0;
  private initialized = false;

  constructor(private readonly signer: ethers.Wallet) {}

  async init(): Promise<void> {
    this.counter = await this.signer.getNonce("pending");
    this.initialized = true;
  }

  next(): number {
    if (!this.initialized) throw new Error("NonceTracker used before init()");
    return this.counter++;
  }
}

export async function connect(
  rpcUrl: string,
  privateKey: string,
): Promise<{
  provider: ethers.JsonRpcProvider;
  signer: ethers.Wallet;
  nonces: NonceTracker;
  chainId: bigint;
  address: string;
}> {
  const provider = new ethers.JsonRpcProvider(rpcUrl);
  const signer = new ethers.Wallet(privateKey, provider);
  const nonces = new NonceTracker(signer);
  await nonces.init();
  const network = await provider.getNetwork();
  const address = await signer.getAddress();
  return { provider, signer, nonces, chainId: network.chainId, address };
}

/** #586: the delay an admin handover waits, in seconds (`TIMELOCK_DELAY` on chain). */
export const TIMELOCK_DELAY_S = 86_400n;

/** #586: a call under the delay: proposed by this run, or waiting out an earlier proposal. */
export interface PendingCall {
  label: string;
  to: string;
  fn: string;
  args: string[];
  /** `keccak256` of the calldata: the proposal id. */
  id: string;
  /** Unix seconds from which anyone may execute it. */
  eta: string;
  proposedNow: boolean;
}

/**
 * #586: the addresses among `contracts` whose delay is active, read from chain. A contract built
 * before the delay existed has no `timelockActive()`, so it reads as not timelocked.
 */
export async function timelockedOf(
  contracts: { artifact: string; address: string }[],
  attach: (address: string, file: string, name: string) => ethers.Contract,
): Promise<string[]> {
  const out: string[] = [];
  for (const c of contracts) {
    if (!TIMELOCKED.has(c.artifact)) continue;
    try {
      if (await attach(c.address, c.artifact, c.artifact).getFunction("timelockActive")()) out.push(c.address);
    } catch {
      // pre-#586 bytecode: no delay to respect
    }
  }
  return out;
}

/** One call the CLI would have made, for the admin to make instead (#424). */
export interface DescribedCall {
  label: string;
  to: string;
  fn: string;
  args: string[];
  /** ABI-encoded calldata, ready for a multisig transaction builder. */
  data: string;
}

const show = (v: unknown): string =>
  typeof v === "bigint" ? v.toString() : Array.isArray(v) ? `[${v.map(show).join(", ")}]` : String(v);

/**
 * The CLI acts while it is the admin and describes when it is not (#424).
 *
 * Every wiring call goes through `call`. The decision is **per contract**: a call to a contract
 * whose admin is the signer is sent; a call to one whose admin is someone else — it was handed
 * over — is recorded with its calldata and printed at the end for the admin to make, and the
 * command exits 2 so no script mistakes "described" for "done". A contract deployed in this run has
 * the deployer as admin and is always sendable, whatever happened to the others. Which contracts
 * are foreign is decided up front, from `admin()` on chain, before the first transaction.
 */
export class Acting {
  readonly described: DescribedCall[] = [];
  /** #586: calls on a timelocked contract that were proposed, or are waiting out their delay. */
  readonly pending: PendingCall[] = [];
  /** Safe Transaction Builder files `report` wrote, one per address that has to make the calls. */
  readonly batchFiles: string[] = [];
  private readonly foreign: Set<string>;
  private readonly timelocked: Set<string>;
  private readonly batchable: { from: string; chainId: bigint; call: SafeCall }[] = [];

  /**
   * @param foreign addresses whose `admin()` is not the signer (lower-cased or not; compared case-insensitively).
   * @param timelocked addresses whose 24-hour delay is active (#586): a call to one is proposed, and
   *   sent only once its proposal is ripe — re-running the command after the delay executes it.
   * @param actors who has to make a described call, by contract address; default: its `admin()`.
   */
  constructor(
    foreign: Iterable<string>,
    private readonly nonces: NonceTracker,
    private readonly tag: string,
    timelocked: Iterable<string> = [],
    private readonly actors: ReadonlyMap<string, string> = new Map(),
  ) {
    this.foreign = new Set([...foreign].map((a) => a.toLowerCase()));
    this.timelocked = new Set([...timelocked].map((a) => a.toLowerCase()));
  }

  private async describe(contract: ethers.Contract, label: string, to: string, fn: string, args: unknown[], shown: unknown[]): Promise<void> {
    this.described.push({ label, to, fn, args: shown.map(show), data: contract.interface.encodeFunctionData(fn, args) });
    const from = this.actors.get(to.toLowerCase()) ?? String(await contract.getFunction("admin")());
    const chainId = (await (contract.runner as ethers.Signer).provider!.getNetwork()).chainId;
    this.batchable.push({ from, chainId, call: { to, fragment: contract.interface.getFunction(fn)!, args } });
  }

  /** Whether a call to `address` would be sent. */
  canSendTo(address: string): boolean {
    return !this.foreign.has(address.toLowerCase());
  }

  /** True when every contract this command touches is the signer's. */
  get allMine(): boolean {
    return this.foreign.size === 0;
  }

  /**
   * §17: a setter the contract takes only while its timelock is off (the dispute links, the escrow
   * appenders). On an activated contract it can never run, so the run stops here.
   */
  async setupOnly(contract: ethers.Contract, label: string, fn: string, args: unknown[], line: string): Promise<boolean> {
    const to = await contract.getAddress();
    if (this.timelocked.has(to.toLowerCase())) {
      throw new Error(`${line}: ${label} ${to} is activated, and ${fn} is fixed at activation. Deploy a fresh ${label} alongside the new escrows.`);
    }
    return this.call(contract, label, fn, args, line);
  }

  /**
   * Send `fn(args)` on `contract`, or describe it. Returns whether it was sent. `instant` marks a
   * brake (a call the contract runs without the delay, such as a tightening): never proposed.
   */
  async call(
    contract: ethers.Contract,
    label: string,
    fn: string,
    args: unknown[],
    line: string,
    instant = false,
  ): Promise<boolean> {
    const to = await contract.getAddress();
    if (!instant && this.timelocked.has(to.toLowerCase())) return this.callTimelocked(contract, label, fn, args, line, to);
    if (!this.canSendTo(to)) {
      await this.describe(contract, label, to, fn, args, args);
      console.log(`  [describe] ${line}`);
      return false;
    }
    const tx = await contract.getFunction(fn)(...args, { nonce: this.nonces.next() });
    await tx.wait();
    console.log(`  [${this.tag}] ${line}`);
    return true;
  }

  /**
   * #586: the delay is active on `to`. A ripe proposal for this exact call is executed (anyone may);
   * a younger one is reported with its time; none is proposed (or, when the signer is not the admin,
   * the `proposeAction` is described for the admin). Returns whether the setter itself ran.
   */
  private async callTimelocked(
    contract: ethers.Contract,
    label: string,
    fn: string,
    args: unknown[],
    line: string,
    to: string,
  ): Promise<boolean> {
    const data = contract.interface.encodeFunctionData(fn, args);
    const id = ethers.keccak256(data);
    const eta = BigInt(await contract.getFunction("timelockEta")(id));
    if (eta !== 0n) {
      const now = BigInt((await (contract.runner as ethers.Signer).provider!.getBlock("latest"))!.timestamp);
      if (now >= eta) {
        const tx = await contract.getFunction(fn)(...args, { nonce: this.nonces.next() });
        await tx.wait();
        console.log(`  [execute] ${line}`);
        return true;
      }
      this.pending.push({ label, to, fn, args: args.map(show), id, eta: eta.toString(), proposedNow: false });
      console.log(`  [pending] ${line} - executable from ${new Date(Number(eta) * 1000).toISOString()}`);
      return false;
    }
    if (!this.canSendTo(to)) {
      await this.describe(contract, label, to, "proposeAction", [data], [data]);
      console.log(`  [describe] propose ${line}`);
      return false;
    }
    const tx = await contract.getFunction("proposeAction")(data, { nonce: this.nonces.next() });
    const { blockNumber } = (await tx.wait())!;
    // The contract picks the delay from the setter (24 hours, or 7 days), so its own answer is the one to print.
    const ready = BigInt(await contract.getFunction("timelockEta")(id, { blockTag: blockNumber }));
    this.pending.push({ label, to, fn, args: args.map(show), id, eta: ready.toString(), proposedNow: true });
    console.log(`  [propose] ${line} - executable from ${new Date(Number(ready) * 1000).toISOString()}`);
    return false;
  }

  /** Print what the admin has to do. Nothing to print means everything was sent (or already set). */
  report(): void {
    if (this.pending.length > 0) {
      console.log(
        `\n[${this.tag}] ${this.pending.length} call(s) are under the admin delay; re-run this command after their time to execute them:`,
      );
      for (const p of this.pending) {
        console.log(`  ${p.label}.${p.fn}(${p.args.join(", ")})  id ${p.id}  from ${new Date(Number(p.eta) * 1000).toISOString()}`);
      }
    }
    if (this.described.length === 0) return;
    console.log(
      `\n[${this.tag}] the signer is not the admin, so nothing was sent. The admin has to make these ${this.described.length} call(s):`,
    );
    for (const d of this.described) {
      console.log(`  ${d.label}.${d.fn}(${d.args.join(", ")})\n    to:   ${d.to}\n    data: ${d.data}`);
    }
    this.writeBatches();
  }

  /** One Safe Transaction Builder file per address that has to make the described calls. */
  private writeBatches(): void {
    const byFrom = new Map<string, { from: string; chainId: bigint; calls: SafeCall[] }>();
    for (const b of this.batchable) {
      const k = b.from.toLowerCase();
      if (!byFrom.has(k)) byFrom.set(k, { from: b.from, chainId: b.chainId, calls: [] });
      byFrom.get(k)!.calls.push(b.call);
    }
    for (const g of byFrom.values()) {
      const earlier = earlierBatches(g.from, g.chainId);
      if (earlier.length > 0) {
        console.warn(
          `[${this.tag}] WARNING: ${batchDir()} already holds ${earlier.length} batch(es) for ${g.from}: ${earlier.join(", ")}. ` +
            `If one has not been executed, execute or delete it before this one: a call made twice reverts the whole second batch.`,
        );
      }
      const batch = buildBatch({ chainId: g.chainId, safe: g.from, name: `ProofBridge ${this.tag}`, calls: g.calls });
      const file = writeBatch(batch, this.tag, byFrom.size > 1 ? `-${g.from.slice(2, 10).toLowerCase()}` : "");
      this.batchFiles.push(file);
      console.log(`[${this.tag}] Safe Transaction Builder batch for ${g.from} (${g.calls.length} call(s)): ${file}`);
      for (const tx of batch.transactions) {
        if (tx.data) console.log(`  [raw data] ${tx.to}: a tuple argument; check it against the decoded call above`);
      }
    }
  }
}

export interface HeldAdmin {
  label: string;
  address: string;
  admin: string;
  /** `pendingAdmin()`: a nomination not yet accepted, or the zero address. */
  pendingAdmin: string;
}

/**
 * Who holds admin on each of `contracts`, read from chain. `attach` is `attachContract` from
 * artifacts.ts, passed in so this file stays free of the artifact loader.
 */
export async function adminsOf(
  contracts: { label: string; artifact: string; address: string }[],
  attach: (address: string, file: string, name: string) => ethers.Contract,
): Promise<HeldAdmin[]> {
  const held: HeldAdmin[] = [];
  for (const c of contracts) {
    const contract = attach(c.address, c.artifact, c.artifact);
    held.push({
      label: c.label,
      address: c.address,
      admin: String(await contract.getFunction("admin")()),
      pendingAdmin: String(await contract.getFunction("pendingAdmin")()),
    });
  }
  return held;
}

/** The addresses among `held` whose admin is not `me`; logs them. Empty means the signer holds all. */
export function foreignAdmins(me: string, held: HeldAdmin[], command: string): string[] {
  const foreign = held.filter((h) => !sameAddress(h.admin, me));
  if (foreign.length > 0) {
    console.warn(
      `[${command}] the signer ${me} is not the admin of: ${foreign.map((h) => `${h.label} (admin ${h.admin})`).join(", ")}. ` +
        `Calls to those will be described, not sent.`,
    );
  }
  return foreign.map((h) => h.address);
}

/**
 * The manifest's `admin` block, from what the chain answered (H3 of the #424 review: the manifest
 * is a claim, the chain is the fact). Every reused contract agreeing on one address makes that
 * address `current`; if it is the recorded nominee, the handover is recorded as accepted. Contracts
 * that disagree keep the old block, with a warning. Nothing reused means everything deployed in
 * this run has `deployer` as admin.
 */
export function adminBlockFromChain(
  existing: { current: string; pending?: string; nominatedAt?: string; acceptedAt?: string } | undefined,
  held: HeldAdmin[],
  deployer: string,
  command: string,
): { current: string; pending?: string; nominatedAt?: string; acceptedAt?: string } {
  if (held.length === 0) return existing ?? { current: deployer };
  const admins = new Set(held.map((h) => h.admin.toLowerCase()));
  if (admins.size !== 1) {
    console.warn(`[${command}] the reused contracts disagree about their admin; the manifest's admin block is left as it was`);
    return existing ?? { current: deployer };
  }
  const current = held[0]!.admin;
  if (existing && sameAddress(existing.current, current)) return existing;
  if (existing?.pending && sameAddress(existing.pending, current)) {
    return { current, acceptedAt: new Date().toISOString() };
  }
  return { current };
}
