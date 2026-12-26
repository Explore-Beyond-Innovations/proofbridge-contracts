import { ethers } from "ethers";
import { readManifest, type ChainDeploymentManifest } from "@proofbridge/deployment-manifest";
import { Acting, connect, rangeRefused, requireEnv, sameAddress, type NonceTracker } from "./common.js";
import { REQUIRED_TIMELOCKED, TIMELOCK_CONTRACTS, type TimelockContract } from "./contracts-table.js";
import { attachContract } from "./artifacts.js";
import { manifestPath, writeManifest } from "./manifest.js";

/**
 * The 24-hour admin delay (#586), operated by hand.
 *
 * The contracts in `TIMELOCK_CONTRACTS` carry it (on the BLSKeyRegistry only the trust-granting
 * setters wait; revocations stay instant). Before `activate` their setters are
 * the admin's, instantly: that is how `deploy` and `link` configure a fresh chain. `activate` closes
 * that setup window for good, on every one of them. After it, a change is `propose`d (admin), waits
 * its delay (24 hours; 7 days for the key registry, the appender list and a root verifier change on a live route; 24 hours to put a root verifier back on a paused route), and is `execute`d by anyone with exactly the proposed arguments; the admin may `cancel` it
 * before then. A proposal expires 14 days after it ripens, and an admin handover voids the old
 * admin's pending proposals; either way, propose again. `deploy` and `link` already do this on their
 * own for what they wire: on a contract whose delay is on they propose, and a re-run after the delay
 * executes. A contract `deploy` adds to a chain already activated is activated in the same run.
 */

export { TIMELOCK_CONTRACTS, type TimelockContract };

export interface TimelockOptions {
  rpcUrl?: string;
  privateKey?: string;
  /** Path to this chain's manifest. Defaults to deployments/<chainId>.json. */
  manifest?: string;
}

/** One call under the delay: the contract by name, the setter, and its arguments as ethers takes them. */
export interface TimelockCall {
  contract: TimelockContract;
  fn: string;
  args: unknown[];
}

export async function openChain(opts: TimelockOptions) {
  const rpcUrl = opts.rpcUrl ?? requireEnv("EVM_RPC_URL");
  const privateKey = opts.privateKey ?? requireEnv("EVM_ADMIN_PRIVATE_KEY");
  const { signer, nonces, chainId, provider, address: me } = await connect(rpcUrl, privateKey);
  const path = opts.manifest ?? manifestPath(chainId);
  const manifest = await readManifest(path);
  if (manifest.chain.kind !== "EVM" || BigInt(manifest.chain.chainId) !== chainId) {
    throw new Error(`timelock: ${path} is for ${manifest.chain.kind} chain ${manifest.chain.chainId}, connected to ${chainId}`);
  }
  const contractOf = (name: TimelockContract): ethers.Contract => {
    const entry = manifest.contracts[TIMELOCK_CONTRACTS[name]];
    if (!entry) throw new Error(`timelock: the manifest has no ${name}`);
    return attachContract(entry.address, name, name, signer);
  };
  return { signer, nonces, provider, path, manifest, contractOf, me };
}

/**
 * Admin calls are sent while the signer is the admin; for a contract handed to someone else (a
 * Safe) they are described and written as a Safe Transaction Builder batch, and the command exits 2.
 */
export async function actingFor(contracts: ethers.Contract[], me: string, nonces: NonceTracker, tag: string): Promise<Acting> {
  const foreign: string[] = [];
  for (const c of contracts) {
    if (!sameAddress(await c.getFunction("admin")(), me)) foreign.push(await c.getAddress());
  }
  return new Acting(foreign, nonces, tag);
}

function assertName(name: string): asserts name is TimelockContract {
  if (!(name in TIMELOCK_CONTRACTS)) {
    throw new Error(`timelock: unknown contract "${name}"; one of ${Object.keys(TIMELOCK_CONTRACTS).join(", ")}`);
  }
}

/** The proposal id of a call: `keccak256` of its calldata, as the contract keys it. */
export function proposalId(contract: ethers.Contract, fn: string, args: unknown[]): { data: string; id: string } {
  const data = contract.interface.encodeFunctionData(fn, args);
  return { data, id: ethers.keccak256(data) };
}

/** The longest a proposal can still run after it was made: the longest delay (7 days), then 14 days. */
export const PROPOSAL_LIFETIME_S = 21 * 86_400;
/** Blocks per log query to start with; halved when the node refuses the range. */
const LOG_PAGE = 50_000;

/**
 * Every log of `address` from the last `seconds`, oldest first. Proposals are kept by id only, so
 * the logs are the one place a waiting one can be found. The first block is searched for by its time.
 */
export async function logsSince(provider: ethers.Provider, address: string, seconds: number): Promise<ethers.Log[]> {
  const latest = (await provider.getBlock("latest"))!;
  const cutoff = latest.timestamp - seconds;
  let lo = 0;
  let hi = latest.number;
  while (lo < hi) {
    const mid = Math.floor((lo + hi) / 2);
    const block = await provider.getBlock(mid);
    if (!block) throw new Error(`timelock: the node has no block ${mid}; the waiting proposals cannot be listed from it`);
    if (block.timestamp < cutoff) lo = mid + 1;
    else hi = mid;
  }
  const out: ethers.Log[] = [];
  let size = LOG_PAGE;
  for (let start = lo; start <= latest.number; ) {
    const end = Math.min(latest.number, start + size - 1);
    try {
      out.push(...(await provider.getLogs({ address, fromBlock: start, toBlock: end })));
    } catch (err) {
      if (start === end || !rangeRefused(err)) throw err;
      size = Math.ceil((end - start + 1) / 2);
      continue;
    }
    start = end + 1;
  }
  return out.sort((a, b) => a.blockNumber - b.blockNumber || a.index - b.index);
}

/**
 * Whether each contract's delay is on. A contract still in setup on a chain the manifest records as
 * activated (a later deploy added it and it was never switched on) is flagged.
 */
export async function timelockStatus(opts: TimelockOptions): Promise<Record<string, boolean>> {
  const { manifest, contractOf } = await openChain(opts);
  const out: Record<string, boolean> = {};
  for (const name of Object.keys(TIMELOCK_CONTRACTS) as TimelockContract[]) {
    if (!manifest.contracts[TIMELOCK_CONTRACTS[name]]) continue;
    out[name] = Boolean(await contractOf(name).getFunction("timelockActive")());
    const flag = !out[name] && manifest.timelock ? "  <-- the chain is activated; run `timelock activate --confirm`" : "";
    console.log(`  ${name}: ${out[name] ? "delay on" : "setup (no delay)"}${flag}`);
  }
  return out;
}

/** The required contracts a non-local manifest lacks; it cannot be activated without them. */
function missingOutsideLocal(manifest: ChainDeploymentManifest): string[] {
  if (manifest.meta.env === "local") return [];
  return REQUIRED_TIMELOCKED.filter((n) => !manifest.contracts[TIMELOCK_CONTRACTS[n]]);
}

/**
 * Switch the delay on, for good, on every contract that carries it (admin). Idempotent: a contract
 * already on is skipped. Outside local, a manifest missing a required one is refused before anything is
 * sent. Throws (the CLI exits non-zero) naming every contract that failed to activate; the manifest
 * records the time only once every one of them is on.
 */
export async function timelockActivate(opts: TimelockOptions): Promise<{ activated: string[]; acting: Acting }> {
  const { nonces, manifest, path, contractOf, me } = await openChain(opts);
  const missing = missingOutsideLocal(manifest);
  if (missing.length > 0) {
    throw new Error(`timelock activate: the ${manifest.meta.env} manifest ${path} has no ${missing.join(", ")}; nothing was sent`);
  }
  const activated: string[] = [];
  const failed: string[] = [];
  const todo: [TimelockContract, ethers.Contract][] = [];
  for (const name of Object.keys(TIMELOCK_CONTRACTS) as TimelockContract[]) {
    if (!manifest.contracts[TIMELOCK_CONTRACTS[name]]) continue;
    const c = contractOf(name);
    if (await c.getFunction("timelockActive")()) {
      console.log(`  [skip] ${name}: delay already on`);
      continue;
    }
    todo.push([name, c]);
  }
  const acting = await actingFor(todo.map(([, c]) => c), me, nonces, "timelock");
  for (const [name, c] of todo) {
    try {
      if (await acting.call(c, name, "activateTimelock", [], `${name}.activateTimelock()`, true)) activated.push(name);
    } catch (err) {
      failed.push(name);
      console.error(`  [timelock] ${name}.activateTimelock() failed: ${err}`);
    }
  }
  acting.report();
  if (failed.length > 0) {
    throw new Error(`timelock activate: ${failed.join(", ")} failed to activate and keep instant setters; fix and re-run`);
  }
  if (acting.described.length > 0) return { activated, acting };
  if (!manifest.timelock) {
    (manifest as ChainDeploymentManifest).timelock = { activatedAt: new Date().toISOString() };
    await writeManifest(path, manifest);
  }
  return { activated, acting };
}

/** Propose a call (admin). Returns its id and the earliest time anyone may execute it (0 when only described). */
export async function timelockPropose(opts: TimelockOptions & TimelockCall): Promise<{ id: string; eta: bigint; acting: Acting }> {
  assertName(opts.contract);
  const { nonces, contractOf, me } = await openChain(opts);
  const c = contractOf(opts.contract);
  const { data, id } = proposalId(c, opts.fn, opts.args);
  const acting = await actingFor([c], me, nonces, "timelock-propose");
  const line = `${opts.contract}.proposeAction(${opts.fn}(${opts.args.map(String).join(", ")}))  id ${id}`;
  const sent = await acting.call(c, opts.contract, "proposeAction", [data], line, true);
  acting.report();
  const eta = sent ? BigInt(await c.getFunction("timelockEta")(id)) : 0n;
  if (sent) console.log(`  [propose] executable from ${new Date(Number(eta) * 1000).toISOString()}`);
  return { id, eta, acting };
}

/** Execute a ripe proposal (anyone): the setter itself, with exactly the proposed arguments. */
export async function timelockExecute(opts: TimelockOptions & TimelockCall): Promise<{ id: string }> {
  assertName(opts.contract);
  const { nonces, provider, contractOf } = await openChain(opts);
  const c = contractOf(opts.contract);
  const { id } = proposalId(c, opts.fn, opts.args);
  const eta = BigInt(await c.getFunction("timelockEta")(id));
  if (eta === 0n) throw new Error(`timelock: no pending proposal ${id} for ${opts.contract}.${opts.fn}; propose it first`);
  const now = BigInt((await provider.getBlock("latest"))!.timestamp);
  if (now < eta) {
    throw new Error(`timelock: ${opts.contract}.${opts.fn} is executable from ${new Date(Number(eta) * 1000).toISOString()}; nothing was sent`);
  }
  await (await c.getFunction(opts.fn)(...opts.args, { nonce: nonces.next() })).wait();
  console.log(`  [execute] ${opts.contract}.${opts.fn}(${opts.args.map(String).join(", ")})  id ${id}`);
  return { id };
}

/** Cancel a pending proposal (admin). */
export async function timelockCancel(opts: TimelockOptions & TimelockCall): Promise<{ id: string; acting: Acting }> {
  assertName(opts.contract);
  const { nonces, contractOf, me } = await openChain(opts);
  const c = contractOf(opts.contract);
  const { id } = proposalId(c, opts.fn, opts.args);
  const acting = await actingFor([c], me, nonces, "timelock-cancel");
  await acting.call(c, opts.contract, "cancelAction", [id], `${opts.contract}.cancelAction(${id})  (${opts.fn})`, true);
  acting.report();
  return { id, acting };
}
