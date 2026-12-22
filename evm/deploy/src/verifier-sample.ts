import { ethers } from "ethers";
import { readManifest } from "@proofbridge/deployment-manifest";
import { requireEnv } from "./common.js";
import { getAbi } from "./artifacts.js";
import { manifestPath } from "./manifest.js";
import { verifierSample } from "./one-registry.js";
import { GENESIS_ROOT } from "./deploy-core.js";

/**
 * The sample a root verifier is put back with, rebuilt from a past payout.
 *
 * `setRootVerifier(chainId, verifier, sampleRoot, sampleEnvelope)` takes a root the escrow already
 * paid a trade under and the envelope it handed its root verifier for that payout. This reads one
 * past `unlock` transaction, rebuilds that envelope byte for byte, checks it the way the setter will,
 * and prints it as the `VERIFIER_SAMPLE_<ESCROW>_<peer>` setting `link` and `deploy` read. It reads
 * the chain only: no key, no transaction.
 */

/** The envelope's first word, as the escrows write it (`RequestAuth.ENVELOPE_VERSION`). */
export const ENVELOPE_VERSION = 1;
/** The order leg pins no slot (`RequestAuth.UNPINNED`). */
export const UNPINNED = 0xffffffff;
// The root every book holds from the start is never a sample: the deploy checks' own GENESIS_ROOT.
export { GENESIS_ROOT };
/** Blocks per log query unless `--log-page` says otherwise: hosted nodes cap the range of one query. */
export const LOG_PAGE = 2000;

export const ESCROWS = {
  // `side` is the leg the escrow names in its envelope; `peerField` the order's source chain for it.
  AdManager: { key: "adManager", side: 1, peerField: "orderChainId", opened: "OrderLocked" },
  OrderPortal: { key: "orderPortal", side: 0, peerField: "adChainId", opened: "OrderCreated" },
} as const;
export type EscrowName = keyof typeof ESCROWS;

/** What the escrow vouches for in one unlock, field for field. */
export interface EnvelopeFields {
  settlementSigner: string;
  bridger: string;
  orderHash: string;
  pinnedSlot: number;
  altSlot: number;
  /** When the leg opened on this chain, unix seconds. */
  openedAt: bigint;
  nullifierHash: string;
  side: number;
  prevRoot: string;
  cosigData: string;
}

/** The envelope as `RequestAuth.rootEnvelope` encodes it. */
export function rootEnvelope(f: EnvelopeFields): string {
  return ethers.AbiCoder.defaultAbiCoder().encode(
    ["uint8", "bytes32", "bytes32", "bytes32", "uint32", "uint32", "uint64", "bytes32", "uint8", "bytes32", "bytes"],
    [ENVELOPE_VERSION, f.settlementSigner, f.bridger, f.orderHash, f.pinnedSlot, f.altSlot, f.openedAt, f.nullifierHash, f.side, f.prevRoot, f.cosigData],
  );
}

export interface SampleOptions {
  rpcUrl?: string;
  /** Path to this chain's manifest. Defaults to deployments/<chainId>.json. */
  manifest?: string;
  escrow: string;
  /** The source chain whose verifier the sample is for. */
  peer: string;
  /** The past unlock to rebuild. Without it, the most recent usable one is looked for. */
  tx?: string;
  /** A verifier about to be wired: it must accept the sample too. */
  candidate?: string;
  /** Where the event search stops going back. Default: the MerkleManager's deploy block. */
  fromBlock?: bigint;
  /** Blocks per log query (default LOG_PAGE); halved when the node refuses the range. */
  logPage?: number;
}

/** One past unlock, read back from the chain. */
export interface PastUnlock {
  tx: string;
  block: number;
  root: string;
  fields: EnvelopeFields;
  envelope: string;
}

/** What the chain says about a rebuilt sample. `null` is "no such verifier"; "reverted" a call that failed. */
export interface SampleChecks {
  escrow: EscrowName;
  peer: bigint;
  root: string;
  inBook: boolean;
  wired: string | null;
  wiredSays: boolean | "reverted" | null;
  candidate: string | null;
  candidateSays: boolean | "reverted" | null;
}

export interface Sample extends PastUnlock {
  escrow: EscrowName;
  peer: bigint;
  /** The setting's name and value, as `verifierSample` reads them. */
  name: string;
  value: string;
  checks: SampleChecks;
}

/** Why a verifier may refuse a real past payout. Stated, not diagnosed: the tool cannot tell which. */
export const KEY_NOTE =
  "A verifier judges both parties' keys as they stood when the order opened. A key pruned from the registry since then, " +
  "or a verifier that reads another registry, no longer passes this payout; this tool cannot tell which. Try a more recent payout.";

const iso = (s: bigint) => new Date(Number(s) * 1000).toISOString();
const same = (a: string, b: string) => a.toLowerCase() === b.toLowerCase();

/** Why this sample cannot be used, or undefined when it can. Each line is one fact read from the chain. */
export function whyNot(c: SampleChecks): string | undefined {
  if (same(c.root, GENESIS_ROOT)) {
    return `the payout was made under the genesis root ${c.root}: every book holds it from the start, and the escrow never takes it as a sample`;
  }
  if (!c.inBook) return `${c.escrow} does not hold root ${c.root} in its book for chain ${c.peer} (isRootAccepted is false)`;
  if (!c.wired && !c.candidate) {
    return `${c.escrow} has no root verifier for chain ${c.peer} (the route is paused or was never wired) and no --candidate was named: there is no verifier to show the sample to`;
  }
  for (const [what, addr, says] of [
    ["the verifier wired now", c.wired, c.wiredSays],
    ["the candidate verifier", c.candidate, c.candidateSays],
  ] as const) {
    if (!addr || says === true) continue;
    const how = says === "reverted" ? "does not answer isRootValid (the call reverts)" : "answers no to this root and envelope";
    return `${what}, ${addr}, ${how}. ${KEY_NOTE}`;
  }
  return undefined;
}

function hash32(v: string, what: string): string {
  if (!ethers.isHexString(v, 32)) throw new Error(`verifier-sample: ${what} must be 32 bytes of hex (0x…), got ${v}`);
  return v.toLowerCase();
}

async function open(opts: SampleOptions) {
  if (!(opts.escrow in ESCROWS)) throw new Error(`verifier-sample: --escrow is AdManager or OrderPortal, got "${opts.escrow}"`);
  const name = opts.escrow as EscrowName;
  if (!/^\d+$/.test(opts.peer)) throw new Error(`verifier-sample: --peer must be a chain id (decimal), got ${opts.peer}`);
  if (opts.candidate !== undefined && !ethers.isAddress(opts.candidate)) throw new Error(`verifier-sample: --candidate is not an address: ${opts.candidate}`);
  const tx = opts.tx === undefined ? undefined : hash32(opts.tx, "--tx");
  const size = opts.logPage ?? LOG_PAGE;
  if (!Number.isInteger(size) || size < 1) throw new Error(`verifier-sample: --log-page must be a whole number of blocks, 1 or more, got ${opts.logPage}`);
  const provider = new ethers.JsonRpcProvider(opts.rpcUrl ?? requireEnv("EVM_RPC_URL"), undefined, { staticNetwork: true, cacheTimeout: -1 });
  const chainId = (await provider.getNetwork()).chainId;
  const file = opts.manifest ?? manifestPath(chainId);
  const manifest = await readManifest(file);
  if (manifest.chain.kind !== "EVM" || BigInt(manifest.chain.chainId) !== chainId) {
    throw new Error(`verifier-sample: ${file} is for ${manifest.chain.kind} chain ${manifest.chain.chainId}, connected to ${chainId}`);
  }
  const escrow = new ethers.Contract(manifest.contracts[ESCROWS[name].key].address, getAbi(name, name), provider);
  const fromBlock = opts.fromBlock ?? BigInt(manifest.contracts.merkleManager.deployBlock ?? "0");
  // The page is shared by every search of the run: once halved for this node, it stays halved.
  return { provider, name, escrow, peer: BigInt(opts.peer), tx, fromBlock, page: { size } };
}

type Ctx = Awaited<ReturnType<typeof open>>;
/** The chain a run reads, for a caller that makes the checks itself. */
export const sampleContext = open;

/** A node's refusal of a log query for its size: too many blocks, or too many results. */
function rangeRefused(err: unknown): boolean {
  const e = err as { message?: string; info?: unknown; error?: unknown };
  return /range|limit|too (many|large|wide|big)|exceed|more than/i.test(`${e?.message ?? ""} ${JSON.stringify(e?.info ?? "")} ${JSON.stringify(e?.error ?? "")}`);
}

/**
 * The escrow's events matching `filter` between blocks `lo` and `hi`, newest first, a page of blocks
 * at a time, so the caller can stop at the first one it wants. A page the node refuses is halved.
 */
async function* logsBack(ctx: Ctx, filter: ethers.ContractEventName, lo: number, hi: number): AsyncGenerator<ethers.Log> {
  for (let end = hi; end >= lo; ) {
    const start = Math.max(lo, end - ctx.page.size + 1);
    let logs: ethers.Log[];
    try {
      logs = await ctx.escrow.queryFilter(filter, start, end);
    } catch (err) {
      if (start === end || !rangeRefused(err)) throw err;
      ctx.page.size = Math.ceil((end - start + 1) / 2);
      continue;
    }
    yield* logs.sort((a, b) => b.blockNumber - a.blockNumber || b.index - a.index);
    end = start - 1;
  }
}

/** Before `b` in the chain's order. */
const before = (a: { blockNumber: number; index: number }, b: { blockNumber: number; index: number }) =>
  a.blockNumber < b.blockNumber || (a.blockNumber === b.blockNumber && a.index < b.index);

/**
 * Read one past unlock and rebuild the envelope the escrow built for it. The call's arguments come
 * from the transaction; the rest is what the escrow read from its own order record at that moment:
 * when the leg opened (the block of its `OrderLocked` / `OrderCreated` event) and, on the AdManager,
 * the pinned slot and the slot a re-pin left behind (`orders()` and `OrderRepinned`).
 */
export async function readUnlock(ctx: Ctx, txHash: string): Promise<PastUnlock> {
  const { provider, name, escrow, peer } = ctx;
  const fromBlock = Number(ctx.fromBlock);
  const address = await escrow.getAddress();
  const [tx, receipt] = await Promise.all([provider.getTransaction(txHash), provider.getTransactionReceipt(txHash)]);
  if (!tx || !receipt) throw new Error(`verifier-sample: transaction ${txHash} is not on this chain (or not mined yet)`);
  if (receipt.status !== 1) throw new Error(`verifier-sample: transaction ${txHash} reverted: nothing was paid by it`);
  const unlock = escrow.interface.getFunction("unlock")!;
  // The arguments are read from the transaction's own input: a call made through another contract is not followed.
  if (!tx.to || !same(tx.to, address) || ethers.dataSlice(tx.data, 0, 4) !== unlock.selector) {
    throw new Error(
      `verifier-sample: transaction ${txHash} is not a direct call of ${name}.unlock on ${address} (it calls ${tx.to ?? "no contract"}, selector ${ethers.dataSlice(tx.data, 0, 4)}). ` +
        "A payout made through another contract (a smart account, a batch) cannot be read by this tool; name a payout sent straight to the escrow",
    );
  }
  const [params, nullifierHash, targetRoot, prevRoot, , cosigData] = escrow.interface.decodeFunctionData(unlock, tx.data);
  const source = BigInt(params[ESCROWS[name].peerField]);
  if (source !== peer) throw new Error(`verifier-sample: transaction ${txHash} paid an order from chain ${source}, not chain ${peer}`);

  const unlocked = escrow.interface.getEvent("OrderUnlocked")!;
  const log = receipt.logs.find((l) => same(l.address, address) && l.topics[0] === unlocked.topicHash && l.topics[3] === String(nullifierHash).toLowerCase());
  if (!log) throw new Error(`verifier-sample: transaction ${txHash} has no OrderUnlocked event from ${name} for its nullifier`);
  const orderHash = log.topics[1]!;

  // When the leg opened: the escrow stored the block time of the transaction that opened it.
  const openedFilter = name === "AdManager" ? escrow.filters.OrderLocked!(null, orderHash) : escrow.filters.OrderCreated!(orderHash);
  // An order opens once, so the newest such event before the payout is its opening.
  let opened: ethers.Log | undefined;
  for await (const l of logsBack(ctx, openedFilter, fromBlock, receipt.blockNumber)) {
    if (before(l, log)) {
      opened = l;
      break;
    }
  }
  if (!opened) {
    throw new Error(
      `verifier-sample: found no ${ESCROWS[name].opened} event for order ${orderHash}: looked back from the payout's block ${receipt.blockNumber} to block ${fromBlock} ` +
        `(${Math.max(0, receipt.blockNumber - fromBlock + 1)} blocks); it is needed to know when the order opened (pass --from-block <n> at or before the order's opening block)`,
    );
  }
  const openedAt = BigInt((await provider.getBlock(opened.blockNumber))!.timestamp);

  let pinnedSlot: number = UNPINNED;
  let altSlot: number = UNPINNED;
  if (name === "AdManager") {
    // One re-pin per order at most, and none after the payout: the record's pin is the one the unlock read.
    pinnedSlot = Number((await escrow.getFunction("orders")(orderHash))[3]);
    altSlot = pinnedSlot;
    for await (const l of logsBack(ctx, escrow.filters.OrderRepinned!(orderHash), opened.blockNumber, receipt.blockNumber)) {
      if (!before(l, log)) continue;
      const [, fromSlot, toSlot] = (l as ethers.EventLog).args;
      if (Number(toSlot) !== pinnedSlot) throw new Error(`verifier-sample: order ${orderHash} was re-pinned to slot ${toSlot} but its record pins ${pinnedSlot}`);
      altSlot = Number(fromSlot);
      break;
    }
  }
  const fields: EnvelopeFields = {
    settlementSigner: String(params.adSettlementSigner),
    bridger: String(params.bridger),
    orderHash,
    pinnedSlot,
    altSlot,
    openedAt,
    nullifierHash: String(nullifierHash),
    side: ESCROWS[name].side,
    prevRoot: String(prevRoot),
    cosigData: String(cosigData),
  };
  return { tx: txHash, block: receipt.blockNumber, root: String(targetRoot).toLowerCase(), fields, envelope: rootEnvelope(fields) };
}

async function ask(provider: ethers.Provider, verifier: string, peer: bigint, root: string, envelope: string): Promise<boolean | "reverted"> {
  const v = new ethers.Contract(verifier, ["function isRootValid(uint256,bytes32,bytes) view returns (bool)"], provider);
  try {
    return Boolean(await v.getFunction("isRootValid")(peer, root, envelope));
  } catch {
    return "reverted";
  }
}

/** The checks the setter will make, made now: the root is in the book, and each verifier accepts the pair. */
export async function checkSample(ctx: Ctx, u: PastUnlock, candidate?: string): Promise<SampleChecks> {
  const { provider, name, escrow, peer } = ctx;
  const wiredAddr = String(await escrow.getFunction("rootVerifier")(peer));
  const wired = wiredAddr === ethers.ZeroAddress ? null : wiredAddr;
  const cand = candidate ? ethers.getAddress(candidate) : null;
  return {
    escrow: name,
    peer,
    root: u.root,
    inBook: Boolean(await escrow.getFunction("isRootAccepted")(peer, u.root)),
    wired,
    wiredSays: wired ? await ask(provider, wired, peer, u.root, u.envelope) : null,
    candidate: cand,
    candidateSays: cand ? await ask(provider, cand, peer, u.root, u.envelope) : null,
  };
}

async function sampleOf(ctx: Ctx, txHash: string, candidate?: string): Promise<Sample> {
  const u = await readUnlock(ctx, txHash);
  const checks = await checkSample(ctx, u, candidate);
  const refusal = whyNot(checks);
  if (refusal) throw new Error(`verifier-sample: ${refusal}; nothing was printed`);
  const name = `VERIFIER_SAMPLE_${ctx.name.toUpperCase()}_${ctx.peer}`;
  const value = `${u.root}:${u.envelope}`;
  // Read back through the settings' own parser: what is printed is what `link` and `deploy` will send.
  const [root, envelope] = verifierSample(ctx.name, ctx.peer, { [name]: value });
  if (root !== u.root || envelope !== u.envelope) throw new Error(`verifier-sample: ${name} does not read back as the sample built`);
  return { ...u, escrow: ctx.name, peer: ctx.peer, name, value, checks };
}

/** How many past payouts `--latest` tries, newest first. */
export const LATEST_TRIES = 20;

/**
 * Rebuild a sample from a past unlock, check it, and return it as the setting `link` and `deploy`
 * read. Throws, with nothing usable, when the transaction is not a payout of this escrow from this
 * chain, the root is the genesis root or not in the book, or a verifier does not accept it.
 * Without `tx`, the roots that joined the book for the peer are tried, newest first.
 */
export async function verifierSampleFrom(opts: SampleOptions): Promise<Sample> {
  const ctx = await open(opts);
  let sample: Sample | undefined;
  if (ctx.tx) {
    sample = await sampleOf(ctx, ctx.tx, opts.candidate);
  } else {
    // Each root that joined the book did so in the payout that first paid under it. Newest first,
    // stopping at the first usable one.
    const [lo, head] = [Number(ctx.fromBlock), await ctx.provider.getBlockNumber()];
    const looked = `looked back from block ${head} to block ${lo} (${Math.max(0, head - lo + 1)} blocks)`;
    const tried = new Set<string>();
    const failed: string[] = [];
    for await (const l of logsBack(ctx, ctx.escrow.filters.RootAccepted!(ctx.peer), lo, head)) {
      if (tried.has(l.transactionHash)) continue;
      tried.add(l.transactionHash);
      try {
        sample = await sampleOf(ctx, l.transactionHash, opts.candidate);
        break;
      } catch (err) {
        failed.push(`  ${l.transactionHash}: ${(err as Error).message.replace(/^verifier-sample: /, "")}`);
      }
      if (tried.size >= LATEST_TRIES) break;
    }
    if (tried.size === 0) {
      throw new Error(`verifier-sample: ${ctx.name} has no RootAccepted event for chain ${ctx.peer}: ${looked}. No trade has paid on this route in that span, so there is no sample; nothing was printed`);
    }
    if (failed.length > 0) console.error(`[verifier-sample] payouts tried and not usable, newest first:\n${failed.join("\n")}`);
    if (!sample) throw new Error(`verifier-sample: none of the ${tried.size} most recent payouts from chain ${ctx.peer} gives a usable sample (${looked}); nothing was printed`);
  }
  const f = sample.fields;
  const said = (addr: string | null, what: string) => (addr ? `  ${what} ${addr}: accepts it` : `  ${what}: none`);
  // The account of it goes to stderr, so stdout holds the setting alone.
  console.error(
    [
      `[verifier-sample] ${sample.escrow} ${await ctx.escrow.getAddress()}, source chain ${sample.peer}`,
      `  payout:      ${sample.tx} (block ${sample.block})`,
      `  order:       ${f.orderHash}`,
      `  root:        ${sample.root} (in the book, not the genesis root)`,
      `  opened at:   ${f.openedAt} (${iso(f.openedAt)})`,
      `  slots:       ${f.pinnedSlot === UNPINNED ? "none pinned (the order leg)" : `pinned ${f.pinnedSlot}, also accepted ${f.altSlot}`}`,
      `  envelope:    ${ethers.dataLength(sample.envelope)} bytes, version ${ENVELOPE_VERSION}`,
      said(sample.checks.wired, "verifier wired now"),
      said(sample.checks.candidate, "candidate verifier"),
      "  Checked now. A key pruned later can still make the verifier refuse it when the setter runs.",
    ].join("\n"),
  );
  console.log(`${sample.name}=${sample.value}`);
  return sample;
}
