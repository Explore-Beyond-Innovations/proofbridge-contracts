import { scValToNative, xdr } from "@stellar/stellar-sdk";
import { readManifest } from "@proofbridge/deployment-manifest";
import { network, stellarQuiet } from "./stellar-cli.js";
import { decodeEnvelope } from "./xdr-batch.js";
import { sampleFlags } from "./escrow-chain.js";

/**
 * The sample a root verifier is put back with, rebuilt from a past payout (the EVM twin is
 * evm/deploy/src/verifier-sample.ts).
 *
 * `set_root_verifier(chain_id, module, sample_root, sample_envelope)` takes a root the escrow already
 * paid a trade under and the envelope it handed its root verifier for that payout. This reads one
 * past `unlock` transaction, rebuilds that envelope byte for byte, checks it the way the setter will,
 * and prints it as the `ROOT_VERIFIER_SAMPLE_ROOT` / `ROOT_VERIFIER_SAMPLE_ENVELOPE` settings `link`
 * and `deploy` read. It reads the chain only: no key is used, nothing is sent.
 */

/** The envelope's first byte, as the escrows write it (`cross_contract::ENVELOPE_VERSION`). */
export const ENVELOPE_VERSION = 1;
/** The order leg pins no slot (`cross_contract::UNPINNED`). */
export const UNPINNED = 0xffffffff;
/** The root every book holds from the start (`genesis::GENESIS_ROOT`): never a sample. */
export const GENESIS_ROOT = "5fbfdbec8c629594bf300aff643a7692f34e36f10ec807d82dadd3b165e14d9f";

export const ESCROWS = {
  // `side` is the leg the escrow names in its envelope; `peerField` the order's source chain for it.
  AdManager: { key: "adManager", side: 1, peerField: "order_chain_id" },
  OrderPortal: { key: "orderPortal", side: 0, peerField: "ad_chain_id" },
} as const;
export type EscrowName = keyof typeof ESCROWS;

/** What the escrow vouches for in one unlock, field for field. Bytes are hex, no 0x. */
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

const be = (v: bigint | number, bytes: number) => BigInt(v).toString(16).padStart(bytes * 2, "0");

/** The envelope as `cross_contract::is_root_valid` packs it: fixed-width fields, then the co-signature bytes. */
export function rootEnvelope(f: EnvelopeFields): string {
  return [
    be(ENVELOPE_VERSION, 1),
    f.settlementSigner,
    f.bridger,
    f.orderHash,
    be(f.pinnedSlot, 4),
    be(f.altSlot, 4),
    be(f.openedAt, 8),
    f.nullifierHash,
    be(f.side, 1),
    f.prevRoot,
    f.cosigData,
  ].join("");
}

export interface SampleOptions {
  manifest: string;
  escrow: string;
  /** The source chain whose verifier the sample is for. */
  peer: string;
  /** The past unlock to rebuild (transaction hash). */
  tx: string;
  /** A verifier about to be wired: it must accept the sample too. */
  candidate?: string;
}

/** One past unlock, read back from the chain. */
export interface PastUnlock {
  tx: string;
  root: string;
  fields: EnvelopeFields;
  envelope: string;
}

/** What the chain says about a rebuilt sample. `null` is "no such verifier"; "failed" a call that did not answer. */
export interface SampleChecks {
  escrow: EscrowName;
  peer: string;
  root: string;
  inBook: boolean;
  wired: string | null;
  wiredSays: boolean | "failed" | null;
  candidate: string | null;
  candidateSays: boolean | "failed" | null;
}

export interface Sample extends PastUnlock {
  escrow: EscrowName;
  peer: string;
  /** The two settings, as `sampleFlags` reads them. */
  settings: { ROOT_VERIFIER_SAMPLE_ROOT: string; ROOT_VERIFIER_SAMPLE_ENVELOPE: string };
  checks: SampleChecks;
}

/** Why a verifier may refuse a real past payout. Stated, not diagnosed: the tool cannot tell which. */
export const KEY_NOTE =
  "A verifier judges both parties' keys as they stood when the order opened. A key pruned from the registry since then, " +
  "or a verifier that reads another registry, no longer passes this payout; this tool cannot tell which. Try a more recent payout.";

const iso = (s: bigint) => new Date(Number(s) * 1000).toISOString();

/** Why this sample cannot be used, or undefined when it can. Each line is one fact read from the chain. */
export function whyNot(c: SampleChecks): string | undefined {
  if (c.root === GENESIS_ROOT) {
    return `the payout was made under the genesis root ${c.root}: every book holds it from the start, and the escrow never takes it as a sample`;
  }
  if (!c.inBook) return `${c.escrow} does not hold root ${c.root} in its book for chain ${c.peer} (is_root_accepted is false)`;
  if (!c.wired && !c.candidate) {
    return `${c.escrow} has no root verifier for chain ${c.peer} (the route is paused or was never wired) and no --candidate was named: there is no verifier to show the sample to`;
  }
  for (const [what, id, says] of [
    ["the verifier wired now", c.wired, c.wiredSays],
    ["the candidate verifier", c.candidate, c.candidateSays],
  ] as const) {
    if (!id || says === true) continue;
    const how = says === "failed" ? "does not answer is_root_valid (the call fails)" : "answers no to this root and envelope";
    return `${what}, ${id}, ${how}. ${KEY_NOTE}`;
  }
  return undefined;
}

const hex = (v: unknown, bytes: number | undefined, what: string): string => {
  if (!(v instanceof Uint8Array) || (bytes !== undefined && v.length !== bytes)) throw new Error(`verifier-sample: the payout's ${what} is not ${bytes ?? "a run of"} bytes`);
  return Buffer.from(v).toString("hex");
};

/** A read-only contract call, unechoed: the last line the CLI prints is the return value as JSON. */
function view(contractId: string, fn: string, args: string[]): unknown {
  const out = stellarQuiet([
    "contract", "invoke", "--id", contractId, "--source-account", process.env.STELLAR_SOURCE_ACCOUNT ?? "admin",
    "--network", network(), "--send", "no", "--", fn, ...args,
  ]);
  return JSON.parse(out.split("\n").filter(Boolean).pop() ?? "null");
}

interface EventJson {
  contract_id?: string | null;
  body?: { v0?: { topics?: { symbol?: string; bytes?: string }[]; data?: { vec?: { bytes?: string }[] } } };
}

/**
 * Read one past unlock and rebuild the envelope the escrow built for it. The call's arguments come
 * from the transaction; the order hash from its `ord_unlck` event; the rest is the order record the
 * escrow read at that moment (`get_order`): when the leg opened and, on the AdManager, the pinned
 * slot and the slot a re-pin left behind. A paid order's record no longer changes.
 */
export function readUnlock(name: EscrowName, escrow: string, peer: string, tx: string): PastUnlock {
  const net = network();
  let envelope: string;
  let result: { result?: Record<string, unknown> };
  try {
    envelope = stellarQuiet(["tx", "fetch", "envelope", "--hash", tx, "--network", net, "--output", "xdr"]).split("\n").filter(Boolean).pop() ?? "";
    result = JSON.parse(stellarQuiet(["tx", "fetch", "result", "--hash", tx, "--network", net, "--output", "json"]));
  } catch (err) {
    const e = err as { stderr?: unknown; message?: string };
    const why = typeof e.stderr === "string" && e.stderr.trim() ? e.stderr.trim().split("\n").pop() : e.message;
    throw new Error(
      `verifier-sample: transaction ${tx} could not be read from the "${net}" RPC (${why}). ` +
        "An RPC keeps transactions for a limited time (often 7 days); an older payout needs an RPC with longer history",
    );
  }
  if (!envelope || !result.result || !Object.keys(result.result).some((k) => k.endsWith("success"))) {
    throw new Error(`verifier-sample: transaction ${tx} did not succeed (${Object.keys(result.result ?? {}).join(", ") || "no result"}): nothing was paid by it`);
  }
  let call: ReturnType<typeof decodeEnvelope>;
  try {
    call = decodeEnvelope(envelope);
  } catch (err) {
    throw new Error(`verifier-sample: transaction ${tx} cannot be read as a plain transaction (${(err as Error).message}); name a payout sent straight to the escrow`);
  }
  // The arguments are read from the transaction's own call: a payout made through another contract is not followed.
  if (call.ops !== 1 || call.contractId !== escrow || call.fn !== "unlock" || !call.args) {
    throw new Error(
      `verifier-sample: transaction ${tx} is not a direct call of ${name}.unlock on ${escrow} (it calls ${call.fn ?? call.type} on ${call.contractId ?? "no contract"}). ` +
        "A payout made through another contract cannot be read by this tool; name a payout sent straight to the escrow",
    );
  }
  const args = xdr.ScVal.fromXdr(call.args, "base64");
  const [params, nullifier, targetRoot, prevRoot, , cosig] = (args.type === "scvVec" ? (args.vec ?? []) : []).map((v) => scValToNative(v)) as unknown[];
  if (!params || typeof params !== "object" || cosig === undefined) throw new Error(`verifier-sample: transaction ${tx} does not carry unlock's six arguments`);
  const p = params as Record<string, unknown>;
  const source = String(p[ESCROWS[name].peerField]);
  if (source !== peer) throw new Error(`verifier-sample: transaction ${tx} paid an order from chain ${source}, not chain ${peer}`);
  const nullifierHash = hex(nullifier, 32, "nullifier");

  const events = JSON.parse(stellarQuiet(["tx", "fetch", "events", "--hash", tx, "--network", net, "--output", "json"])) as { contract_events?: EventJson[][] };
  const unlocked = (events.contract_events ?? []).flat().find((e) => {
    const b = e.body?.v0;
    return e.contract_id === escrow && b?.topics?.[0]?.symbol === "ord_unlck" && b.data?.vec?.[1]?.bytes === nullifierHash;
  });
  const orderHash = unlocked?.body?.v0?.topics?.[1]?.bytes;
  if (!orderHash) throw new Error(`verifier-sample: transaction ${tx} has no ord_unlck event from ${name} for its nullifier`);

  const order = view(escrow, "get_order", ["--order_hash", orderHash]) as { locked_at?: string | number; pinned_slot?: number; prev_slot?: number; repinned?: boolean } | null;
  const openedAt = BigInt(String(order?.locked_at ?? 0));
  if (openedAt === 0n) throw new Error(`verifier-sample: ${name} holds no record of order ${orderHash} (get_order has no opening time)`);
  const ad = name === "AdManager";
  const pinnedSlot = ad ? Number(order!.pinned_slot) : UNPINNED;
  const fields: EnvelopeFields = {
    settlementSigner: hex(p.ad_settlement_signer, 32, "settlement signer"),
    bridger: hex(p.bridger, 32, "bridger"),
    orderHash,
    pinnedSlot,
    // A re-pin moved the pin and kept the slot pinned at the lock beside it.
    altSlot: ad && order!.repinned ? Number(order!.prev_slot) : pinnedSlot,
    openedAt,
    nullifierHash,
    side: ESCROWS[name].side,
    prevRoot: hex(prevRoot, 32, "older root"),
    cosigData: hex(cosig, undefined, "co-signature data"),
  };
  return { tx, root: hex(targetRoot, 32, "root"), fields, envelope: rootEnvelope(fields) };
}

function ask(verifier: string, peer: string, root: string, envelope: string): boolean | "failed" {
  try {
    return view(verifier, "is_root_valid", ["--source_chain_id", peer, "--root", root, "--metadata", envelope]) === true;
  } catch {
    return "failed";
  }
}

/** The checks the setter will make, made now: the root is in the book, and each verifier accepts the pair. */
export function checkSample(name: EscrowName, escrow: string, peer: string, u: PastUnlock, candidate?: string): SampleChecks {
  const wired = (view(escrow, "root_verifier", ["--chain_id", peer]) as string | null) ?? null;
  const cand = candidate ?? null;
  return {
    escrow: name,
    peer,
    root: u.root,
    inBook: view(escrow, "is_root_accepted", ["--chain_id", peer, "--root", u.root]) === true,
    wired,
    wiredSays: wired ? ask(wired, peer, u.root, u.envelope) : null,
    candidate: cand,
    candidateSays: cand ? ask(cand, peer, u.root, u.envelope) : null,
  };
}

/**
 * Rebuild a sample from a past unlock, check it, and return it as the settings `link` and `deploy`
 * read. Throws, with nothing usable, when the transaction is not a payout of this escrow from this
 * chain, the root is the genesis root or not in the book, or a verifier does not accept it.
 */
export async function verifierSampleFrom(opts: SampleOptions): Promise<Sample> {
  if (!(opts.escrow in ESCROWS)) throw new Error(`verifier-sample: --escrow is AdManager or OrderPortal, got "${opts.escrow}"`);
  const name = opts.escrow as EscrowName;
  if (!/^\d+$/.test(opts.peer)) throw new Error(`verifier-sample: --peer must be a chain id (decimal), got ${opts.peer}`);
  const tx = opts.tx.replace(/^0x/, "").toLowerCase();
  if (!/^[0-9a-f]{64}$/.test(tx)) throw new Error(`verifier-sample: --tx must be a transaction hash (32 bytes of hex), got ${opts.tx}`);
  if (opts.candidate !== undefined && !/^C[A-Z2-7]{55}$/.test(opts.candidate)) throw new Error(`verifier-sample: --candidate must be a contract id (C…), got ${opts.candidate}`);
  const m = await readManifest(opts.manifest);
  if (m.chain.kind !== "STELLAR") throw new Error(`verifier-sample: ${opts.manifest} is not a Stellar manifest`);
  const escrow = m.contracts[ESCROWS[name].key].address;

  const u = readUnlock(name, escrow, opts.peer, tx);
  const checks = checkSample(name, escrow, opts.peer, u, opts.candidate);
  const refusal = whyNot(checks);
  if (refusal) throw new Error(`verifier-sample: ${refusal}; nothing was printed`);
  const settings = { ROOT_VERIFIER_SAMPLE_ROOT: u.root, ROOT_VERIFIER_SAMPLE_ENVELOPE: u.envelope };
  // Read back through the settings' own parser: what is printed is what `link` and `deploy` will send.
  const flags = sampleFlags(settings);
  if (flags[1] !== u.root || flags[3] !== u.envelope) throw new Error("verifier-sample: the settings do not read back as the sample built");

  const f = u.fields;
  const said = (id: string | null, what: string) => (id ? `  ${what} ${id}: accepts it` : `  ${what}: none`);
  const module = checks.candidate ?? checks.wired;
  // The account of it goes to stderr, so stdout holds the two settings alone.
  console.error(
    [
      `[verifier-sample] ${name} ${escrow}, source chain ${opts.peer}`,
      `  payout:      ${u.tx}`,
      `  order:       ${f.orderHash}`,
      `  root:        ${u.root} (in the book, not the genesis root)`,
      `  opened at:   ${f.openedAt} (${iso(f.openedAt)})`,
      `  slots:       ${f.pinnedSlot === UNPINNED ? "none pinned (the order leg)" : `pinned ${f.pinnedSlot}, also accepted ${f.altSlot}`}`,
      `  envelope:    ${u.envelope.length / 2} bytes, version ${ENVELOPE_VERSION}`,
      said(checks.wired, "verifier wired now"),
      said(checks.candidate, "candidate verifier"),
      "  Checked now. A key pruned later can still make the verifier refuse it when the setter runs.",
      `  The two settings are read for BOTH escrows by link and deploy, and this sample is ${name}'s alone.`,
      `  For this escrow only: timelock propose --contract ${name} --fn set_root_verifier --args`,
      `    '${JSON.stringify({ chain_id: opts.peer, module, sample_root: u.root, sample_envelope: "<ROOT_VERIFIER_SAMPLE_ENVELOPE>" })}'`,
    ].join("\n"),
  );
  console.log(`ROOT_VERIFIER_SAMPLE_ROOT=${settings.ROOT_VERIFIER_SAMPLE_ROOT}\nROOT_VERIFIER_SAMPLE_ENVELOPE=${settings.ROOT_VERIFIER_SAMPLE_ENVELOPE}`);
  return { ...u, escrow: name, peer: opts.peer, settings, checks };
}
