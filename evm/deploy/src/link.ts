import { ethers } from "ethers";
import {
  readManifest,
  type ChainDeploymentManifest,
  type RouteTiming,
  type DisputeParams,
  type TokenBondConfig,
  TokenBondConfigSchema,
  duplicatePairKeys,
} from "@proofbridge/deployment-manifest";
import { Acting, adminsOf, connect, foreignAdmins, requireEnv, timelockedOf, type DescribedCall, type PendingCall } from "./common.js";
import { attachContract } from "./artifacts.js";
import { allPeers, assertOneRegistry, checkPeers, verifierPath, verifierRegistry, verifierSample, type EscrowWiring } from "./one-registry.js";
import { assertSettleBondPairOnChain } from "./settle-bond-pair.js";
import { manifestPath, writeManifest } from "./manifest.js";

export interface LinkOptions {
  rpcUrl?: string;
  privateKey?: string;
  /** Path to this chain's own manifest. Defaults to deployments/<chainId>.json. */
  localManifest?: string;
  /** Path to the peer chain's manifest. Required. */
  peerManifest: string;
  /**
   * Wire the local CounterpartyVerifier as the root-auth module for the peer
   * chain (setRootVerifier on both escrows). This ENFORCES the BLS co-sign
   * gate on every unlock referencing the peer chain - only enable once the
   * relayer submits real cosigData. Default false (transitional pre-auth).
   */
  /** Ignored: the root gate is always wired. Kept so old callers still parse. */
  enforceBls?: boolean;
}

export interface LinkResult {
  localChainId: string;
  peerChainId: string;
  chainTxs: number;
  routeTxs: number;
  /** Calls the signer could not make because the admin was handed over; empty when all were sent. */
  described: DescribedCall[];
  /** #586: calls under the 24-hour delay, proposed by this run or still waiting; re-run after them. */
  pending: PendingCall[];
}

/** Wires setPeerEscrow + setTokenRoute on this chain's AdManager + OrderPortal from the peer manifest. Idempotent. */
export async function link(opts: LinkOptions): Promise<LinkResult> {
  const rpcUrl = opts.rpcUrl ?? requireEnv("EVM_RPC_URL");
  const privateKey = opts.privateKey ?? requireEnv("EVM_ADMIN_PRIVATE_KEY");
  const { signer, nonces, chainId } = await connect(rpcUrl, privateKey);

  const localPath = opts.localManifest ?? manifestPath(chainId);
  const local = await readManifest(localPath);
  const peer = await readManifest(opts.peerManifest);

  if (local.chain.kind !== "EVM") {
    throw new Error(
      `link: local manifest ${localPath} has kind=${local.chain.kind}, expected EVM`,
    );
  }
  if (BigInt(local.chain.chainId) !== chainId) {
    throw new Error(
      `link: connected chainId=${chainId} does not match local manifest chainId=${local.chain.chainId}`,
    );
  }

  console.log(
    `[evm-link] local=${local.chain.name}(${local.chain.chainId}) ↔ peer=${peer.chain.name}(${peer.chain.chainId}, kind=${peer.chain.kind})`,
  );

  const adManager = attachContract(
    local.contracts.adManager.address,
    "AdManager",
    "AdManager",
    signer,
  );
  const orderPortal = attachContract(
    local.contracts.orderPortal.address,
    "OrderPortal",
    "OrderPortal",
    signer,
  );

  const peerChainId = BigInt(peer.chain.chainId);

  // Every clock and dispute param is read before anything is sent: a missing one refuses the link up front.
  routeTimingFromEnv(local.meta.env);
  if (local.contracts.disputeManager) disputeParamsFromEnv(local.meta.env);
  assertPeerCompatible(local, peer);
  // Every routed token's dispute bond, decided and printed before anything is sent: outside local every route gets one.
  const namedBonds = tokenBondsFromEnv();
  const bondPlan = local.contracts.disputeManager
    ? routeBondPlan(
        local.tokens.filter((t) => peer.tokens.some((p) => p.pairKey === t.pairKey)),
        namedBonds,
        local.meta.env,
      )
    : [];
  const tokenBonds = Object.fromEntries(bondPlan.map((b) => [b.pairKey, b.config]));
  for (const b of bondPlan) console.log(bondLine(b));
  // The module link wires below is only usable if the escrow calls `settleBond` under the selector
  // the module dispatches: both from one build, read from the chain before anything is sent.
  if (local.contracts.disputeManager) {
    await assertSettleBondPairOnChain(
      signer.provider!,
      {
        adManager: local.contracts.adManager.address,
        orderPortal: local.contracts.orderPortal.address,
        disputeManager: local.contracts.disputeManager.address,
      },
      "link",
    );
  }

  const registryOf = async (v: string): Promise<string> =>
    String(await attachContract(v, "CounterpartyVerifier", "CounterpartyVerifier", signer).getFunction("registry")());
  const sameHex = (a: unknown, b: string) =>
    String(a).toLowerCase() === b.toLowerCase();

  // Who holds admin on what this command configures, read before anything is sent. After a
  // handover the signer is not the admin, and every call below is described, not sent (#424).
  const me = await signer.getAddress();
  const toConfigure = [
    { label: "AdManager", artifact: "AdManager", address: local.contracts.adManager.address },
    { label: "OrderPortal", artifact: "OrderPortal", address: local.contracts.orderPortal.address },
    ...(local.contracts.disputeManager ? [{ label: "DisputeManager", artifact: "DisputeManager", address: local.contracts.disputeManager.address }] : []),
  ];
  const held = await adminsOf(toConfigure, (a, f, n) => attachContract(a, f, n, signer));
  // #586: on a contract whose delay is on, every call below is proposed, and sent by a later run.
  const timelocked = await timelockedOf(toConfigure, (a, f, n) => attachContract(a, f, n, signer));
  const acting = new Acting(foreignAdmins(me, held, "evm-link"), nonces, "link", timelocked);
  // A section of the manifest is written only when its value is on chain — already there, or
  // sent by this run. A described call was not made, so the section it would have set stays as
  // it was: what the manifest says was set has to have been.
  const record = async () => writeManifest(localPath, local);

  // ── Chain-level linking ────────────────────────────────────────────
  // Local adManager accepts from peer orderPortal; local orderPortal accepts
  // from peer adManager. Every write is check-first: state already on-chain
  // is skipped, never resent.
  let chainTxs = 0;

  {
    const cur = await adManager.getFunction("peerEscrow")(peerChainId);
    if (sameHex(cur, peer.contracts.orderPortal.addressBytes32)) {
      console.log(`  [skip] AdManager.setPeerEscrow(${peerChainId}) already set`);
    } else {
      if (await acting.call(adManager, "AdManager", "setPeerEscrow", [peerChainId, peer.contracts.orderPortal.addressBytes32],
        `AdManager.setPeerEscrow(${peerChainId}, peerOrderPortal=${peer.contracts.orderPortal.address})`)) chainTxs++;
    }
  }
  {
    const cur = await orderPortal.getFunction("peerEscrow")(peerChainId);
    if (sameHex(cur, peer.contracts.adManager.addressBytes32)) {
      console.log(`  [skip] OrderPortal.setPeerEscrow(${peerChainId}) already set`);
    } else {
      if (await acting.call(orderPortal, "OrderPortal", "setPeerEscrow", [peerChainId, peer.contracts.adManager.addressBytes32],
        `OrderPortal.setPeerEscrow(${peerChainId}, peerAdManager=${peer.contracts.adManager.address})`)) chainTxs++;
    }
  }

  // ── Root-auth module (module C) ───────────────────────────────────
  // Always wired: pre-auth is gone (1.5i), so an escrow with no root verifier for a peer can never
  // settle an unlock from it. `--enforce-bls` / ENFORCE_BLS are accepted and ignored.
  {
    const verifierEntry = local.contracts.counterpartyVerifier;
    if (!verifierEntry) {
      throw new Error(
        "link: local manifest has no counterpartyVerifier, so no unlock could settle - redeploy core first",
      );
    }
    // #464/#465: never wire a verifier that does not answer registry() or reads another registry.
    assertOneRegistry(
      String(await adManager.getFunction("keyRegistry")()),
      await verifierRegistry(registryOf, verifierEntry.address, "link"),
      "link",
    );
    for (const [name, escrow] of [
      ["AdManager", adManager],
      ["OrderPortal", orderPortal],
    ] as const) {
      const cur = await escrow.getFunction("rootVerifier")(peerChainId);
      if (sameHex(cur, verifierEntry.address)) {
        console.log(`  [skip] ${name}.setRootVerifier(${peerChainId}) already set`);
        continue;
      }
      const sample = verifierSample(name, peerChainId);
      console.log(`  [verifier] ${name} peer ${peerChainId}: ${verifierPath(sample[0])}`);
      if (await acting.call(escrow, name, "setRootVerifier", [peerChainId, verifierEntry.address, ...sample],
        `${name}.setRootVerifier(${peerChainId}, ${verifierEntry.address}) - BLS gate ENFORCED for peer roots`)) chainTxs++;
    }
  }

  // #465 (46-2): whatever was wired for this peer, reads the
  // AdManager's registry.
  {
    const escrows: EscrowWiring[] = ([["AdManager", adManager], ["OrderPortal", orderPortal]] as const).map(
      ([name, c]) => ({
        name,
        rootVerifier: async (peer: string) => String(await c.getFunction("rootVerifier")(peer)),
        setRootVerifier: async () => false, // link wires above; here it only reads
        wiredChains: async () => (await c.getFunction("wiredChains")()).map((x: bigint) => x.toString()),
      }),
    );
    await checkPeers({
      escrows,
      // #466: this peer and every other the escrows say they wired.
      peers: await allPeers([peerChainId.toString()], escrows, "link"),
      escrowRegistry: String(await adManager.getFunction("keyRegistry")()),
      registryOf,
      where: "link",
    });
  }

  // ── Termination clocks for the peer route ──
  // ROUTE_{MIN_WINDOW,BUFFER}_S. Local deploys default to the smallest
  // legal clocks; anywhere else every variable must be set explicitly — a
  // forgotten clock must not ship a default and record it as intended. Timing is versioned on
  // chain: each write is a new version (the first creates version 1) and orders already open keep
  // theirs, so the comparison is against the current version only.
  {
    const timing = routeTimingFromEnv(local.meta.env);
    let onChain = true;
    for (const [name, escrow] of [
      ["AdManager", adManager],
      ["OrderPortal", orderPortal],
    ] as const) {
      const version = await escrow.getFunction("timingVersion")(peerChainId);
      const cur = await escrow.getFunction("routeTimingAt")(peerChainId, version);
      const same =
        BigInt(version) !== 0n &&
        BigInt(cur[0]) === BigInt(timing.minWindow) &&
        BigInt(cur[1]) === BigInt(timing.buffer);
      if (same) {
        console.log(`  [skip] ${name}.setRouteTiming(${peerChainId}) already set`);
        continue;
      }
      if (await acting.call(escrow, name, "setRouteTiming",
        [peerChainId, [timing.minWindow, timing.buffer]],
        `${name}.setRouteTiming(${peerChainId}, minWindow=${timing.minWindow}s buffer=${timing.buffer}s)`)) chainTxs++;
      else onChain = false;
    }
    if (onChain) {
      local.routeTiming[peerChainId.toString()] = timing;
      await record();
    }
  }

  // ── Dispute module: the route's params (2.3g) ──
  // Both edges (escrow → module, module → escrow) are wired by deploy and fixed at activation
  // (§17); link only checks them, so a half-wired module never reaches the params.
  if (local.contracts.disputeManager) {
    const moduleAddr = local.contracts.disputeManager.address;
    const disputeManager = attachContract(
      moduleAddr,
      "DisputeManager",
      "DisputeManager",
      signer,
    );
    // Both escrows: each takes objections to its own refund request.
    for (const [name, escrow] of [
      ["AdManager", adManager],
      ["OrderPortal", orderPortal],
    ] as const) {
      const escrowAddr = await escrow.getAddress();
      const toModule = sameHex(await escrow.getFunction("disputeManager")(), moduleAddr);
      const toEscrow = await disputeManager.getFunction("isEscrow")(escrowAddr);
      if (!toModule || !toEscrow) {
        throw new Error(
          `link: the dispute module ${moduleAddr} and the ${name} ${escrowAddr} are not wired both ways ` +
            `(escrow → module ${toModule}, module → escrow ${toEscrow}); deploy wires them during setup (§17). Re-run deploy.`,
        );
      }
      console.log(`  [check] ${name} ↔ DisputeManager wired both ways`);
    }

    // DISPUTE_{CHALLENGE_PERIOD_S,BOND_FLOOR}. Same rule as the clocks: local
    // deploys get the smallest legal values, anywhere else every variable is explicit, because a
    // bond that silently defaults is a bond nobody chose. The floor is the whole bond: one flat
    // amount per route, in this chain's wrapped native.
    const params = disputeParamsFromEnv(local.meta.env);
    const cur = await disputeManager.getFunction("disputeParams")(peerChainId);
    const same =
      BigInt(cur[0]) === BigInt(params.challengePeriod) &&
      BigInt(cur[1]) === BigInt(params.bondFloor);
    let onChain = same;
    if (onChain) {
      console.log(`  [skip] DisputeManager.setDisputeParams(${peerChainId}) already set`);
    } else {
      onChain = await acting.call(disputeManager, "DisputeManager", "setDisputeParams",
        [peerChainId, [params.challengePeriod, params.bondFloor]],
        `DisputeManager.setDisputeParams(${peerChainId}, challengePeriod=${params.challengePeriod}s bondFloor=${params.bondFloor})`);
      if (onChain) chainTxs++;
    }
    if (onChain) {
      local.disputeParams[peerChainId.toString()] = params;
      await record();
    }
  } else {
    console.log("  [link] no DisputeManager in the local manifest; disputes stay unavailable on this chain");
  }

  // ── Per-pair token routes (two directions per pairKey) ────────────
  //
  // `pairKey` is the deployer's claim that the two sides are the SAME underlying asset, and the
  // protocol relies on it rather than checking it: an order carries one `amount`, the counterpart
  // figure is a power-of-ten decimal rescale, and nothing prices one token against the other. A
  // pairKey shared by two different assets settles them 1:1 and silently mis-pays — and re-opens
  // risk 01 F4, whose rate floor was withdrawn *because* routes are same-asset (design 01 §1.3).
  //
  // Same-asset is not machine-checkable across chains: WXLM and XLM are one asset under two
  // symbols. What is checkable is that the claim is well formed, and this is the moment it is being
  // made, with both manifests in hand. A duplicate key is the plausible way a wrong pairing
  // arrives, and `find` below would silently route whichever row came first.
  for (const [side, m] of [["local", local], ["peer", peer]] as const) {
    const dupes = duplicatePairKeys(m.tokens);
    if (dupes.length) {
      throw new Error(
        `link: the ${side} manifest uses pairKey ${dupes.map((d) => `"${d}"`).join(", ")} more than once — ` +
          `a pairKey names one asset, and routing would pick one of the rows arbitrarily`,
      );
    }
  }

  let routeTxs = 0;
  for (const localTok of local.tokens) {
    const peerTok = peer.tokens.find((t) => t.pairKey === localTok.pairKey);
    if (!peerTok) {
      console.warn(
        `  [skip] no peer token for pairKey="${localTok.pairKey}" — skipping`,
      );
      continue;
    }

    // Direction A: local is ad-side. Both escrows share one signature now:
    // setTokenRoute(address localToken, uint256 peerChainId, bytes32 peerToken).
    {
      const cur = await adManager.getFunction("tokenRoute")(localTok.address, peerChainId);
      if (sameHex(cur, peerTok.addressBytes32)) {
        console.log(`  [skip] AdManager route "${localTok.pairKey}" already set`);
      } else {
        // setTokenRoute(adToken, orderChainId, orderToken)
        if (await acting.call(adManager, "AdManager", "setTokenRoute", [localTok.address, peerChainId, peerTok.addressBytes32],
          `AdManager.setTokenRoute("${localTok.pairKey}")`)) routeTxs++;
      }
    }
    // Direction B: local is order-side.
    // OrderPortal.setTokenRoute(address orderToken, uint256 adChainId, bytes32 adToken)
    {
      const cur = await orderPortal.getFunction("tokenRoute")(localTok.address, peerChainId);
      if (sameHex(cur, peerTok.addressBytes32)) {
        console.log(`  [skip] OrderPortal route "${localTok.pairKey}" already set`);
      } else {
        // setTokenRoute(orderToken, adChainId, adToken)
        if (await acting.call(orderPortal, "OrderPortal", "setTokenRoute", [localTok.address, peerChainId, peerTok.addressBytes32],
          `OrderPortal.setTokenRoute("${localTok.pairKey}")`)) routeTxs++;
      }
    }
    console.log(
      `  [link] route "${localTok.pairKey}": ${localTok.symbol} ↔ ${peerTok.symbol}`,
    );

    // #586: the route's dispute bond in the order's own token: DISPUTE_TOKEN_BONDS, or the default outside local.
    const bond = tokenBonds[localTok.pairKey];
    if (bond && local.contracts.disputeManager) {
      const dm = attachContract(local.contracts.disputeManager.address, "DisputeManager", "DisputeManager", signer);
      const cur = await dm.getFunction("bondConfig")(localTok.address, peerChainId);
      let onChain = BigInt(cur[0]) === BigInt(bond.minBond) && Number(cur[1]) === bond.bondBps;
      // The default only fills an empty slot: a config already on chain is the operator's, and stays.
      if (!onChain && !namedBonds[localTok.pairKey] && BigInt(cur[0]) !== 0n) {
        console.log(`  [keep] DisputeManager.bondConfig("${localTok.pairKey}") is set on chain (minBond=${cur[0]} bondBps=${cur[1]}); name it in DISPUTE_TOKEN_BONDS to change it`);
        continue;
      }
      if (onChain) console.log(`  [skip] DisputeManager.setBondConfig("${localTok.pairKey}") already set`);
      else {
        onChain = await acting.call(dm, "DisputeManager", "setBondConfig", [localTok.address, peerChainId, [bond.minBond, bond.bondBps]],
          `DisputeManager.setBondConfig("${localTok.pairKey}", minBond=${bond.minBond} bondBps=${bond.bondBps})`);
        if (onChain) routeTxs++;
      }
      if (onChain) {
        (local.tokenBonds[peerChainId.toString()] ??= {})[localTok.address] = bond;
        await record();
      }
    }
  }

  console.log(
    `[evm-link] done: ${chainTxs} chain tx(s), ${routeTxs} route tx(s)${acting.described.length ? `, ${acting.described.length} described` : ""}`,
  );
  acting.report();
  return {
    localChainId: local.chain.chainId,
    peerChainId: peer.chain.chainId,
    chainTxs,
    routeTxs,
    described: acting.described,
    pending: acting.pending,
  };
}

/** The largest route bond ratio the DisputeManager accepts, in bps (5%): the manifest schema's bound. */
export const MAX_BOND_BPS = TokenBondConfigSchema.shape.bondBps.maxValue!;

/**
 * #586: `DISPUTE_TOKEN_BONDS`, a JSON object `{ "<pairKey>": { "minBond": "<base units>", "bondBps": <n> } }`:
 * the routes whose dispute bond is priced in the order's own token. Unset or `{}` = every route keeps
 * the flat native floor. Checked here, before anything is sent, by the manifest's own schema.
 */
export function tokenBondsFromEnv(vars: Record<string, string | undefined> = process.env): Record<string, TokenBondConfig> {
  const raw = vars.DISPUTE_TOKEN_BONDS;
  if (raw === undefined || raw.trim() === "") return {};
  let parsed: unknown;
  try {
    parsed = JSON.parse(raw);
  } catch {
    throw new Error(`link: DISPUTE_TOKEN_BONDS is not JSON: ${raw}`);
  }
  if (typeof parsed !== "object" || parsed === null || Array.isArray(parsed)) {
    throw new Error("link: DISPUTE_TOKEN_BONDS must be an object keyed by pairKey");
  }
  const out: Record<string, TokenBondConfig> = {};
  for (const [pairKey, v] of Object.entries(parsed as Record<string, unknown>)) {
    const r = TokenBondConfigSchema.safeParse(v);
    if (!r.success) {
      const why = r.error.issues.map((i) => `${i.path.join(".") || "entry"}: ${i.message}`).join("; ");
      throw new Error(
        `link: DISPUTE_TOKEN_BONDS["${pairKey}"] is invalid (${why}); minBond is whole base units, at least 1, and bondBps a whole number 0..${MAX_BOND_BPS}`,
      );
    }
    out[pairKey] = r.data;
  }
  return out;
}

/** The start values outside local: 1% of the trade, and never under 10 whole units of the token. */
export const DEFAULT_BOND_BPS = 100;
export const DEFAULT_MIN_BOND_UNITS = 10n;
/** The chain's own coin is not a stablecoin, so its minimum is its own number: 0.005 whole coins. */
export const DEFAULT_NATIVE_MIN_BOND = { amount: "0.005", decimals: 18 };

export type BondSource = "default" | "native default" | "override";
export interface RouteBond {
  pairKey: string;
  decimals: number;
  config: TokenBondConfig;
  source: BondSource;
}

/**
 * The bond config of each routed token. An entry in `DISPUTE_TOKEN_BONDS` wins. Outside local a token
 * with none gets a default: 10 whole units in its own base units, or the native table's minimum for
 * the chain's own coin. So no route outside local is left on the flat floor. Local keeps the floor.
 */
export function routeBondPlan(
  tokens: { pairKey: string; kind: string; decimals: number }[],
  named: Record<string, TokenBondConfig>,
  env: string,
): RouteBond[] {
  const out: RouteBond[] = [];
  for (const t of tokens) {
    const explicit = named[t.pairKey];
    if (explicit) out.push({ pairKey: t.pairKey, decimals: t.decimals, config: explicit, source: "override" });
    else if (env === "local") continue;
    else if (t.kind === "NATIVE") {
      const minBond = ethers.parseUnits(DEFAULT_NATIVE_MIN_BOND.amount, DEFAULT_NATIVE_MIN_BOND.decimals).toString();
      out.push({ pairKey: t.pairKey, decimals: DEFAULT_NATIVE_MIN_BOND.decimals, config: { minBond, bondBps: DEFAULT_BOND_BPS }, source: "native default" });
    } else {
      const minBond = (DEFAULT_MIN_BOND_UNITS * 10n ** BigInt(t.decimals)).toString();
      out.push({ pairKey: t.pairKey, decimals: t.decimals, config: { minBond, bondBps: DEFAULT_BOND_BPS }, source: "default" });
    }
  }
  return out;
}

/** The plan as a map by pairKey, for the calls. */
export function routeBondsFor(
  tokens: { pairKey: string; kind: string; decimals: number }[],
  named: Record<string, TokenBondConfig>,
  env: string,
): Record<string, TokenBondConfig> {
  return Object.fromEntries(routeBondPlan(tokens, named, env).map((b) => [b.pairKey, b.config]));
}

/** What the operator is shown for one route token: the rate, the minimum both ways, and where it came from. */
export function bondLine(b: RouteBond): string {
  return `  [bond] ${b.pairKey}: ${b.config.bondBps} bps, minimum ${ethers.formatUnits(b.config.minBond, b.decimals).replace(/\.0$/, "")} (${b.config.minBond} raw), ${b.source}`;
}

/** RouteClock: the wait's floor and ceiling on EVM (`RouteTiming.MIN_BUFFER` / `MAX_BUFFER`). A spec holds them to route-clock/route-clock.json. */
export const EVM_MIN_BUFFER_S = 3600n;
export const EVM_MAX_BUFFER_S = 86400n;

/** The route clocks from env: local deploys get the smallest legal set; elsewhere every var is required. */
function routeTimingFromEnv(env: string, vars: Record<string, string | undefined> = process.env): RouteTiming {
  const local = env === "local";
  const read = (name: string, localDefault: string): string => {
    const v = vars[name];
    if (v !== undefined) {
      if (!/^\d+$/.test(v)) throw new Error(`link: ${name}="${v}" is not a whole number of seconds`);
      return v;
    }
    if (local) return localDefault;
    throw new Error(
      `link: ${name} is unset for env=${env}; set every ROUTE_*_S clock (seconds) or deploy with DEPLOY_ENV=local`,
    );
  };
  const timing = {
    minWindow: read("ROUTE_MIN_WINDOW_S", "1500"),
    buffer: read("ROUTE_BUFFER_S", "3600"),
  };
  // Mirror of `RouteTiming.validate` field 1 (`MIN_BUFFER <= buffer <= MAX_BUFFER`): refused here, before
  // anything is sent. The contract stays the authority; RouteClock's spec is where the floor changes.
  if (BigInt(timing.buffer) < EVM_MIN_BUFFER_S) {
    throw new Error(
      `link: ROUTE_BUFFER_S=${timing.buffer} is under the ${EVM_MIN_BUFFER_S}s floor; the escrows refuse a wait below it`,
    );
  }
  if (BigInt(timing.buffer) > EVM_MAX_BUFFER_S) {
    throw new Error(
      `link: ROUTE_BUFFER_S=${timing.buffer} is over the ${EVM_MAX_BUFFER_S}s ceiling; the escrows refuse a wait above it`,
    );
  }
  return timing;
}

/**
 * The smallest floor `link` accepts outside `local`: 0.001 of the wrapped native (10^15 wei). The floor is the whole
 * bond, so a dust floor makes a dispute free in practice. A sanity bound, not the tuned value: the
 * operating rules size each route's floor above it.
 */
export const MIN_BOND_FLOOR_OUTSIDE_LOCAL = 1_000_000_000_000_000n;

/**
 * The contract's challenge period is 1 hour to 3 days and its bond floor at least 1; both are
 * re-checked by the manifest schema, so a bad value fails before it reaches a transaction. Outside
 * `local` the floor must also clear `MIN_BOND_FLOOR_OUTSIDE_LOCAL`, and a `DISPUTE_BOND_BPS` left in
 * the env is refused: the percentage term is gone, so a value there would be silently ignored.
 */
export function disputeParamsFromEnv(env: string, vars: Record<string, string | undefined> = process.env): DisputeParams {
  const isLocal = env === "local";
  if (vars.DISPUTE_BOND_BPS !== undefined) {
    throw new Error(
      "link: DISPUTE_BOND_BPS is set, but the percentage term was removed: the bond is the route's flat DISPUTE_BOND_FLOOR. Unset it",
    );
  }
  const read = (name: string, localDefault: string): string => {
    const v = vars[name];
    if (v !== undefined) {
      if (!/^\d+$/.test(v)) throw new Error(`link: ${name}="${v}" is not a whole number`);
      return v;
    }
    if (isLocal) return localDefault;
    throw new Error(
      `link: ${name} is unset for env=${env}; set every DISPUTE_* parameter or deploy with DEPLOY_ENV=local`,
    );
  };
  // 1, not 0: `Dispute.validate` rejects a zero floor, because the floor is the whole bond and a
  // zero one is a free dispute. "The smallest legal value" is the rule everywhere here, and for
  // this parameter the smallest legal value is one. Outside local there is no default.
  const bondFloor = read("DISPUTE_BOND_FLOOR", "1");
  if (!isLocal && BigInt(bondFloor) < MIN_BOND_FLOOR_OUTSIDE_LOCAL) {
    throw new Error(
      `link: DISPUTE_BOND_FLOOR=${bondFloor} is below the ${MIN_BOND_FLOOR_OUTSIDE_LOCAL} minimum for env=${env}; the floor is the whole bond, so a dust floor makes disputes free`,
    );
  }
  return {
    challengePeriod: read("DISPUTE_CHALLENGE_PERIOD_S", "3600"),
    bondFloor,
  };
}

export type { ChainDeploymentManifest };

/**
 * A-6: two chains linked into one route must have been deployed for the same environment and
 * against the same event-circuit VK; otherwise every cross-chain proof one side makes, the other
 * refuses — and nothing says why until a settlement fails.
 */
export function assertPeerCompatible(local: ChainDeploymentManifest, peer: ChainDeploymentManifest): void {
  if (local.meta.env !== peer.meta.env) {
    throw new Error(`link: this chain was deployed for env=${local.meta.env} but the peer for env=${peer.meta.env}; a route cannot span environments`);
  }
  const a = local.meta.vkSha256?.toLowerCase();
  const b = peer.meta.vkSha256?.toLowerCase();
  if (a && b && a !== b) {
    throw new Error(`link: this chain's verifier VK is ${a} but the peer's is ${b}; the two would refuse each other's proofs. Redeploy one from the other's bundle`);
  }
}
