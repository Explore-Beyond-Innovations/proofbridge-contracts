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
import { Acting, adminsOf, connect, foreignAdmins, requireEnv, sameAddress, timelockedOf, type DescribedCall, type PendingCall } from "./common.js";
import { LINKED, presentIn } from "./contracts-table.js";
import { namedOutsideLocal } from "./deploy-env.js";
import { attachContract } from "./artifacts.js";
import { allPeers, assertOneRegistry, checkPeers, verifierPath, verifierRegistry, verifierSample, type EscrowWiring } from "./one-registry.js";
import { assertSettleBondPairOnChain } from "./settle-bond-pair.js";
import { manifestPath, writeManifest } from "./manifest.js";
import { assertFundEscrows } from "./deploy-core.js";
import { logsSince, PROPOSAL_LIFETIME_S } from "./timelock.js";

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
  // The objection fund, when this chain has one: its escrows, its operator and the caps of every token
  // a bond on this route can be posted in are settled here, before anything is sent.
  const fundEntry = local.contracts.objectionFund;
  const fund = fundEntry ? attachContract(fundEntry.address, "ObjectionFund", "ObjectionFund", signer) : undefined;
  let capPlan: FundCapPlan[] = [];
  let waitingRaises: WaitingRaise[] = [];
  if (fund && fundEntry) {
    await assertFundEscrows(fundEntry.address, local.contracts.adManager.address, local.contracts.orderPortal.address, signer, "link");
    const operator = String(await fund.getFunction("operator")());
    if (operator === ethers.ZeroAddress) {
      console.warn("  [warn] the ObjectionFund has no operator: it cannot object until one is named (`fund set-operator --operator <address>`)");
    } else if (local.meta.env !== "local" && sameAddress(operator, await fund.getFunction("admin")())) {
      throw new Error(`link: the ObjectionFund's operator ${operator} is its admin; the key that objects must not be able to withdraw. Name another with fund set-operator --operator <address>`);
    }
    const namedCaps = fundCapsFromEnv();
    if (local.contracts.disputeManager) {
      const dm = attachContract(local.contracts.disputeManager.address, "DisputeManager", "DisputeManager", signer);
      const floor = disputeParamsFromEnv(local.meta.env).bondFloor;
      const routed: FundBondToken[] = [];
      for (const t of local.tokens.filter((x) => peer.tokens.some((p) => p.pairKey === x.pairKey))) {
        // The config this run leaves on chain: a named one, else what is there, else the default.
        const onChain = BigInt((await dm.getFunction("bondConfig")(t.address, peerChainId))[0]);
        const minBond = namedBonds[t.pairKey] ? BigInt(namedBonds[t.pairKey]!.minBond) : onChain !== 0n ? onChain : BigInt(tokenBonds[t.pairKey]?.minBond ?? "0");
        routed.push({ pairKey: t.pairKey, address: t.address, native: t.kind === "NATIVE", decimals: t.decimals, minBond: minBond.toString() });
      }
      capPlan = fundCapsPlan(fundBondTokens(routed, floor), namedCaps, local.meta.env);
      for (const c of capPlan) console.log(capsLine(c));
      // Raises still waiting on the fund, read before anything is sent: a wrong one is cancelled below.
      if (capPlan.length > 0 && (await fund.getFunction("timelockActive")())) waitingRaises = await waitingCapRaises(fund, signer.provider!);
    } else {
      console.log("  [fund] no DisputeManager in the local manifest: no bond can be posted, so no caps are set");
    }
  }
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

  // Who holds admin on what this command configures, read before anything is sent. After a
  // handover the signer is not the admin, and every call below is described, not sent (#424).
  const me = await signer.getAddress();
  const toConfigure = presentIn(local.contracts, LINKED);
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
    if (sameAddress(cur, peer.contracts.orderPortal.addressBytes32)) {
      console.log(`  [skip] AdManager.setPeerEscrow(${peerChainId}) already set`);
    } else {
      if (await acting.call(adManager, "AdManager", "setPeerEscrow", [peerChainId, peer.contracts.orderPortal.addressBytes32],
        `AdManager.setPeerEscrow(${peerChainId}, peerOrderPortal=${peer.contracts.orderPortal.address})`)) chainTxs++;
    }
  }
  {
    const cur = await orderPortal.getFunction("peerEscrow")(peerChainId);
    if (sameAddress(cur, peer.contracts.adManager.addressBytes32)) {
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
      if (sameAddress(cur, verifierEntry.address)) {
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
      const toModule = sameAddress(await escrow.getFunction("disputeManager")(), moduleAddr);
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
      if (sameAddress(cur, peerTok.addressBytes32)) {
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
      if (sameAddress(cur, peerTok.addressBytes32)) {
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

  // ── Objection fund: caps per bond token ──
  // Read, skipped when equal, else set. A lowering is instant on chain; a raise waits the delay once
  // the fund's timelock is on. Caps are not recorded: the chain is the source. No money is ever sent.
  // A waiting raise of other values is cancelled: once ripe, anyone could run it for 14 days.
  if (fund) {
    for (const c of capPlan) {
      const cur = await fund.getFunction("caps")(c.token);
      const [perObjection, perDay] = [BigInt(cur[0]), BigInt(cur[1])];
      const [wantObjection, wantDay] = [BigInt(c.caps.perObjection), BigInt(c.caps.perDay)];
      const waiting = waitingRaises.filter((r) => sameAddress(r.token, c.token));
      const wanted = waiting.find((r) => r.perObjection === wantObjection && r.perDay === wantDay);
      const cancel = async (r: WaitingRaise): Promise<boolean> => {
        const sent = await acting.call(fund, "ObjectionFund", "cancelAction", [r.id],
          `ObjectionFund.cancelAction(${r.id}) - the waiting setCaps("${c.key}", perObjection=${r.perObjection} perDay=${r.perDay})`, true);
        if (sent) chainTxs++;
        return sent;
      };
      const set = `ObjectionFund.setCaps("${c.key}", perObjection=${wantObjection} perDay=${wantDay})`;
      const equal = perObjection === wantObjection && perDay === wantDay;
      const keep = !equal && c.source === "local default" && (perObjection !== 0n || perDay !== 0n);
      if (!keep) {
        for (const r of waiting.filter((x) => x !== wanted)) {
          console.warn(
            `  [cancel] WARNING: a raise of the "${c.key}" caps to perObjection=${r.perObjection} perDay=${r.perDay} is waiting on the fund (id ${r.id}, ` +
              `from ${new Date(Number(r.eta) * 1000).toISOString()}) and is not the one wanted (perObjection=${wantObjection} perDay=${wantDay}); cancelling it`,
          );
          await cancel(r);
        }
      }
      if (equal) {
        console.log(`  [skip] ObjectionFund.setCaps("${c.key}") already set`);
      } else if (keep) {
        // The default only fills an empty slot: caps already on chain are the operator's, and stay.
        console.log(`  [keep] ObjectionFund.caps("${c.key}") is set on chain (perObjection=${perObjection} perDay=${perDay}); name it in OBJECTION_FUND_CAPS to change it`);
      } else {
        const lowering = wantObjection <= perObjection && wantDay <= perDay;
        let describedAgain = false;
        if (!lowering && wanted?.voided) {
          // Timelock__CancelledByBrake: the proposal still holds its id, so it is cancelled, then made again.
          console.warn(`  [void] ${set} was proposed before a later lowering of these caps, so it can never run (id ${wanted.id}); cancelling it and proposing it again`);
          // The admin is someone else: its batch gets the cancel, then the new proposal.
          if (!(await cancel(wanted))) {
            await acting.call(fund, "ObjectionFund", "proposeAction", [fund.interface.encodeFunctionData("setCaps", [c.token, wantObjection, wantDay])], `propose ${set}`, true);
            describedAgain = true;
          }
        }
        if (!describedAgain && (await acting.call(fund, "ObjectionFund", "setCaps", [c.token, wantObjection, wantDay], set, lowering))) chainTxs++;
      }
      const balance = BigInt(await fund.getFunction("balance")(c.token));
      const short = balance < BigInt(c.oneBond);
      (short ? console.warn : console.log)(
        `  [fund] ${c.key}: balance ${ethers.formatUnits(balance, c.decimals)} (${balance} raw)` +
          (short ? `: WARNING, under one bond (${c.oneBond} raw); send the fund this token before it has to object` : ""),
      );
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

/** A bond token's caps on the objection fund, in the token's base units. */
export interface FundCaps {
  perObjection: string;
  perDay: string;
}
/** The key `OBJECTION_FUND_CAPS` uses for the chain's own coin (the flat floor bond, and a native route's bond). */
export const NATIVE_CAPS_KEY = "native";
/** Local only: a day of this many bonds when no caps are named. */
export const LOCAL_BONDS_PER_DAY = 10n;
const UINT128_MAX = (1n << 128n) - 1n;

/**
 * `OBJECTION_FUND_CAPS`, a JSON object `{ "<pairKey>" | "native": { "perObjection": "<base units>", "perDay": "<base units>" } }`:
 * what the fund may post per objection and per UTC day, per bond token. Checked here, before anything is sent.
 */
export function fundCapsFromEnv(vars: Record<string, string | undefined> = process.env): Record<string, FundCaps> {
  const raw = vars.OBJECTION_FUND_CAPS;
  if (raw === undefined || raw.trim() === "") return {};
  let parsed: unknown;
  try {
    parsed = JSON.parse(raw);
  } catch {
    throw new Error(`link: OBJECTION_FUND_CAPS is not JSON: ${raw}`);
  }
  if (typeof parsed !== "object" || parsed === null || Array.isArray(parsed)) {
    throw new Error(`link: OBJECTION_FUND_CAPS must be an object keyed by pairKey (or "${NATIVE_CAPS_KEY}")`);
  }
  const out: Record<string, FundCaps> = {};
  for (const [key, v] of Object.entries(parsed as Record<string, unknown>)) {
    const bad = (why: string) =>
      new Error(`link: OBJECTION_FUND_CAPS["${key}"] is invalid (${why}); perObjection and perDay are whole base units as strings, at least 1, and perObjection at most perDay`);
    if (typeof v !== "object" || v === null || Array.isArray(v)) throw bad("not an object");
    const fields = Object.keys(v).sort().join(",");
    if (fields !== "perDay,perObjection") throw bad(`fields ${fields || "none"}`);
    const { perObjection, perDay } = v as Record<string, unknown>;
    for (const [name, n] of [["perObjection", perObjection], ["perDay", perDay]] as const) {
      if (typeof n !== "string" || !/^\d+$/.test(n)) throw bad(`${name} is not a decimal string`);
      if (BigInt(n) < 1n) throw bad(`${name} is zero`);
      if (BigInt(n) > UINT128_MAX) throw bad(`${name} does not fit the contract's uint128`);
    }
    if (BigInt(perObjection as string) > BigInt(perDay as string)) throw bad("perObjection is above perDay");
    out[key] = { perObjection: perObjection as string, perDay: perDay as string };
  }
  return out;
}

/** A routed token as the caps plan reads it: `minBond` is the bond config this run leaves on chain ("0": none). */
export interface FundBondToken {
  pairKey: string;
  address: string;
  native: boolean;
  decimals: number;
  minBond: string;
}

/**
 * The tokens a bond on this route can be posted in, as the DisputeManager decides it: a token with a
 * bond config posts in itself; one without, and the chain's own coin, post native (`address(0)` on
 * the fund). `oneBond` is the smallest bond in that token: the config's minimum, or the flat floor.
 */
export function fundBondTokens(routed: FundBondToken[], bondFloor: string): { key: string; token: string; decimals: number; oneBond: string }[] {
  const out: { key: string; token: string; decimals: number; oneBond: string }[] = [];
  let native: bigint | undefined;
  for (const t of routed) {
    const minBond = BigInt(t.minBond);
    if (minBond !== 0n && !t.native) out.push({ key: t.pairKey, token: t.address, decimals: t.decimals, oneBond: t.minBond });
    else {
      const bond = minBond !== 0n ? minBond : BigInt(bondFloor);
      native = native === undefined || bond > native ? bond : native;
    }
  }
  if (native !== undefined) out.unshift({ key: NATIVE_CAPS_KEY, token: ethers.ZeroAddress, decimals: 18, oneBond: native.toString() });
  return out;
}

export interface FundCapPlan {
  key: string;
  /** The token as the fund names it: the zero address for native. */
  token: string;
  decimals: number;
  oneBond: string;
  caps: FundCaps;
  source: "override" | "local default";
}

/**
 * The caps of each bond token. An entry in `OBJECTION_FUND_CAPS` wins. Local falls back to one bond
 * per objection and ten a day, so a fresh stack works untouched. Outside local there is no default:
 * a bond token with no caps refuses the link, because the fund could never object in it.
 */
export function fundCapsPlan(
  bondTokens: { key: string; token: string; decimals: number; oneBond: string }[],
  named: Record<string, FundCaps>,
  env: string,
): FundCapPlan[] {
  const missing = bondTokens.filter((t) => !named[t.key]).map((t) => `"${t.key}"`);
  if (env !== "local" && missing.length > 0) {
    throw new Error(
      `link: OBJECTION_FUND_CAPS has no caps for ${missing.join(", ")}, and a bond on this route can be posted in ${missing.length > 1 ? "them" : "it"}. ` +
        `Outside local every bond token is named: {"<pairKey>" | "${NATIVE_CAPS_KEY}": {"perObjection": "<base units>", "perDay": "<base units>"}}. Nothing was sent.`,
    );
  }
  for (const key of Object.keys(named)) {
    if (!bondTokens.some((t) => t.key === key)) console.log(`  [note] OBJECTION_FUND_CAPS names "${key}", which is not a bond token of this route; ignored here`);
  }
  return bondTokens.map((t) => {
    const explicit = named[t.key];
    if (explicit) return { ...t, caps: explicit, source: "override" as const };
    const one = BigInt(t.oneBond);
    return { ...t, caps: { perObjection: one.toString(), perDay: (one * LOCAL_BONDS_PER_DAY).toString() }, source: "local default" as const };
  });
}

/** A `setCaps` proposal on the fund that can still run. `voided`: a later lowering means it never will. */
export interface WaitingRaise {
  id: string;
  token: string;
  perObjection: bigint;
  perDay: bigint;
  /** Unix seconds from which anyone may execute it. */
  eta: bigint;
  voided: boolean;
}

/**
 * The fund's `setCaps` proposals that are still live, from its own logs: the contract keeps them by
 * id only. A lowering is a `CapsSet` that no `ActionExecuted` comes right before; one at or after a
 * proposal's time voids it (the contract's rule, `Timelock__CancelledByBrake`).
 */
export async function waitingCapRaises(fund: ethers.Contract, provider: ethers.Provider): Promise<WaitingRaise[]> {
  const logs = await logsSince(provider, await fund.getAddress(), PROPOSAL_LIFETIME_S);
  const parsed = logs.map((log) => ({ log, event: fund.interface.parseLog(log) }));
  const times = new Map<number, number>();
  const timeOf = async (block: number): Promise<number> => {
    if (!times.has(block)) times.set(block, (await provider.getBlock(block))!.timestamp);
    return times.get(block)!;
  };
  const setCaps = fund.interface.getFunction("setCaps")!;
  const proposals = new Map<string, { data: string; block: number }>();
  const lowerings: { token: string; block: number }[] = [];
  parsed.forEach(({ log, event }, i) => {
    if (event?.name === "ActionProposed" && String(event.args[2]).startsWith(setCaps.selector)) {
      // A proposal made again after a cancel keeps its id: the last one is the live one.
      proposals.set(String(event.args[0]), { data: String(event.args[2]), block: log.blockNumber });
    } else if (event?.name === "CapsSet") {
      const prev = parsed[i - 1];
      const executed = prev?.event?.name === "ActionExecuted" && prev.log.transactionHash === log.transactionHash;
      if (!executed) lowerings.push({ token: String(event.args[0]), block: log.blockNumber });
    }
  });
  const out: WaitingRaise[] = [];
  for (const [id, p] of proposals) {
    const eta = BigInt(await fund.getFunction("timelockEta")(id));
    if (eta === 0n) continue; // ran, cancelled, expired, or an earlier admin's
    const [token, perObjection, perDay] = fund.interface.decodeFunctionData(setCaps, p.data);
    const proposedAt = await timeOf(p.block);
    let voided = false;
    for (const l of lowerings) {
      if (sameAddress(l.token, token) && (await timeOf(l.block)) >= proposedAt) voided = true;
    }
    out.push({ id, token: String(token), perObjection: BigInt(perObjection), perDay: BigInt(perDay), eta, voided });
  }
  return out;
}

/** What the operator is shown for one bond token of the fund. */
export function capsLine(c: FundCapPlan): string {
  return `  [caps] ${c.key}: ${c.caps.perObjection} per objection, ${c.caps.perDay} per day (raw), ${c.source}`;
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
  const read = (name: string, localDefault: string): string => {
    const v = namedOutsideLocal(name, env, localDefault, vars,
      `link: ${name} is unset for env=${env}; set every ROUTE_*_S clock (seconds) or deploy with DEPLOY_ENV=local`);
    if (!/^\d+$/.test(v)) throw new Error(`link: ${name}="${v}" is not a whole number of seconds`);
    return v;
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
    const v = namedOutsideLocal(name, env, localDefault, vars,
      `link: ${name} is unset for env=${env}; set every DISPUTE_* parameter or deploy with DEPLOY_ENV=local`);
    if (!/^\d+$/.test(v)) throw new Error(`link: ${name}="${v}" is not a whole number`);
    return v;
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
