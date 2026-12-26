import { requireDeployEnv, stellarChainIdOrLocal } from "./deploy-env.js";
import {
  readManifest,
  type ChainDeploymentManifest,
  type RouteTiming,
  type DisputeParams,
  type TokenBondConfig,
  TokenBondConfigSchema,
  duplicatePairKeys,
} from "@proofbridge/deployment-manifest";
import {
  Acting,
  assertStellarNetworkForEnv,
  getAddress,
  invokeContract,
  readView,
  type DescribedCall,
  type PendingCall,
} from "./stellar-cli.js";
import { Address } from "@stellar/stellar-sdk";
import { encodeCall, flagsToNamed, timelockedOf, voidedByBrake } from "./timelock.js";
import { assertOneRegistry, linkCheckStep, verifierRegistry } from "./one-registry.js";
import { sampleFlags, samplePath, stellarEscrowChain } from "./escrow-chain.js";
import { adminsOf, foreignAdmins } from "./handover.js";
import { manifestPath, writeManifest } from "./manifest.js";
import { LINK_ADMIN_KEYS } from "./contracts.js";
import {
  FUND_OPERATOR_VAR,
  assertFundEscrows,
  assertOperatorIsNotAdmin,
  bondTokensOf,
  capsLine,
  fundCapsByToken,
  fundCapsFromEnv,
  fundCapsPlan,
  isLowering,
  nativeCapsKey,
} from "./fund.js";

export interface StellarLinkOptions {
  /** Path to this chain's own manifest. Defaults to deployments/<chainId>.json. */
  localManifest?: string;
  /** Path to the peer chain's manifest. Required. */
  peerManifest: string;
  /** Override local chain id (else STELLAR_CHAIN_ID, else the local id 1000001). */
  localChainId?: bigint;
  /**
   * Wire the local CounterpartyVerifier as the root-auth module for the peer
   * chain (set_root_verifier on both escrows). This ENFORCES the BLS co-sign
   * gate on every unlock referencing the peer chain - only enable once the
   * relayer submits real cosig_data. Default false (transitional pre-auth).
   */
  /** Ignored: the root gate is always wired. Kept so old callers still parse. */
  enforceBls?: boolean;
}

export interface StellarLinkResult {
  localChainId: string;
  peerChainId: string;
  chainTxs: number;
  routeTxs: number;
  /** Cap changes sent to the objection fund; 0 when the chain has none. */
  fundTxs: number;
  /** Calls the source account could not make because the admin was handed over; empty when all sent. */
  described: DescribedCall[];
  /** #586: calls under the 24-hour delay, proposed by this run or still waiting; re-run after them. */
  pending: PendingCall[];
}

/** Wires set_chain + set_token_route on this chain's AdManager + OrderPortal from the peer manifest. Idempotent. */
export async function link(
  opts: StellarLinkOptions,
): Promise<StellarLinkResult> {
  const chainId = stellarChainIdOrLocal(opts.localChainId);
  const localPath = opts.localManifest ?? manifestPath(chainId);
  const local = await readManifest(localPath);
  const peer = await readManifest(opts.peerManifest);

  if (local.chain.kind !== "STELLAR") {
    throw new Error(
      `link: local manifest ${localPath} has kind=${local.chain.kind}, expected STELLAR`,
    );
  }
  if (BigInt(local.chain.chainId) !== chainId) {
    throw new Error(
      `link: chainId=${chainId} does not match local manifest chainId=${local.chain.chainId}`,
    );
  }

  // A-4: the CLI's network must be the one this chain was deployed for, before any call reaches it.
  assertStellarNetworkForEnv(requireDeployEnv(local.meta.env));

  console.log(
    `[stellar-link] local=${local.chain.name}(${local.chain.chainId}) ↔ peer=${peer.chain.name}(${peer.chain.chainId}, kind=${peer.chain.kind})`,
  );

  const peerChainId = peer.chain.chainId;

  // Every clock and dispute param is read before anything is sent: a missing one refuses the link up front.
  routeTimingFromEnv(local.meta.env);
  if (local.contracts.disputeManager) disputeParamsFromEnv(local.meta.env);
  assertPeerCompatible(local, peer);
  // Every routed token's dispute bond, decided and printed before anything is sent: outside local none is left without one.
  const bondPlan = local.contracts.disputeManager
    ? routeBondPlan(
        local.tokens.filter((t) => peer.tokens.some((p) => p.pairKey === t.pairKey)),
        tokenBondsFromEnv(),
        local.meta.env,
      )
    : [];
  for (const b of bondPlan) console.log(bondLine(b));
  const tokenBonds = Object.fromEntries(bondPlan.map((b) => [b.pairKey, b.config]));
  // The objection fund's caps, for every token a bond can be posted in on this route: decided and
  // printed before anything is sent. Outside local a bond token with no caps named refuses the link.
  const fund = local.contracts.objectionFund?.address;
  const wNative = local.contracts.wNativeToken.address;
  const capsPlan = fund && local.contracts.disputeManager
    ? fundCapsPlan(
        bondTokensOf(
          local.tokens.filter((t) => peer.tokens.some((p) => p.pairKey === t.pairKey)),
          tokenBonds,
          wNative,
          disputeParamsFromEnv(local.meta.env).bondFloor,
          nativeCapsKey(local.tokens),
        ),
        fundCapsByToken(fundCapsFromEnv(), local.tokens, wNative),
        local.meta.env,
      )
    : [];
  for (const c of capsPlan) {
    console.log(capsLine(c));
    if (BigInt(c.caps.perObjection) < BigInt(c.oneBond)) {
      console.warn(`  [caps] WARNING: "${c.pairKey}" allows ${c.caps.perObjection} per objection, under one bond (${c.oneBond}): the fund can object to nothing on this route`);
    }
  }

  const registryOf = (v: string): string => readView(v, "registry") as string;

  // Who holds admin on the contracts link configures, read before anything is sent; a call
  // to one handed over is described, not sent (#424). A section of the manifest is written only
  // when its value is on chain — already there, or sent by this run — so a described call leaves
  // the section it would have set as it was.
  const held = adminsOf(local.contracts, LINK_ADMIN_KEYS);
  // #586: on a contract whose delay is on, every call below is proposed, and sent by a later run.
  const delayed = timelockedOf(local.contracts);
  const acting = new Acting(foreignAdmins(getAddress(), held, "stellar-link"), "link", delayed);
  const record = async () => writeManifest(localPath, local);

  // The fund is bound to this chain's two escrows, and its operator is not its admin: read here,
  // before anything is sent.
  if (fund) {
    assertFundEscrows(fund, { adManager: local.contracts.adManager.address, orderPortal: local.contracts.orderPortal.address }, (fn) => readView(fund, fn), "link");
    console.log("  [check] ObjectionFund names this chain's AdManager and OrderPortal");
    const operator = readView(fund, "get_operator") as string | null;
    const named = process.env[FUND_OPERATOR_VAR];
    if (operator === null) {
      console.warn(`  [check] WARNING: ObjectionFund has no operator, so nothing can object from it; \`fund set-operator --operator <address>\` names one`);
    } else {
      assertOperatorIsNotAdmin(local.meta.env, operator, held.find((h) => h.key === "objectionFund")!.admin);
      console.log(`  [check] ObjectionFund operator: ${operator}`);
      if (named && named !== operator) {
        console.warn(`  [check] WARNING: ${FUND_OPERATOR_VAR} is ${named}, the fund's operator is ${operator}; \`fund set-operator\` changes it, link does not`);
      }
    }
  }

  // ── Chain-level linking ────────────────────────────────────────────
  // Stellar CLI takes bytes without the `0x` prefix.
  const stripHex = (h: string) => h.replace(/^0x/, "");
  let chainTxs = 0;

  // Check-first: a read-only get_chain simulation decides whether the write
  // is needed; already-linked state is never resent.
  const chainAlreadySet = (escrow: string, peerField: string, want: string): boolean => {
    try {
      const out = invokeContract(
        escrow,
        "get_chain",
        ["--chain_id", peerChainId],
        { send: false },
      );
      const parsed = JSON.parse(out.split("\n").filter(Boolean).pop() ?? "null");
      return (
        // A stored entry is what makes the peer supported; only its counterpart is compared.
        !!parsed &&
        String(parsed[peerField]).toLowerCase() === stripHex(want).toLowerCase()
      );
    } catch {
      return false;
    }
  };

  if (chainAlreadySet(local.contracts.adManager.address, "order_portal", peer.contracts.orderPortal.addressBytes32)) {
    console.log(`  [skip] AdManager.set_chain(${peerChainId}) already set`);
  } else {
    if (acting.call(local.contracts.adManager.address, "AdManager", "set_chain",
      ["--order_chain_id", peerChainId, "--order_portal", stripHex(peer.contracts.orderPortal.addressBytes32)],
      `AdManager.set_chain(${peerChainId}, peerOrderPortal=${peer.contracts.orderPortal.address})`)) chainTxs++;
  }

  if (chainAlreadySet(local.contracts.orderPortal.address, "ad_manager", peer.contracts.adManager.addressBytes32)) {
    console.log(`  [skip] OrderPortal.set_chain(${peerChainId}) already set`);
  } else {
    if (acting.call(local.contracts.orderPortal.address, "OrderPortal", "set_chain",
      ["--ad_chain_id", peerChainId, "--ad_manager", stripHex(peer.contracts.adManager.addressBytes32)],
      `OrderPortal.set_chain(${peerChainId}, peerAdManager=${peer.contracts.adManager.address})`)) chainTxs++;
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
      String(readView(local.contracts.adManager.address, "key_registry")),
      verifierRegistry(registryOf, verifierEntry.address, "link"),
      "link",
    );
    for (const [name, escrow] of [
      ["AdManager", local.contracts.adManager.address],
      ["OrderPortal", local.contracts.orderPortal.address],
    ] as const) {
      const sample = sampleFlags(name, peerChainId);
      console.log(`  [verifier] ${name} peer ${peerChainId}: ${samplePath(sample)}`);
      if (acting.call(escrow, name, "set_root_verifier", ["--chain_id", peerChainId, "--module", verifierEntry.address, ...sample],
        `${name}.set_root_verifier(${peerChainId}, ${verifierEntry.address}) - BLS gate ENFORCED for peer roots`)) chainTxs++;
    }
  }

  // #465 (46-2) / #466: whatever was wired for this peer, or for any peer the escrows list, reads
  // the AdManager's registry. #467 (47-2): the specs test the step, not
  // this call (no Stellar end-to-end harness); keep it.
  linkCheckStep(
    stellarEscrowChain(acting, readView),
    { adManager: local.contracts.adManager.address, orderPortal: local.contracts.orderPortal.address },
    String(peerChainId),
  );

  // ── Termination clocks for the peer route (2.3e) ──
  // ROUTE_{MIN_WINDOW,BUFFER}_S. Local deploys default to
  // the smallest legal clocks; anywhere else every variable must be set explicitly — a
  // forgotten clock must not ship a default and record it as intended.
  {
    const timing = routeTimingFromEnv(local.meta.env);
    // The CLI reads a JSON string in a u64 slot as an enum variant name and rejects the call
    // (monorepo 69486f0): every field goes out as a JSON number, exact to 2^53.
    const u64 = (name: string, v: string): number => {
      const n = BigInt(v);
      if (n > BigInt(Number.MAX_SAFE_INTEGER)) {
        throw new Error(`link: ${name}=${v} exceeds 2^53; the CLI JSON path cannot carry it exactly`);
      }
      return Number(n);
    };
    const timingArg = JSON.stringify({
      min_window: u64("ROUTE_MIN_WINDOW_S", timing.minWindow),
      buffer: u64("ROUTE_BUFFER_S", timing.buffer),
    });
    // Each set writes a new version (the first creates version 1); compare the current one.
    const lastJson = (out: string) => JSON.parse(out.split("\n").filter(Boolean).pop() ?? "null");
    const timingAlreadySet = (escrow: string): boolean => {
      try {
        const version = lastJson(
          invokeContract(escrow, "timing_version", ["--chain_id", peerChainId], { send: false }),
        );
        if (!version) return false;
        const parsed = lastJson(
          invokeContract(escrow, "route_timing_at", ["--chain_id", peerChainId, "--version", String(version)], {
            send: false,
          }),
        );
        return (
          !!parsed &&
          BigInt(parsed.min_window) === BigInt(timing.minWindow) &&
          BigInt(parsed.buffer) === BigInt(timing.buffer)
        );
      } catch {
        return false;
      }
    };
    let onChain = true;
    for (const [name, escrow] of [
      ["AdManager", local.contracts.adManager.address],
      ["OrderPortal", local.contracts.orderPortal.address],
    ] as const) {
      if (timingAlreadySet(escrow)) {
        console.log(`  [skip] ${name}.set_route_timing(${peerChainId}) already set`);
        continue;
      }
      if (acting.call(escrow, name, "set_route_timing", ["--chain_id", peerChainId, "--timing", timingArg],
        `${name}.set_route_timing(${peerChainId}, minWindow=${timing.minWindow}s buffer=${timing.buffer}s)`)) chainTxs++;
      else onChain = false;
    }
    if (onChain) {
      local.routeTiming[peerChainId] = timing;
      await record();
    }
  }
  // ── Dispute module: the route's params (2.3g) ──
  // Both edges are wired by deploy and fixed at activation (§17); link only checks them, so a
  // half-wired module never reaches the params.
  if (local.contracts.disputeManager) {
    const moduleAddr = local.contracts.disputeManager.address;
    const readOne = (contract: string, fn: string, args: string[]): unknown => {
      try {
        const out = invokeContract(contract, fn, args, { send: false });
        return JSON.parse(out.split("\n").filter(Boolean).pop() ?? "null");
      } catch {
        return null;
      }
    };
    // Both escrows: each takes objections to its own refund request.
    for (const [name, escrow] of [
      ["AdManager", local.contracts.adManager.address],
      ["OrderPortal", local.contracts.orderPortal.address],
    ] as const) {
      const toModule = readOne(escrow, "get_dispute_manager", []) === moduleAddr;
      const toEscrow = readOne(moduleAddr, "is_escrow", ["--escrow", escrow]) === true;
      if (!toModule || !toEscrow) {
        throw new Error(
          `link: the dispute module ${moduleAddr} and the ${name} ${escrow} are not wired both ways ` +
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
    // u64/u32 slots go out as JSON numbers (a string there is read as an enum variant name);
    // the u128 bond floor goes out as a string, which is how the CLI carries a u128.
    const challengePeriod = BigInt(params.challengePeriod);
    if (challengePeriod > BigInt(Number.MAX_SAFE_INTEGER)) {
      throw new Error(
        `link: DISPUTE_CHALLENGE_PERIOD_S=${params.challengePeriod} exceeds 2^53; the CLI JSON path cannot carry it exactly`,
      );
    }
    const paramsArg = JSON.stringify({
      challenge_period: Number(challengePeriod),
      bond_floor: params.bondFloor,
    });
    const cur = readOne(moduleAddr, "dispute_params", ["--chain_id", peerChainId]) as {
      challenge_period?: string | number;
      bond_floor?: string | number;
    } | null;
    const same =
      !!cur &&
      BigInt(cur.challenge_period ?? -1) === challengePeriod &&
      BigInt(cur.bond_floor ?? -1) === BigInt(params.bondFloor);
    let onChain = same;
    if (onChain) {
      console.log(`  [skip] DisputeManager.set_dispute_params(${peerChainId}) already set`);
    } else {
      onChain = acting.call(moduleAddr, "DisputeManager", "set_dispute_params", ["--chain_id", peerChainId, "--params", paramsArg],
        `DisputeManager.set_dispute_params(${peerChainId}, challengePeriod=${params.challengePeriod}s bondFloor=${params.bondFloor})`);
      if (onChain) chainTxs++;
    }
    if (onChain) {
      local.disputeParams[peerChainId] = params;
      await record();
    }
  } else {
    console.log("  [link] no DisputeManager in the local manifest; disputes stay unavailable on this chain");
  }

  // ── Per-pair token routes (two directions per pairKey) ────────────
  //
  // Same guard as the EVM link, for the same reason and at the same moment. `pairKey` is the
  // deployer's claim that the two sides are one underlying asset, and the protocol relies on it
  // rather than checking it: an order carries a single `amount`, the counterpart figure is a
  // power-of-ten rescale, and nothing prices one token against the other. A pairKey shared by two
  // different assets settles them 1:1 and re-opens risk 01 F4, whose rate floor was withdrawn
  // *because* routes are same-asset (design 01 §1.3).
  //
  // This half matters on its own: a two-chain deploy runs both CLIs, so the EVM link would catch a
  // duplicate anyway — but the Stellar link can be run alone, and when it is, it holds both
  // manifests, which is the whole reason the check lives here rather than in a repo check.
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
        `  [skip] no peer token for pairKey="${localTok.pairKey}"`,
      );
      continue;
    }

    // Check-first (#586): under the delay a resend would propose again every run.
    const routed = (escrow: string) =>
      String(readView(escrow, "token_route", ["--token", stripHex(localTok.addressBytes32), "--peer_chain_id", peerChainId]) ?? "").toLowerCase() ===
      stripHex(peerTok.addressBytes32).toLowerCase();
    if (routed(local.contracts.adManager.address)) console.log(`  [skip] AdManager route "${localTok.pairKey}" already set`);
    else if (acting.call(local.contracts.adManager.address, "AdManager", "set_token_route",
      ["--ad_token", stripHex(localTok.addressBytes32), "--order_token", stripHex(peerTok.addressBytes32), "--order_chain_id", peerChainId],
      `AdManager.set_token_route("${localTok.pairKey}")`)) routeTxs++;
    if (routed(local.contracts.orderPortal.address)) console.log(`  [skip] OrderPortal route "${localTok.pairKey}" already set`);
    else if (acting.call(local.contracts.orderPortal.address, "OrderPortal", "set_token_route",
      ["--order_token", stripHex(localTok.addressBytes32), "--ad_chain_id", peerChainId, "--ad_token", stripHex(peerTok.addressBytes32)],
      `OrderPortal.set_token_route("${localTok.pairKey}")`)) routeTxs++;
    console.log(`  [link] route "${localTok.pairKey}": ${localTok.symbol} ↔ ${peerTok.symbol}`);

    // #586: the route's dispute bond in the order's own token: the DISPUTE_TOKEN_BONDS entry, or outside
    // local the default. The dispute module keys a native route by the wrapped native token's contract.
    const bond = tokenBonds[localTok.pairKey];
    if (bond && local.contracts.disputeManager) {
      const token = localTok.kind === "NATIVE" ? local.contracts.wNativeToken.address : localTok.address;
      const cur = readView(local.contracts.disputeManager.address, "bond_config", ["--token", token, "--peer_chain_id", peerChainId]) as
        | { min_bond?: string | number; bond_bps?: number }
        | null;
      let onChain = cur != null && BigInt(cur.min_bond ?? 0) === BigInt(bond.minBond) && Number(cur.bond_bps) === bond.bondBps;
      if (onChain) console.log(`  [skip] DisputeManager.set_bond_config("${localTok.pairKey}") already set`);
      else {
        onChain = acting.call(local.contracts.disputeManager.address, "DisputeManager", "set_bond_config",
          ["--token", token, "--peer_chain_id", peerChainId, "--config", JSON.stringify({ min_bond: bond.minBond, bond_bps: bond.bondBps })],
          `DisputeManager.set_bond_config("${localTok.pairKey}", min_bond=${bond.minBond} bond_bps=${bond.bondBps})`);
        if (onChain) routeTxs++;
      }
      if (onChain) {
        (local.tokenBonds[peerChainId] ??= {})[token] = bond;
        await record();
      }
    }
  }

  // ── Objection fund: caps per bond token, and what it holds (the chain is the record) ──
  let fundTxs = 0;
  if (fund && !local.contracts.disputeManager) {
    console.log("  [link] no DisputeManager in the local manifest; the ObjectionFund's caps are left as they are");
  }
  for (const c of fund ? capsPlan : []) {
    const cur = readView(fund!, "caps", ["--token", c.token]) as { per_objection?: string | number; per_day?: string | number } | null;
    const have = { perObjection: BigInt(cur?.per_objection ?? 0).toString(), perDay: BigInt(cur?.per_day ?? 0).toString() };
    if (have.perObjection === c.caps.perObjection && have.perDay === c.caps.perDay) {
      console.log(`  [skip] ObjectionFund.set_caps("${c.pairKey}") already set`);
    } else if (c.source === "local default" && (have.perObjection !== "0" || have.perDay !== "0")) {
      // The local default only fills empty caps: ones somebody set are theirs.
      console.log(`  [keep] ObjectionFund caps for "${c.pairKey}": ${have.perObjection} per objection, ${have.perDay} per day (on chain; the local default only fills empty caps)`);
    } else {
      // Neither number higher is a brake: the contract runs it at once, so it is never proposed.
      // Anything else waits the delay once the fund's timelock is on.
      const lowering = isLowering(have, c.caps);
      const args = ["--token", c.token, "--per_objection", c.caps.perObjection, "--per_day", c.caps.perDay];
      // Under the delay only the raise asked for may wait for this token. The contract lists no
      // proposals, so link does not look for others: it voids them all, then proposes its own.
      let proposable = true;
      if (!lowering && delayed.includes(fund!)) {
        const { id } = encodeCall("ObjectionFund", "set_caps", flagsToNamed(args));
        const waiting = Number(readView(fund!, "timelock_eta", ["--id", id])) !== 0;
        const voided = waiting && voidedByBrake(fund!, id, "set_caps", new Address(c.token).toScVal());
        if (voided) {
          // A voided raise keeps its id: cancelled first, or the same raise could not be proposed again.
          console.warn(`  [caps] "${c.pairKey}": the waiting raise ${id} was voided by a later lowering and can never run: cancel, then propose again`);
          proposable = acting.call(fund!, "ObjectionFund", "cancel_action", ["--id", id], `ObjectionFund.cancel_action(${id}) - the voided raise for "${c.pairKey}"`, true);
          if (!proposable) console.warn(`  [caps] "${c.pairKey}": re-run link once the admin has sent the cancel; the raise is proposed again then`);
        }
        // The caps as they are count as a lowering: sent at once, and every raise proposed for this token before it can no longer run.
        if (proposable && (!waiting || voided)) {
          acting.call(fund!, "ObjectionFund", "set_caps", ["--token", c.token, "--per_objection", have.perObjection, "--per_day", have.perDay],
            `ObjectionFund.set_caps("${c.pairKey}", per_objection=${have.perObjection} per_day=${have.perDay}) - the caps as they are, to void any other raise waiting for this token`, true);
        }
      }
      if (proposable && acting.call(fund!, "ObjectionFund", "set_caps", args,
        `ObjectionFund.set_caps("${c.pairKey}", per_objection=${c.caps.perObjection} per_day=${c.caps.perDay})${lowering ? " - a lowering, at once" : ""}`, lowering)) fundTxs++;
    }
    // Link never pays the fund: it says what is there, and when that is under one bond.
    const balance = BigInt(String(readView(fund!, "balance", ["--token", c.token]) ?? 0));
    const one = BigInt(c.oneBond);
    if (balance < one) {
      console.warn(`  [fund] WARNING: ObjectionFund holds ${balance} of "${c.pairKey}" (raw), under one bond (${one}): it cannot object on this route until someone funds it`);
    } else {
      console.log(`  [fund] ObjectionFund holds ${balance} of "${c.pairKey}" (raw): ${balance / one} bond(s) of ${one}`);
    }
  }

  console.log(
    `[stellar-link] done: ${chainTxs} chain tx(s), ${routeTxs} route tx(s)${fund ? `, ${fundTxs} fund tx(s)` : ""}${acting.described.length ? `, ${acting.described.length} described` : ""}`,
  );
  acting.report();
  return {
    localChainId: local.chain.chainId,
    peerChainId: peer.chain.chainId,
    chainTxs,
    routeTxs,
    fundTxs,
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

export type { ChainDeploymentManifest };

/**
 * The smallest floor `link` accepts outside `local`: 1 XLM (10^7 stroops). The floor is the whole
 * bond, so a dust floor makes a dispute free in practice. A sanity bound, not the tuned value: the
 * operating rules size each route's floor above it.
 */
export const MIN_BOND_FLOOR_OUTSIDE_LOCAL = 10_000_000n;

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

/** The start values outside local: 1% of the trade, and never under 10 whole units of the token. */
export const DEFAULT_BOND_BPS = 100;
export const DEFAULT_MIN_BOND_UNITS = 10n;
/** The native coin's own minimum (XLM has no stable value): 50 XLM, in the native asset contract's 7 decimals. */
export const DEFAULT_NATIVE_MIN_BOND = { amount: "50", decimals: 7 };

type RouteToken = { pairKey: string; kind: string; decimals: number };
export type RouteBond = { pairKey: string; config: TokenBondConfig; decimals: number; source: "default" | "native default" | "override" };

/**
 * The bond config of each routed token, in order. An entry in `DISPUTE_TOKEN_BONDS` wins. Outside
 * local a token with none gets a default: the native coin its own, any other token 10 whole units
 * in its own decimals. Local keeps the flat floor unless a pair is named.
 */
export function routeBondPlan(tokens: RouteToken[], named: Record<string, TokenBondConfig>, env: string): RouteBond[] {
  const out: RouteBond[] = [];
  for (const t of tokens) {
    const explicit = named[t.pairKey];
    const native = t.kind === "NATIVE";
    const decimals = native ? DEFAULT_NATIVE_MIN_BOND.decimals : t.decimals;
    if (explicit) out.push({ pairKey: t.pairKey, config: explicit, decimals, source: "override" });
    else if (env === "local") continue;
    else {
      const units = native ? BigInt(DEFAULT_NATIVE_MIN_BOND.amount) : DEFAULT_MIN_BOND_UNITS;
      out.push({
        pairKey: t.pairKey,
        config: { minBond: (units * 10n ** BigInt(decimals)).toString(), bondBps: DEFAULT_BOND_BPS },
        decimals,
        source: native ? "native default" : "default",
      });
    }
  }
  return out;
}

/** The plan as a map by pairKey. */
export function routeBondsFor(tokens: RouteToken[], named: Record<string, TokenBondConfig>, env: string): Record<string, TokenBondConfig> {
  return Object.fromEntries(routeBondPlan(tokens, named, env).map((b) => [b.pairKey, b.config]));
}

/** One printed line per route token: the rate, the minimum in whole and raw units, and where it came from. */
export function bondLine(b: RouteBond): string {
  const raw = BigInt(b.config.minBond);
  const base = 10n ** BigInt(b.decimals);
  const frac = (raw % base).toString().padStart(b.decimals, "0").replace(/0+$/, "");
  const whole = `${raw / base}${frac ? `.${frac}` : ""}`;
  return `  [bond] ${b.pairKey}: ${b.config.bondBps} bps, minimum ${whole} (${raw} raw), ${b.source}`;
}

/**
 * RouteClock: the wait's floor and ceiling on Stellar (`timing::MIN_BUFFER` / `MAX_BUFFER`). The
 * deploy bundle ships without route-clock.json, so the numbers are repeated here; a spec holds
 * them to that file.
 */
export const STELLAR_MIN_BUFFER_S = 3600n;
export const STELLAR_MAX_BUFFER_S = 86400n;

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
    minWindow: read("ROUTE_MIN_WINDOW_S", "300"),
    buffer: read("ROUTE_BUFFER_S", "3600"),
  };
  // Mirror of `timing::validate` field 1 (`MIN_BUFFER <= buffer <= MAX_BUFFER`): refused here, before
  // anything is sent. The contract stays the authority; RouteClock's spec is where the floor changes.
  if (BigInt(timing.buffer) < STELLAR_MIN_BUFFER_S) {
    throw new Error(
      `link: ROUTE_BUFFER_S=${timing.buffer} is under the ${STELLAR_MIN_BUFFER_S}s floor; the escrows refuse a wait below it`,
    );
  }
  if (BigInt(timing.buffer) > STELLAR_MAX_BUFFER_S) {
    throw new Error(
      `link: ROUTE_BUFFER_S=${timing.buffer} is over the ${STELLAR_MAX_BUFFER_S}s ceiling; the escrows refuse a wait above it`,
    );
  }
  return timing;
}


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
