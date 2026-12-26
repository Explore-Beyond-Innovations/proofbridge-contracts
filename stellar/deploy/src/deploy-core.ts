import * as fs from "fs";
import * as path from "path";
import { assertRegistryEnv, registryConstructorArgs } from "./keys-env.js";
import { assertOneRegistry, deployRegistryStep, verifierRegistry } from "./one-registry.js";
import { stellarEscrowChain } from "./escrow-chain.js";
import { adminBlockFromChain, adminsOf, foreignAdmins, type HeldAdmin } from "./handover.js";
import { envOrDefault, vkPath, wasmDir } from "./common.js";
import { isAdminBearing, timelockIds, wasmOf } from "./contracts.js";
import { namedOutsideLocal, requireDeployEnv, requireStellarChainId } from "./deploy-env.js";
import { assertReusedVk, onChainVkSha256, readGroth16Vk, sha256Hex, vkConstructorArg, vkRecord } from "./vk.js";
import { WASM_MISMATCH_FLAG, WASM_MISMATCH_OVERRIDE, assertReusableWasm, wasmMismatchOverride, wasmSha256 } from "./wasm-reuse.js";
import { FUND_FLAG, FUND_OPERATOR_VAR, NO_OPERATOR, assertFundEscrows, assertOperatorIsNotAdmin, fundOperatorFromEnv } from "./fund.js";
import { StrKey } from "@stellar/stellar-sdk";
import { FeeConfigSchema, type FeeConfig } from "@proofbridge/deployment-manifest";
import { activateDeployed, timelockedOf } from "./timelock.js";
import {
  Acting,
  type DescribedCall,
  type PendingCall,
  deployContract,
  deploySAC,
  assertStellarNetworkForEnv,
  getAddress,
  latestLedger,
  readView,
  uploadWasm,
} from "./stellar-cli.js";
import {
  buildManifest,
  loadOrNull,
  manifestPath,
  writeManifest,
  type BuildStellarManifestInput,
} from "./manifest.js";

export interface DeployStellarCoreOptions {
  chainId?: bigint;
  chainName?: string;
  env?: string;
  commit?: string;
  adminStrkey?: string;
  /** Absolute path to the wasm build dir. Defaults to contracts/stellar/target/... */
  wasmDir?: string;
  vkPath?: string;
  manifestOut?: string;
  reuseExisting?: boolean;
  /** Reuse a key registry or counterparty verifier whose recorded wasm hash is missing or differs (the CLI's
   *  `--allow-wasm-mismatch`). Unset, `STELLAR_ALLOW_WASM_MISMATCH=1` counts on a local stack only. */
  allowWasmMismatch?: boolean;
  /** Create the objection fund when the manifest has none (the CLI's `--fund`). One it already
   *  names is kept whether or not this is passed; its operator is never changed here. */
  fund?: boolean;
}

export interface DeployStellarCoreResult {
  manifestPath: string;
  /** Admin-only calls the source account could not make (the admin was handed over); empty when all sent. */
  described: DescribedCall[];
  /** #586: setters under the 24-hour delay, proposed by this run or still waiting; re-run after them. */
  pending: PendingCall[];
  /** #586: contracts this run deployed into an activated chain and activated before returning. */
  activatedNow: string[];
  chainId: bigint;
  adminStrkey: string;
  contracts: {
    verifier: string;
    merkleManager: string;
    wNativeToken: string;
    adManager: string;
    orderPortal: string;
    blsKeyRegistry: string;
    counterpartyVerifier: string;
    disputeManager: string;
    /** Only when the chain has the fund. */
    objectionFund?: string;
  };
}

/** B3-5: refuse, before anything is sent, a reused escrow whose config names another verifier than the manifest's. */
export function assertEscrowsUseVerifier(
  contracts: { verifier?: { address: string }; adManager?: { address: string }; orderPortal?: { address: string } },
  configOf: (id: string) => unknown,
): void {
  const v = contracts.verifier?.address;
  for (const [key, label] of [["adManager", "AdManager"], ["orderPortal", "OrderPortal"]] as const) {
    const at = contracts[key]?.address;
    if (!at) continue;
    const bound = (configOf(at) as { verifier?: unknown } | null)?.verifier;
    if (!v || bound !== v) {
      throw new Error(
        `${label} ${at} checks proofs with verifier ${String(bound)}, not the manifest's ${v ?? "(none: a new one would be deployed)"}. ` +
          `An escrow keeps its verifier for life; deploy a fresh stack rather than mixing.`,
      );
    }
  }
}

/** The settlement-proof verifier the escrows are created with. */
export const VERIFIER_WASM = wasmOf("Verifier");

/** The root of a tree holding only the genesis entry (`genesis::GENESIS_ROOT` in the contracts). */
export const GENESIS_ROOT = "5fbfdbec8c629594bf300aff643a7692f34e36f10ec807d82dadd3b165e14d9f";

/** A reused MerkleManager must have the genesis entry as its first leaf; `rootAtWidth1` asks the chain. */
export function assertGenesisFirst(merkleManager: string, rootAtWidth1: () => unknown): void {
  const first = String(rootAtWidth1()).replace(/^0x/, "").toLowerCase();
  if (first !== GENESIS_ROOT) {
    throw new Error(
      `stellar-deploy: this manifest's MerkleManager predates the genesis entry; deploy fresh (MerkleManager ${merkleManager} has root ${first} at width 1, not the genesis root ${GENESIS_ROOT})`,
    );
  }
}

export async function deployCore(
  opts: DeployStellarCoreOptions = {},
): Promise<DeployStellarCoreResult> {
  const env = requireDeployEnv(opts.env);
  const chainId = requireStellarChainId(opts.chainId, env);
  // A-4: the network the CLI talks to must be the env's, before anything else touches it.
  assertStellarNetworkForEnv(env);
  const commit = opts.commit ?? envOrDefault("GIT_COMMIT", "unknown");
  const chainName =
    opts.chainName ?? envOrDefault("CHAIN_NAME", `stellar-${chainId}`);
  const wasmBase = opts.wasmDir ?? wasmDir();
  const vk = opts.vkPath ?? vkPath();
  const outPath = opts.manifestOut ?? manifestPath(chainId);
  const reuse = opts.reuseExisting ?? true;
  const existing = reuse ? await loadOrNull(outPath) : null;
  // A deploy that reuses nothing still writes over the old file: what that file names stays listed.
  const previous = existing ?? (await loadOrNull(outPath).catch((err: unknown) => {
    console.warn(`[stellar-deploy] ${outPath} could not be read (${(err as Error).message.split("\n")[0]}): the contracts it names are NOT carried into replacedContracts`);
    return null;
  }));

  const adminStrkey = opts.adminStrkey ?? getAddress();

  console.log(`[stellar-deploy] chain=${chainName} (id=${chainId}) env=${env}`);
  console.log(`[stellar-deploy] admin=${adminStrkey}`);
  if (existing) {
    console.log(`[stellar-deploy] reusing addresses from ${outPath}`);
  }

  // ── everything that can be refused before sending, is ─────────────
  // The arbiter must not be the admin (2.3g D6): its containment is that it holds no escrow powers.
  const arbiterAddr = namedOutsideLocal("DISPUTE_ARBITER", env, adminStrkey);
  if (env !== "local" && arbiterAddr === adminStrkey) {
    throw new Error(
      "deploy-core: DISPUTE_ARBITER must not be the admin — the arbiter's containment is that it holds no escrow powers",
    );
  }
  // The objection fund: created only when asked for, kept when the manifest names one. Its operator
  // is read only by the run that creates it; a fund is bound to its two escrows for life. Both are
  // checked before any send.
  const reusedFund = existing?.contracts.objectionFund?.address;
  const wantFund = reusedFund !== undefined || opts.fund === true;
  const fundOperator = wantFund && !reusedFund ? fundOperatorFromEnv(env, adminStrkey) : undefined;
  if (existing && reusedFund) {
    assertFundEscrows(
      reusedFund,
      { adManager: existing.contracts.adManager.address, orderPortal: existing.contracts.orderPortal.address },
      (fn) => readView(reusedFund, fn),
      "stellar-deploy",
    );
  }
  // #586: the bridge fee. Local gets the launch split with the source account as the pool; elsewhere
  // every value is explicit. The pool is an account (G...), paid like a payout recipient.
  const fee = feeConfigFromEnv(env, adminStrkey);
  // The bundle's VK; outside local a missing file refuses, so the manifest (and link's A-6 compare) has its hash.
  const vkRec = vkRecord(vk, env);
  // D3: a reused key registry must have been created for this environment.
  const reusedRegistry = existing?.contracts.blsKeyRegistry?.address;
  if (reuse && reusedRegistry) {
    assertRegistryEnv("stellar-deploy", env, readView(reusedRegistry, "keys_env"));
  }
  // A reused registry or counterparty verifier must have been deployed from this bundle's wasm: a
  // storage-shape change (one key commitment) leaves old slots undecodable under new code. The manifest records the hash at deploy; a mismatch, or no
  // record to compare, refuses unless the operator overrides for this one run: the flag anywhere,
  // the environment variable on a local stack only (env files are sourced with `set -a`, so a
  // variable left in one would carry into every later run).
  const { allow: allowWasmMismatch, ignoredEnv } = wasmMismatchOverride(env, opts.allowWasmMismatch);
  if (ignoredEnv) {
    console.warn(`[stellar-deploy] ${WASM_MISMATCH_OVERRIDE} is set but ignored for DEPLOY_ENV=${env}: outside local the override is the ${WASM_MISMATCH_FLAG} flag of the run that needs it`);
  }
  if (allowWasmMismatch) {
    console.warn(`[stellar-deploy] WASM MISMATCH OVERRIDE ON: a reused BLSKeyRegistry or CounterpartyVerifier is not compared with this bundle's wasm; its stored data may not decode under the new code. The recorded hash is left as it was.`);
  }
  const wasm = (label: Parameters<typeof wasmOf>[0]): string => path.join(wasmBase, wasmOf(label));
  const registryWasm = wasm("BLSKeyRegistry");
  const counterpartyVerifierWasm = wasm("CounterpartyVerifier");
  const recordedHashes = existing?.wasmHashes ?? {};
  let registryWasmHash = recordedHashes.blsKeyRegistry;
  let counterpartyVerifierWasmHash = recordedHashes.counterpartyVerifier;
  const reuseLine = (label: string, r: "match" | "overridden", recorded: string | undefined): void => {
    if (r === "match") console.log(`  [reuse] ${label} wasm matches the bundle (${recorded})`);
    else console.warn(`  [reuse] ${label} wasm NOT CHECKED: override on (recorded ${recorded ?? "none"})`);
  };
  if (reuse && reusedRegistry) {
    reuseLine("BLSKeyRegistry", assertReusableWasm("stellar-deploy BLSKeyRegistry", registryWasmHash, () => wasmSha256(registryWasm), allowWasmMismatch), registryWasmHash);
  }
  const reusedCounterpartyVerifier = existing?.contracts.counterpartyVerifier?.address;
  if (reuse && reusedCounterpartyVerifier) {
    reuseLine("CounterpartyVerifier", assertReusableWasm("stellar-deploy CounterpartyVerifier", counterpartyVerifierWasmHash, () => wasmSha256(counterpartyVerifierWasm), allowWasmMismatch), counterpartyVerifierWasmHash);
  }

  // Who holds admin on what is reused, read before anything is sent. A call to a contract handed
  // over is described, not sent; what this run deploys has the source account as admin and is
  // wired now (#424).
  const heldAdmins: HeldAdmin[] = existing ? adminsOf(existing.contracts) : [];
  // A fund added after a handover is handed to that admin next: its operator must not be that key either.
  if (fundOperator) {
    for (const h of heldAdmins) assertOperatorIsNotAdmin(env, fundOperator, h.admin, `admin of ${h.label}`);
    if (existing?.admin?.current) assertOperatorIsNotAdmin(env, fundOperator, existing.admin.current, "manifest's admin");
    if (existing?.admin?.pending) assertOperatorIsNotAdmin(env, fundOperator, existing.admin.pending, "nominated admin");
  }
  // #586: reused contracts whose 24-hour delay is on: their setters are proposed, not sent.
  const acting = new Acting(
    foreignAdmins(adminStrkey, heldAdmins, "stellar-deploy"),
    "wire",
    existing ? timelockedOf(existing.contracts) : [],
  );
  const deployedNow: string[] = [];

  // C-27: each contract this run creates is written down as it lands, so a run that fails halfway
  // leaves a record of what is on chain and in no manifest (the manifest is written only at the end).
  // Not *.json: deploy-contracts.sh takes the newest .json in the directory as the manifest.
  const sidecar = outPath.replace(/\.json$/, "") + ".deployed-this-run.txt";
  if (fs.existsSync(sidecar)) {
    console.warn(`[stellar-deploy] ${sidecar} is left from a failed run: those contracts are in no manifest. New entries are appended.`);
  }
  fs.appendFileSync(sidecar, `# run ${new Date().toISOString()} chain=${chainId}\n`);
  const tracked = (label: string, id: string): string => {
    fs.appendFileSync(sidecar, `${label} ${id}\n`);
    return id;
  };
  // The manifest's contract as it is, or a new one: noted while in no manifest, and listed as this
  // run's when it is created with an admin (the source account's until handed over).
  const reuseOrDeploy = (label: string, have: string | undefined, create: () => string, checkReused?: (id: string) => void): string => {
    if (have) {
      checkReused?.(have);
      console.log(`  [reuse] ${label}: ${have}`);
      return have;
    }
    const id = tracked(label, create());
    if (isAdminBearing(label)) deployedNow.push(label);
    console.log(`  [deploy] ${label}: ${id}`);
    return id;
  };

  // ── Verifier ────────────────────────────────────────────────────
  // B3-5: each escrow keeps its verifier for life; a reused one must call the manifest's.
  if (existing) assertEscrowsUseVerifier(existing.contracts, (id) => readView(id, "get_config"));

  // Groth16 over BLS12-381; the VK is the constructor's data (D3).
  let verifier = existing?.contracts.verifier.address;
  if (!verifier) {
    if (!vkRec.vkSha256) throw new Error(`stellar-deploy: the Groth16 verifier is constructed with the VK; no VK file at ${vk}`);
    verifier = tracked("Verifier", deployContract(wasm("Verifier"), [
      "--vk",
      vkConstructorArg(readGroth16Vk(vk)),
    ]));
    console.log(`  [deploy] Verifier: ${verifier}`);
  } else {
    // The chain answers which VK a reused verifier holds; compare it with this bundle's (C-20, B3-4).
    const onChain = onChainVkSha256("stellar-deploy Verifier", readView(verifier, "get_vk"));
    const r = assertReusedVk("stellar-deploy Verifier", vkRec.vkSha256, existing?.meta.vkSha256, onChain);
    console.log(`  [reuse] Verifier: ${verifier} (VK ${r === "match" ? "matches the bundle" : "not checked: no hash to compare"})`);
  }

  // A module from before the dispute became an extension has another `open_dispute` and other
  // rulings, so an escrow of this bundle cannot file with it: refused here, before anything is sent.
  // `extension_window` is a view only the current module has.
  const reusedDispute = existing?.contracts.disputeManager?.address;
  if (reuse && reusedDispute) {
    try {
      readView(reusedDispute, "extension_window", ["--order_hash", "00".repeat(32)]);
    } catch (err) {
      throw new Error(
        `stellar-deploy: DisputeManager ${reusedDispute} has no extension_window (a module from before this bundle?); deploy a new module instead of reusing: ${err}`,
      );
    }
  }

  // ── MerkleManager ───────────────────────────────────────────────
  let merkleManagerDeployBlock = existing?.contracts.merkleManager.deployBlock;
  const merkleManager = reuseOrDeploy("MerkleManager", existing?.contracts.merkleManager.address, () => {
    // Pre-deploy ledger: a safe lower bound for the ingester's scan start.
    merkleManagerDeployBlock = latestLedger() ?? merkleManagerDeployBlock;
    // Each constructor runs in the creating transaction: no contract exists without its admin.
    return deployContract(wasm("MerkleManager"), ["--admin", adminStrkey]);
  // A reused tree must start with the genesis entry: every unlock links back to a root that grew from it.
  }, (id) => assertGenesisFirst(id, () => readView(id, "get_root_at_index", ["--leaf_index", "1"])));

  // ── wNativeToken (native XLM SAC) ───────────────────────────────
  let wNativeToken = existing?.contracts.wNativeToken.address;
  if (!wNativeToken) {
    wNativeToken = tracked("wNativeToken", deploySAC("native"));
    console.log(`  [deploy] wNativeToken (native XLM SAC): ${wNativeToken}`);
  } else {
    console.log(`  [reuse] wNativeToken: ${wNativeToken}`);
  }

  // ── AdManager ──────────────────────────────────────────────────
  const escrowArgs = ["--admin", adminStrkey, "--verifier", verifier, "--merkle_manager", merkleManager,
    "--w_native_token", wNativeToken, "--chain_id", chainId.toString()];
  const adManager = reuseOrDeploy("AdManager", existing?.contracts.adManager.address, () => deployContract(wasm("AdManager"), escrowArgs));

  // ── OrderPortal ────────────────────────────────────────────────
  const orderPortal = reuseOrDeploy("OrderPortal", existing?.contracts.orderPortal.address, () => deployContract(wasm("OrderPortal"), escrowArgs));

  // ── BLS stack (1.2): key registry + module C verifier ──────────
  const blsKeyRegistry = reuseOrDeploy("BLSKeyRegistry", existing?.contracts.blsKeyRegistry?.address, () => {
    registryWasmHash = wasmSha256(registryWasm);
    return deployContract(registryWasm, registryConstructorArgs(adminStrkey, chainId, env));
  });
  const counterpartyVerifier = reuseOrDeploy("CounterpartyVerifier", existing?.contracts.counterpartyVerifier?.address, () => {
    counterpartyVerifierWasmHash = wasmSha256(counterpartyVerifierWasm);
    return deployContract(counterpartyVerifierWasm, ["--registry", blsKeyRegistry]);
  });
  // #464/#465: a reused verifier must answer registry() and read the registry this deploy wires in.
  const registryOf = (v: string): string => readView(v, "registry") as string;
  assertOneRegistry(blsKeyRegistry, verifierRegistry(registryOf, counterpartyVerifier, "deploy"), "deploy");

  // ── Wire the escrows as the registry's revoke guards (check first, then set) ──
  {
    const have = readView(blsKeyRegistry, "position_guards");
    const want = [adManager, orderPortal];
    if (Array.isArray(have) && have.length === want.length && have.every((g, i) => g === want[i])) {
      console.log(`  [skip] BLSKeyRegistry.set_position_guards already [AdManager, OrderPortal]`);
    } else {
      acting.call(blsKeyRegistry, "BLSKeyRegistry", "set_position_guards", ["--guards", JSON.stringify(want)],
        "BLSKeyRegistry.set_position_guards([AdManager, OrderPortal])");
    }
  }

  // ── Point the AdManager at the registry (2.3c; check first, then set) ─────────
  // create_ad / set_settlement_signer / lock_for_order fail closed until this is set: an
  // ad's settlement signer must hold a live, unexpired key.
  {
    // #465 (46-2): the peers this AdManager was linked to, as the manifest recorded them; #466 adds
    // every chain the escrows list.
    const manifestPeers = [
      ...new Set([
        ...Object.keys(existing?.routeTiming ?? {}),
        ...Object.keys(existing?.disputeParams ?? {}),
      ]),
    ];
    // #467 (47-2): the specs test the step, not this call (no Stellar end-to-end harness); keep it.
    deployRegistryStep(stellarEscrowChain(acting, readView), { adManager, orderPortal }, {
      registry: blsKeyRegistry,
      verifier: counterpartyVerifier,
      manifestPeers,
    });
  }

  // The dispute module (2.3g). Holds bonds, never escrow funds, and takes no MerkleManager role —
  // disputes append no leaf. Wired to the ad-manager below, during setup (§17).
  const disputeManager = reuseOrDeploy("DisputeManager", existing?.contracts.disputeManager?.address, () =>
    deployContract(wasm("DisputeManager"), ["--admin", adminStrkey, "--w_native", wNativeToken]));
  // The arbiter, without which the module is deployed but inert: `resolve_dispute` fails for every
  // caller, so no objection is ever answered. A half-wired module looks exactly like a working one
  // until someone objects, so it is set at deploy rather than left to a follow-up.
  //
  // The arbiter must not be the admin (2.3g D6): its containment is that it holds no escrow powers.
  if (readView(disputeManager, "get_arbiter") === arbiterAddr) {
    console.log(`  [skip] DisputeManager.set_arbiter already ${arbiterAddr}`);
  } else {
    acting.call(disputeManager, "DisputeManager", "set_arbiter", ["--arbiter", arbiterAddr], `DisputeManager.set_arbiter(${arbiterAddr})`);
  }

  // ── the bridge fee (#586) ─────────────────────────────────────────
  // The pool first: the contract refuses a protocol fee with no pool to pay it to. Under the delay
  // both are proposed in the same run and executed in this order on the re-run, so one 24-hour round
  // sets both. Recorded only when the chain holds it.
  let feeRecorded: FeeConfig | undefined = existing?.feeConfig;
  {
    const cur = readView(adManager, "fee_config") as { pool?: string | null; lp_bps?: number; protocol_bps?: number } | null;
    const poolHex = Buffer.from(StrKey.decodeEd25519PublicKey(fee.pool)).toString("hex");
    let poolOnChain = (cur?.pool ?? "").toLowerCase() === poolHex;
    if (poolOnChain) console.log(`  [skip] AdManager.set_protocol_fee_pool already ${fee.pool}`);
    else poolOnChain = acting.call(adManager, "AdManager", "set_protocol_fee_pool", ["--pool", poolHex], `AdManager.set_protocol_fee_pool(${fee.pool})`);
    let bpsOnChain = Number(cur?.lp_bps ?? 0) === fee.lpBps && Number(cur?.protocol_bps ?? 0) === fee.protocolBps;
    if (bpsOnChain) console.log(`  [skip] AdManager.set_fee_bps already ${fee.lpBps} / ${fee.protocolBps}`);
    else {
      bpsOnChain = acting.call(adManager, "AdManager", "set_fee_bps", ["--lp_bps", String(fee.lpBps), "--protocol_bps", String(fee.protocolBps)],
        `AdManager.set_fee_bps(lp=${fee.lpBps}, protocol=${fee.protocolBps})`);
    }
    if (poolOnChain && bpsOnChain) feeRecorded = fee;
  }

  // ── Dispute links (§17): both edges, fixed once each contract's timelock is active ──
  // Both escrows: each takes objections to its own refund request. Both edges or neither.
  for (const [name, escrow] of [
    ["AdManager", adManager],
    ["OrderPortal", orderPortal],
  ] as const) {
    if (readView(escrow, "get_dispute_manager") === disputeManager) {
      console.log(`  [skip] ${name}.set_dispute_manager already ${disputeManager}`);
    } else {
      acting.setupOnly(escrow, name, "set_dispute_manager", ["--manager", disputeManager], `${name}.set_dispute_manager(${disputeManager})`);
    }
    if (readView(disputeManager, "is_escrow", ["--escrow", escrow]) === true) {
      console.log(`  [skip] DisputeManager.set_escrow(${name}) already allowed`);
    } else {
      acting.setupOnly(disputeManager, "DisputeManager", "set_escrow", ["--escrow", escrow, "--allowed", "true"],
        `DisputeManager.set_escrow(${name}=${escrow}, true)`);
    }
  }

  // ── MerkleManager appenders: the escrows (check first, then set) ─────
  // As escrow appenders, fixed once the MerkleManager's timelock is active (§17).
  for (const manager of appendersAtDeploy({ adManager, orderPortal })) {
    if (readView(merkleManager, "is_escrow_appender", ["--addr", manager]) === true) {
      console.log(`  [skip] MerkleManager.set_escrow_appender(${manager}) already true`);
      continue;
    }
    acting.setupOnly(merkleManager, "MerkleManager", "set_escrow_appender", ["--escrow", manager, "--enabled", "true"],
      `MerkleManager.set_escrow_appender(${manager}, true)`);
  }

  // ── Objection fund (optional): after the escrows it is created with ──
  let objectionFund: string | undefined;
  if (reusedFund) {
    // A fund that is already there keeps its operator: deploy never puts a key back (the brake may
    // have taken it away). A setting that says otherwise is noted, with the command that changes it.
    objectionFund = reuseOrDeploy("ObjectionFund", reusedFund, () => reusedFund);
    const named = process.env[FUND_OPERATOR_VAR];
    const operatorNow = readView(reusedFund, "get_operator") as string | null;
    if (named && named !== (operatorNow ?? NO_OPERATOR)) {
      console.log(
        `  [note] ObjectionFund's operator on chain is ${operatorNow ?? NO_OPERATOR}, ${FUND_OPERATOR_VAR} is ${named}: deploy does not change the operator of a fund that exists. ` +
          `\`fund set-operator --operator <address>\` names one, \`brake remove-operator\` takes it away`,
      );
    }
  } else if (!wantFund || fundOperator === undefined) {
    console.log(`  [skip] ObjectionFund: not asked for and not in the manifest (\`deploy ${FUND_FLAG}\` creates it)`);
  } else {
    // The operator is named here, in the creating call, and by no later run of deploy. An optional
    // address goes to the CLI as JSON: quoted.
    objectionFund = reuseOrDeploy("ObjectionFund", undefined, () =>
      deployContract(wasm("ObjectionFund"), ["--admin", adminStrkey, "--operator", JSON.stringify(fundOperator), "--ad_manager", adManager, "--order_portal", orderPortal]));
    console.log(`  [fund] ObjectionFund operator: ${fundOperator}`);
  }

  // ── agent account wasm (2.1, C-4) ───────────────────────────────
  // Installed, not instantiated: each operator creates their own account from this hash (the owner
  // must not be the deployer). Recorded so the runbook and the pod provisioner have one to use.
  const agentWasm = path.join(wasmBase, "agent_account.wasm");
  let agentAccountWasmHash = existing?.wasmHashes?.agentAccount;
  const localAgentHash = sha256Hex(fs.readFileSync(agentWasm)).slice(2);
  if (agentAccountWasmHash === localAgentHash) {
    console.log(`  [reuse] agent-account wasm: ${agentAccountWasmHash}`);
  } else {
    const uploaded = uploadWasm(agentWasm);
    if (uploaded !== localAgentHash) {
      throw new Error(`deploy-core: agent-account upload returned ${uploaded}, the file hashes to ${localAgentHash}`);
    }
    agentAccountWasmHash = uploaded;
    console.log(`  [install] agent-account wasm: ${agentAccountWasmHash}`);
  }

  // #586: a contract this run added to a chain already activated would otherwise keep instant
  // setters behind an activated manifest. It is wired above while still in setup, then activated
  // here, in the same run; later wiring of it (link) goes under the delay like the rest.
  const ids = timelockIds({ adManager, orderPortal, merkleManager, disputeManager, blsKeyRegistry, objectionFund });
  const activatedNow = existing?.timelock
    ? activateDeployed(Object.fromEntries(deployedNow.filter((l) => l in ids).map((l) => [l, ids[l]!])))
    : [];

  // ── manifest ───────────────────────────────────────────────────
  const manifest = buildManifest({
    previous,
    wasmHashes: {
      agentAccount: agentAccountWasmHash,
      blsKeyRegistry: registryWasmHash,
      counterpartyVerifier: counterpartyVerifierWasmHash,
    },
    vk: vkRec,
    chainName,
    chainId,
    env,
    commit,
    deployer: adminStrkey,
    contracts: {
      verifier,
      merkleManager,
      merkleManagerDeployBlock,
      wNativeToken,
      adManager,
      orderPortal,
      blsKeyRegistry,
      counterpartyVerifier,
      disputeManager,
      // Always passed on when there is one: a fund left out would be listed as replaced.
      ...(objectionFund ? { objectionFund } : {}),
    },
    // The route clocks link set last time; a redeploy keeps them until link runs again.
    routeTiming: existing?.routeTiming,
    // Same rule as the clocks: a redeploy keeps the dispute params until link runs again.
    disputeParams: existing?.disputeParams,
    // Who holds admin, from what the chain answered for the reused contracts; the source account
    // for a fresh deploy. `handover` moves it.
    admin: adminBlockFromChain(existing?.admin, heldAdmins, adminStrkey, "stellar-deploy"),
    feeConfig: feeRecorded,
    tokenBonds: existing?.tokenBonds,
    timelock: existing?.timelock,
    // Preserve tokens already in the manifest (test / curated). XLM entry is (re)set by deploy-test-tokens.
    tokens: (existing?.tokens.map((t) => ({
      pairKey: t.pairKey,
      symbol: t.symbol,
      name: t.name,
      contractId: t.address,
      kind: t.kind as "NATIVE" | "SAC" | "SEP41",
      decimals: t.decimals,
      assetIssuer: t.assetIssuer ?? null,
      isTestToken: t.isTestToken,
    })) ?? []) as BuildStellarManifestInput["tokens"],
  });

  await writeManifest(outPath, manifest);
  console.log(`[stellar-deploy] wrote manifest → ${outPath}`);
  // Still on the chain and maybe still in use: `rent` keeps paying for these.
  const earlierAgent = manifest.wasmHashes?.agentAccountEarlier ?? [];
  const replaced = manifest.replacedContracts ?? [];
  if (earlierAgent.length) console.log(`  [keep] earlier agent-account code, still listed for rent: ${earlierAgent.join(", ")}`);
  if (replaced.length) console.log(`  [keep] replaced contracts, still listed for rent: ${replaced.map((r) => `${r.name} ${r.address}`).join(", ")}`);
  // Everything this run created is in the manifest now.
  fs.rmSync(sidecar, { force: true });
  acting.report();
  if (!acting.allMine && deployedNow.length > 0) {
    // Deployed after a handover: wired now, with the source account as admin, not yet handed over.
    const holder = heldAdmins.find((h) => h.admin !== adminStrkey)?.admin ?? "<admin>";
    console.warn(
      `[stellar-deploy] ${deployedNow.length} contract(s) deployed in this run (${deployedNow.join(", ")}) have the source account as admin ` +
        `while the rest were handed over; run \`handover --to ${holder}\` to hand them over too.`,
    );
  }

  return {
    manifestPath: outPath,
    described: acting.described,
    pending: acting.pending,
    activatedNow,
    chainId,
    adminStrkey,
    contracts: {
      verifier,
      merkleManager,
      wNativeToken,
      adManager,
      orderPortal,
      blsKeyRegistry,
      counterpartyVerifier,
      disputeManager,
      ...(objectionFund ? { objectionFund } : {}),
    },
  };
}

/** Who the deploy makes a MerkleManager manager: the escrows. */
export function appendersAtDeploy(c: { adManager: string; orderPortal: string }): string[] {
  return [c.adManager, c.orderPortal];
}

/** The largest fee the AdManager accepts, per side, in bps (1%): the manifest schema's bound. */
export const MAX_FEE_BPS = FeeConfigSchema.shape.lpBps.maxValue!;

/**
 * #586: the bridge fee from env. `local` defaults to the launch split (30 / 20) paid to the deployer;
 * anywhere else `PROTOCOL_FEE_POOL`, `LP_FEE_BPS` and `PROTOCOL_FEE_BPS` are all required. Checked by
 * the manifest's own schema, the same bounds the contract enforces.
 */
export function feeConfigFromEnv(env: string, localPool: string, vars: Record<string, string | undefined> = process.env): FeeConfig {
  const isLocal = env === "local";
  const read = (name: string, localDefault: string): string => {
    const v = vars[name];
    if (v !== undefined && v !== "") return v;
    if (isLocal) return localDefault;
    throw new Error(`deploy-core: ${name} is unset for DEPLOY_ENV=${env}; set PROTOCOL_FEE_POOL, LP_FEE_BPS and PROTOCOL_FEE_BPS`);
  };
  const pool = read("PROTOCOL_FEE_POOL", localPool);
  if (!StrKey.isValidEd25519PublicKey(pool)) {
    throw new Error(`deploy-core: PROTOCOL_FEE_POOL=${pool} must be a Stellar account (G...): the pool is paid like a payout recipient`);
  }
  const raw = { LP_FEE_BPS: read("LP_FEE_BPS", "30"), PROTOCOL_FEE_BPS: read("PROTOCOL_FEE_BPS", "20") };
  const bps = (v: string): number => (/^\d+$/.test(v) ? Number(v) : NaN);
  const r = FeeConfigSchema.safeParse({ pool, lpBps: bps(raw.LP_FEE_BPS), protocolBps: bps(raw.PROTOCOL_FEE_BPS) });
  if (!r.success) {
    const field = r.error.issues[0].path[0];
    const name = field === "lpBps" ? "LP_FEE_BPS" : field === "protocolBps" ? "PROTOCOL_FEE_BPS" : "PROTOCOL_FEE_POOL";
    const value = name === "PROTOCOL_FEE_POOL" ? pool : raw[name];
    throw new Error(`deploy-core: ${name}="${value}" must be a whole number of bps, at most ${MAX_FEE_BPS} (1%)`);
  }
  return r.data;
}
