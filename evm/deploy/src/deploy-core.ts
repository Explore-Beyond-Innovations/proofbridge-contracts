import * as fs from "fs";
import * as path from "path";
import { allPeers, assertOneRegistry, checkPeers, switchKeyRegistry, verifierRegistry, type EscrowWiring } from "./one-registry.js";
import { ethers } from "ethers";
import {
  ADMIN_BEARING,
  Acting,
  adminBlockFromChain,
  adminsOf,
  connect,
  envOrDefault,
  foreignAdmins,
  requireEnv,
  timelockedOf,
  TIMELOCKED,
  type DescribedCall,
  type PendingCall,
  evmRoot,
} from "./common.js";
import { FeeConfigSchema, type FeeConfig } from "@proofbridge/deployment-manifest";
import { namedOutsideLocal, requireDeployEnv, assertChainIdForEnv, forfeitsFromEnv, assertForfeits } from "./deploy-env.js";
import { assertRegistryEnv, registryEnvOf } from "./keys-env.js";
import { assertBakesVk, assertBundleCode, assertReusedVk, readGroth16Vk, vkRecord, assertVerifierCode } from "./vk.js";
import {
  contractFactory,
  contractFactoryLinked,
  deployedCode,
  linkedLibraryIn,
  methodIdentifier,
  attachContract,
  runtimeCodeOf,
} from "./artifacts.js";
import { UTILS_LIBRARY, utilsLibraryLinkedBy, verifyUtilsLibrary, type LibraryVerdict } from "./utils-library.js";
import { assertSettleBondPairOnChain } from "./settle-bond-pair.js";
import {
  buildManifest,
  loadOrNull,
  manifestPath,
  writeManifest,
  type BuildManifestInput,
} from "./manifest.js";

export interface DeployCoreOptions {
  /** JSON-RPC URL. Defaults to EVM_RPC_URL. */
  rpcUrl?: string;
  /** Deployer + initial admin private key. Defaults to EVM_ADMIN_PRIVATE_KEY. */
  privateKey?: string;
  /** Human-readable chain name, stored in the manifest. Defaults to CHAIN_NAME or <chainId>. */
  chainName?: string;
  /** Logical environment tag. Defaults to DEPLOY_ENV or "local". */
  env?: string;
  /** Commit sha stamped into the manifest. Defaults to GIT_COMMIT or "unknown". */
  commit?: string;
  /**
   * Refused unless it is the deployer (#424). Every contract is deployed with the deployer as admin,
   * because deploy and link make admin-only calls from that key; the real admin is nominated
   * afterwards by `handover`. Kept so a caller naming one gets the refusal rather than a silent
   * ignore.
   */
  admin?: string;
  /** wNativeToken branding. Defaults: Wrapped Native / WNATIVE / 18. */
  wNative?: { name?: string; symbol?: string; decimals?: number };
  /** Manifest write path. Defaults to contracts/evm/deployments/<chainId>.json. */
  manifestOut?: string;
  /** Reuse already-deployed addresses from the existing manifest. Default true. */
  reuseExisting?: boolean;
}

export interface DeployCoreResult {
  manifestPath: string;
  /** Admin-only calls the signer could not make (the admin was handed over); empty when all sent. */
  described: DescribedCall[];
  /** #586: setters under the 24-hour delay, proposed by this run or still waiting; re-run after them. */
  pending: PendingCall[];
  /** #586: contracts this run deployed into an activated chain and activated before returning. */
  activatedNow: string[];
  chainId: bigint;
  contracts: {
    verifier: string;
    merkleManager: string;
    poseidon2Yul: string;
    wNativeToken: string;
    adManager: string;
    orderPortal: string;
    sclEip6565: string;
    blsKeyRegistry: string;
    counterpartyVerifier: string;
    rootAnchor: string;
    registrar: string;
    disputeManager: string;
    agentPolicyCodec: string;
    agentPolicy: string;
    custodyAccountFactory: string;
    proofBridgeUtils: string;
  };
}

/** What a run has put on chain so far, kept so that a failure after the first deploy is not a loss. */
interface RunLog {
  outPath?: string;
  deployed: { label: string; address: string }[];
}

export async function deployCore(
  opts: DeployCoreOptions = {},
): Promise<DeployCoreResult> {
  const run: RunLog = { deployed: [] };
  try {
    return await deployCoreRun(opts, run);
  } catch (err) {
    // The manifest is written once, at the end. What can be refused before sending is (see the
    // top of the run); a transaction can still revert in the middle, and these would be orphans.
    if (run.deployed.length > 0) {
      const lines = run.deployed.map((d) => `${d.label} ${d.address}`);
      console.error(
        `[evm-deploy] FAILED after deploying ${lines.length} contract(s) that are in no manifest:\n    ${lines.join("\n    ")}`,
      );
      if (run.outPath) {
        // Not *.json: deploy-contracts.sh takes the newest .json in this directory as the manifest.
        const side = run.outPath.replace(/\.json$/, "") + ".deployed-this-run.txt";
        fs.writeFileSync(side, lines.join("\n") + "\n");
        console.error(`[evm-deploy] also written to ${side}; add them to the manifest rather than deploying again`);
      }
    }
    throw err;
  }
}

async function deployCoreRun(
  opts: DeployCoreOptions,
  run: RunLog,
): Promise<DeployCoreResult> {
  const rpcUrl = opts.rpcUrl ?? requireEnv("EVM_RPC_URL");
  const privateKey = opts.privateKey ?? requireEnv("EVM_ADMIN_PRIVATE_KEY");

  const {
    signer,
    nonces,
    chainId,
    address: deployer,
  } = await connect(rpcUrl, privateKey);

  // The deployer is the admin at deploy time, always. A named ADMIN used to be the constructor
  // argument, and every admin-only wiring call from the deployer then reverted, twelve contracts in.
  const namedAdmin = opts.admin ?? process.env.ADMIN;
  if (namedAdmin && namedAdmin.toLowerCase() !== deployer.toLowerCase()) {
    throw new Error(
      `deploy-core: ADMIN=${namedAdmin} is not the deployer ${deployer}. Every contract is deployed with the deployer as admin ` +
        `(deploy and link are admin-only); hand over afterwards with \`handover --to ${namedAdmin}\` ` +
        `(deploy-contracts.sh --handover with HANDOVER_ADMIN set). Nothing was sent.`,
    );
  }
  const admin = deployer;
  const env = requireDeployEnv(opts.env);
  // A-4: the environment must be the one the RPC is actually on.
  assertChainIdForEnv(chainId, env);
  const commit = opts.commit ?? envOrDefault("GIT_COMMIT", "unknown");
  const chainName =
    opts.chainName ?? envOrDefault("CHAIN_NAME", `evm-${chainId}`);
  const wName =
    opts.wNative?.name ?? envOrDefault("WNATIVE_NAME", "Wrapped Native");
  const wSym =
    opts.wNative?.symbol ?? envOrDefault("WNATIVE_SYMBOL", "WNATIVE");
  const wDec =
    opts.wNative?.decimals ?? Number(envOrDefault("WNATIVE_DECIMALS", "18"));

  const outPath = opts.manifestOut ?? manifestPath(chainId);
  run.outPath = outPath;
  const reuse = opts.reuseExisting ?? true;
  const existing = reuse ? await loadOrNull(outPath) : null;

  console.log(`[evm-deploy] chain=${chainName} (id=${chainId}) env=${env}`);
  console.log(`[evm-deploy] deployer=${deployer} (admin until handover)`);
  if (existing) {
    console.log(`[evm-deploy] reusing addresses from ${outPath}`);
  }

  // ── everything that can be refused before sending, is ─────────────
  // The manifest is written once, at the end, so a run that stops after a contract has gone out
  // leaves it in no manifest. What depends only on the environment is settled here.
  if (!Number.isInteger(wDec) || wDec < 0 || wDec > 255) {
    throw new Error(`deploy-core: WNATIVE_DECIMALS must be an integer 0..255, got ${wDec}`);
  }
  // The library's artifact must be whole: the reuse gate compares its runtime code and the probe
  // calls `digest` by the selector solc recorded, and a stripped bundle has neither. Read here, so
  // the refusal comes before the first transaction rather than after the library's.
  deployedCode("ProofBridgeUtils", "ProofBridgeUtils");
  methodIdentifier("ProofBridgeUtils", "ProofBridgeUtils", "digest(OrderHash.Order)");
  // Outside local the notary is named: after handover the deploy key must not stay the sole anchor signer.
  const anchorSigners = namedOutsideLocal("ANCHOR_PUBLISHER", env, admin)
    .split(",")
    .map((s) => s.trim())
    .filter(Boolean);
  const anchorThreshold = Number(envOrDefault("ANCHOR_THRESHOLD", "1"));
  for (const a of [admin, ...anchorSigners]) {
    if (!ethers.isAddress(a)) throw new Error(`deploy-core: not an address: ${a} (ADMIN / ANCHOR_PUBLISHER)`);
  }
  // A-8: naming the deployer as notary outside local is the local default in disguise.
  if (env !== "local" && anchorSigners.some((a) => a.toLowerCase() === deployer.toLowerCase())) {
    throw new Error("deploy-core: ANCHOR_PUBLISHER names the deployer — outside local the notary must be a separate key (it stays the anchor signer after handover)");
  }
  if (!Number.isInteger(anchorThreshold) || anchorThreshold < 1 || anchorThreshold > anchorSigners.length) {
    throw new Error(
      `deploy-core: ANCHOR_THRESHOLD must be 1..${anchorSigners.length} (the number of ANCHOR_PUBLISHER signers), got ${anchorThreshold}`,
    );
  }
  // The arbiter must not be the admin (2.3g D6): its whole containment is that it cannot pause an
  // escrow, re-route tokens or re-point the anchor. Outside a local deploy both roles are explicit.
  const arbiterAddr = namedOutsideLocal("DISPUTE_ARBITER", env, admin);
  const feePoolAddr = namedOutsideLocal("DISPUTE_FEE_POOL", env, admin);
  const forfeits = forfeitsFromEnv();
  for (const a of [arbiterAddr, feePoolAddr]) {
    if (!ethers.isAddress(a)) throw new Error(`deploy-core: not an address: ${a} (DISPUTE_ARBITER / DISPUTE_FEE_POOL)`);
  }
  if (env !== "local" && arbiterAddr.toLowerCase() === admin.toLowerCase()) {
    throw new Error(
      "deploy-core: DISPUTE_ARBITER must not be the admin — the arbiter's containment is that it holds no escrow powers",
    );
  }
  // #586: the bridge fee. Local gets the launch split with the deployer as the pool; elsewhere every
  // value is explicit, like the arbiter: a fee nobody chose must not ship.
  const fee = feeConfigFromEnv(env, admin);
  if (!ethers.isAddress(fee.pool)) throw new Error(`deploy-core: not an address: ${fee.pool} (PROTOCOL_FEE_POOL)`);

  // ...and so is what depends on the chain. The manifest is a claim; the chain is the fact.
  const reusedAgentPolicy = existing?.contracts.agentPolicy?.address;
  let reusedAgentCodec = existing?.contracts.agentPolicyCodec?.address;
  const manifestUtils = existing?.contracts.proofBridgeUtils?.address;
  let reusedUtils: string | undefined;
  let foreign: string[] = [];
  let recordedFactoryModule: string | undefined;
  let timelocked: string[] = [];
  let heldAdmins: Awaited<ReturnType<typeof adminsOf>> = [];
  if (existing) {
    const provider = signer.provider!;
    const entries = Object.entries(existing.contracts)
      .map(([name, entry]) => ({ name, address: (entry as { address?: string } | undefined)?.address }))
      .filter((e): e is { name: string; address: string } => !!e.address)
      // Never taken on the manifest's word: with a module recorded, the module's code names its
      // library (below); without one, the entry is not used at all. The escrows' library likewise:
      // their code names it, and the entry is repaired from that.
      .filter((e) => e.name !== "agentPolicyCodec" && e.name !== "proofBridgeUtils");
    const codeless: string[] = [];
    for (const e of entries) {
      if ((await provider.getCode(e.address)) === "0x") codeless.push(`${e.name} ${e.address}`);
    }
    if (codeless.length > 0) {
      const advice =
        codeless.length === entries.length
          ? `None of them has code: the wrong chain, or a devnet that was reset. Delete the manifest (deploy-contracts.sh --fresh does) to deploy afresh.`
          : `The other ${entries.length - codeless.length} are live, so this is a bad entry, not a bad manifest: correct the address. ` +
            `Removing an entry instead deploys a new contract there, and whatever was wired to the old address stays wired to it.`;
      throw new Error(
        `${outPath} names ${codeless.length} of ${entries.length} contract(s) with no code on chain ${chainId}:\n    ${codeless.join("\n    ")}\n  ${advice}`,
      );
    }

    // A reused MerkleManager must have the manager list, and every reused appender must be bound
    // (immutably) to it: an older escrow expects an append return the newer MerkleManager no longer gives.
    await assertMerkleManagerReusable(existing.contracts, signer);
    // B3-5: each escrow keeps its verifier for life; a reused one must call the manifest's.
    await assertEscrowsUseVerifier(existing.contracts, signer);
    // 81-10: a recorded factory must answer as one before anything is sent; the module it mounts is compared below.
    const recorded = existing.contracts.custodyAccountFactory?.address;
    if (recorded) recordedFactoryModule = await factoryModuleOf(recorded, signer, outPath);

    // Who holds admin on what is reused. After a handover the deployer is not the admin, and every
    // admin-only wiring call below is described for the admin instead of sent (#424).
    const reusedAdminBearing = ADMIN_BEARING.flatMap(([key, artifact]) => {
      const address = existing.contracts[key]?.address;
      return address ? [{ label: artifact, artifact, address }] : [];
    });
    heldAdmins = await adminsOf(reusedAdminBearing, (a, f, n) => attachContract(a, f, n, signer));
    // #586: reused contracts whose 24-hour delay is on: their setters are proposed, not sent.
    timelocked = await timelockedOf(reusedAdminBearing, (a, f, n) => attachContract(a, f, n, signer));

    // Review D3: a reused key registry must be bound to this environment.
    const reusedRegistry = existing.contracts.blsKeyRegistry?.address;
    if (reusedRegistry) assertRegistryEnv(reusedRegistry, await registryEnvOf(reusedRegistry, signer), env);
    foreign = foreignAdmins(deployer, heldAdmins, "evm-deploy");

    // A reused pre-2.3c AdManager has no `keyRegistry()`, and the wiring below cannot do without it.
    try {
      await attachContract(existing.contracts.adManager.address, "AdManager", "AdManager", signer).getFunction("keyRegistry")();
    } catch (err) {
      throw new Error(
        `AdManager at ${existing.contracts.adManager.address} has no keyRegistry() (pre-2.3c bytecode?); redeploy it instead of reusing: ${err}`,
      );
    }

    // The escrow and the dispute module must agree on `settleBond`'s shape (its selector changed
    // when the bond-return flag was added). A reused side is read from the chain; a side this run
    // deploys is this build's. Refused here, before the first transaction.
    await assertSettleBondPairOnChain(
      provider,
      { adManager: existing.contracts.adManager.address, disputeManager: existing.contracts.disputeManager?.address },
      "deploy",
    );

    // CR111-1/2: forfeit rulings are fixed at deployment, so a reused module must already carry the value
    // this run asks for — checked here, before the first transaction, so a mismatch orphans nothing. A
    // pre-this-change module has no forfeitsEnabled() and reverts with no data; name it and say to deploy a new one.
    const reusedDispute = existing.contracts.disputeManager?.address;
    if (reusedDispute) {
      let onChain: boolean;
      try {
        onChain = await attachContract(reusedDispute, "DisputeManager", "DisputeManager", signer).forfeitsEnabled();
      } catch (err) {
        throw new Error(
          `DisputeManager at ${reusedDispute} has no forfeitsEnabled() (pre-this-change bytecode?); deploy a new module instead of reusing: ${err}`,
        );
      }
      assertForfeits(onChain, forfeits, reusedDispute);
    }

    // The escrows are reused only together with the library their own code links (EIP-170: both
    // DELEGATECALL one ProofBridgeUtils). The manifest is a claim; the escrow's code is the fact.
    const linkedUtils: { escrow: string; address: string }[] = [];
    const verdicts = new Map<string, LibraryVerdict>();
    for (const [key, artifact] of [["adManager", "AdManager"], ["orderPortal", "OrderPortal"]] as const) {
      const escrow = existing.contracts[key].address;
      const found = await utilsLibraryLinkedBy(artifact, escrow, signer, manifestUtils, (l) => console.warn(l), verdicts);
      if (!found) {
        throw new Error(
          `${artifact} at ${escrow} links no working ${UTILS_LIBRARY}: nothing at this build's link offset, and the manifest's entry ` +
            `(${manifestUtils ?? "absent"}) is not both in the escrow's code and able to answer as the library. ` +
            `Pre-linked-library bytecode? Redeploy the escrow instead of reusing it; correcting the entry cannot help, the code names the library.`,
        );
      }
      linkedUtils.push({ escrow: artifact, address: found });
    }
    reusedUtils = linkedUtils[0].address;
    if (linkedUtils[1].address.toLowerCase() !== reusedUtils.toLowerCase()) {
      // This CLI never makes a split: a redeploy of one escrow links the other's library. One entry
      // records the library both escrows link, so a split is refused rather than half-recorded.
      throw new Error(
        `AdManager links ${UTILS_LIBRARY} ${reusedUtils} and OrderPortal links ${linkedUtils[1].address}: a split this CLI does not make or record. ` +
          `Remove the entry of the escrow that should follow and redeploy it (it links the other's library), or keep both by hand, outside the manifest.`,
      );
    }
    if (reusedUtils.toLowerCase() !== manifestUtils?.toLowerCase()) {
      console.warn(`  [repair] manifest says ${UTILS_LIBRARY} is ${manifestUtils ?? "absent"}; the escrows' code links ${reusedUtils}. Recording ${reusedUtils}.`);
    }

    if (reusedAgentCodec && !reusedAgentPolicy) {
      console.warn(
        `  [ignore] manifest records AgentPolicyCodec ${reusedAgentCodec} and no module; a module is only ever linked to the library deployed with it, so a new pair is deployed`,
      );
    }

    // The agent module is the one contract makers install, so its address never moves because the
    // *library's* entry is wrong. Identity, not presence: the module has to answer as the module,
    // and a library has to decode.
    if (reusedAgentPolicy) {
      if (!(await isAgentPolicyModule(reusedAgentPolicy, signer))) {
        throw new Error(
          `${reusedAgentPolicy} is recorded as ProofBridgeAgentPolicy and does not answer as one (isModuleType). Correct the entry.\n` +
            `  Removing it deploys a new module at a new address; every maker who installed the old one stays on it, so that is a migration, not a repair.`,
        );
      }
      const moduleCode = (await provider.getCode(reusedAgentPolicy)).toLowerCase();
      // At the offset this build's artifact records; or, for a module from a build that laid its
      // code out differently, the manifest's own entry, if the module's code carries it.
      const candidates = [
        linkedLibraryIn("ProofBridgeAgentPolicy", "ProofBridgeAgentPolicy", "AgentPolicyCodec", moduleCode),
        reusedAgentCodec && moduleCode.includes(reusedAgentCodec.slice(2).toLowerCase()) ? reusedAgentCodec : null,
      ];
      let linked: string | null = null;
      for (const c of candidates) {
        if (c && (await isAgentPolicyCodec(c, signer))) {
          linked = c;
          break;
        }
      }
      if (!linked) {
        throw new Error(
          `ProofBridgeAgentPolicy at ${reusedAgentPolicy} cannot be tied to a working AgentPolicyCodec: nothing that decodes at this build's link offset, ` +
            `and the manifest's library (${reusedAgentCodec ?? "absent"}) is not both in the module's code and able to decode. Correct the library entry.\n` +
            `  Removing both entries deploys a new pair at a new address; every maker who installed the old module stays on it, so that is a migration, not a repair.`,
        );
      }
      if (linked.toLowerCase() !== reusedAgentCodec?.toLowerCase()) {
        console.warn(
          `  [repair] manifest says AgentPolicyCodec is ${reusedAgentCodec ?? "absent"}; the module's code is linked to ${linked}. Recording ${linked}; the module is untouched.`,
        );
        reusedAgentCodec = linked;
      }
    }
  }

  // Per contract: what this run deploys has the deployer as admin and is always wired now (H1).
  const acting = new Acting(foreign, nonces, "wire", timelocked);

  async function deployIfMissing(
    label: string,
    reused: string | undefined,
    deployFn: () => Promise<ethers.Contract>,
  ): Promise<string> {
    if (reused) {
      console.log(`  [reuse] ${label}: ${reused}`);
      return reused;
    }
    console.log(`  [deploy] ${label}...`);
    const c = await deployFn();
    const addr = await c.getAddress();
    run.deployed.push({ label, address: addr });
    console.log(`  [deploy] ${label}: ${addr}`);
    return addr;
  }

  // ── core contracts ────────────────────────────────────────────────
  // The bundle's Groth16 VK. The EVM verifier bakes it, so its bytecode must carry the file's points (B3-3);
  // a reused verifier is then compared with the chain's code (A-3).
  const vkFile =
    process.env.EVENT_VK ?? process.env.STELLAR_EVENT_VK ?? path.join(evmRoot(), "..", "..", "proof_circuits", "events-groth16", "target", "vk.json");
  const vkRec = vkRecord(vkFile, env);
  if (vkRec.vkSha256) {
    assertBakesVk("evm-deploy Verifier", deployedCode("EventsGroth16Verifier", "EventsGroth16Verifier"), readGroth16Vk(vkFile));
  }
  if (existing?.contracts.verifier.address) {
    // The manifest's claim first, then the chain's fact: the reused verifier's runtime code
    // must be this bundle's, whatever the manifest recorded — or failed to record.
    assertReusedVk("evm-deploy Verifier", vkRec.vkSha256, existing.meta.vkSha256);
    const onChain = await signer.provider!.getCode(existing.contracts.verifier.address);
    // No constructor args: the deploy below passes none.
    assertVerifierCode("evm-deploy Verifier", onChain, await runtimeCodeOf(signer.provider!, "EventsGroth16Verifier", "EventsGroth16Verifier"));
    console.log(`  [reuse] Verifier code matches the bundle${existing.meta.vkSha256 ? "" : " (VK hash recorded now)"}`);
  }
  // C97-3: a reused hasher must be the bundle's BLS12-381 one; a BN254 entry from an older manifest is refused here.
  if (existing?.contracts.poseidon2Yul?.address) {
    const onChain = await signer.provider!.getCode(existing.contracts.poseidon2Yul.address);
    assertBundleCode("evm-deploy Poseidon2Yul", "BLS12-381 Poseidon2 hasher", onChain, await runtimeCodeOf(signer.provider!, "Poseidon2YulBls12381", "Poseidon2Yul_BLS12_381"));
  }
  const verifierAddr = await deployIfMissing(
    "Verifier",
    existing?.contracts.verifier.address,
    async () => {
      const f = contractFactory("EventsGroth16Verifier", "EventsGroth16Verifier", signer);
      const c = await f.deploy({ nonce: nonces.next() });
      await c.deploymentTransaction()?.wait();
      return c as ethers.Contract;
    },
  );

  // Poseidon2 (Yul) hasher — deployed before MerkleManager (its constructor takes the address)
  // and recorded in the manifest so the authentic hasher is auditable.
  const poseidon2YulAddr = await deployIfMissing(
    "Poseidon2Yul",
    existing?.contracts.poseidon2Yul?.address,
    async () => {
      const f = contractFactory("Poseidon2YulBls12381", "Poseidon2Yul_BLS12_381", signer);
      const c = await f.deploy({ nonce: nonces.next() });
      await c.deploymentTransaction()?.wait();
      return c as ethers.Contract;
    },
  );

  // The receipt block seeds the ingester's scan start; a reused deployment
  // keeps the manifest's recorded value.
  let merkleManagerDeployBlock = existing?.contracts.merkleManager.deployBlock;
  const merkleManagerAddr = await deployIfMissing(
    "MerkleManager",
    existing?.contracts.merkleManager.address,
    async () => {
      const f = contractFactory("MerkleManager", "MerkleManager", signer);
      const c = await f.deploy(admin, poseidon2YulAddr, { nonce: nonces.next() });
      const receipt = await c.deploymentTransaction()?.wait();
      if (receipt?.blockNumber != null) {
        merkleManagerDeployBlock = receipt.blockNumber.toString();
      }
      return c as ethers.Contract;
    },
  );

  const wNativeAddr = await deployIfMissing(
    "wNativeToken",
    existing?.contracts.wNativeToken.address,
    async () => {
      const f = contractFactory("wNativeToken", "wNativeToken", signer);
      const c = await f.deploy(wName, wSym, wDec, { nonce: nonces.next() });
      await c.deploymentTransaction()?.wait();
      return c as ethers.Contract;
    },
  );

  // ── ProofBridgeUtils: the library both escrows link (EIP-170 headroom) ──
  // Ownerless, one per chain; deployed before the escrows, whose bytecode carries its address.
  // Reused only as what a reused escrow's code names (settled up front); a fresh copy is probed
  // before anything links it, so a bundle whose artifact is not the library fails here, not at lock.
  const proofBridgeUtilsAddr = await deployIfMissing(
    UTILS_LIBRARY,
    reusedUtils,
    async () => {
      const f = contractFactory("ProofBridgeUtils", "ProofBridgeUtils", signer);
      const c = await f.deploy({ nonce: nonces.next() });
      await c.deploymentTransaction()?.wait();
      const verdict = await verifyUtilsLibrary(await c.getAddress(), signer);
      if (!verdict.ok) {
        throw new Error(`${UTILS_LIBRARY} deployed at ${await c.getAddress()} ${verdict.why}; the bundle's artifact is not the library this CLI expects`);
      }
      return c as ethers.Contract;
    },
  );

  const adManagerAddr = await deployIfMissing(
    "AdManager",
    existing?.contracts.adManager.address,
    async () => {
      const f = contractFactoryLinked("AdManager", "AdManager", signer, { [UTILS_LIBRARY]: proofBridgeUtilsAddr });
      const c = await f.deploy(
        admin,
        verifierAddr,
        merkleManagerAddr,
        wNativeAddr,
        { nonce: nonces.next() },
      );
      await c.deploymentTransaction()?.wait();
      return c as ethers.Contract;
    },
  );

  const orderPortalAddr = await deployIfMissing(
    "OrderPortal",
    existing?.contracts.orderPortal.address,
    async () => {
      const f = contractFactoryLinked("OrderPortal", "OrderPortal", signer, { [UTILS_LIBRARY]: proofBridgeUtilsAddr });
      const c = await f.deploy(
        admin,
        verifierAddr,
        merkleManagerAddr,
        wNativeAddr,
        { nonce: nonces.next() },
      );
      await c.deploymentTransaction()?.wait();
      return c as ethers.Contract;
    },
  );

  // ── BLS stack (1.2): SCL library, key registry, module C verifier ──
  const sclAddr = await deployIfMissing(
    "SCL_EIP6565",
    existing?.contracts.sclEip6565?.address,
    async () => {
      const f = contractFactory("libSCL_EIP6565", "SCL_EIP6565", signer);
      const c = await f.deploy({ nonce: nonces.next() });
      await c.deploymentTransaction()?.wait();
      return c as ethers.Contract;
    },
  );

  const blsKeyRegistryAddr = await deployIfMissing(
    "BLSKeyRegistry",
    existing?.contracts.blsKeyRegistry?.address,
    async () => {
      // The setup-bundle checks live in KeyBundle, deployed with the registry it links into
      const kb = await contractFactory("KeyBundle", "KeyBundle", signer).deploy({ nonce: nonces.next() });
      await kb.deploymentTransaction()?.wait();
      const f = contractFactoryLinked("BLSKeyRegistry", "BLSKeyRegistry", signer, {
        SCL_EIP6565: sclAddr,
        KeyBundle: await kb.getAddress(),
      });
      const c = await f.deploy(admin, env, { nonce: nonces.next() });
      await c.deploymentTransaction()?.wait();
      return c as ethers.Contract;
    },
  );

  const counterpartyVerifierAddr = await deployIfMissing(
    "CounterpartyVerifier",
    existing?.contracts.counterpartyVerifier?.address,
    async () => {
      const f = contractFactory("CounterpartyVerifier", "CounterpartyVerifier", signer);
      const c = await f.deploy(blsKeyRegistryAddr, { nonce: nonces.next() });
      await c.deploymentTransaction()?.wait();
      return c as ethers.Contract;
    },
  );
  // #464/#465: a reused verifier must answer registry() and read the registry this deploy wires in.
  const registryOf = async (v: string): Promise<string> =>
    String(await attachContract(v, "CounterpartyVerifier", "CounterpartyVerifier", signer).getFunction("registry")());
  assertOneRegistry(blsKeyRegistryAddr, await verifierRegistry(registryOf, counterpartyVerifierAddr, "deploy"), "deploy");

  // ── RootAnchor (2.3f) + Registrar (2.1b) ───────────────────────────
  // T2 notary: the publisher key(s) in ANCHOR_PUBLISHER (comma-separated, default
  // admin) at ANCHOR_THRESHOLD (default 1); the ladder later swaps the set with
  // setSigners. Per-route delays are set at link time (ANCHOR_DELAY_S).
  const rootAnchorAddr = await deployIfMissing(
    "RootAnchor",
    existing?.contracts.rootAnchor?.address,
    async () => {
      const f = contractFactory("RootAnchor", "RootAnchor", signer);
      const c = await f.deploy(admin, anchorSigners, anchorThreshold, {
        nonce: nonces.next(),
      });
      await c.deploymentTransaction()?.wait();
      return c as ethers.Contract;
    },
  );

  // The home-chain REGISTERED-leaf appender. Deployed now, made a MerkleManager manager only at
  // proof registration's T3 flip. The registry's proof path stays switched off (2.1b §7); nothing wires it here.
  const registrarAddr = await deployIfMissing(
    "Registrar",
    existing?.contracts.registrar?.address,
    async () => {
      const f = contractFactory("Registrar", "Registrar", signer);
      const c = await f.deploy(merkleManagerAddr, { nonce: nonces.next() });
      await c.deploymentTransaction()?.wait();
      return c as ethers.Contract;
    },
  );

  // The dispute module (2.3g). It holds bonds, never escrow funds, and takes no MerkleManager manager
  // entry — disputes append no leaf. Wired to the AdManager below, during setup (§17).
  const disputeManagerAddr = await deployIfMissing(
    "DisputeManager",
    existing?.contracts.disputeManager?.address,
    async () => {
      const f = contractFactory("DisputeManager", "DisputeManager", signer);
      const c = await f.deploy(admin, wNativeAddr, forfeits, { nonce: nonces.next() });
      await c.deploymentTransaction()?.wait();
      return c as ethers.Contract;
    },
  );
  // Confirms the value after deploy. A reused mismatch was already refused above, before the first send;
  // a fresh module carries this run's value by construction, so here this only ever passes.
  assertForfeits(
    await attachContract(disputeManagerAddr, "DisputeManager", "DisputeManager", signer).forfeitsEnabled(),
    forfeits,
    disputeManagerAddr,
  );
  console.log(`  DisputeManager forfeit rulings: ${forfeits ? "on" : "off"}`);

  // The arbiter and the fee pool, without which the module is deployed but inert: `resolveDispute`
  // reverts for every caller, so every dispute falls to the fallback, and an unset fee pool returns
  // every forfeited bond to the filer. Both are set here rather than left to a follow-up, because a
  // half-wired dispute module is indistinguishable from a working one until someone files.
  //
  // Who they are, and that the arbiter is not the admin, was settled before anything was sent.
  {
    const dm = attachContract(disputeManagerAddr, "DisputeManager", "DisputeManager", signer);
    for (const [name, fn, value] of [
      ["arbiter", "setArbiter", arbiterAddr],
      ["protocolFeePool", "setProtocolFeePool", feePoolAddr],
    ] as const) {
      const cur = await dm.getFunction(name)();
      if (cur.toLowerCase() === value.toLowerCase()) {
        console.log(`  [skip] DisputeManager.${fn} already ${value}`);
        continue;
      }
      await acting.call(dm, "DisputeManager", fn, [value], `DisputeManager.${fn}(${value})`);
    }
  }

  // ── Dispute links (§17): both edges, fixed once each contract's timelock is active ──
  // The primary only: the OrderPortal has no dispute of its own. Both edges or neither, so disputes
  // never look wired but refuse at use.
  {
    const adManager = attachContract(adManagerAddr, "AdManager", "AdManager", signer);
    const dm = attachContract(disputeManagerAddr, "DisputeManager", "DisputeManager", signer);
    if (sameAddr(await adManager.getFunction("disputeManager")(), disputeManagerAddr)) {
      console.log(`  [skip] AdManager.setDisputeManager already ${disputeManagerAddr}`);
    } else {
      await acting.setupOnly(adManager, "AdManager", "setDisputeManager", [disputeManagerAddr], `AdManager.setDisputeManager(${disputeManagerAddr})`);
    }
    if (await dm.getFunction("isEscrow")(adManagerAddr)) {
      console.log(`  [skip] DisputeManager.setEscrow(AdManager) already allowed`);
    } else {
      await acting.setupOnly(dm, "DisputeManager", "setEscrow", [adManagerAddr, true], `DisputeManager.setEscrow(AdManager=${adManagerAddr}, true)`);
    }
  }

  // ── the bridge fee (#586) ─────────────────────────────────────────
  // The pool first: the contract refuses a protocol fee with no pool to pay it to. Under the delay
  // both are proposed in the same run and executed in this order on the re-run, so one 24-hour round
  // sets both. The manifest records the fee only when the chain holds it (sent now, or already there).
  let feeRecorded: FeeConfig | undefined = existing?.feeConfig;
  {
    const adManager = attachContract(adManagerAddr, "AdManager", "AdManager", signer);
    const [curPool, curLp, curProtocol] = await adManager.getFunction("feeConfig")();
    let poolOnChain = String(curPool).toLowerCase() === fee.pool.toLowerCase();
    if (poolOnChain) console.log(`  [skip] AdManager.setProtocolFeePool already ${fee.pool}`);
    else poolOnChain = await acting.call(adManager, "AdManager", "setProtocolFeePool", [fee.pool], `AdManager.setProtocolFeePool(${fee.pool})`);
    let bpsOnChain = Number(curLp) === fee.lpBps && Number(curProtocol) === fee.protocolBps;
    if (bpsOnChain) console.log(`  [skip] AdManager.setFeeBps already ${fee.lpBps} / ${fee.protocolBps}`);
    else {
      bpsOnChain = await acting.call(adManager, "AdManager", "setFeeBps", [fee.lpBps, fee.protocolBps],
        `AdManager.setFeeBps(lp=${fee.lpBps}, protocol=${fee.protocolBps})`);
    }
    if (poolOnChain && bpsOnChain) feeRecorded = fee;
  }

  // ── agent policy module (2.1g): the parser library, then the module linked to it ──
  // One shared, ownerless contract per chain that every maker's account installs. Reused only as
  // a pair: a reused module still points at the library it was linked with.
  // Whether, and with which library, the recorded module is reused was settled up front.
  const agentPolicyCodecAddr = await deployIfMissing(
    "AgentPolicyCodec",
    reusedAgentPolicy ? reusedAgentCodec : undefined,
    async () => {
      const f = contractFactory("AgentPolicyCodec", "AgentPolicyCodec", signer);
      const c = await f.deploy({ nonce: nonces.next() });
      await c.deploymentTransaction()?.wait();
      return c as ethers.Contract;
    },
  );
  const agentPolicyAddr = await deployIfMissing(
    "ProofBridgeAgentPolicy",
    reusedAgentPolicy,
    async () => {
      const f = contractFactoryLinked("ProofBridgeAgentPolicy", "ProofBridgeAgentPolicy", signer, {
        AgentPolicyCodec: agentPolicyCodecAddr,
      });
      const c = await f.deploy({ nonce: nonces.next() });
      await c.deploymentTransaction()?.wait();
      return c as ethers.Contract;
    },
  );

  // ── custody account factory (plan 46): makers' agent accounts, clones bound to the module ──
  // Reused only when it was made for this module: its implementation names the module it mounts.
  let reusedFactory = existing?.contracts.custodyAccountFactory?.address;
  if (reusedFactory && recordedFactoryModule!.toLowerCase() !== agentPolicyAddr.toLowerCase()) reusedFactory = undefined;
  const custodyAccountFactoryAddr = await deployIfMissing("CustodyAccountFactory", reusedFactory, async () => {
    const f = contractFactory("CustodyAccountFactory", "CustodyAccountFactory", signer);
    const c = await f.deploy(agentPolicyAddr, { nonce: nonces.next() });
    await c.deploymentTransaction()?.wait();
    return c as ethers.Contract;
  });

  // ── wire the escrows as the registry's revoke guards ──────────────
  // Re-set every run (idempotent); guards only gate key revocation/rotation. Whether this can be
  // sent was decided up front; a revert here is a failure, not a warning.
  {
    const registry = attachContract(blsKeyRegistryAddr, "BLSKeyRegistry", "BLSKeyRegistry", signer);
    // `positionGuards` is a public array with no length getter: read by index until it reverts.
    const want = [adManagerAddr, orderPortalAddr].map((a) => a.toLowerCase());
    const have: string[] = [];
    for (let i = 0; ; i++) {
      try {
        have.push(String(await registry.getFunction("positionGuards")(i)).toLowerCase());
      } catch {
        break;
      }
    }
    if (have.length === want.length && have.every((g, i) => g === want[i])) {
      console.log(`  [skip] BLSKeyRegistry.setPositionGuards already [AdManager, OrderPortal]`);
    } else {
      await acting.call(
        registry,
        "BLSKeyRegistry",
        "setPositionGuards",
        [[adManagerAddr, orderPortalAddr]],
        `BLSKeyRegistry.setPositionGuards([AdManager, OrderPortal])`,
      );
    }
  }

  // ── point the AdManager at the registry (2.3c) ────────────────────
  // createAd / setSettlementSigner / lockForOrder fail closed until this is set: an ad's
  // settlement signer must hold a live, unexpired key. A fail-closed wire that does not land
  // is a deploy failure, not a warning: nothing else in the run is usable without it.
  {
    const adManager = attachContract(adManagerAddr, "AdManager", "AdManager", signer);
    let cur: string;
    try {
      cur = await adManager.getFunction("keyRegistry")();
    } catch (err) {
      // A reused pre-2.3c AdManager has no `keyRegistry()`: the call lands in its fallback.
      throw new Error(
        `AdManager at ${adManagerAddr} has no keyRegistry() (pre-2.3c bytecode?); redeploy it instead of reusing: ${err}`,
      );
    }
    // #465 (46-2): the peers this AdManager was linked to, as the manifest recorded them.
    const manifestPeers = [
      ...new Set([
        ...Object.keys(existing?.routeTiming ?? {}),
        ...Object.keys(existing?.disputeParams ?? {}),
        ...Object.keys(existing?.rootAnchorConfig?.anchorDelays ?? {}),
      ]),
    ];
    const escrows: EscrowWiring[] = [
      ["AdManager", adManagerAddr],
      ["OrderPortal", orderPortalAddr],
    ].map(([name, addr]) => {
      const c = attachContract(addr, name, name, signer);
      return {
        name,
        rootVerifier: async (peer: string) => String(await c.getFunction("rootVerifier")(peer)),
        setRootVerifier: (peer: string, v: string) =>
          acting.call(c, name, "setRootVerifier", [peer, v], `${name}.setRootVerifier(${peer}, ${v})`),
        wiredChains: async () => (await c.getFunction("wiredChains")()).map((x: bigint) => x.toString()),
      };
    });
    // #466: and every peer either escrow says it wired, including by hand.
    const peers = await allPeers(manifestPeers, escrows, "deploy");
    if (cur.toLowerCase() === blsKeyRegistryAddr.toLowerCase()) {
      console.log(`  [skip] AdManager.setKeyRegistry already set`);
      await checkPeers({ escrows, peers, escrowRegistry: blsKeyRegistryAddr, registryOf, where: "deploy" });
    } else {
      // #465: the peers move to the verifier on the new registry first, then the registry; never a split.
      await switchKeyRegistry({
        escrows,
        peers,
        newRegistry: blsKeyRegistryAddr,
        newVerifier: counterpartyVerifierAddr,
        registryOf,
        setKeyRegistry: () =>
          acting.call(adManager, "AdManager", "setKeyRegistry", [blsKeyRegistryAddr], `AdManager.setKeyRegistry(${blsKeyRegistryAddr})`),
      });
    }
  }

  // ── MerkleManager appenders: AdManager + OrderPortal ─────
  // Check-first, like every other wire: an appender already set is not set again, and whether the
  // call can be sent at all was decided up front. The escrows go in as escrow appenders, fixed once the
  // MerkleManager's timelock is active (§17). The Registrar is deployed but not a manager
  // until proof registration's T3 flip (`setManager(registrar, true)`): until then nothing reads its leaves.
  const merkleManager = attachContract(merkleManagerAddr, "MerkleManager", "MerkleManager", signer);
  for (const { name, addr } of appendersAtDeploy({ adManager: adManagerAddr, orderPortal: orderPortalAddr, registrar: registrarAddr })) {
    if (await merkleManager.getFunction("isEscrowAppender")(addr)) {
      console.log(`  [skip] MerkleManager.setEscrowAppender(${name}) already true`);
      continue;
    }
    await acting.setupOnly(merkleManager, "MerkleManager", "setEscrowAppender", [addr, true], `MerkleManager.setEscrowAppender(${name}, true)`);
  }
  if (await merkleManager.getFunction("isManager")(registrarAddr)) {
    console.warn(`  [note] the Registrar ${registrarAddr} is a MerkleManager manager; T2 keeps it off until the T3 flip (setManager(registrar, false))`);
  }

  // #586: a contract this run added to a chain already activated would otherwise keep instant
  // setters behind an activated manifest. It is wired above while still in setup, then activated
  // here, in the same run; later wiring of it (link) goes under the delay like the rest.
  const activatedNow: string[] = [];
  if (existing?.timelock) {
    for (const d of run.deployed) {
      if (!TIMELOCKED.has(d.label)) continue;
      const c = attachContract(d.address, d.label, d.label, signer);
      if (await c.getFunction("timelockActive")()) continue;
      await (await c.getFunction("activateTimelock")({ nonce: nonces.next() })).wait();
      activatedNow.push(d.label);
      console.log(`  [timelock] ${d.label}.activateTimelock() (the chain is activated)`);
    }
  }

  const manifest = buildManifest({
    vk: vkRec,
    chainName,
    chainId,
    env,
    commit,
    deployer,
    contracts: {
      verifier: verifierAddr,
      merkleManager: merkleManagerAddr,
      merkleManagerDeployBlock,
      poseidon2Yul: poseidon2YulAddr,
      wNativeToken: wNativeAddr,
      adManager: adManagerAddr,
      orderPortal: orderPortalAddr,
      sclEip6565: sclAddr,
      blsKeyRegistry: blsKeyRegistryAddr,
      counterpartyVerifier: counterpartyVerifierAddr,
      rootAnchor: rootAnchorAddr,
      registrar: registrarAddr,
      disputeManager: disputeManagerAddr,
      agentPolicyCodec: agentPolicyCodecAddr,
      agentPolicy: agentPolicyAddr,
      custodyAccountFactory: custodyAccountFactoryAddr,
      proofBridgeUtils: proofBridgeUtilsAddr,
    },
    // Preserve tokens already in the manifest (added by deploy-test-tokens / hand-curation).
    tokens: (existing?.tokens ?? []) as BuildManifestInput["tokens"],
    // What the anchor was configured with; per-route delays are added by link.
    // The route clocks link set last time; a redeploy keeps them until link runs again.
    routeTiming: existing?.routeTiming,
    // Same rule as the clocks: a redeploy keeps the dispute params until link runs again.
    disputeParams: existing?.disputeParams,
    rootAnchorConfig: existing?.contracts.rootAnchor
      ? existing.rootAnchorConfig
      : { signers: anchorSigners, threshold: anchorThreshold, anchorDelays: {} },
    // Who holds admin, from what the chain answered for the reused contracts; the deployer for a
    // fresh deploy. `handover` moves it.
    admin: adminBlockFromChain(existing?.admin, heldAdmins, deployer, "evm-deploy"),
    feeConfig: feeRecorded,
    tokenBonds: existing?.tokenBonds,
    timelock: existing?.timelock,
  });

  await writeManifest(outPath, manifest);
  console.log(`[evm-deploy] wrote manifest → ${outPath}`);
  acting.report();
  if (foreign.length > 0 && run.deployed.length > 0) {
    // Deployed after a handover: wired now, with the deployer as admin, and not yet handed over.
    const holder = heldAdmins.find((h) => h.admin.toLowerCase() !== deployer.toLowerCase())?.admin ?? "<admin>";
    console.warn(
      `[evm-deploy] ${run.deployed.length} contract(s) deployed in this run (${run.deployed.map((d) => d.label).join(", ")}) have the deployer as admin ` +
        `while the rest were handed over; run \`handover --to ${holder}\` to hand them over too.`,
    );
  }

  return {
    manifestPath: outPath,
    described: acting.described,
    pending: acting.pending,
    activatedNow,
    chainId,
    contracts: {
      verifier: verifierAddr,
      merkleManager: merkleManagerAddr,
      poseidon2Yul: poseidon2YulAddr,
      wNativeToken: wNativeAddr,
      adManager: adManagerAddr,
      orderPortal: orderPortalAddr,
      sclEip6565: sclAddr,
      blsKeyRegistry: blsKeyRegistryAddr,
      counterpartyVerifier: counterpartyVerifierAddr,
      rootAnchor: rootAnchorAddr,
      registrar: registrarAddr,
      disputeManager: disputeManagerAddr,
      agentPolicyCodec: agentPolicyCodecAddr,
      agentPolicy: agentPolicyAddr,
      custodyAccountFactory: custodyAccountFactoryAddr,
      proofBridgeUtils: proofBridgeUtilsAddr,
    },
  };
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

/// B3-5: refuse, before anything is sent, a reused escrow bound to another verifier than the manifest's.
export async function assertEscrowsUseVerifier(
  contracts: { verifier?: { address: string }; adManager?: { address: string }; orderPortal?: { address: string } },
  signer: ethers.Wallet,
): Promise<void> {
  const v = contracts.verifier?.address;
  for (const [key, artifact] of [["adManager", "AdManager"], ["orderPortal", "OrderPortal"]] as const) {
    const at = contracts[key]?.address;
    if (!at) continue;
    let bound: string;
    try {
      bound = String(await attachContract(at, artifact, artifact, signer).getFunction("i_verifier")());
    } catch (err) {
      throw new Error(`${artifact} at ${at} does not answer i_verifier(): ${err}`);
    }
    if (!v || bound.toLowerCase() !== v.toLowerCase()) {
      throw new Error(
        `${artifact} at ${at} checks proofs with verifier ${bound}, not the manifest's ${v ?? "(none: a new one would be deployed)"}. ` +
          `An escrow keeps its verifier for life; deploy a fresh stack rather than mixing.`,
      );
    }
  }
}

/// Who the deploy makes a MerkleManager manager: the escrows. The Registrar waits for the T3 flip.
export function appendersAtDeploy(c: { adManager: string; orderPortal: string; registrar: string }): { name: string; addr: string }[] {
  return [
    { name: "AdManager", addr: c.adManager },
    { name: "OrderPortal", addr: c.orderPortal },
  ];
}

/// Refuse, before anything is sent, a MerkleManager this CLI cannot wire (no manager or escrow-appender list) and a
/// manifest whose escrows or Registrar are bound to another MerkleManager.
export async function assertMerkleManagerReusable(
  contracts: { merkleManager?: { address: string }; adManager?: { address: string }; orderPortal?: { address: string }; registrar?: { address: string } },
  signer: ethers.Wallet,
): Promise<void> {
  const mm = contracts.merkleManager?.address;
  if (mm) {
    try {
      await attachContract(mm, "MerkleManager", "MerkleManager", signer).getFunction("isManager").staticCall(ethers.ZeroAddress);
    } catch {
      throw new Error(
        `this manifest's MerkleManager predates the manager list; deploy fresh (MerkleManager at ${mm} has no isManager; start a new manifest, e.g. deploy-contracts.sh --fresh). ` +
          `Its escrows expect an append return the current MerkleManager does not give, so reusing either half cannot work.`,
      );
    }
    try {
      await attachContract(mm, "MerkleManager", "MerkleManager", signer).getFunction("isEscrowAppender").staticCall(ethers.ZeroAddress);
    } catch {
      throw new Error(
        `this manifest's MerkleManager predates the escrow-appender list (#586); deploy fresh (MerkleManager at ${mm} has no isEscrowAppender; ` +
          `start a new manifest, e.g. deploy-contracts.sh --fresh). Its escrows could be removed instantly, which the delay exists to prevent.`,
      );
    }
  }
  for (const [key, artifact] of [["adManager", "AdManager"], ["orderPortal", "OrderPortal"], ["registrar", "Registrar"]] as const) {
    const at = contracts[key]?.address;
    if (!at) continue;
    let bound: string;
    try {
      bound = String(await attachContract(at, artifact, artifact, signer).getFunction("i_merkleManager")());
    } catch (err) {
      throw new Error(`${artifact} at ${at} does not answer i_merkleManager(): ${err}`);
    }
    if (!mm || bound.toLowerCase() !== mm.toLowerCase()) {
      throw new Error(
        `${artifact} at ${at} is bound to MerkleManager ${bound}, not the manifest's ${mm ?? "(none: a new one would be deployed)"}. ` +
          `It appends only there, and an older escrow cannot append to a newer MerkleManager; deploy fresh rather than mixing.`,
      );
    }
  }
}

/// Does this address answer as the agent policy module: validator and hook, and not an executor?
async function isAgentPolicyModule(address: string, signer: ethers.Wallet): Promise<boolean> {
  try {
    const isType = attachContract(address, "ProofBridgeAgentPolicy", "ProofBridgeAgentPolicy", signer).getFunction("isModuleType");
    const [validator, executor, hook] = await Promise.all([isType(1), isType(2), isType(4)]);
    return validator === true && hook === true && executor === false;
  } catch {
    return false;
  }
}

/// Does this address decode a policy? `decode` is pure, so the library can be called directly: a
/// minimal policy goes in, and the signer that went in has to come back out.
async function isAgentPolicyCodec(address: string, signer: ethers.Wallet): Promise<boolean> {
  const signerField = ethers.zeroPadValue("0xc0dec0de", 32);
  const word = (n: bigint) => ethers.zeroPadValue(ethers.toBeHex(n), 32);
  const policy = ethers.concat([
    ethers.keccak256(ethers.toUtf8Bytes("ProofBridge.AgentPolicy.v3")),
    "0x01", // the action: lock for order
    "0x01", word(1n), word(1n), word(1n), word(1n), // one ad-token row: token, maxPerOrder, capacity, refill
    "0x01", word(2n), // one order token
    "0x00", "0x00", // every ad
    ethers.zeroPadValue("0x00", 8), // no expiry
    signerField,
  ]);
  try {
    const decoded = await attachContract(address, "AgentPolicyCodec", "AgentPolicyCodec", signer).getFunction("decode").staticCall(policy);
    return (decoded.settlementSigner as string).toLowerCase() === signerField.toLowerCase();
  } catch {
    return false;
  }
}

/** The module a recorded CustodyAccountFactory mounts, or a named error when the address answers as no factory. */
async function factoryModuleOf(address: string, signer: ethers.Wallet, outPath: string): Promise<string> {
  try {
    const factory = attachContract(address, "CustodyAccountFactory", "CustodyAccountFactory", signer);
    const impl = attachContract(await factory.implementation(), "ProofBridgeCustodyAccount", "ProofBridgeCustodyAccount", signer);
    return (await impl.module()) as string;
  } catch (e) {
    throw new Error(
      `${outPath} records custodyAccountFactory ${address}, which does not answer as a CustodyAccountFactory ` +
        `(${(e as Error).message.split("\n")[0]}). Correct the entry, or remove it to deploy a new factory.`,
    );
  }
}

function sameAddr(a: unknown, b: string): boolean {
  return String(a).toLowerCase() === b.toLowerCase();
}
