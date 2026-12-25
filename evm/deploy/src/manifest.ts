import * as path from "path";
import {
  type AdminHandover,
  type ChainDeploymentManifest,
  type ContractEntry,
  type TokenEntry,
  ChainDeploymentManifestSchema,
  CHAIN_DEPLOYMENT_MANIFEST_VERSION,
  readManifest,
  writeManifest,
  type RouteTiming,
  type DisputeParams,
  type FeeConfig,
  type TokenBondConfig,
} from "@proofbridge/deployment-manifest";
import { deploymentsDir, evmAddressToBytes32 } from "./common.js";
import { CONTRACTS } from "./contracts-table.js";

export function manifestPath(chainId: bigint | string): string {
  const id = String(chainId);
  // Reject non-decimal inputs so a caller-supplied string can't path-traverse out of deployments/.
  if (!/^\d+$/.test(id)) {
    throw new Error(`invalid chainId for manifest path: ${id}`);
  }
  return path.join(deploymentsDir(), `${id}.json`);
}

export function evmContractEntry(address: string): ContractEntry {
  return {
    address: address,
    addressBytes32: evmAddressToBytes32(address),
  };
}

export interface EvmTokenInput {
  pairKey: string;
  symbol: string;
  name: string;
  address: string;
  kind: "NATIVE" | "ERC20";
  decimals: number;
  isTestToken?: boolean;
}

export function tokenEntry(tok: EvmTokenInput): TokenEntry {
  return {
    pairKey: tok.pairKey,
    symbol: tok.symbol,
    name: tok.name,
    address: tok.address,
    addressBytes32: evmAddressToBytes32(tok.address),
    kind: tok.kind,
    decimals: tok.decimals,
    assetIssuer: null,
    isTestToken: tok.isTestToken ?? false,
  };
}

export interface BuildManifestInput {
  /** The VK hash and circuits commit this deploy carries (C-20). */
  vk?: { vkSha256?: string; circuitsCommit?: string };
  chainName: string;
  chainId: bigint;
  env: string;
  commit: string;
  deployer: string;
  contracts: {
    verifier: string;
    merkleManager: string;
    merkleManagerDeployBlock?: string;
    poseidon2Yul: string;
    wNativeToken: string;
    adManager: string;
    orderPortal: string;
    sclEip6565?: string;
    blsKeyRegistry?: string;
    counterpartyVerifier?: string;
    disputeManager?: string;
    agentPolicyCodec?: string;
    agentPolicy?: string;
    /** Plan 46: the factory makers' custody accounts are cloned from, bound to `agentPolicy`. */
    custodyAccountFactory?: string;
    proofBridgeUtils?: string;
    /** The objection fund, when this chain has one (`deploy --fund`). */
    objectionFund?: string;
  };
  tokens: EvmTokenInput[];
  /** Per peer chain id → the clocks link set; preserved across redeploys, written by link. */
  routeTiming?: Record<string, RouteTiming>;
  /** Per peer chain id → the dispute params link set; preserved the same way (2.3g). */
  disputeParams?: Record<string, DisputeParams>;
  /** Who holds admin (#424): the deployer until `handover`; preserved across redeploys. */
  admin?: AdminHandover;
  /** #586: the AdManager's fee, as the chain holds it after this run. */
  feeConfig?: FeeConfig;
  /** #586: per peer chain → per local token → the route's token bond; written by link. */
  tokenBonds?: Record<string, Record<string, TokenBondConfig>>;
  /** #586: when the 24-hour delay was switched on; preserved. */
  timelock?: { activatedAt: string };
}

/** One entry per contract the input names, in the table's order; the MerkleManager's carries its deploy block. */
function contractEntries(input: BuildManifestInput["contracts"]): ChainDeploymentManifest["contracts"] {
  const out: Record<string, ContractEntry> = {};
  for (const { key } of CONTRACTS) {
    const address = input[key];
    if (!address) continue;
    out[key] = evmContractEntry(address);
    if (key === "merkleManager" && input.merkleManagerDeployBlock) out[key]!.deployBlock = input.merkleManagerDeployBlock;
  }
  return out as ChainDeploymentManifest["contracts"];
}

export function buildManifest(
  input: BuildManifestInput,
): ChainDeploymentManifest {
  const manifest: ChainDeploymentManifest = {
    version: CHAIN_DEPLOYMENT_MANIFEST_VERSION,
    chain: {
      name: input.chainName,
      kind: "EVM",
      chainId: input.chainId.toString(),
    },
    contracts: contractEntries(input.contracts),
    tokens: input.tokens.map(tokenEntry),
    routeTiming: input.routeTiming ?? {},
    disputeParams: input.disputeParams ?? {},
    ...(input.admin ? { admin: input.admin } : {}),
    ...(input.feeConfig ? { feeConfig: input.feeConfig } : {}),
    tokenBonds: input.tokenBonds ?? {},
    ...(input.timelock ? { timelock: input.timelock } : {}),
    meta: {
      deployedAt: new Date().toISOString(),
      deployer: input.deployer,
      commit: input.commit,
      env: input.env,
      ...(input.vk?.vkSha256 ? { vkSha256: input.vk.vkSha256 } : {}),
      ...(input.vk?.circuitsCommit ? { circuitsCommit: input.vk.circuitsCommit } : {}),
    },
  };
  return ChainDeploymentManifestSchema.parse(manifest);
}

/** Merge a partial update into the on-disk manifest (e.g. `deploy-test-tokens` appending tokens). */
export async function patchManifest(
  filePath: string,
  patch: (m: ChainDeploymentManifest) => ChainDeploymentManifest,
): Promise<ChainDeploymentManifest> {
  const current = await readManifest(filePath);
  const next = patch(current);
  await writeManifest(filePath, next);
  return next;
}

export async function loadOrNull(
  filePath: string,
): Promise<ChainDeploymentManifest | null> {
  // Only "file doesn't exist" maps to null — permission / I/O errors bubble up.
  try {
    return await readManifest(filePath);
  } catch (err) {
    if ((err as NodeJS.ErrnoException).code === "ENOENT") return null;
    throw err;
  }
}

export { readManifest, writeManifest };
