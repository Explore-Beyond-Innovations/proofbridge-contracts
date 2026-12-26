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
import { deploymentsDir } from "./common.js";
import { strkeyToHex } from "./stellar-cli.js";

export function manifestPath(chainId: bigint | string): string {
  const id = String(chainId);
  // Reject non-decimal inputs so a caller-supplied string can't path-traverse out of deployments/.
  if (!/^\d+$/.test(id)) {
    throw new Error(`invalid chainId for manifest path: ${id}`);
  }
  return path.join(deploymentsDir(), `${id}.json`);
}

export function stellarContractEntry(strkey: string): ContractEntry {
  return { address: strkey, addressBytes32: strkeyToHex(strkey) };
}

export interface StellarTokenInput {
  pairKey: string;
  symbol: string;
  name: string;
  /** Contract id (C...) or — for SAC-convention XLM — the native SAC id. */
  contractId: string;
  kind: "NATIVE" | "SAC" | "SEP41";
  decimals: number;
  assetIssuer?: string | null;
  isTestToken?: boolean;
}

export function tokenEntry(tok: StellarTokenInput): TokenEntry {
  return {
    pairKey: tok.pairKey,
    symbol: tok.symbol,
    name: tok.name,
    address: tok.contractId,
    addressBytes32: strkeyToHex(tok.contractId),
    kind: tok.kind,
    decimals: tok.decimals,
    assetIssuer: tok.assetIssuer ?? null,
    isTestToken: tok.isTestToken ?? false,
  };
}

export interface BuildStellarManifestInput {
  chainName: string;
  chainId: bigint;
  env: string;
  commit: string;
  deployer: string;
  contracts: {
    verifier: string;
    merkleManager: string;
    merkleManagerDeployBlock?: string;
    wNativeToken: string;
    adManager: string;
    orderPortal: string;
    blsKeyRegistry?: string;
    counterpartyVerifier?: string;
    disputeManager?: string;
    /** Only on a chain that has the fund (`deploy --fund`). */
    objectionFund?: string;
  };
  tokens: StellarTokenInput[];
  /** Per peer chain id → the clocks link set; preserved across redeploys, written by link. */
  routeTiming?: Record<string, RouteTiming>;
  /** Per peer chain id → the dispute params link set; preserved the same way (2.3g). */
  disputeParams?: Record<string, DisputeParams>;
  /** Who holds admin (#424): the source account until `handover`; preserved across redeploys. */
  admin?: AdminHandover;
  /** #586: the ad-manager's fee, as the chain holds it after this run (pool as a G... account). */
  feeConfig?: FeeConfig;
  /** #586: per peer chain → per local token contract → the route's token bond; written by link. */
  tokenBonds?: Record<string, Record<string, TokenBondConfig>>;
  /** #586: when the 24-hour delay was switched on; preserved. */
  timelock?: { activatedAt: string };
  /** Wasm installed for operators to instantiate (C-4), and the wasm the key registry and the
   *  counterparty verifier were deployed from (a re-run refuses to reuse them under other code). */
  wasmHashes?: { agentAccount?: string; blsKeyRegistry?: string; counterpartyVerifier?: string };
  /** The manifest this deploy writes over, if any. What it replaces stays listed, so its rent is still paid. */
  previous?: ChainDeploymentManifest | null;
  /** The VK hash and circuits commit this deploy carries (C-20). */
  vk?: { vkSha256?: string; circuitsCommit?: string };
}

type ReplacedContracts = NonNullable<ChainDeploymentManifest["replacedContracts"]>;

/**
 * What an earlier manifest leaves in use once `next` is written over it: agent-account code that
 * accounts created earlier still run, and contracts that may still hold open orders. Both lists
 * only grow: an entry is added once and never dropped.
 */
export function earlierInUse(
  previous: ChainDeploymentManifest | null | undefined,
  next: { agentAccount?: string; contracts: Record<string, { address?: string } | undefined> },
  at: string,
): { agentAccountEarlier: string[]; replacedContracts: ReplacedContracts } {
  const hashes = [...(previous?.wasmHashes?.agentAccountEarlier ?? [])];
  const was = previous?.wasmHashes?.agentAccount;
  if (was && was !== next.agentAccount && !hashes.includes(was)) hashes.push(was);
  const replaced = [...(previous?.replacedContracts ?? [])];
  for (const [name, c] of Object.entries(previous?.contracts ?? {})) {
    const address = (c as { address?: string } | undefined)?.address;
    // A placeholder (a contract not deployed yet) was never on the chain.
    if (!address || !/^C[A-Z2-7]{55}$/.test(address)) continue;
    if (address !== next.contracts[name]?.address && !replaced.some((r) => r.address === address)) replaced.push({ name, address, replacedAt: at });
  }
  return { agentAccountEarlier: hashes, replacedContracts: replaced };
}

function wasmHashesEntry(
  h: BuildStellarManifestInput["wasmHashes"],
  earlier: string[],
): { wasmHashes: NonNullable<ChainDeploymentManifest["wasmHashes"]> } | Record<string, never> {
  const out: NonNullable<ChainDeploymentManifest["wasmHashes"]> = {};
  if (h?.agentAccount) out.agentAccount = h.agentAccount;
  if (h?.blsKeyRegistry) out.blsKeyRegistry = h.blsKeyRegistry;
  if (h?.counterpartyVerifier) out.counterpartyVerifier = h.counterpartyVerifier;
  if (earlier.length) out.agentAccountEarlier = earlier;
  return Object.keys(out).length ? { wasmHashes: out } : {};
}

export function buildManifest(
  input: BuildStellarManifestInput,
): ChainDeploymentManifest {
  const deployedAt = new Date().toISOString();
  const kept = earlierInUse(
    input.previous,
    { agentAccount: input.wasmHashes?.agentAccount, contracts: Object.fromEntries(Object.entries(input.contracts).map(([k, address]) => [k, { address }])) },
    deployedAt,
  );
  const m: ChainDeploymentManifest = {
    version: CHAIN_DEPLOYMENT_MANIFEST_VERSION,
    chain: {
      name: input.chainName,
      kind: "STELLAR",
      chainId: input.chainId.toString(),
    },
    contracts: {
      verifier: stellarContractEntry(input.contracts.verifier),
      merkleManager: {
        ...stellarContractEntry(input.contracts.merkleManager),
        ...(input.contracts.merkleManagerDeployBlock
          ? { deployBlock: input.contracts.merkleManagerDeployBlock }
          : {}),
      },
      wNativeToken: stellarContractEntry(input.contracts.wNativeToken),
      adManager: stellarContractEntry(input.contracts.adManager),
      ...(input.contracts.blsKeyRegistry
        ? { blsKeyRegistry: stellarContractEntry(input.contracts.blsKeyRegistry) }
        : {}),
      ...(input.contracts.counterpartyVerifier
        ? {
            counterpartyVerifier: stellarContractEntry(
              input.contracts.counterpartyVerifier,
            ),
          }
        : {}),
      orderPortal: stellarContractEntry(input.contracts.orderPortal),
      ...(input.contracts.disputeManager
        ? { disputeManager: stellarContractEntry(input.contracts.disputeManager) }
        : {}),
      ...(input.contracts.objectionFund
        ? { objectionFund: stellarContractEntry(input.contracts.objectionFund) }
        : {}),
    },
    tokens: input.tokens.map(tokenEntry),
    routeTiming: input.routeTiming ?? {},
    disputeParams: input.disputeParams ?? {},
    ...(input.admin ? { admin: input.admin } : {}),
    ...(input.feeConfig ? { feeConfig: input.feeConfig } : {}),
    tokenBonds: input.tokenBonds ?? {},
    ...(input.timelock ? { timelock: input.timelock } : {}),
    ...wasmHashesEntry(input.wasmHashes, kept.agentAccountEarlier),
    ...(kept.replacedContracts.length ? { replacedContracts: kept.replacedContracts } : {}),
    meta: {
      deployedAt,
      deployer: input.deployer,
      commit: input.commit,
      env: input.env,
      ...(input.vk?.vkSha256 ? { vkSha256: input.vk.vkSha256 } : {}),
      ...(input.vk?.circuitsCommit ? { circuitsCommit: input.vk.circuitsCommit } : {}),
    },
  };
  return ChainDeploymentManifestSchema.parse(m);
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

export async function patchManifest(
  filePath: string,
  patch: (m: ChainDeploymentManifest) => ChainDeploymentManifest,
): Promise<ChainDeploymentManifest> {
  const current = await readManifest(filePath);
  const next = patch(current);
  await writeManifest(filePath, next);
  return next;
}

export { readManifest, writeManifest };
