/**
 * Every contract the deploy tool knows, once, in the manifest's order. The lists the commands walk
 * (who has an admin, who carries the delay, who can be paused, who `link` configures) are read from
 * here, so a new contract is one new row.
 */
export interface ContractRow {
  /** The manifest's key under `contracts`. */
  key: string;
  /** The name the commands print and take. For an admin-bearing contract it is also the artifact. */
  label: string;
  /** Has `admin()` / `pendingAdmin()`: handed over, and read before a command sends. */
  admin: boolean;
  /** Carries the admin delay: its place in the order `timelock` walks them. Unset: no delay. */
  delayOrder?: number;
  /** The admin can `pause()` it. */
  pausable: boolean;
  /** `brake all-stop` pauses it. The fund is left out: paused, it could not object to a refund. */
  allStop: boolean;
  /** `link` sends it admin calls. */
  linked: boolean;
  /** Every deploy creates it, and a chain outside local must have it before the delay goes on. */
  required: boolean;
}

const plain = { admin: false, pausable: false, allStop: false, linked: false, required: true } as const;

export const CONTRACTS = [
  { ...plain, key: "verifier", label: "Verifier" },
  { ...plain, key: "merkleManager", label: "MerkleManager", admin: true, delayOrder: 3 },
  { ...plain, key: "poseidon2Yul", label: "Poseidon2Yul" },
  { ...plain, key: "wNativeToken", label: "wNativeToken" },
  { ...plain, key: "adManager", label: "AdManager", admin: true, delayOrder: 1, pausable: true, allStop: true, linked: true },
  { ...plain, key: "orderPortal", label: "OrderPortal", admin: true, delayOrder: 2, pausable: true, allStop: true, linked: true },
  { ...plain, key: "sclEip6565", label: "SCL_EIP6565" },
  { ...plain, key: "blsKeyRegistry", label: "BLSKeyRegistry", admin: true, delayOrder: 5, pausable: true, allStop: true },
  { ...plain, key: "counterpartyVerifier", label: "CounterpartyVerifier" },
  { ...plain, key: "disputeManager", label: "DisputeManager", admin: true, delayOrder: 4, linked: true },
  { ...plain, key: "agentPolicyCodec", label: "AgentPolicyCodec" },
  { ...plain, key: "agentPolicy", label: "ProofBridgeAgentPolicy" },
  { ...plain, key: "custodyAccountFactory", label: "CustodyAccountFactory" },
  { ...plain, key: "proofBridgeUtils", label: "ProofBridgeUtils" },
  // Optional: created by `deploy --fund`, and kept once it is in the manifest.
  { key: "objectionFund", label: "ObjectionFund", admin: true, delayOrder: 6, pausable: true, allStop: false, linked: true, required: false },
] as const satisfies readonly ContractRow[];

type Row = (typeof CONTRACTS)[number];
export type ContractKey = Row["key"];
type AdminRow = Extract<Row, { admin: true }>;
type DelayRow = Extract<Row, { delayOrder: number }>;
type PausableRow = Extract<Row, { pausable: true }>;
type LinkedRow = Extract<Row, { linked: true }>;
export type RequiredKey = Extract<Row, { required: true }>["key"];
export type OptionalKey = Exclude<ContractKey, RequiredKey>;

/** The addresses a deploy returns: every required contract, and an optional one when it exists. */
export type DeployedContracts = Record<RequiredKey, string> & Partial<Record<OptionalKey, string>>;

/** Manifest key and artifact of every contract that has an admin. */
export const ADMIN_BEARING = CONTRACTS.filter((r) => r.admin).map((r) => [r.key, r.label] as const) as readonly (readonly [
  AdminRow["key"],
  AdminRow["label"],
])[];

const delayed = (CONTRACTS.filter((r) => "delayOrder" in r) as DelayRow[]).sort((a, b) => a.delayOrder - b.delayOrder);

/** The contracts with the delay, by the name the commands take, and their manifest key. */
export const TIMELOCK_CONTRACTS = Object.fromEntries(delayed.map((r) => [r.label, r.key])) as {
  readonly [R in DelayRow as R["label"]]: R["key"];
};
export type TimelockContract = keyof typeof TIMELOCK_CONTRACTS;

/** #586: the artifacts that carry the 24-hour delay. */
export const TIMELOCKED: ReadonlySet<string> = new Set(delayed.map((r) => r.label));

/** The contracts `brake pause` can stop, by name. */
export const PAUSABLE = CONTRACTS.filter((r) => r.pausable).map((r) => r.label) as readonly PausableRow["label"][];

/** Those of them `brake all-stop` pauses. */
export const ALL_STOP = CONTRACTS.filter((r) => r.allStop).map((r) => r.label) as readonly PausableRow["label"][];

/** The contracts `link` configures. */
export const LINKED = CONTRACTS.filter((r) => r.linked).map((r) => [r.key, r.label] as const) as readonly (readonly [
  LinkedRow["key"],
  LinkedRow["label"],
])[];

/** The delayed contracts a chain outside local must have before the delay is switched on. */
export const REQUIRED_TIMELOCKED = delayed.filter((r) => r.required).map((r) => r.label) as readonly TimelockContract[];

/** Those of `rows` the manifest names, as the admin readers take them. */
export function presentIn(
  contracts: Partial<Record<string, { address: string } | undefined>>,
  rows: readonly (readonly [string, string])[],
): { label: string; artifact: string; address: string }[] {
  return rows.flatMap(([key, artifact]) => {
    const address = contracts[key]?.address;
    return address ? [{ label: artifact, artifact, address }] : [];
  });
}
