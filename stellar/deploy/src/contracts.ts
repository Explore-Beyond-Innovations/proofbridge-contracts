/**
 * The one table of the contracts a manifest names. Every list that used to spell the set by hand
 * (the timelock's, the handover's, the brake's, link's, rent's names) is derived from it below.
 * No chain access and no imports: any module may read it.
 */

interface ContractRow {
  /** The manifest key (`contracts.<key>`). */
  key: string;
  /** The name the tools print and the commands take (`--contract <label>`). */
  label: string;
  /** The wasm file it is created from; null for the built-in native token contract. */
  wasm: string | null;
  /** How to read its admin (a view, and the field of its answer); null when it has none. */
  admin: { view: string; field: string | null } | null;
  /** Its place in the order the timelock commands walk (that order numbers a multisig's files); null: no delay. */
  timelock: number | null;
  /** `brake pause --contract <label>` can stop it. */
  pausable: boolean;
  /** `brake all-stop` stops it. False for the fund: it must still object while refunds run. */
  allStop: boolean;
  /** `link` sends it admin calls. */
  linked: boolean;
  /** Outside local, `timelock activate` refuses a manifest without it. False: created only when asked for. */
  required: boolean;
}

/** In the order `deploy` creates them, which is also the order `handover` walks. */
export const CONTRACTS = [
  { key: "verifier", label: "Verifier", wasm: "groth16_verifier.wasm", admin: null, timelock: null, pausable: false, allStop: false, linked: false, required: true },
  { key: "merkleManager", label: "MerkleManager", wasm: "merkle_manager.wasm", admin: { view: "get_admin", field: null }, timelock: 3, pausable: false, allStop: false, linked: false, required: true },
  { key: "wNativeToken", label: "wNativeToken", wasm: null, admin: null, timelock: null, pausable: false, allStop: false, linked: false, required: true },
  { key: "adManager", label: "AdManager", wasm: "ad_manager.wasm", admin: { view: "get_config", field: "admin" }, timelock: 1, pausable: true, allStop: true, linked: true, required: true },
  { key: "orderPortal", label: "OrderPortal", wasm: "order_portal.wasm", admin: { view: "get_config", field: "admin" }, timelock: 2, pausable: true, allStop: true, linked: true, required: true },
  { key: "blsKeyRegistry", label: "BLSKeyRegistry", wasm: "bls_key_registry.wasm", admin: { view: "admin", field: null }, timelock: 5, pausable: true, allStop: true, linked: false, required: true },
  { key: "counterpartyVerifier", label: "CounterpartyVerifier", wasm: "counterparty_verifier.wasm", admin: null, timelock: null, pausable: false, allStop: false, linked: false, required: true },
  { key: "disputeManager", label: "DisputeManager", wasm: "dispute_manager.wasm", admin: { view: "get_admin", field: null }, timelock: 4, pausable: false, allStop: false, linked: true, required: true },
  { key: "objectionFund", label: "ObjectionFund", wasm: "objection_fund.wasm", admin: { view: "get_admin", field: null }, timelock: 6, pausable: true, allStop: false, linked: true, required: false },
] as const satisfies readonly ContractRow[];

type Row = (typeof CONTRACTS)[number];
type AdminRow = Extract<Row, { admin: object }>;
type TimelockRow = Extract<Row, { timelock: number }>;
type PausableRow = Extract<Row, { pausable: true }>;
type LinkedRow = Extract<Row, { linked: true }>;

export type ContractKey = Row["key"];
export type AdminBearingKey = AdminRow["key"];
export type TimelockLabel = TimelockRow["label"];

/** Manifest key to printed name, for every contract. */
export const CONTRACT_NAMES: Record<string, string> = Object.fromEntries(CONTRACTS.map((c) => [c.key, c.label]));

/** The wasm file of a contract, by label. */
export function wasmOf(label: Exclude<Row, { wasm: null }>["label"]): string {
  return CONTRACTS.find((c) => c.label === label)!.wasm!;
}

export interface AdminSpec {
  key: AdminBearingKey;
  label: AdminRow["label"];
  view: string;
  field: string | null;
}

/** Manifest key → how to read the admin. Each contract grew its view at a different time. */
export const ADMIN_BEARING: readonly AdminSpec[] = CONTRACTS.flatMap((c) =>
  c.admin ? [{ key: c.key, label: c.label, view: c.admin.view, field: c.admin.field }] : [],
);

const timelockRows = CONTRACTS.filter((c): c is TimelockRow => c.timelock !== null).sort((a, b) => a.timelock - b.timelock);

/** The manifest key of each contract with the delay, by label, in the order the commands walk them. */
export const TIMELOCK_CONTRACTS = Object.fromEntries(timelockRows.map((c) => [c.label, c.key])) as {
  [R in TimelockRow as R["label"]]: R["key"];
};

/** The labels among them a non-local manifest must hold before `timelock activate` sends anything. */
export const TIMELOCK_REQUIRED: readonly TimelockLabel[] = timelockRows.filter((c) => c.required).map((c) => c.label);

/** The contracts a chain may be without (`deploy --fund` creates the fund): a command meets them only when present. */
export const OPTIONAL: readonly string[] = CONTRACTS.filter((c) => !c.required).map((c) => c.label);

/** The contracts `brake pause` takes; `brake all-stop` walks them and passes over those not in `ALL_STOP`. */
export const PAUSABLE: readonly PausableRow["label"][] = CONTRACTS.filter((c): c is PausableRow => c.pausable).map((c) => c.label);

/** The contracts `brake all-stop` pauses. */
export const ALL_STOP: readonly string[] = CONTRACTS.filter((c) => c.allStop).map((c) => c.label);

/** The admin-bearing contracts `link` configures: their admins are read before it sends anything. */
export const LINK_ADMIN_KEYS: readonly LinkedRow["key"][] = CONTRACTS.filter((c): c is LinkedRow => c.linked).map((c) => c.key);

/** `{ label: contract id }` for the contracts with the delay, from addresses by manifest key. */
export function timelockIds(addresses: Partial<Record<ContractKey, string>>): Record<string, string> {
  return Object.fromEntries(timelockRows.flatMap((c) => (addresses[c.key] ? [[c.label, addresses[c.key]!]] : [])));
}

/** Whether a contract of this label is created with an admin (so a new one is the source account's). */
export function isAdminBearing(label: string): boolean {
  return ADMIN_BEARING.some((s) => s.label === label);
}
