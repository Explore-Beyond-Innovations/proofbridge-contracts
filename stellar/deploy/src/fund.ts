import { StrKey } from "@stellar/stellar-sdk";
import type { DeployEnv } from "./deploy-env.js";
import { namedOutsideLocal } from "./deploy-env.js";

/**
 * The objection fund's settings, with no chain access: who its operator is, and each bond token's
 * caps. `deploy` and `link` read them here, before anything is sent.
 */

/** The `deploy` flag that creates the fund. Without it a chain with no fund stays without one. */
export const FUND_FLAG = "--fund";
export const FUND_OPERATOR_VAR = "OBJECTION_FUND_OPERATOR";
export const FUND_CAPS_VAR = "OBJECTION_FUND_CAPS";

/** Why the operator must not be an admin: the key that objects must not be the one that withdraws. */
export const SEPARATE = "the fund's safety is that the key that objects cannot withdraw";

/** How a fund with no operator is printed. Only `brake remove-operator` leaves a fund that way. */
export const NO_OPERATOR = "none";

/** Whether `value` is a way of writing "no operator" rather than an address. */
export const saysNoOperator = (value: string): boolean => ["none", "null", "nil", "no", "0"].includes(value.trim().toLowerCase());

/**
 * The operator a new fund is created with, from `OBJECTION_FUND_OPERATOR`: required outside local,
 * the deployer on a local stack. "No operator" is refused: a fund is created with an operator.
 * Outside local it must not be the account that becomes the fund's admin.
 */
export function fundOperatorFromEnv(deployEnv: DeployEnv, deployer: string, vars: NodeJS.ProcessEnv = process.env): string {
  const operator = namedOutsideLocal(FUND_OPERATOR_VAR, deployEnv, deployer, vars);
  if (saysNoOperator(operator)) {
    throw new Error(`deploy-core: ${FUND_OPERATOR_VAR}=${operator}: a fund is created with an operator. Name the key that may object; \`brake remove-operator\` is the only way to a fund without one`);
  }
  if (!StrKey.isValidEd25519PublicKey(operator) && !StrKey.isValidContract(operator)) {
    throw new Error(`deploy-core: ${FUND_OPERATOR_VAR}=${operator} is not a Stellar account or contract address`);
  }
  assertOperatorIsNotAdmin(deployEnv, operator, deployer);
  return operator;
}

/** Outside local, an operator that is also `admin` (the admin, or one named as `role`) is refused. */
export function assertOperatorIsNotAdmin(deployEnv: string, operator: string, admin: string, role = "admin"): void {
  if (deployEnv !== "local" && operator === admin) {
    throw new Error(`ObjectionFund: the operator (${FUND_OPERATOR_VAR}) must not be the ${role} (${admin}): ${SEPARATE}`);
  }
}

/** One bond token's caps, in its own base units, as decimal strings. */
export interface FundCaps {
  perObjection: string;
  perDay: string;
}

const WHOLE = /^(0|[1-9]\d*)$/;
/** The largest cap the contract can hold: its caps are u128. */
export const MAX_CAP = 2n ** 128n - 1n;

/**
 * `OBJECTION_FUND_CAPS`, a JSON object `{ "<pairKey>" | "native": { "perObjection": "<base units>",
 * "perDay": "<base units>" } }`: the most the fund may post for one objection and in one UTC day,
 * per bond token ("native", or the native token's pairKey, is the wrapped native token). Unset or
 * `{}` names none. Checked here, before anything is sent.
 */
export function fundCapsFromEnv(vars: Record<string, string | undefined> = process.env): Record<string, FundCaps> {
  const raw = vars[FUND_CAPS_VAR];
  if (raw === undefined || raw.trim() === "") return {};
  let parsed: unknown;
  try {
    parsed = JSON.parse(raw);
  } catch {
    throw new Error(`link: ${FUND_CAPS_VAR} is not JSON: ${raw}`);
  }
  if (typeof parsed !== "object" || parsed === null || Array.isArray(parsed)) {
    throw new Error(`link: ${FUND_CAPS_VAR} must be an object keyed by pairKey`);
  }
  const out: Record<string, FundCaps> = {};
  for (const [pairKey, v] of Object.entries(parsed as Record<string, unknown>)) {
    const c = (v ?? {}) as Record<string, unknown>;
    const bad = (why: string): never => {
      throw new Error(
        `link: ${FUND_CAPS_VAR}["${pairKey}"] is invalid (${why}); perObjection and perDay are whole base units as strings, and perDay is at least perObjection`,
      );
    };
    for (const field of ["perObjection", "perDay"] as const) {
      if (typeof c[field] !== "string" || !WHOLE.test(c[field] as string)) bad(`${field}: ${JSON.stringify(c[field])}`);
      if (BigInt(c[field] as string) > MAX_CAP) bad(`${field} ${c[field]} is over the largest amount the contract holds, ${MAX_CAP}`);
    }
    const extra = Object.keys(c).filter((k) => k !== "perObjection" && k !== "perDay");
    if (extra.length > 0) bad(`unknown field ${extra.join(", ")}`);
    const caps = { perObjection: c.perObjection as string, perDay: c.perDay as string };
    // A day's cap under one objection's would let no objection through at the stated size.
    if (BigInt(caps.perDay) < BigInt(caps.perObjection)) bad(`perDay ${caps.perDay} is under perObjection ${caps.perObjection}`);
    out[pairKey] = caps;
  }
  return out;
}

type LocalToken = { pairKey: string; kind: string; address: string };

/** The name the wrapped native token's caps go by: the native token's pairKey, or "native" when the manifest lists none. */
export const nativeCapsKey = (tokens: LocalToken[]): string => tokens.find((t) => t.kind === "NATIVE")?.pairKey ?? "native";

/** A token a dispute bond can be posted in on this route, and the size of one bond there. */
export interface BondToken {
  /** The token contract the bond is paid in. */
  token: string;
  /** The pairKey its caps are named by. */
  pairKey: string;
  /** One bond, in base units: the flat floor, or a token bond's minimum. */
  oneBond: string;
}

/**
 * The tokens the fund would post a bond in for these routed tokens, once each. A routed token with
 * a token bond is its own bond token (the native coin as the wrapped native contract); one without
 * posts the flat floor in the wrapped native token.
 */
export function bondTokensOf(
  routed: LocalToken[],
  tokenBonds: Record<string, { minBond: string }>,
  wNative: string,
  bondFloor: string,
  nativeKey: string,
): BondToken[] {
  const byToken = new Map<string, BondToken>();
  for (const t of routed) {
    const bond = tokenBonds[t.pairKey];
    const one: BondToken = bond
      ? { token: t.kind === "NATIVE" ? wNative : t.address, pairKey: t.pairKey, oneBond: bond.minBond }
      : { token: wNative, pairKey: nativeKey, oneBond: bondFloor };
    const have = byToken.get(one.token);
    if (!have || BigInt(one.oneBond) > BigInt(have.oneBond)) byToken.set(one.token, { ...one, pairKey: have?.pairKey ?? one.pairKey });
  }
  return [...byToken.values()];
}

/** The named caps by token contract. A pairKey that is no token of this chain is refused: a typo. */
export function fundCapsByToken(named: Record<string, FundCaps>, tokens: LocalToken[], wNative: string): Map<string, FundCaps> {
  const out = new Map<string, FundCaps>();
  for (const [pairKey, caps] of Object.entries(named)) {
    const t = tokens.find((x) => x.pairKey === pairKey);
    const token = t ? (t.kind === "NATIVE" ? wNative : t.address) : pairKey === "native" ? wNative : undefined;
    if (token && out.has(token)) {
      throw new Error(`link: ${FUND_CAPS_VAR} names the wrapped native token twice ("native" and "${nativeCapsKey(tokens)}"); keep one`);
    }
    if (!t && token) {
      out.set(token, caps);
      continue;
    }
    if (!t) {
      throw new Error(`link: ${FUND_CAPS_VAR} names "${pairKey}", which is no token in the local manifest (${tokens.map((x) => x.pairKey).join(", ") || "none"}), nor "native"`);
    }
    out.set(t.kind === "NATIVE" ? wNative : t.address, caps);
  }
  return out;
}

/** The bonds a local stack's default day cap covers. */
export const LOCAL_DEFAULT_BONDS_PER_DAY = 10n;

export interface FundCapPlan extends BondToken {
  caps: FundCaps;
  source: "override" | "local default";
}

/**
 * The caps to set, per bond token. A named entry wins. Outside local a bond token with none is
 * refused: a cap nobody chose is not shipped. Local gets one bond per objection and ten a day.
 */
export function fundCapsPlan(bondTokens: BondToken[], named: ReadonlyMap<string, FundCaps>, env: string): FundCapPlan[] {
  const missing = bondTokens.filter((b) => !named.has(b.token));
  if (env !== "local" && missing.length > 0) {
    throw new Error(
      `link: ${FUND_CAPS_VAR} names no caps for ${missing.map((b) => `"${b.pairKey}" (${b.token})`).join(", ")}, ` +
        `which a dispute bond can be posted in on this route for env=${env}; set {"<pairKey>": {"perObjection": "<base units>", "perDay": "<base units>"}} for each`,
    );
  }
  return bondTokens.map((b) => {
    const explicit = named.get(b.token);
    if (explicit) return { ...b, caps: explicit, source: "override" as const };
    return { ...b, caps: { perObjection: b.oneBond, perDay: (BigInt(b.oneBond) * LOCAL_DEFAULT_BONDS_PER_DAY).toString() }, source: "local default" as const };
  });
}

/** One printed line per bond token: its caps and where they came from. */
export function capsLine(c: FundCapPlan): string {
  return `  [caps] ${c.pairKey}: ${c.caps.perObjection} per objection, ${c.caps.perDay} per day (raw), ${c.source}`;
}

/** Whether going from `have` to `want` raises neither number: the contract runs that at once. */
export function isLowering(have: FundCaps, want: FundCaps): boolean {
  return BigInt(want.perObjection) <= BigInt(have.perObjection) && BigInt(want.perDay) <= BigInt(have.perDay);
}

/**
 * A fund is created with its two escrows and keeps them for life. One whose escrows are not
 * `want` is refused: `read` asks the fund (`ad_manager`, `order_portal`).
 */
export function assertFundEscrows(
  fund: string,
  want: { adManager: string; orderPortal: string },
  read: (fn: string) => unknown,
  command: string,
): void {
  const have = { adManager: read("ad_manager"), orderPortal: read("order_portal") };
  if (have.adManager !== want.adManager || have.orderPortal !== want.orderPortal) {
    throw new Error(
      `${command}: ObjectionFund ${fund} objects on AdManager ${String(have.adManager)} and OrderPortal ${String(have.orderPortal)}, ` +
        `not this manifest's ${want.adManager} and ${want.orderPortal}. A fund cannot be moved to new escrows: ` +
        `empty it (\`withdraw\`, admin, after the delay), take it out of the manifest by hand, and create a new one with \`deploy ${FUND_FLAG}\`.`,
    );
  }
}
