/**
 * The arguments of `rent status` and `rent extend`, checked in full before anything is read or
 * sent. `rent extend` pays: an argument it does not know is refused, never skipped.
 */

import { stroopsValue } from "./rent-rules.js";

/** A call the command cannot make sense of: the CLI prints it and exits 2. */
export class RentUsageError extends Error {}

export type RentSub = "status" | "extend";

export interface RentArgs {
  sub: RentSub;
  manifest?: string;
  chainId?: bigint;
  targetDays?: number;
  marginDays?: number;
  /** `extend` only. */
  payer?: string;
  dryRun: boolean;
  /** `extend` only: stroops, the most one transaction and the whole run may cost. */
  maxFeeStroops?: bigint;
  maxRunFeeStroops?: bigint;
}

export const RENT_USAGE =
  "rent: status | extend --payer <identity; a G... address is enough with --dry-run> [--dry-run]" +
  " [--max-fee-stroops <n>] [--max-run-fee-stroops <n>]" +
  "   [--target-days <n>] [--margin-days <n>] [--in <manifest>] [--chain-id <n>]";

type Kind = "text" | "days" | "chain" | "stroops";
/** Every flag `rent` takes. `value`: what follows it (none for a switch). `extendOnly`: refused by `status`. */
const FLAGS: Record<string, { key: keyof RentArgs; value?: Kind; extendOnly?: boolean }> = {
  "--in": { key: "manifest", value: "text" },
  "--chain-id": { key: "chainId", value: "chain" },
  "--target-days": { key: "targetDays", value: "days" },
  "--margin-days": { key: "marginDays", value: "days" },
  "--payer": { key: "payer", value: "text", extendOnly: true },
  "--dry-run": { key: "dryRun", extendOnly: true },
  "--max-fee-stroops": { key: "maxFeeStroops", value: "stroops", extendOnly: true },
  "--max-run-fee-stroops": { key: "maxRunFeeStroops", value: "stroops", extendOnly: true },
};

const bad = (why: string): never => {
  throw new RentUsageError(`rent: ${why}\n${RENT_USAGE}`);
};

/** A setting in days, from a flag or the environment: a number above 0. */
export function daysValue(text: string, what: string): number {
  const n = Number(text);
  if (text.trim() === "" || !Number.isFinite(n) || n <= 0) bad(`${what} must be a number of days above 0, got "${text}"`);
  return n;
}

/** A fee limit, from a flag or the environment: the rules' own check, as a usage error. */
function feeValue(text: string, what: string): bigint {
  try {
    return stroopsValue(text, what);
  } catch (err) {
    return bad((err as Error).message.replace(/^rent: /, ""));
  }
}

function valueOf(kind: Kind, flag: string, text: string): string | number | bigint {
  if (kind === "days") return daysValue(text, flag);
  if (kind === "stroops") return feeValue(text, flag);
  if (kind === "chain") return /^\d+$/.test(text) ? BigInt(text) : bad(`${flag} must be a chain id in digits, got "${text}"`);
  return text;
}

/**
 * `argv` is what follows `rent`. Refused, naming the argument: an unknown flag or a stray word, the
 * `--flag=value` form, a flag with no value (or another flag as its value), a flag given twice, and
 * a flag `status` does not take. The settings read from the environment are checked the same way.
 */
export function parseRentArgs(argv: string[], env: NodeJS.ProcessEnv = process.env): RentArgs {
  const [sub, ...rest] = argv;
  if (sub !== "status" && sub !== "extend") return bad(sub === undefined ? "status or extend is required" : `"${sub}" is not status or extend`);
  const out: RentArgs = { sub, dryRun: false };
  const seen = new Set<string>();
  for (let i = 0; i < rest.length; i++) {
    const arg = rest[i]!;
    if (!arg.startsWith("--")) bad(`"${arg}" is not a flag of rent ${sub}`);
    if (arg.includes("=")) bad(`"${arg}": give a flag and its value as two arguments (${arg.split("=")[0]} <value>), not with "="`);
    const spec = FLAGS[arg];
    if (!spec) bad(`unknown flag "${arg}"`);
    if (seen.has(arg)) bad(`"${arg}" is given twice`);
    seen.add(arg);
    if (spec!.extendOnly && sub === "status") bad(`"${arg}" does not apply to rent status`);
    if (!spec!.value) {
      Object.assign(out, { [spec!.key]: true });
      continue;
    }
    const text = rest[++i];
    if (text === undefined || text === "" || text.startsWith("--")) bad(`"${arg}" needs a value${text ? `, got "${text}"` : ""}`);
    Object.assign(out, { [spec!.key]: valueOf(spec!.value, arg, text!) });
  }
  // The environment is checked here too, so a bad setting stops the run before any read.
  for (const name of ["STELLAR_RENT_TARGET_DAYS", "STELLAR_RENT_MARGIN_DAYS"]) {
    if ((env[name] ?? "") !== "") daysValue(env[name]!, name);
  }
  if (sub === "extend") {
    for (const name of ["STELLAR_RENT_MAX_FEE_STROOPS", "STELLAR_RENT_MAX_RUN_FEE_STROOPS"]) {
      if ((env[name] ?? "") !== "") feeValue(env[name]!, name);
    }
    out.payer ??= env.STELLAR_RENT_PAYER || undefined;
    if (!out.payer) bad("extend needs --payer <identity> (or STELLAR_RENT_PAYER)");
  }
  return out;
}
