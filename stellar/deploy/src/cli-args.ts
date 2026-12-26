/**
 * The flags of every command but `rent` (which has its own, rent-args.ts), checked in full before
 * anything is read or sent: a flag a command does not know is refused, never skipped.
 */

import { BRAKE_VERBS } from "./brake.js";
import { PAUSABLE, TIMELOCK_CONTRACTS } from "./contracts.js";
import { WASM_MISMATCH_FLAG } from "./wasm-reuse.js";
import { FUND_FLAG } from "./fund.js";

/** An argument a command cannot use. The CLI prints it with the command's usage and exits 2. */
export class CliUsageError extends Error {}

/** What follows a flag: a value, or nothing (a switch). */
type Flags = Record<string, "value" | "switch">;

export interface CommandSpec {
  /** Leading words before the flags (a verb or a subcommand). */
  words: number;
  flags: Flags;
  usage: string;
}

/** Where a run's transaction files start and how long they live: taken by every command here. */
const BATCH: Flags = { "--sequence-from": "value", "--valid-for": "value" };
/** Which manifest: its path, or the chain id it is found by. */
const WHICH: Flags = { "--in": "value", "--chain-id": "value" };
const TIMELOCK_NAMES = Object.keys(TIMELOCK_CONTRACTS).join("|");

/** Every command and subcommand, with the flags it takes and its usage line. */
export const COMMANDS: Record<string, CommandSpec> = {
  deploy: {
    words: 0,
    flags: { "--out": "value", "--chain-id": "value", [FUND_FLAG]: "switch", [WASM_MISMATCH_FLAG]: "switch", ...BATCH },
    usage: `deploy [--out <manifest-path>] [--chain-id <n>] [${FUND_FLAG}] [${WASM_MISMATCH_FLAG}]`,
  },
  "deploy-test-tokens": {
    words: 0,
    flags: { "--out": "value", "--chain-id": "value", ...BATCH },
    usage: "deploy-test-tokens [--out <manifest-path>] [--chain-id <n>]",
  },
  link: {
    words: 0,
    // --enforce-bls is taken and ignored: the root gate is always wired.
    flags: { "--peer": "value", "--enforce-bls": "switch", ...WHICH, ...BATCH },
    usage: "link --peer <peer-manifest> [--in <local-manifest>] [--chain-id <n>]",
  },
  handover: {
    words: 0,
    flags: { "--to": "value", "--verify": "switch", "--withdraw": "switch", "--accept": "switch", "--as": "value", ...WHICH, ...BATCH },
    usage: "handover --to <G...> | --verify | --withdraw | --accept [--as <G...>]   [--in <manifest-path>] [--chain-id <n>]",
  },
  brake: {
    words: 1,
    flags: { "--contract": "value", "--peer": "value", "--escrow": "value", "--account": "value", "--id": "value", ...WHICH, ...BATCH },
    usage:
      `brake pause --contract <${PAUSABLE.join("|")}> | all-stop | unwire --peer <chainId> | disallow-escrow --escrow <C...>` +
      ` | remove-manager --account <addr> | remove-operator | cancel --contract <name> --id <hex>   [--in <manifest-path>] [--chain-id <n>]` +
      `\n  verbs: ${BRAKE_VERBS.join(", ")}`,
  },
  "fund set-operator": {
    words: 1,
    flags: { "--operator": "value", ...WHICH, ...BATCH },
    usage: "fund set-operator --operator <G... | C...> [--in <manifest-path>] [--chain-id <n>]",
  },
  "arbiter answer": {
    words: 1,
    flags: { "--order": "value", "--answer": "value", "--committee": "value", ...WHICH, ...BATCH },
    usage: "arbiter answer --order <32 bytes hex> --answer yes|no|both --committee <G... account> [--in <manifest>] [--chain-id <n>]",
  },
  "arbiter inspect": {
    words: 1,
    flags: { "--file": "value", ...WHICH, ...BATCH },
    usage: "arbiter inspect --file <answer.xdr> [--in <manifest>] [--chain-id <n>]",
  },
  "verifier-sample": {
    words: 0,
    flags: { "--escrow": "value", "--peer": "value", "--tx": "value", "--candidate": "value", ...WHICH, ...BATCH },
    usage: "verifier-sample --escrow <AdManager|OrderPortal> --peer <chainId> --tx <unlock tx hash> [--candidate <verifier C...>] [--in <manifest>] [--chain-id <n>]",
  },
  "retirements-audit": {
    words: 0,
    flags: { "--file": "value", ...WHICH, ...BATCH },
    usage: "retirements-audit --file <vault-export.json> [--in <manifest-path>] [--chain-id <n>]",
  },
  "timelock status": {
    words: 1,
    flags: { ...WHICH, ...BATCH },
    usage: "timelock status [--in <manifest-path>] [--chain-id <n>]",
  },
  "timelock activate": {
    words: 1,
    flags: { "--confirm": "switch", ...WHICH, ...BATCH },
    usage: "timelock activate --confirm [--in <manifest-path>] [--chain-id <n>]",
  },
  ...Object.fromEntries(
    ["propose", "execute", "cancel"].map((sub) => [
      `timelock ${sub}`,
      {
        words: 1,
        flags: { "--contract": "value", "--fn": "value", "--args": "value", ...WHICH, ...BATCH },
        usage: `timelock ${sub} --contract <${TIMELOCK_NAMES}> --fn <setter> --args '<JSON object of the setter's arguments by name>' [--in <manifest-path>] [--chain-id <n>]`,
      },
    ]),
  ),
};

export interface ParsedArgs {
  /** The value of a flag that takes one; undefined when it was not given. */
  value(flag: string): string | undefined;
  /** Whether a switch was given. */
  has(flag: string): boolean;
}

/**
 * `argv` is what follows the command name; `command` is its key in `COMMANDS`. Refused, naming the
 * argument, with the usage line: an unknown flag or a stray word, the `--flag=value` form, a flag
 * with no value (or another flag as its value), and a flag given twice.
 */
export function parseArgs(command: string, argv: string[]): ParsedArgs {
  const spec = COMMANDS[command];
  if (!spec) throw new Error(`parseArgs: no command "${command}"`);
  const bad = (why: string): never => {
    throw new CliUsageError(`${command}: ${why}\nUsage: stellar-deploy ${spec.usage}`);
  };
  const values = new Map<string, string>();
  const switches = new Set<string>();
  const rest = argv.slice(spec.words);
  for (let i = 0; i < rest.length; i++) {
    const arg = rest[i]!;
    if (!arg.startsWith("--")) bad(`"${arg}" is not a flag of ${command}`);
    if (arg.includes("=")) bad(`"${arg}": give a flag and its value as two arguments (${arg.split("=")[0]} <value>), not with "="`);
    const kind = spec.flags[arg];
    if (!kind) bad(`unknown flag "${arg}"`);
    if (values.has(arg) || switches.has(arg)) bad(`"${arg}" is given twice`);
    if (kind === "switch") {
      switches.add(arg);
      continue;
    }
    const text = rest[++i];
    if (text === undefined || text === "" || text.startsWith("--")) bad(`"${arg}" needs a value${text ? `, got "${text}"` : ""}`);
    values.set(arg, text!);
  }
  return { value: (flag) => values.get(flag), has: (flag) => switches.has(flag) };
}
