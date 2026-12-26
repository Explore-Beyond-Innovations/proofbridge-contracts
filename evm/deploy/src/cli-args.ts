/**
 * The flags each command takes, and its usage line. A flag a command does not know, a stray word,
 * a value flag with no value and a flag given twice are refused with that line, never ignored.
 */
export interface CommandSpec {
  usage: string;
  /** Leading words before the flags (a verb or a subcommand). Unset: none. */
  words?: number;
  /** Flags followed by a value. */
  values: readonly string[];
  /** Flags that stand alone. */
  switches: readonly string[];
}

export const COMMANDS: Record<string, CommandSpec> = {
  deploy: { usage: "deploy [--fund] [--out <manifest-path>]", values: ["--out"], switches: ["--fund"] },
  "deploy-test-tokens": { usage: "deploy-test-tokens [--out <manifest-path>]", values: ["--out"], switches: [] },
  // --enforce-bls is accepted and ignored: the root gate is always wired.
  link: { usage: "link --peer <peer-manifest> [--in <local-manifest>]", values: ["--peer", "--in"], switches: ["--enforce-bls"] },
  handover: {
    usage: "handover --to <address> | --verify | --withdraw | --accept [--as <nominee>]   [--in <manifest-path>]",
    values: ["--to", "--as", "--in"],
    switches: ["--verify", "--withdraw", "--accept"],
  },
  brake: {
    words: 1,
    usage:
      "brake pause --contract <name> | all-stop | unwire --peer <chainId> | disallow-escrow --escrow <addr>\n" +
      "       | remove-manager --account <addr> | remove-operator | cancel --contract <name> --id <hex>   [--in <manifest-path>]",
    values: ["--contract", "--peer", "--escrow", "--account", "--id", "--in"],
    switches: [],
  },
  fund: { words: 1, usage: "fund set-operator --operator <address> [--in <manifest-path>]", values: ["--operator", "--in"], switches: [] },
  arbiter: {
    words: 1,
    usage:
      "arbiter answer --order <0x..32 bytes> --answer yes|no|both --committee <Safe> [--nonce <n>] [--in <manifest-path>]\n" +
      "       arbiter inspect --file <answer.safe-batch.json> [--nonce <n>] [--in <manifest-path>]",
    values: ["--order", "--answer", "--committee", "--nonce", "--file", "--in"],
    switches: [],
  },
  "verifier-sample": {
    usage:
      "verifier-sample --escrow <AdManager|OrderPortal> --peer <chainId> [--tx <unlock tx hash>]\n" +
      "       [--candidate <verifier>] [--from-block <n>] [--log-page <blocks>] [--in <manifest-path>]",
    values: ["--escrow", "--peer", "--tx", "--candidate", "--from-block", "--log-page", "--in"],
    switches: [],
  },
  "retirements-audit": { usage: "retirements-audit --file <vault-export.json> [--in <manifest-path>]", values: ["--file", "--in"], switches: [] },
  timelock: {
    words: 1,
    usage:
      "timelock status | activate --confirm   [--in <manifest-path>]\n" +
      "       timelock propose|execute|cancel --contract <name> --fn <setter> --args '<JSON array>' [--in <manifest-path>]",
    values: ["--contract", "--fn", "--args", "--in"],
    switches: ["--confirm"],
  },
};

/** A command line the CLI refuses with its usage text (exit 2). */
export class UsageError extends Error {}

/**
 * Refuse what `cmd` cannot use: an unknown flag, a stray word, a value flag with no value (or with
 * another `--flag` as its value), and a flag given twice.
 */
export function checkFlags(cmd: string, argv: readonly string[]): void {
  const spec = COMMANDS[cmd];
  if (!spec) return;
  const bad = (why: string): never => {
    throw new UsageError(`${cmd}: ${why}\nUsage: evm-deploy ${spec.usage}`);
  };
  const seen = new Set<string>();
  for (let i = 0; i < argv.length; i++) {
    const word = argv[i]!;
    if (!word.startsWith("-")) {
      // The verb or subcommand comes first; any other bare word is a mistake (`deploy fund`).
      if (i < (spec.words ?? 0)) continue;
      bad(`"${word}" is not a flag of ${cmd}`);
    }
    const value = spec.values.includes(word);
    if (!value && !spec.switches.includes(word)) bad(`unknown flag ${word}`);
    if (seen.has(word)) bad(`${word} is given twice`);
    seen.add(word);
    if (!value) continue;
    const text = argv[++i];
    if (text === undefined || text === "" || text.startsWith("--")) bad(`${word} needs a value${text ? `, got "${text}"` : ""}`);
  }
}
