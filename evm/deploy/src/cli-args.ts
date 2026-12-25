/**
 * The flags each command takes, and its usage line. A flag a command does not know is refused
 * with that line, so a mistyped one is never silently ignored.
 */
export interface CommandSpec {
  usage: string;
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
    usage:
      "brake pause --contract <name> | all-stop | unwire --peer <chainId> | disallow-escrow --escrow <addr>\n" +
      "       | remove-manager --account <addr> | remove-operator | cancel --contract <name> --id <hex>   [--in <manifest-path>]",
    values: ["--contract", "--peer", "--escrow", "--account", "--id", "--in"],
    switches: [],
  },
  fund: { usage: "fund set-operator --operator <address> [--in <manifest-path>]", values: ["--operator", "--in"], switches: [] },
  arbiter: {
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
    usage:
      "timelock status | activate --confirm   [--in <manifest-path>]\n" +
      "       timelock propose|execute|cancel --contract <name> --fn <setter> --args '<JSON array>' [--in <manifest-path>]",
    values: ["--contract", "--fn", "--args", "--in"],
    switches: ["--confirm"],
  },
};

/** A command line the CLI refuses with its usage text (exit 2). */
export class UsageError extends Error {}

/** Refuse a dash-led word `cmd` does not take. The word after a value flag is its value, never a flag. */
export function checkFlags(cmd: string, argv: readonly string[]): void {
  const spec = COMMANDS[cmd];
  if (!spec) return;
  for (let i = 0; i < argv.length; i++) {
    const word = argv[i]!;
    if (spec.values.includes(word)) i++;
    else if (word.startsWith("-") && !spec.switches.includes(word)) {
      throw new UsageError(`${cmd}: unknown flag ${word}\nUsage: evm-deploy ${spec.usage}`);
    }
  }
}
