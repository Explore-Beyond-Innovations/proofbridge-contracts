#!/usr/bin/env -S tsx
// EVM per-chain deploy CLI.
//
// Usage:
//   evm-deploy deploy             [--fund] [--out <manifest-path>]
//     (--fund also creates the objection fund; a fund already in the manifest is kept either way)
//   evm-deploy deploy-test-tokens [--out <manifest-path>]
//   evm-deploy link --peer <peer-manifest> [--in <local-manifest>]
//   evm-deploy handover --to <address> | --verify | --withdraw | --accept [--as <nominee>]   [--in <manifest-path>]
//   evm-deploy brake pause --contract <AdManager|OrderPortal|BLSKeyRegistry> | all-stop | unwire --peer <chainId>
//              | disallow-escrow --escrow <addr> | remove-manager --account <addr> | remove-operator
//              | cancel --contract <name> --id <hex>   [--in <manifest-path>]
//   evm-deploy fund set-operator --operator <address> [--in <manifest-path>]
//     (names the objection fund's operator; deploy names one only when it creates the fund)
//   evm-deploy retirements-audit --file <vault-export.json> [--in <manifest-path>]
//   evm-deploy timelock status|activate --confirm [--in <manifest-path>]
//   evm-deploy timelock propose|execute|cancel --contract <AdManager|OrderPortal|MerkleManager|DisputeManager|BLSKeyRegistry|ObjectionFund>
//              --fn <setter> --args '<JSON array>' [--in <manifest-path>]
//   evm-deploy arbiter answer --order <0x..32 bytes> --answer yes|no|both --committee <Safe> [--nonce <n>] [--in <manifest-path>]
//   evm-deploy arbiter inspect --file <answer.safe-batch.json> [--nonce <n>] [--in <manifest-path>]
//     (the arbiter's answer to a dispute, as Safe files for the committee; reads EVM_RPC_URL only, no key)
//   evm-deploy verifier-sample --escrow <AdManager|OrderPortal> --peer <chainId> [--tx <unlock tx hash>]
//              [--candidate <verifier>] [--from-block <n>] [--log-page <blocks>] [--in <manifest-path>]
//     (the sample for setRootVerifier, rebuilt from a past payout and printed as its VERIFIER_SAMPLE_* setting;
//      without --tx the most recent usable payout is looked for; reads EVM_RPC_URL only, no key)
//
// Reads EVM_RPC_URL, EVM_ADMIN_PRIVATE_KEY from env. Other knobs:
//   CHAIN_NAME, DEPLOY_ENV, GIT_COMMIT (ADMIN is refused: the deployer is the admin; see handover),
//   WNATIVE_NAME, WNATIVE_SYMBOL, WNATIVE_DECIMALS,
//   EVM_OUT_DIR, EVM_DEPLOYMENTS_DIR, EVM_BATCH_DIR (where Safe Transaction Builder batches go; default: cwd),
//   OBJECTION_FUND_OPERATOR (deploy, when it creates the fund), OBJECTION_FUND_CAPS (link, when there is a fund).
//
// A flag a command does not take, a stray word, a value flag with no value and a flag given twice
// are refused with the command's usage line (exit 2).
//
// Any admin call the signer cannot make (the admin is a Safe) is written as a Safe Transaction
// Builder batch instead, and the command exits 2.

import { checkFlags, COMMANDS, UsageError } from "../src/cli-args.js";
import { deployCore } from "../src/deploy-core.js";
import { deployTestTokens } from "../src/deploy-test-tokens.js";
import { link } from "../src/link.js";
import { handover } from "../src/handover.js";
import { retirementsAudit } from "../src/retirements-audit.js";
import { brake, type BrakeVerb } from "../src/brake.js";
import { fundSetOperator, FUND_VERBS } from "../src/fund.js";
import { arbiterAnswer, arbiterInspect, type Answer } from "../src/arbiter.js";
import { verifierSampleFrom } from "../src/verifier-sample.js";
import {
  timelockActivate,
  timelockCancel,
  timelockExecute,
  timelockPropose,
  timelockStatus,
  type TimelockContract,
} from "../src/timelock.js";

function parseFlag(argv: string[], name: string): string | undefined {
  const i = argv.indexOf(name);
  if (i === -1) return undefined;
  return argv[i + 1];
}

async function main(): Promise<void> {
  const [, , cmd, ...rest] = process.argv;
  // A flag the command does not take is refused here, before anything is read or sent.
  try {
    checkFlags(cmd ?? "", rest);
  } catch (err) {
    if (!(err instanceof UsageError)) throw err;
    console.error(err.message);
    process.exit(2);
  }
  switch (cmd) {
    case "deploy": {
      const r = await deployCore({ manifestOut: parseFlag(rest, "--out"), fund: rest.includes("--fund") });
      // Described, not sent: the admin has calls to make. Not a success a script may build on.
      // Pending (#586): proposed under the 24-hour delay; a re-run after it executes them.
      if (r.described.length || r.pending.length) process.exit(2);
      return;
    }
    case "deploy-test-tokens": {
      await deployTestTokens({ manifestOut: parseFlag(rest, "--out") });
      return;
    }
    case "link": {
      const peer = parseFlag(rest, "--peer");
      if (!peer) {
        console.error("link: --peer <peer-manifest> is required");
        process.exit(2);
      }
      const r = await link({
        peerManifest: peer,
        localManifest: parseFlag(rest, "--in"),
      });
      if (r.described.length || r.pending.length) process.exit(2);
      return;
    }
    case "handover": {
      const verify = rest.includes("--verify");
      const withdraw = rest.includes("--withdraw");
      const accept = rest.includes("--accept");
      const to = parseFlag(rest, "--to");
      if ([verify, withdraw, accept, Boolean(to)].filter(Boolean).length !== 1) {
        console.error("handover: one of --to <address>, --verify, --withdraw, --accept [--as <nominee>]");
        process.exit(2);
      }
      const r = await handover({ to, verify, withdraw, accept, as: parseFlag(rest, "--as"), manifest: parseFlag(rest, "--in") });
      if (r.described > 0) process.exit(2);
      return;
    }
    case "brake": {
      const [verb] = rest;
      const r = await brake({
        verb: verb as BrakeVerb,
        manifest: parseFlag(rest, "--in"),
        contract: parseFlag(rest, "--contract"),
        peer: parseFlag(rest, "--peer"),
        escrow: parseFlag(rest, "--escrow"),
        account: parseFlag(rest, "--account"),
        id: parseFlag(rest, "--id"),
      });
      if (r.acting.described.length > 0) process.exit(2);
      return;
    }
    case "fund": {
      const [verb] = rest;
      if (!(FUND_VERBS as readonly string[]).includes(verb ?? "")) {
        console.error(`fund: unknown verb "${verb ?? ""}"\nUsage: evm-deploy ${COMMANDS.fund!.usage}`);
        process.exit(2);
      }
      const r = await fundSetOperator({ operator: parseFlag(rest, "--operator"), manifest: parseFlag(rest, "--in") });
      if (r.acting.described.length > 0) process.exit(2);
      return;
    }
    case "arbiter": {
      // The committee's answer to a dispute: files to sign, never a transaction. No key is read.
      const [sub] = rest;
      const manifest = parseFlag(rest, "--in");
      const n = parseFlag(rest, "--nonce");
      const nonce = n === undefined ? undefined : BigInt(n);
      if (sub === "answer") {
        const order = parseFlag(rest, "--order");
        const answer = parseFlag(rest, "--answer");
        const committee = parseFlag(rest, "--committee");
        if (!order || !answer || !committee) {
          console.error("arbiter answer: --order <0x..32 bytes> --answer yes|no|both --committee <Safe address> [--nonce <n>] [--in <manifest>]");
          process.exit(2);
        }
        await arbiterAnswer({ order, answer: answer as Answer | "both", committee, nonce, manifest });
        return;
      }
      if (sub === "inspect") {
        const file = parseFlag(rest, "--file");
        if (!file) {
          console.error("arbiter inspect: --file <answer.safe-batch.json> [--nonce <n>] [--in <manifest>]");
          process.exit(2);
        }
        if ((await arbiterInspect({ file, nonce, manifest })).refusal) process.exit(1);
        return;
      }
      console.error("arbiter: answer | inspect");
      process.exit(2);
    }
    case "verifier-sample": {
      // A past payout, rebuilt as the sample a root verifier is put back with. Reads only; no key.
      const escrow = parseFlag(rest, "--escrow");
      const peer = parseFlag(rest, "--peer");
      if (!escrow || !peer) {
        console.error("verifier-sample: --escrow <AdManager|OrderPortal> --peer <chainId> [--tx <unlock tx hash>] [--candidate <verifier>] [--from-block <n>] [--log-page <blocks>] [--in <manifest>]");
        process.exit(2);
      }
      const from = parseFlag(rest, "--from-block");
      await verifierSampleFrom({
        escrow,
        peer,
        tx: parseFlag(rest, "--tx"),
        candidate: parseFlag(rest, "--candidate"),
        fromBlock: from === undefined ? undefined : BigInt(from),
        logPage: parseFlag(rest, "--log-page") === undefined ? undefined : Number(parseFlag(rest, "--log-page")),
        manifest: parseFlag(rest, "--in"),
      });
      return;
    }
    case "retirements-audit": {
      // Review 50-4: pre-signed retirements the registry no longer accepts must be collected again.
      const file = parseFlag(rest, "--file");
      if (!file) {
        console.error("retirements-audit: --file <vault-export.json> is required");
        process.exit(2);
      }
      const rows = await retirementsAudit({ file, manifest: parseFlag(rest, "--in") });
      if (rows.some((r) => r.status === "stale-format" || r.status === "unchecked")) process.exit(1);
      return;
    }
    case "timelock": {
      // #586: the 24-hour admin delay.
      const [sub] = rest;
      const manifest = parseFlag(rest, "--in");
      if (sub === "status") {
        await timelockStatus({ manifest });
        return;
      }
      if (sub === "activate") {
        // Permanent: the setup window never reopens. Asked for in so many words.
        if (!rest.includes("--confirm")) {
          console.error("timelock activate is permanent: every later admin change waits 24 hours. Re-run with --confirm");
          process.exit(2);
        }
        // A partial activation throws (exit 1, naming each contract); the status prints either way.
        let described = 0;
        try {
          described = (await timelockActivate({ manifest })).acting.described.length;
        } finally {
          await timelockStatus({ manifest });
        }
        if (described > 0) process.exit(2);
        return;
      }
      const contract = parseFlag(rest, "--contract") as TimelockContract | undefined;
      const fn = parseFlag(rest, "--fn");
      const argsJson = parseFlag(rest, "--args") ?? "[]";
      if (!contract || !fn || !["propose", "execute", "cancel"].includes(sub ?? "")) {
        console.error("timelock: status | activate --confirm | {propose|execute|cancel} --contract <name> --fn <setter> --args '<JSON array>'");
        process.exit(2);
      }
      const args = JSON.parse(argsJson);
      if (!Array.isArray(args)) {
        console.error("timelock: --args must be a JSON array");
        process.exit(2);
      }
      const call = { manifest, contract, fn, args };
      if (sub === "execute") {
        await timelockExecute(call);
        return;
      }
      const r = sub === "propose" ? await timelockPropose(call) : await timelockCancel(call);
      if (r.acting.described.length > 0) process.exit(2);
      return;
    }
    default:
      console.error(
        `Unknown command '${cmd ?? ""}'.\n` +
          `Usage: evm-deploy {${Object.keys(COMMANDS).join("|")}} [flags]`,
      );
      process.exit(2);
  }
}

main().catch((err) => {
  console.error(err);
  process.exit(1);
});
