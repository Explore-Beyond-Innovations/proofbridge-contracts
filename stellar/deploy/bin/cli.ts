#!/usr/bin/env -S tsx
// Stellar per-chain deploy CLI.
//
// Usage:
//   stellar-deploy deploy             [--out <manifest-path>] [--chain-id <n>] [--fund] [--allow-wasm-mismatch]
//     --fund: create the objection fund beside the escrows. Without it a chain with no fund stays
//     without one; a fund already in the manifest is kept either way, operator and all.
//   stellar-deploy fund set-operator --operator <G...|C...> [--in <manifest-path>] [--chain-id <n>]
//     (name the objection fund's operator; `brake remove-operator` takes it away)
//     --allow-wasm-mismatch: reuse a key registry / counterparty verifier whose recorded wasm hash is
//     missing or differs, for this one run (outside local this flag is the only override).
//   stellar-deploy deploy-test-tokens [--out <manifest-path>] [--chain-id <n>]
//   stellar-deploy link --peer <peer-manifest> [--in <local-manifest>]
//   stellar-deploy handover --to <G...> | --verify | --withdraw | --accept [--as <G...>]   [--in <manifest-path>] [--chain-id <n>]
//   stellar-deploy brake pause --contract <AdManager|OrderPortal|BLSKeyRegistry|ObjectionFund> | all-stop | unwire --peer <chainId>
//                  | disallow-escrow --escrow <C...> | remove-manager --account <addr> | remove-operator
//                  | cancel --contract <name> --id <hex>   [--in] [--chain-id]
//   stellar-deploy retirements-audit --file <vault-export.json> [--in <manifest-path>] [--chain-id <n>]
//   stellar-deploy timelock status|activate --confirm [--in <manifest-path>] [--chain-id <n>]
//   stellar-deploy timelock propose|execute|cancel --contract <AdManager|OrderPortal|MerkleManager|DisputeManager|BLSKeyRegistry|ObjectionFund>
//                  --fn <setter> --args '<JSON object of the setter's arguments by name>' [--in] [--chain-id]
//   stellar-deploy arbiter answer --order <32 bytes hex> --answer yes|no|both --committee <G...> [--in] [--chain-id]
//   stellar-deploy arbiter inspect --file <answer.xdr> [--in] [--chain-id]
//     (the arbiter's answer to a dispute, as unsigned transactions for the committee account; no key is read)
//   stellar-deploy verifier-sample --escrow <AdManager|OrderPortal> --peer <chainId> --tx <unlock tx hash>
//                  [--candidate <verifier C...>] [--in] [--chain-id]
//     (the sample for set_root_verifier, rebuilt from a past payout and printed as the
//      VERIFIER_SAMPLE_<ESCROW>_<peer> setting; reads only, no key is used)
//   stellar-deploy rent status [--target-days <n>] [--margin-days <n>] [--in] [--chain-id]
//   stellar-deploy rent extend --payer <identity> [--dry-run] [--max-fee-stroops <n>] [--max-run-fee-stroops <n>]
//                  [--target-days <n>] [--margin-days <n>] [--in] [--chain-id]
//     (how long every contract and its code have left; extend the ones under the margin. Any funded
//      account pays, not the admin. Exit 0: every entry is at or past the margin. 1: something is
//      low, archived or missing, or a payment was refused. 2: bad arguments. 3: could not check)
//
// Reads the `stellar` CLI environment:
//   STELLAR_NETWORK (required; `local` by default for DEPLOY_ENV=local only), STELLAR_SOURCE_ACCOUNT (default: admin)
// Optional: STELLAR_WASM_DIR, STELLAR_EVENT_VK, STELLAR_DEPLOYMENTS_DIR,
//           DEPLOY_ENV, GIT_COMMIT, CHAIN_NAME,
//           STELLAR_BATCH_DIR (where unsigned transaction files go; default ./stellar-batches).
//
// Any admin call the source account cannot make (the admin is a multi-signer account) is written as
// numbered unsigned transactions for that account, and the command exits 2. Every command takes
// --valid-for <s> (their maxTime, default 7 days) and --sequence-from <n> (the first file's
// sequence number; needed while an earlier batch from the same account is unsent).
//
// A flag a command does not take is refused with that command's usage (exit 2); src/cli-args.ts
// holds each command's flags.

import { deployCore } from "../src/deploy-core.js";
import { deployTestTokens } from "../src/deploy-test-tokens.js";
import { link } from "../src/link.js";
import { handover } from "../src/handover.js";
import { formatAudit, retirementsAudit } from "../src/keys-env.js";
import { manifestPath, readManifest } from "../src/manifest.js";
import { requireDeployEnv, requireStellarChainId } from "../src/deploy-env.js";
import { WASM_MISMATCH_FLAG } from "../src/wasm-reuse.js";
import { FUND_FLAG } from "../src/fund.js";
import { fundSetOperator } from "../src/fund-operator.js";
import { stellarBrake, type BrakeVerb } from "../src/brake.js";
import { arbiterAnswer, arbiterInspect, type Answer } from "../src/arbiter.js";
import { verifierSampleFrom } from "../src/verifier-sample.js";
import { rentExtend, rentStatus, type RentAction, type RentReport } from "../src/rent.js";
import { RentUsageError, parseRentArgs } from "../src/rent-args.js";
import { redact } from "../src/stellar-cli.js";
import { timelockActivate, timelockCancel, timelockExecute, timelockPropose, timelockStatus, TIMELOCK_CONTRACTS } from "../src/timelock.js";
import { COMMANDS, CliUsageError, parseArgs, type ParsedArgs } from "../src/cli-args.js";

/** With no --in the manifest is found from DEPLOY_ENV and the chain id: a bad one is a bad call, not a failed check. */
function rentManifest(chainId: bigint | undefined): string {
  try {
    return manifestPath(requireStellarChainId(chainId, requireDeployEnv()));
  } catch (err) {
    throw new RentUsageError(`rent: no manifest named: give --in <manifest>, or set DEPLOY_ENV (${(err as Error).message})`);
  }
}

/** The command's flags, all checked; then where its transaction files start and how long they live. */
function args(command: string, rest: string[]): ParsedArgs {
  const a = parseArgs(command, rest);
  const seqFrom = a.value("--sequence-from");
  const validFor = a.value("--valid-for");
  if (seqFrom) process.env.STELLAR_SEQUENCE_FROM = seqFrom;
  if (validFor) process.env.STELLAR_VALID_FOR_S = validFor;
  return a;
}

function chainIdOf(a: ParsedArgs): bigint | undefined {
  const v = a.value("--chain-id");
  return v ? BigInt(v) : undefined;
}

/** The manifest a command acts on: `--in`, else the one DEPLOY_ENV and the chain id name. */
const manifestOf = (a: ParsedArgs): string => a.value("--in") ?? manifestPath(requireStellarChainId(chainIdOf(a), requireDeployEnv()));

async function main(): Promise<void> {
  const [, , cmd, ...rest] = process.argv;
  switch (cmd) {
    case "deploy": {
      const a = args(cmd, rest);
      const r = await deployCore({
        manifestOut: a.value("--out"),
        chainId: chainIdOf(a),
        // Passed: the override for this run. Absent: undefined, so deployCore reads the env (local only).
        ...(a.has(WASM_MISMATCH_FLAG) ? { allowWasmMismatch: true } : {}),
        // Passed: create the objection fund if the manifest has none. Absent: none is created.
        ...(a.has(FUND_FLAG) ? { fund: true } : {}),
      });
      // Described, not sent: the admin has calls to make. Not a success a script may build on.
      // Pending (#586): proposed under the 24-hour delay; a re-run after it executes them.
      if (r.described.length || r.pending.length) process.exit(2);
      return;
    }
    case "deploy-test-tokens": {
      const a = args(cmd, rest);
      await deployTestTokens({
        manifestOut: a.value("--out"),
        chainId: chainIdOf(a),
      });
      return;
    }
    case "link": {
      const a = args(cmd, rest);
      const peer = a.value("--peer");
      if (!peer) {
        console.error("link: --peer <peer-manifest> is required");
        process.exit(2);
      }
      const r = await link({
        peerManifest: peer,
        localManifest: a.value("--in"),
        localChainId: chainIdOf(a),
      });
      if (r.described.length || r.pending.length) process.exit(2);
      return;
    }
    case "handover": {
      const a = args(cmd, rest);
      const verify = a.has("--verify");
      const withdraw = a.has("--withdraw");
      const accept = a.has("--accept");
      const to = a.value("--to");
      if ([verify, withdraw, accept, Boolean(to)].filter(Boolean).length !== 1) {
        console.error("handover: one of --to <G...>, --verify, --withdraw, --accept [--as <G...>]");
        process.exit(2);
      }
      const r = await handover({ to, verify, withdraw, accept, as: a.value("--as"), manifest: a.value("--in"), chainId: chainIdOf(a) });
      if (r.described > 0) process.exit(2);
      return;
    }
    case "brake": {
      const a = args(cmd, rest);
      const r = await stellarBrake({
        manifest: manifestOf(a),
        verb: rest[0] as BrakeVerb,
        contract: a.value("--contract"),
        peer: a.value("--peer"),
        escrow: a.value("--escrow"),
        account: a.value("--account"),
        id: a.value("--id"),
      });
      if (r.acting.described.length > 0) process.exit(2);
      return;
    }
    case "fund": {
      // The fund's operator, named on purpose: deploy only names it when it creates the fund.
      if (rest[0] !== "set-operator") {
        console.error(`fund: set-operator\nUsage: stellar-deploy ${COMMANDS["fund set-operator"]!.usage}`);
        process.exit(2);
      }
      const a = args("fund set-operator", rest);
      const operator = a.value("--operator");
      if (!operator) {
        console.error(`fund set-operator: --operator is required\nUsage: stellar-deploy ${COMMANDS["fund set-operator"]!.usage}`);
        process.exit(2);
      }
      const r = await fundSetOperator({ manifest: manifestOf(a), operator });
      if (r.acting && r.acting.described.length > 0) process.exit(2);
      return;
    }
    case "arbiter": {
      // The committee's answer to a dispute: files to sign, never a transaction. No key is read.
      const [sub] = rest;
      if (sub === "answer") {
        const a = args("arbiter answer", rest);
        const order = a.value("--order");
        const answer = a.value("--answer");
        const committee = a.value("--committee");
        if (!order || !answer || !committee) {
          console.error("arbiter answer: --order <32 bytes hex> --answer yes|no|both --committee <G... account> [--in <manifest>]");
          process.exit(2);
        }
        await arbiterAnswer({ manifest: manifestOf(a), order, answer: answer as Answer | "both", committee });
        return;
      }
      if (sub === "inspect") {
        const a = args("arbiter inspect", rest);
        const file = a.value("--file");
        if (!file) {
          console.error("arbiter inspect: --file <answer.xdr> [--in <manifest>]");
          process.exit(2);
        }
        if ((await arbiterInspect({ manifest: manifestOf(a), file })).refusal) process.exit(1);
        return;
      }
      console.error("arbiter: answer | inspect");
      process.exit(2);
    }
    case "verifier-sample": {
      // A past payout, rebuilt as the sample a root verifier is put back with. Reads only; no key.
      const a = args(cmd, rest);
      const escrow = a.value("--escrow");
      const peer = a.value("--peer");
      const tx = a.value("--tx");
      if (!escrow || !peer || !tx) {
        console.error("verifier-sample: --escrow <AdManager|OrderPortal> --peer <chainId> --tx <unlock tx hash> [--candidate <verifier C...>] [--in <manifest>]");
        process.exit(2);
      }
      await verifierSampleFrom({ manifest: manifestOf(a), escrow, peer, tx, candidate: a.value("--candidate") });
      return;
    }
    case "rent": {
      // Storage life of the contracts and their code. `status` reads; `extend` pays from any funded account.
      // Exit: 0 all fine, 1 something is low, 2 a call it cannot make sense of, 3 it could not check.
      let r: RentReport & { actions?: RentAction[] };
      try {
        // Every argument is checked first: a mistyped flag stops the run, it is not skipped.
        const args = parseRentArgs(rest);
        const common = {
          manifest: args.manifest ?? rentManifest(args.chainId),
          targetDays: args.targetDays,
          marginDays: args.marginDays,
        };
        r = args.sub === "status"
          ? await rentStatus(common)
          : await rentExtend({ ...common, payer: args.payer!, dryRun: args.dryRun, maxFeeStroops: args.maxFeeStroops, maxRunFeeStroops: args.maxRunFeeStroops });
      } catch (err) {
        const usage = err instanceof RentUsageError;
        // Not a verdict on the entries: the manifest or the network could not be read.
        console.error(usage ? err.message : `rent: could not check: ${redact(err instanceof Error ? err.message : String(err))}`);
        process.exit(usage ? 2 : 3);
      }
      // An entry that could not be read is "could not check" too, and wins over "something is low".
      if (r.rows.some((row) => row.state === "unread")) process.exit(3);
      // 0 only when every entry is at or past the margin (after the run, for `extend`).
      if (!r.safe) process.exit(1);
      // A payment that was refused or failed is not a clean run, even when every entry reads fine after it.
      if (r.actions?.some((a) => a.did === "failed")) process.exit(1);
      return;
    }
    case "retirements-audit": {
      // 50-4: pre-signed retirements the registry would refuse (an older message format) are listed.
      const a = args(cmd, rest);
      const file = a.value("--file");
      if (!file) {
        console.error("retirements-audit: --file <vault-export.json> is required");
        process.exit(2);
      }
      const inPath = manifestOf(a);
      const registry = (await readManifest(inPath)).contracts.blsKeyRegistry?.address;
      if (!registry) {
        console.error(`retirements-audit: ${inPath} names no BLSKeyRegistry`);
        process.exit(2);
      }
      const rows = retirementsAudit(registry, file);
      console.log(formatAudit(rows));
      if (rows.some((r) => r.status === "stale-format" || r.status === "error")) process.exit(1);
      return;
    }
    case "timelock": {
      // #586: the 24-hour admin delay.
      const [sub] = rest;
      if (!sub || !(`timelock ${sub}` in COMMANDS)) {
        console.error(TIMELOCK_USAGE);
        process.exit(2);
      }
      const a = args(`timelock ${sub}`, rest);
      const manifest = manifestOf(a);
      if (sub === "status") {
        await timelockStatus({ manifest });
        return;
      }
      if (sub === "activate") {
        // Permanent: the setup window never reopens. Asked for in so many words.
        if (!a.has("--confirm")) {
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
      const contract = a.value("--contract");
      const fn = a.value("--fn");
      if (!contract || !(contract in TIMELOCK_CONTRACTS) || !fn) {
        console.error(TIMELOCK_USAGE);
        process.exit(2);
      }
      const named = JSON.parse(a.value("--args") ?? "{}");
      const call = { manifest, contract: contract as keyof typeof TIMELOCK_CONTRACTS, fn, named };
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
          "Usage: stellar-deploy {deploy|deploy-test-tokens|link|handover|brake|fund|arbiter|verifier-sample|rent|retirements-audit|timelock} [flags]",
      );
      process.exit(2);
  }
}

const TIMELOCK_USAGE = "timelock: status | activate --confirm | {propose|execute|cancel} --contract <name> --fn <setter> --args '<JSON object>'";

main().catch((err) => {
  // A flag the command does not take: its usage, and the exit code of a bad call.
  if (err instanceof CliUsageError) {
    console.error(err.message);
    process.exit(2);
  }
  console.error(err);
  process.exit(1);
});
