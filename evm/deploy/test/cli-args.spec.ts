import { test } from "node:test";
import assert from "node:assert/strict";
import { spawnSync } from "child_process";
import * as path from "path";
import { fileURLToPath } from "url";
import { checkFlags, COMMANDS, UsageError } from "../src/cli-args.js";

// A flag a command does not take is refused with the command's usage line: a mistyped flag used to
// be ignored, and the command ran without it. So are a stray word, a missing value and a repeat.

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
/** The refusal `checkFlags` throws: a usage error with this exact text. */
const usage = (cmd: string, why: string) => (err: unknown) => {
  assert.ok(err instanceof UsageError, `${cmd}: ${why}`);
  assert.equal(err.message, `${cmd}: ${why}\nUsage: evm-deploy ${COMMANDS[cmd]!.usage}`);
  return true;
};

test("every command takes its own flags", () => {
  checkFlags("deploy", ["--out", "m.json"]);
  checkFlags("deploy-test-tokens", ["--out", "m.json"]);
  checkFlags("link", ["--peer", "p.json", "--in", "m.json"]);
  checkFlags("link", ["--peer", "p.json", "--enforce-bls"]);
  checkFlags("handover", ["--to", "0x01", "--in", "m.json"]);
  checkFlags("handover", ["--accept", "--as", "0x01"]);
  checkFlags("handover", ["--verify"]);
  checkFlags("handover", ["--withdraw"]);
  checkFlags("brake", ["pause", "--contract", "AdManager", "--in", "m.json"]);
  checkFlags("brake", ["cancel", "--contract", "AdManager", "--id", "0x00"]);
  checkFlags("brake", ["unwire", "--peer", "1"]);
  checkFlags("brake", ["disallow-escrow", "--escrow", "0x01"]);
  checkFlags("brake", ["remove-manager", "--account", "0x01"]);
  checkFlags("fund", ["set-operator", "--operator", "0x01", "--in", "m.json"]);
  checkFlags("arbiter", ["answer", "--order", "0x00", "--answer", "both", "--committee", "0x01", "--nonce", "3", "--in", "m.json"]);
  checkFlags("arbiter", ["inspect", "--file", "f.json"]);
  checkFlags("verifier-sample", ["--escrow", "AdManager", "--peer", "1", "--tx", "0x00", "--candidate", "0x01", "--from-block", "5", "--log-page", "100", "--in", "m.json"]);
  checkFlags("retirements-audit", ["--file", "f.json", "--in", "m.json"]);
  checkFlags("timelock", ["activate", "--confirm", "--in", "m.json"]);
  checkFlags("timelock", ["propose", "--contract", "AdManager", "--fn", "setFeeBps", "--args", "[30, 20]"]);
});

test("a flag the command does not take is refused with that command's usage", () => {
  for (const [cmd, argv, flag] of [
    ["deploy", ["--ot", "m.json"], "--ot"],
    ["deploy", ["--peer", "p.json"], "--peer"],
    ["deploy-test-tokens", ["--in", "m.json"], "--in"],
    ["link", ["--peer", "p.json", "--out", "m.json"], "--out"],
    ["handover", ["--verfy"], "--verfy"],
    ["brake", ["all-stop", "--confirm"], "--confirm"],
    ["fund", ["set-operator", "--opertor", "0x01"], "--opertor"],
    ["arbiter", ["answer", "--order", "0x00", "--anwser", "yes"], "--anwser"],
    ["verifier-sample", ["--escrow", "AdManager", "--pear", "1"], "--pear"],
    ["retirements-audit", ["--flie", "f.json"], "--flie"],
    ["timelock", ["activate", "--confrim"], "--confrim"],
    ["timelock", ["status", "-h"], "-h"],
  ] as const) {
    assert.throws(
      () => checkFlags(cmd, argv),
      (err: unknown) => {
        assert.ok(err instanceof UsageError, `${cmd} ${flag}`);
        assert.equal(err.message, `${cmd}: unknown flag ${flag}\nUsage: evm-deploy ${COMMANDS[cmd]!.usage}`);
        return true;
      },
    );
  }
});

test("a value may start with one dash; a value flag with no value, or with a flag as its value, is refused", () => {
  checkFlags("arbiter", ["answer", "--nonce", "-1"]);
  for (const [cmd, argv, why] of [
    ["deploy", ["--out"], "--out needs a value"],
    ["deploy", ["--out", ""], "--out needs a value"],
    ["deploy", ["--out", "--fund"], '--out needs a value, got "--fund"'],
    ["link", ["--peer", "p.json", "--in"], "--in needs a value"],
    ["timelock", ["propose", "--contract", "AdManager", "--fn", "f", "--args", "--not-a-flag"], '--args needs a value, got "--not-a-flag"'],
  ] as const) {
    assert.throws(() => checkFlags(cmd, argv), usage(cmd, why));
  }
});

test("a stray word is refused: only the verb, in first place, is a bare word", () => {
  for (const [cmd, argv, word] of [
    ["deploy", ["fund"], "fund"],
    ["deploy", ["--out", "m.json", "extra"], "extra"],
    ["link", ["peer", "p.json"], "peer"],
    ["handover", ["verify"], "verify"],
    ["brake", ["pause", "AdManager"], "AdManager"],
    ["brake", ["--in", "m.json", "all-stop"], "all-stop"],
    ["timelock", ["activate", "confirm"], "confirm"],
    ["verifier-sample", ["AdManager"], "AdManager"],
  ] as const) {
    assert.throws(() => checkFlags(cmd, argv), usage(cmd, `"${word}" is not a flag of ${cmd}`));
  }
});

test("a flag given twice is refused, switch or value", () => {
  assert.throws(() => checkFlags("deploy", ["--out", "a.json", "--out", "b.json"]), usage("deploy", "--out is given twice"));
  assert.throws(() => checkFlags("handover", ["--verify", "--verify"]), usage("handover", "--verify is given twice"));
  assert.throws(() => checkFlags("brake", ["pause", "--contract", "AdManager", "--contract", "OrderPortal"]), usage("brake", "--contract is given twice"));
});

test("the CLI exits with the usage code and prints the usage, before reading the environment", () => {
  const env = { ...process.env };
  delete env.EVM_RPC_URL;
  delete env.EVM_ADMIN_PRIVATE_KEY;
  const r = spawnSync(path.join(root, "node_modules", ".bin", "tsx"), ["bin/cli.ts", "deploy", "--ot", "m.json"], { cwd: root, env, encoding: "utf8" });
  assert.equal(r.status, 2);
  assert.equal(r.stderr.trim(), "deploy: unknown flag --ot\nUsage: evm-deploy deploy [--fund] [--out <manifest-path>]");
  // The same line with the flag spelled right gets past the check and fails on the missing RPC instead.
  const ok = spawnSync(path.join(root, "node_modules", ".bin", "tsx"), ["bin/cli.ts", "deploy", "--out", "m.json"], { cwd: root, env, encoding: "utf8" });
  assert.equal(ok.status, 1);
  assert.match(ok.stderr, /env EVM_RPC_URL is required/);
  // A stray word and a value flag with no value stop at the same place.
  for (const [argv, line] of [
    [["deploy", "fund"], 'deploy: "fund" is not a flag of deploy'],
    [["deploy", "--out"], "deploy: --out needs a value"],
  ] as const) {
    const bad = spawnSync(path.join(root, "node_modules", ".bin", "tsx"), ["bin/cli.ts", ...argv], { cwd: root, env, encoding: "utf8" });
    assert.equal(bad.status, 2);
    assert.equal(bad.stderr.trim(), `${line}\nUsage: evm-deploy deploy [--fund] [--out <manifest-path>]`);
  }
  // A verb `fund` does not have is a usage error too.
  const verb = spawnSync(path.join(root, "node_modules", ".bin", "tsx"), ["bin/cli.ts", "fund", "name-operator"], { cwd: root, env, encoding: "utf8" });
  assert.equal(verb.status, 2);
  assert.equal(verb.stderr.trim(), 'fund: unknown verb "name-operator"\nUsage: evm-deploy fund set-operator --operator <address> [--in <manifest-path>]');
});
