import { test, after } from "node:test";
import assert from "node:assert/strict";
import * as fs from "fs";
import * as os from "os";
import * as path from "path";
import { spawnSync } from "child_process";
import { createRequire } from "module";
import { COMMANDS, CliUsageError, parseArgs } from "../src/cli-args.js";

// The flags of every command but `rent` (test/rent-args.spec.ts has those): a flag a command does
// not take is refused with that command's usage, before the manifest or the network is touched.

const refused = (command: string, argv: string[], names: RegExp) =>
  assert.throws(
    () => parseArgs(command, argv),
    (e: unknown) => e instanceof CliUsageError && names.test((e as Error).message) && (e as Error).message.includes(`Usage: stellar-deploy ${COMMANDS[command]!.usage}`),
    `${command} ${argv.join(" ")}`,
  );

test("the commands and subcommands that have a flag table", () => {
  assert.deepEqual(Object.keys(COMMANDS), [
    "deploy", "deploy-test-tokens", "link", "handover", "brake", "fund set-operator", "arbiter answer", "arbiter inspect", "verifier-sample",
    "retirements-audit", "timelock status", "timelock activate", "timelock propose", "timelock execute", "timelock cancel",
  ]);
});

test("the correct forms: values, switches, and the leading verb or subcommand", () => {
  const d = parseArgs("deploy", ["--out", "m.json", "--allow-wasm-mismatch", "--chain-id", "1000001"]);
  assert.deepEqual([d.value("--out"), d.value("--chain-id"), d.has("--allow-wasm-mismatch"), d.value("--in")], ["m.json", "1000001", true, undefined]);
  assert.equal(parseArgs("deploy", []).has("--allow-wasm-mismatch"), false);
  // --fund is a switch of deploy, and of deploy only.
  assert.equal(parseArgs("deploy", ["--fund"]).has("--fund"), true);
  assert.equal(parseArgs("deploy", ["--out", "m.json"]).has("--fund"), false);
  refused("deploy", ["--fund", "yes"], /"yes" is not a flag of deploy/);
  refused("link", ["--peer", "p.json", "--fund"], /unknown flag "--fund"/);
  assert.match(COMMANDS.deploy!.usage, /\[--fund\]/);
  assert.match(COMMANDS.brake!.usage, /\| remove-operator \|.*\n {2}verbs: .*remove-manager, remove-operator, cancel/);
  assert.match(COMMANDS.brake!.usage, /pause --contract <AdManager\|OrderPortal\|BLSKeyRegistry\|ObjectionFund>/);
  assert.match(COMMANDS["timelock propose"]!.usage, /BLSKeyRegistry\|ObjectionFund>/);
  assert.equal(parseArgs("brake", ["unwire", "--peer", "31337"]).value("--peer"), "31337");
  assert.equal(parseArgs("timelock propose", ["propose", "--contract", "AdManager", "--fn", "set_fee_bps", "--args", '{"lp_bps":30}']).value("--args"), '{"lp_bps":30}');
  // link still takes the retired --enforce-bls, and ignores it.
  assert.equal(parseArgs("link", ["--peer", "p.json", "--enforce-bls"]).value("--peer"), "p.json");
  // Every command here takes the two transaction-file flags.
  for (const [name, spec] of Object.entries(COMMANDS)) {
    const lead = name.split(" ").slice(1).concat(name === "brake" ? ["all-stop"] : []);
    const a = parseArgs(name, [...lead.slice(0, spec.words), "--sequence-from", "9", "--valid-for", "60"]);
    assert.deepEqual([a.value("--sequence-from"), a.value("--valid-for")], ["9", "60"], name);
  }
});

test("refused, with the command's usage: an unknown flag, a stray word, the = form, a missing value, a flag twice", () => {
  for (const [name, spec] of Object.entries(COMMANDS)) {
    const lead = name.split(" ").slice(1).concat(name === "brake" ? ["all-stop"] : []).slice(0, spec.words);
    refused(name, [...lead, "--bogus"], /unknown flag "--bogus"/);
    refused(name, [...lead, "extra"], /"extra" is not a flag of /);
    refused(name, [...lead, "--chain-id=5"], /"--chain-id=5".*not with "="/);
    refused(name, [...lead, "--chain-id"], /"--chain-id" needs a value/);
    refused(name, [...lead, "--chain-id", "--valid-for", "5"], /"--chain-id" needs a value, got "--valid-for"/);
    refused(name, [...lead, "--chain-id", "1", "--chain-id", "2"], /"--chain-id" is given twice/);
  }
  // A mistyped switch is not read as absent, and a flag of another command is not taken.
  refused("deploy", ["--allow-wasm-mismatches"], /unknown flag "--allow-wasm-mismatches"/);
  refused("timelock activate", ["activate", "--confirmed"], /unknown flag "--confirmed"/);
  refused("handover", ["--verfiy"], /unknown flag "--verfiy"/);
  refused("handover", ["--verify", "--verify"], /"--verify" is given twice/);
  refused("deploy", ["--in", "m.json"], /unknown flag "--in"/);
  refused("deploy-test-tokens", ["--allow-wasm-mismatch"], /unknown flag "--allow-wasm-mismatch"/);
  refused("timelock status", ["status", "--confirm"], /unknown flag "--confirm"/);
  refused("arbiter inspect", ["inspect", "--order", "ab"], /unknown flag "--order"/);
});

// Through bin/cli.ts: exit 2, the usage on stderr, and the `stellar` CLI never run.
const HERE = path.dirname(new URL(import.meta.url).pathname);
const FAKE_DIR = path.join(HERE, "helpers", "fake-stellar");
const tmp = fs.mkdtempSync(path.join(os.tmpdir(), "stellar-cli-args-"));
after(() => fs.rmSync(tmp, { recursive: true, force: true }));

test("every command refuses a flag it does not take: exit 2, its usage, nothing read or sent", () => {
  const tsxCli = createRequire(import.meta.url).resolve("tsx/cli");
  const log = path.join(tmp, "calls.log");
  const env = { ...process.env, DEPLOY_ENV: "local", FAKE_STELLAR_LOG: log, FAKE_STELLAR_PASSPHRASE: "Standalone Network ; February 2017", PATH: `${FAKE_DIR}:${process.env.PATH}` };
  // Each with what it needs to get going, so the stray flag is the only thing wrong.
  const runs: [string, string[]][] = [
    ["deploy", ["deploy"]],
    ["deploy-test-tokens", ["deploy-test-tokens"]],
    ["link", ["link", "--peer", "p.json"]],
    ["handover", ["handover", "--verify"]],
    ["brake", ["brake", "all-stop"]],
    ["fund set-operator", ["fund", "set-operator", "--operator", "G"]],
    ["arbiter answer", ["arbiter", "answer", "--order", "ab".repeat(32), "--answer", "no", "--committee", "G"]],
    ["arbiter inspect", ["arbiter", "inspect", "--file", "a.xdr"]],
    ["verifier-sample", ["verifier-sample", "--escrow", "AdManager", "--peer", "1", "--tx", "ab".repeat(32)]],
    ["retirements-audit", ["retirements-audit", "--file", "v.json"]],
    ["timelock status", ["timelock", "status"]],
    ["timelock activate", ["timelock", "activate", "--confirm"]],
    ["timelock propose", ["timelock", "propose", "--contract", "AdManager", "--fn", "set_fee_bps"]],
    ["timelock execute", ["timelock", "execute", "--contract", "AdManager", "--fn", "set_fee_bps"]],
    ["timelock cancel", ["timelock", "cancel", "--contract", "AdManager", "--fn", "set_fee_bps"]],
  ];
  assert.deepEqual(runs.map(([name]) => name), Object.keys(COMMANDS), "one run per command");
  for (const [name, argv] of runs) {
    fs.writeFileSync(log, "");
    const r = spawnSync(process.execPath, [tsxCli, "bin/cli.ts", ...argv, "--no-such-flag"], { cwd: path.join(HERE, ".."), env, encoding: "utf8" });
    assert.equal(r.status, 2, `${name}: ${r.stdout}${r.stderr}`);
    assert.ok(r.stderr.includes(`${name}: unknown flag "--no-such-flag"`), `${name}: ${r.stderr}`);
    assert.ok(r.stderr.includes(`Usage: stellar-deploy ${COMMANDS[name]!.usage}`), `${name}: ${r.stderr}`);
    assert.equal(fs.readFileSync(log, "utf8"), "", `${name}: the stellar CLI was not run`);
  }
});
