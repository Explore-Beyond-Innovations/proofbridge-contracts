import { test } from "node:test";
import assert from "node:assert/strict";
import { RentUsageError, parseRentArgs } from "../src/rent-args.js";

// The arguments of `rent`, on their own: nothing here reads a chain. `rent extend` pays, so an
// argument it does not know stops the run; test/rent.spec.ts shows nothing is sent when it does.

const refused = (argv: string[], names: RegExp, env: NodeJS.ProcessEnv = {}) =>
  assert.throws(() => parseRentArgs(argv, env), (e: unknown) => e instanceof RentUsageError && names.test((e as Error).message), argv.join(" "));

test("the correct forms: status with no flags, extend with a payer, every flag with its value", () => {
  assert.deepEqual(parseRentArgs(["status"], {}), { sub: "status", dryRun: false });
  assert.deepEqual(parseRentArgs(["status", "--in", "m.json", "--target-days", "90", "--margin-days", "30.5", "--chain-id", "1000001"], {}),
    { sub: "status", dryRun: false, manifest: "m.json", targetDays: 90, marginDays: 30.5, chainId: 1000001n });
  assert.deepEqual(parseRentArgs(["extend", "--dry-run", "--payer", "GABC"], {}), { sub: "extend", dryRun: true, payer: "GABC" });
  assert.deepEqual(parseRentArgs(["extend", "--payer", "ops"], {}), { sub: "extend", dryRun: false, payer: "ops" });
  // The payer may come from the environment; a flag wins.
  assert.equal(parseRentArgs(["extend"], { STELLAR_RENT_PAYER: "env-payer" }).payer, "env-payer");
  assert.equal(parseRentArgs(["extend", "--payer", "flag-payer"], { STELLAR_RENT_PAYER: "env-payer" }).payer, "flag-payer");
});

test("a mistyped dry run is refused, not read as a real run", () => {
  for (const typo of ["--dry-run=true", "--dryrun", "--dry_run", "-dry-run", "--dry-run=false", "--Dry-Run", "dry-run"]) {
    refused(["extend", "--payer", "ops", typo], new RegExp(typo.replace(/[-=]/g, "\\$&")));
    refused(["extend", typo, "--payer", "ops"], new RegExp(typo.replace(/[-=]/g, "\\$&")));
  }
});

test("refused, naming the argument: an unknown flag, a stray word, the = form, a missing value, a flag twice", () => {
  refused(["extend", "--payer", "ops", "--force"], /unknown flag "--force"/);
  refused(["extend", "--payer", "ops", "now"], /"now" is not a flag/);
  refused(["status", "extra"], /"extra" is not a flag/);
  refused(["extend", "--payer", "ops", "--target-days=90"], /"--target-days=90".*not with "="/);
  refused(["extend", "--payer=ops"], /"--payer=ops"/);
  refused(["status", "--in=m.json"], /"--in=m.json"/);
  // A value that is another flag is a missing value: `--payer --dry-run` would pay from "--dry-run".
  refused(["extend", "--payer", "--dry-run"], /"--payer" needs a value, got "--dry-run"/);
  refused(["extend", "--payer"], /"--payer" needs a value/);
  refused(["extend", "--payer", ""], /"--payer" needs a value/);
  refused(["status", "--target-days"], /"--target-days" needs a value/);
  refused(["status", "--in", "--margin-days", "5"], /"--in" needs a value/);
  refused(["extend", "--payer", "a", "--payer", "b"], /"--payer" is given twice/);
  refused(["extend", "--payer", "a", "--dry-run", "--dry-run"], /"--dry-run" is given twice/);
  refused(["status", "--target-days", "90", "--target-days", "100"], /"--target-days" is given twice/);
});

test("refused: a flag that does not apply to status; a missing or unknown subcommand; extend with no payer", () => {
  refused(["status", "--payer", "ops"], /"--payer" does not apply to rent status/);
  refused(["status", "--dry-run"], /"--dry-run" does not apply to rent status/);
  refused([], /status or extend is required/);
  refused(["sweep"], /"sweep" is not status or extend/);
  refused(["--dry-run", "extend", "--payer", "ops"], /"--dry-run" is not status or extend/);
  refused(["extend"], /extend needs --payer/);
  refused(["extend", "--dry-run"], /extend needs --payer/);
  // A payer in the environment does not make `status` take one.
  assert.equal(parseRentArgs(["status"], { STELLAR_RENT_PAYER: "env-payer" }).payer, undefined);
});

test("refused: a value that is not what the flag takes, from a flag or from the environment", () => {
  for (const v of ["0", "-5", "soon", "NaN", "Infinity", " "]) {
    refused(["status", "--target-days", v], /--target-days must be a number of days above 0/);
    refused(["status", "--margin-days", v], /--margin-days must be a number of days above 0/);
    refused(["status"], /STELLAR_RENT_TARGET_DAYS must be a number of days above 0/, { STELLAR_RENT_TARGET_DAYS: v });
    refused(["status"], /STELLAR_RENT_MARGIN_DAYS must be a number of days above 0/, { STELLAR_RENT_MARGIN_DAYS: v });
  }
  refused(["status", "--chain-id", "0x1"], /--chain-id must be a chain id in digits/);
  refused(["status", "--chain-id", "../x"], /--chain-id must be a chain id in digits/);
});

test("the fee limits: two flags of extend, whole stroops above 0; refused on status and when the environment holds a bad one", () => {
  assert.deepEqual(parseRentArgs(["extend", "--payer", "ops", "--max-fee-stroops", "1000000000", "--max-run-fee-stroops", "4000000000"], {}),
    { sub: "extend", dryRun: false, payer: "ops", maxFeeStroops: 1_000_000_000n, maxRunFeeStroops: 4_000_000_000n });
  for (const v of ["0", "-1", "1.5", "lots", "1e9", "0x10"]) {
    refused(["extend", "--payer", "ops", "--max-fee-stroops", v], /--max-fee-stroops must be a whole number of stroops above 0/);
    refused(["extend", "--payer", "ops", "--max-run-fee-stroops", v], /--max-run-fee-stroops must be a whole number of stroops above 0/);
    refused(["extend", "--payer", "ops"], /STELLAR_RENT_MAX_FEE_STROOPS must be a whole number of stroops above 0/, { STELLAR_RENT_MAX_FEE_STROOPS: v });
    refused(["extend", "--payer", "ops"], /STELLAR_RENT_MAX_RUN_FEE_STROOPS must be a whole number of stroops above 0/, { STELLAR_RENT_MAX_RUN_FEE_STROOPS: v });
  }
  refused(["status", "--max-fee-stroops", "5"], /"--max-fee-stroops" does not apply to rent status/);
  refused(["status", "--max-run-fee-stroops", "5"], /"--max-run-fee-stroops" does not apply to rent status/);
  refused(["extend", "--payer", "ops", "--max-fee-stroops"], /"--max-fee-stroops" needs a value/);
  refused(["extend", "--payer", "ops", "--max-fee-stroops=5"], /"--max-fee-stroops=5"/);
  // status spends nothing, so a limit left in the environment does not stop it.
  assert.equal(parseRentArgs(["status"], { STELLAR_RENT_MAX_FEE_STROOPS: "nope" }).sub, "status");
});
