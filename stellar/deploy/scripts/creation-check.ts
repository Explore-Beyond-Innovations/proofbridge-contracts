// What each contract's creating transaction did, for scripts/admin-at-deploy-drill.sh.
//
// Reads the drill's log of `stellar` calls, finds the transaction that created each contract, and
// checks in the network's own record of it that the admin (or registry) was stored by that
// transaction. Then it simulates `initialize` and `__constructor` on each contract. Prints one
// "PASS ..." or "FAIL ..." line per check and the creating transactions' sizes.
//
//   tsx scripts/creation-check.ts <calls.log> <manifest> <network> <rpc url> <deployer G...>
import { execFileSync } from "child_process";
import { readFileSync } from "fs";
import { Address, Networks, Operation, TransactionBuilder, nativeToScVal, rpc, xdr } from "@stellar/stellar-sdk";

const [logPath, manifestPath, network, rpcUrl, deployer] = process.argv.slice(2) as [string, string, string, string, string];
const m = JSON.parse(readFileSync(manifestPath, "utf8")).contracts as Record<string, { address: string }>;
const lines = readFileSync(logPath, "utf8").split("\n");
const fetchTx = (hash: string, what: string[]): any =>
  JSON.parse(execFileSync("stellar", ["tx", "fetch", ...what, "--hash", hash, "--network", network, "--output", "json"], { encoding: "utf8", stdio: ["ignore", "pipe", "ignore"] }));

const a = new Address(deployer).toScVal();
const n = nativeToScVal(1n, { type: "u128" });
/** wasm → [manifest key, what the creating transaction must store, arguments for a setup call]. */
const CREATED: Record<string, [string, string, xdr.ScVal[]]> = {
  merkle_manager: ["merkleManager", deployer, [a]],
  ad_manager: ["adManager", deployer, [a, a, a, a, n]],
  order_portal: ["orderPortal", deployer, [a, a, a, a, n]],
  bls_key_registry: ["blsKeyRegistry", deployer, [a, n, nativeToScVal("local", { type: "string" })]],
  counterparty_verifier: ["counterpartyVerifier", m.blsKeyRegistry!.address, [a]],
  dispute_manager: ["disputeManager", deployer, [a, a]],
};
let fails = 0;
const check = (ok: boolean, text: string): void => {
  console.log(`${ok ? "PASS" : "FAIL"}  ${text}`);
  if (!ok) fails++;
};

const setupCalls = lines.filter((l) => /^CALL .* -- initialize( |$)/.test(l));
check(setupCalls.length === 0, `the tool sent no separate setup call (${setupCalls.length} "initialize" among ${lines.filter((l) => l.startsWith("CALL ")).length} CLI calls)`);

for (const [wasm, [key, stored]] of Object.entries(CREATED)) {
  const at = lines.findIndex((l) => new RegExp(`^CALL contract deploy --wasm \\S*/${wasm}\\.wasm .* -- --`).test(l));
  if (at < 0) {
    check(false, `${wasm}: no "contract deploy" with constructor arguments in the log`);
    continue;
  }
  // The call uploads the wasm, then creates the contract: the last hash before EXIT is the creation.
  let hash = "";
  for (let i = at + 1; i < lines.length && !lines[i]!.startsWith("EXIT"); i++) hash = /Signing transaction: ([0-9a-f]{64})/.exec(lines[i]!)?.[1] ?? hash;
  const id = m[key]!.address;
  const changes = fetchTx(hash, ["meta"]).v4.operations.flatMap((o: any) => o.changes);
  const made = changes.map((c: any) => c.created).find((c: any) => c?.data.contract_data?.contract === id && c.data.contract_data.key === "ledger_key_contract_instance");
  const storage = JSON.stringify(made?.data.contract_data.val.contract_instance.storage ?? null);
  const tx = fetchTx(hash, []).tx.tx;
  const res = tx.ext.v1.resources;
  check(
    !!made && storage.includes(`"${stored}"`),
    `${wasm}: transaction ${hash.slice(0, 8)} (ledger ${made?.last_modified_ledger_seq}) created ${id} with ${stored === deployer ? "the admin" : "the registry"} already stored`,
  );
  console.log(`      cost: ${res.instructions} instructions, ${res.write_bytes} bytes written, ${res.footprint.read_write.length} entries written, ${res.footprint.read_only.length} read, fee charged ${fetchTx(hash, ["fee"]).charged.fee} stroops`);
}

const server = new rpc.Server(rpcUrl, { allowHttp: true });
const account = await server.getAccount(deployer);
for (const fn of ["initialize", "__constructor"]) {
  const answers: string[] = [];
  for (const [wasm, [key, , args]] of Object.entries(CREATED)) {
    const tx = new TransactionBuilder(account, { fee: "100", networkPassphrase: Networks.STANDALONE })
      .addOperation(Operation.invokeContractFunction({ contract: m[key]!.address, function: fn, args }))
      .setTimeout(60)
      .build();
    const sim = (await server.simulateTransaction(tx)) as { error?: string };
    answers.push(`${wasm}: ${sim.error ? (/Error\([A-Za-z]+, [A-Za-z#0-9]+\)/.exec(sim.error)?.[0] ?? "refused") : "ACCEPTED"}`);
  }
  check(answers.every((s) => !s.endsWith("ACCEPTED")), `a call of ${fn} is refused by the network on all ${Object.keys(CREATED).length} (${answers.join("; ")})`);
}
process.exit(fails);
