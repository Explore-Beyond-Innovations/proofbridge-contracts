#!/usr/bin/env -S tsx
// Test-only (fund-drill.sh): print one unsigned transaction in which <source> tells the objection
// fund to object on the ad escrow. The drill simulates, signs and sends it with the `stellar` CLI.
//
// The fund takes the order as the map it is on the wire. The escrow's own interface encodes it:
// a `hash_order` call is built, never sent, and its first argument is that map.
//
//   tsx scripts/fund-objection.ts --network <n> --fund <C...> --escrow <AdManager C...> --source <identity>
//       --params '<order JSON>' --order-hash <hex> --evidence <hex> --bond-token <C...> --bond <n>
//       --token <C...> --amount <n>
import { execFileSync } from "child_process";
import { Address, nativeToScVal, xdr } from "@stellar/stellar-sdk";

const need = (name: string): string => {
  const i = process.argv.indexOf(name);
  const v = i < 0 ? undefined : process.argv[i + 1];
  if (!v) throw new Error(`fund-objection: ${name} is required`);
  return v;
};
const bytes32 = (hex: string) => xdr.ScVal.scvBytes(Buffer.from(hex.replace(/^0x/, ""), "hex"));
const u128 = (v: string) => nativeToScVal(BigInt(v), { type: "u128" });

// Built by the CLI from the source account, so it carries that account and its next sequence number.
const built = execFileSync(
  "stellar",
  ["contract", "invoke", "--id", need("--escrow"), "--source-account", need("--source"), "--network", need("--network"), "--build-only", "--", "hash_order", "--params", need("--params")],
  { encoding: "utf8", stdio: ["ignore", "pipe", "pipe"] },
).trim().split("\n").pop()!;
const env = xdr.TransactionEnvelope.fromXdr(built, "base64").v1;
const op = env.tx.operations[0]!;
const params = op.body.invokeHostFunctionOp.hostFunction.invokeContract.args[0]!;

const call = new xdr.InvokeContractArgs({
  contractAddress: new Address(need("--fund")).toScAddress(),
  functionName: "object_ad",
  args: [
    params,
    bytes32(need("--evidence")),
    new Address(need("--bond-token")).toScVal(),
    u128(need("--bond")),
    bytes32(need("--order-hash")),
    new Address(need("--token")).toScVal(),
    u128(need("--amount")),
  ],
});
const body = xdr.OperationBody.invokeHostFunction(new xdr.InvokeHostFunctionOp({ hostFunction: xdr.HostFunction.hostFunctionTypeInvokeContract(call), auth: [] }));
const tx = new xdr.Transaction({ ...env.tx, operations: [new xdr.Operation({ sourceAccount: op.sourceAccount, body })] });
console.log(xdr.TransactionEnvelope.envelopeTypeTx(new xdr.TransactionV1Envelope({ tx, signatures: [] })).toXDR("base64"));
