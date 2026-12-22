#!/usr/bin/env -S tsx
// Test-only (arbiter-drill.sh): print the transaction of <onto.xdr> carrying the signatures of
// <from.xdr>: signatures made for one transaction, presented with another. Not part of the CLI.
//
//   tsx scripts/graft-signatures.ts <from.xdr | base64> <onto.xdr | base64>

import * as fs from "fs";
import { xdr } from "@stellar/stellar-sdk";

const read = (v: string) => (fs.existsSync(v) ? fs.readFileSync(v, "utf8").trim() : v);
const env = (v: string) => {
  const e = xdr.TransactionEnvelope.fromXdr(read(v), "base64");
  if (e.type !== "envelopeTypeTx") throw new Error(`not a v1 envelope: ${e.type}`);
  return e.v1;
};
const [, , from, onto] = process.argv;
if (!from || !onto) throw new Error("graft-signatures: <from> <onto>");
console.log(xdr.TransactionEnvelope.envelopeTypeTx(new xdr.TransactionV1Envelope({ tx: env(onto).tx, signatures: env(from).signatures })).toXDR("base64"));
