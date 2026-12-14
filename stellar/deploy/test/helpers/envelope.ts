import { xdr } from "@stellar/stellar-sdk";

// XDR values are immutable from SDK 17 on: a test that tampers with an envelope rebuilds it.

type TxFields = ConstructorParameters<typeof xdr.Transaction>[0];

/** `envelope` (a v1 envelope, base64) with its transaction's fields replaced by `edit`. */
export function rewriteTx(envelope: string, edit: (tx: TxFields) => TxFields): string {
  const env = xdr.TransactionEnvelope.fromXdr(envelope, "base64");
  if (env.type !== "envelopeTypeTx") throw new Error(`not a v1 envelope: ${env.type}`);
  const t = env.v1.tx;
  const tx = new xdr.Transaction(
    edit({ sourceAccount: t.sourceAccount, fee: t.fee, seqNum: t.seqNum, cond: t.cond, memo: t.memo, operations: t.operations, ext: t.ext }),
  );
  return xdr.TransactionEnvelope.envelopeTypeTx(new xdr.TransactionV1Envelope({ tx, signatures: env.v1.signatures })).toXDR("base64");
}

/** The first operation's invoked contract call, which every admin envelope has. */
export function invokeOf(envelope: string): xdr.InvokeContractArgs {
  const env = xdr.TransactionEnvelope.fromXdr(envelope, "base64");
  if (env.type !== "envelopeTypeTx") throw new Error(`not a v1 envelope: ${env.type}`);
  const body = env.v1.tx.operations[0]!.body;
  if (body.type !== "invokeHostFunction") throw new Error(`not an invokeHostFunction: ${body.type}`);
  const hf = body.invokeHostFunctionOp.hostFunction;
  if (hf.type !== "hostFunctionTypeInvokeContract") throw new Error(`not a contract call: ${hf.type}`);
  return hf.invokeContract;
}

/** `envelope` with its invocation's auth entries replaced by `auth`. */
export function withAuth(envelope: string, auth: xdr.SorobanAuthorizationEntry[]): string {
  return rewriteTx(envelope, (t) => {
    const op = t.operations[0]!;
    if (op.body.type !== "invokeHostFunction") throw new Error(`not an invokeHostFunction: ${op.body.type}`);
    const body = xdr.OperationBody.invokeHostFunction(new xdr.InvokeHostFunctionOp({ hostFunction: op.body.invokeHostFunctionOp.hostFunction, auth }));
    return { ...t, operations: [new xdr.Operation({ sourceAccount: op.sourceAccount, body }), ...t.operations.slice(1)] };
  });
}

/** An auth entry for `ic` itself, with no sub-invocations, under `cred` (SourceAccount by default). */
export function authFor(
  ic: xdr.InvokeContractArgs,
  cred: xdr.SorobanCredentials = xdr.SorobanCredentials.sorobanCredentialsSourceAccount(),
  subInvocations: xdr.SorobanAuthorizedInvocation[] = [],
): xdr.SorobanAuthorizationEntry {
  return new xdr.SorobanAuthorizationEntry({
    credentials: cred,
    rootInvocation: new xdr.SorobanAuthorizedInvocation({
      function: xdr.SorobanAuthorizedFunction.sorobanAuthorizedFunctionTypeContractFn(ic),
      subInvocations,
    }),
  });
}
