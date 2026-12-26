import { StrKey } from "@stellar/stellar-sdk";
import { readManifest } from "@proofbridge/deployment-manifest";
import { readView, type Acting } from "./stellar-cli.js";
import { ADMIN_BEARING, pendingOf, readAdmin } from "./handover.js";
import { actingFor } from "./timelock.js";
import { assertOperatorIsNotAdmin, saysNoOperator } from "./fund.js";

/**
 * `fund set-operator`: name the objection fund's operator, on purpose. `deploy` names one only in
 * the run that creates the fund, and `brake remove-operator` takes it away; this is the way back.
 * Sent when the source account is the fund's admin, else written as an unsigned transaction for it.
 * Refused before anything is sent: no fund, "no operator", not an address, the fund's own admin
 * or nominated admin outside local.
 */
export async function fundSetOperator(opts: { manifest: string; operator: string }): Promise<{ sent: boolean; acting?: Acting }> {
  const m = await readManifest(opts.manifest);
  if (m.chain.kind !== "STELLAR") throw new Error(`fund set-operator: ${opts.manifest} is not a Stellar manifest`);
  const id = m.contracts.objectionFund?.address;
  if (!id) throw new Error("fund set-operator: the manifest has no ObjectionFund (`deploy --fund` creates one)");
  const { operator } = opts;
  // This command names an operator; taking one away is the brake's.
  if (saysNoOperator(operator)) {
    throw new Error(`fund set-operator: --operator ${operator} names no operator. To take the operator away: brake remove-operator`);
  }
  if (!StrKey.isValidEd25519PublicKey(operator) && !StrKey.isValidContract(operator)) {
    throw new Error(`fund set-operator: --operator ${operator} is not a Stellar account or contract address`);
  }
  // The admin the chain names today: after a handover that is not the deployer.
  assertOperatorIsNotAdmin(m.meta.env, operator, readAdmin(id, ADMIN_BEARING.find((s) => s.key === "objectionFund")!));
  // A nominee becomes the admin by accepting, with no further check: refused here as well.
  const nominee = m.meta.env === "local" ? undefined : pendingOf(id).pending;
  if (nominee) assertOperatorIsNotAdmin(m.meta.env, operator, nominee, "nominated admin");
  if (readView(id, "get_operator") === operator) {
    console.log(`  [skip] ObjectionFund.set_operator already ${operator}`);
    return { sent: false };
  }
  const acting = actingFor([{ label: "ObjectionFund", id }], "fund-set-operator");
  // The contract takes an operator at once, delay or not: sent (or written), never proposed.
  const sent = acting.call(id, "ObjectionFund", "set_operator", ["--operator", JSON.stringify(operator)], `ObjectionFund.set_operator(${operator})`, true);
  acting.report(true);
  return { sent, acting };
}
