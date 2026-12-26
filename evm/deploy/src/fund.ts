import { ethers } from "ethers";
import { sameAddress, type Acting } from "./common.js";
import { actingFor, openChain, type TimelockOptions } from "./timelock.js";

/**
 * The objection fund's own admin commands. `set-operator` names the one key that may make the fund
 * object. `deploy` names it only when it creates the fund; afterwards this is the only way.
 */

export const FUND_VERBS = ["set-operator"] as const;
export type FundVerb = (typeof FUND_VERBS)[number];

export interface FundSetOperatorOptions extends TimelockOptions {
  operator?: string;
}

/** Name the fund's operator: instant on chain; described as a Safe batch when the admin is not the signer. */
export async function fundSetOperator(opts: FundSetOperatorOptions): Promise<{ sent: number; acting: Acting }> {
  const raw = opts.operator;
  if (raw === undefined || raw === "") throw new Error("fund set-operator: --operator is required");
  if (!ethers.isAddress(raw)) throw new Error(`fund set-operator: not an address: ${raw} (--operator)`);
  const operator = ethers.getAddress(raw);
  if (operator === ethers.ZeroAddress) {
    throw new Error("fund set-operator: the zero address names nobody; to remove the operator use `brake remove-operator`");
  }
  const { nonces, contractOf, me, manifest } = await openChain(opts);
  const fund = contractOf("ObjectionFund");
  const admin = String(await fund.getFunction("admin")());
  // A nominated admin counts: once it accepts, the key that objects could withdraw.
  const nominee = String(await fund.getFunction("pendingAdmin")());
  if (manifest.meta.env !== "local" && (sameAddress(operator, admin) || sameAddress(operator, nominee))) {
    throw new Error(
      `fund set-operator: ${operator} is the fund's admin (or its nominated admin); the key that objects must not be able to withdraw`,
    );
  }
  const acting = await actingFor([fund], me, nonces, "fund-set-operator");
  let sent = 0;
  if (sameAddress(await fund.getFunction("operator")(), operator)) {
    console.log(`  [skip] ObjectionFund.setOperator already ${operator}`);
  } else if (await acting.call(fund, "ObjectionFund", "setOperator", [operator], `ObjectionFund.setOperator(${operator})`, true)) {
    sent++;
  }
  acting.report();
  return { sent, acting };
}
