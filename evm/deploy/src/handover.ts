import { ethers } from "ethers";
import { readManifest, type ChainDeploymentManifest } from "@proofbridge/deployment-manifest";
import { ADMIN_BEARING, Acting, TIMELOCK_DELAY_S, adminsOf, connect, requireEnv, sameAddress, type HeldAdmin, type NonceTracker } from "./common.js";
import { presentIn } from "./contracts-table.js";
import { attachContract } from "./artifacts.js";
import { manifestPath, writeManifest } from "./manifest.js";

/**
 * The admin handover (#424).
 *
 * Every contract is deployed with the deployer as its admin, because the wiring `deploy` and `link`
 * do afterwards is admin-only and the deployer is the key that runs them. The real admin — a
 * multisig, in production — is nominated last, here, over the two-step transfer every
 * admin-bearing contract carries (`transferAdmin` / `acceptAdmin`). Its only job is to accept.
 *
 * `handover --to <address>` nominates on every admin-bearing contract the manifest names and records
 * the nomination. On a contract whose timelock is on, the nominee can accept only `TIMELOCK_DELAY`
 * after the nomination; the run prints when. `handover --verify` reads `admin()` on each and records acceptance once every one
 * of them answers with the nominee. Both are idempotent: nothing already done is sent again.
 *
 * Under a multisig admin the same commands describe instead of sending and write a Safe Transaction
 * Builder batch: `--to` (hand on to a new Safe), `--withdraw` (`transferAdmin(0)` on every pending
 * nomination) and `--accept` (the nominee's `acceptAdmin` on each, refused while any is inside its delay).
 */

export interface HandoverOptions {
  rpcUrl?: string;
  privateKey?: string;
  /** Path to this chain's manifest. Defaults to deployments/<chainId>.json. */
  manifest?: string;
  /** The address to nominate. Required unless `verify`. */
  to?: string;
  /** Read `admin()` everywhere and record acceptance; nominate nothing. */
  verify?: boolean;
  /** Withdraw every pending nomination. */
  withdraw?: boolean;
  /** Make (or describe) the nominee's `acceptAdmin` on every contract. */
  accept?: boolean;
  /** The nominee `accept` acts for; default the one nominee pending on chain. */
  as?: string;
}

export interface HandoverResult {
  /** Contracts nominated by this run (not those already pending). */
  nominated: string[];
  /** Contracts whose `admin()` is the manifest's `pending` (verify) or already the target. */
  accepted: string[];
  /** Contracts still answering with the deployer, or with someone else. */
  outstanding: string[];
  /** Calls written to a batch for a multisig to make, not sent. */
  described: number;
}

export async function handover(opts: HandoverOptions): Promise<HandoverResult> {
  const rpcUrl = opts.rpcUrl ?? requireEnv("EVM_RPC_URL");
  const privateKey = opts.privateKey ?? requireEnv("EVM_ADMIN_PRIVATE_KEY");
  const { signer, nonces, chainId, address: me, provider } = await connect(rpcUrl, privateKey);

  const path = opts.manifest ?? manifestPath(chainId);
  const manifest = await readManifest(path);
  if (manifest.chain.kind !== "EVM" || BigInt(manifest.chain.chainId) !== chainId) {
    throw new Error(`handover: ${path} is for ${manifest.chain.kind} chain ${manifest.chain.chainId}, connected to ${chainId}`);
  }

  // Read before anything is sent: the chain is the fact, the manifest is the record. The same
  // reader deploy and link use, so there is one list of what has an admin.
  const seen = await adminsOf(presentIn(manifest.contracts, ADMIN_BEARING), (a, f, n) => attachContract(a, f, n, signer));
  if (seen.length === 0) throw new Error(`handover: ${path} names no admin-bearing contract`);

  if (opts.verify) return verify(manifest, path, seen, me);
  const attach = (s: HeldAdmin) => attachContract(s.address, s.label, s.label, signer);
  if (opts.accept) return accept(opts.as, seen, me, attach, nonces, provider);
  if (opts.withdraw) {
    const pending = seen.filter((s) => s.pendingAdmin !== ethers.ZeroAddress);
    const acting = new Acting(pending.filter((s) => !sameAddress(s.admin, me)).map((s) => s.address), nonces, "handover-withdraw");
    for (const s of pending) await acting.call(attach(s), s.label, "transferAdmin", [ethers.ZeroAddress], `${s.label}.transferAdmin(0) (withdraw ${s.pendingAdmin})`, true);
    acting.report();
    if (pending.length === 0) console.log("[evm-handover] no contract has a pending nomination; nothing to withdraw");
    if (acting.described.length === 0 && manifest.admin?.pending) {
      manifest.admin = { current: manifest.admin.current };
      await writeManifest(path, manifest);
    }
    return { nominated: [], accepted: [], outstanding: [], described: acting.described.length };
  }

  const to = opts.to;
  if (!to) throw new Error("handover: --to <address> is required (or --verify)");
  // The zero address is `transferAdmin`'s cancel path; a mistyped one is a contract nobody can
  // reach. Both are refused before anything is nominated. A target with no code is allowed but
  // named: a multisig has code, a typo does not.
  if (!ethers.isAddress(to) || to === ethers.ZeroAddress) {
    throw new Error(`handover: --to ${to} is not a usable address; nothing was sent`);
  }
  if (sameAddress(to, me)) throw new Error(`handover: --to ${to} is the deployer; nothing to hand over`);
  // The fund's operator must never become its admin: the key that objects could then withdraw.
  const fund = manifest.contracts.objectionFund;
  if (fund && manifest.meta.env !== "local") {
    const operator = String(await attachContract(fund.address, "ObjectionFund", "ObjectionFund", signer).getFunction("operator")());
    if (sameAddress(operator, to)) {
      throw new Error(
        `handover: --to ${to} is the ObjectionFund's operator; the key that objects must not be able to withdraw. ` +
          "Name another operator first (`fund set-operator --operator <address>`), or hand over to another address. Nothing was sent.",
      );
    }
  }
  if ((await provider.getCode(to)) === "0x") {
    console.warn(`  [note] ${to} has no code on chain ${chainId}: an externally owned account, not a multisig`);
  }

  const result: HandoverResult = { nominated: [], accepted: [], outstanding: [], described: 0 };
  for (const s of seen) {
    if (sameAddress(s.admin, to)) {
      console.log(`  [done] ${s.label}: admin is already ${to}`);
      result.accepted.push(s.label);
      continue;
    }
    if (sameAddress(s.pendingAdmin, to)) {
      console.log(`  [pending] ${s.label}: ${to} is nominated and has not accepted`);
      result.outstanding.push(s.label);
      continue;
    }
  }

  // Every contract left to nominate must be the deployer's or the admin on record (or its recorded
  // nominee), checked before anything is sent.
  const todo = seen.filter((s) => !sameAddress(s.admin, to) && !sameAddress(s.pendingAdmin, to));
  const recorded = [manifest.admin?.current, manifest.admin?.pending].filter((x): x is string => !!x);
  for (const s of todo) {
    if (!sameAddress(s.admin, me) && !recorded.some((r) => sameAddress(r, s.admin))) {
      throw new Error(
        `handover: ${s.label} at ${s.address} has admin ${s.admin}, which is neither the deployer (${me}) nor the admin on record (${recorded.join(", ") || "none"}); nothing was sent`,
      );
    }
  }

  for (const s of todo.filter((x) => x.pendingAdmin !== ethers.ZeroAddress)) {
    const delayed = await attach(s).getFunction("timelockActive")().catch(() => false);
    console.log(`  [replace] ${s.label}: ${s.pendingAdmin} → ${to}${delayed ? "; the 24 h restarts" : ""}`);
  }

  // The multisig's nominations are described and their batch written before the deployer's are sent.
  const acting = new Acting(seen.filter((s) => !sameAddress(s.admin, me)).map((s) => s.address), nonces, "handover");
  const ordered = [...todo.filter((s) => !sameAddress(s.admin, me)), ...todo.filter((s) => sameAddress(s.admin, me))];
  let reported = false;
  for (const s of ordered) {
    if (!reported && sameAddress(s.admin, me) && acting.described.length > 0) {
      acting.report();
      reported = true;
    }
    const c = attach(s);
    if (!(await acting.call(c, s.label, "transferAdmin", [to], `${s.label}.transferAdmin(${to})`, true))) continue;
    console.log(`  [nominate] ${s.label}.transferAdmin(${to})`);
    if (await c.getFunction("timelockActive")().catch(() => false)) {
      const block = await provider.getBlock("latest");
      const eta = block!.timestamp + Number(TIMELOCK_DELAY_S);
      console.log(`  [delay] ${s.label}: the timelock is on; ${to} can accept from ${new Date(eta * 1000).toISOString()}`);
    }
    result.nominated.push(s.label);
    result.outstanding.push(s.label);
  }
  if (!reported) acting.report();
  result.described = acting.described.length;

  // The manifest changes only when something was nominated, or a nomination a multisig made is on
  // chain and not yet recorded. A rerun with nothing to do leaves a true record alone: after every
  // contract has accepted, `current` is the nominee, and rewriting it would be the manifest
  // claiming what the chain denies.
  const allPending = seen.every((s) => sameAddress(s.admin, to) || sameAddress(s.pendingAdmin, to));
  const admins = new Set(seen.filter((s) => !sameAddress(s.admin, to)).map((s) => s.admin.toLowerCase()));
  const unrecorded = allPending && admins.size > 0 && !(manifest.admin?.pending && sameAddress(manifest.admin.pending, to));
  if (result.described === 0 && (result.nominated.length > 0 || unrecorded)) {
    const onRecord = manifest.admin?.current;
    const current =
      admins.size === 1 ? seen.find((s) => !sameAddress(s.admin, to))!.admin : onRecord && admins.has(onRecord.toLowerCase()) ? onRecord : me;
    manifest.admin = { current, pending: to, nominatedAt: new Date().toISOString() };
    await writeManifest(path, manifest);
  }
  console.log(
    result.described > 0
      ? `[evm-handover] ${result.described} nomination(s) written for the admin to make; re-run \`handover --to ${to}\` once the batch has executed, to record it`
      : result.outstanding.length === 0
      ? `[evm-handover] every contract already answers with ${to}; nothing nominated, manifest unchanged (run \`handover --verify\` to record it)`
      : `[evm-handover] ${result.nominated.length} nominated, ${result.outstanding.length} awaiting acceptAdmin() from ${to}. ` +
          `Run \`handover --verify\` once it has accepted.`,
  );
  return result;
}

/**
 * The nominee's `acceptAdmin` on every contract that nominated it: sent when the signer is the
 * nominee, else written as one batch for it. Refused, with nothing sent or written, while any
 * contract is still inside its handover delay (the contract's own answer, read by simulating the
 * accept from the nominee) or has not nominated it.
 */
async function accept(
  as: string | undefined,
  seen: HeldAdmin[],
  me: string,
  attach: (s: HeldAdmin) => ethers.Contract,
  nonces: NonceTracker,
  provider: ethers.Provider,
): Promise<HandoverResult> {
  const pendings = new Set(seen.map((s) => s.pendingAdmin.toLowerCase()).filter((p) => p !== ethers.ZeroAddress.toLowerCase()));
  const nominee = as ?? (pendings.size === 1 ? seen.find((s) => s.pendingAdmin !== ethers.ZeroAddress)!.pendingAdmin : undefined);
  if (!nominee || !ethers.isAddress(nominee)) {
    throw new Error(`handover --accept: no single nominee on record (pending on chain: ${[...pendings].join(", ") || "none"}); pass --as <address>; nothing was sent`);
  }
  const result: HandoverResult = { nominated: [], accepted: [], outstanding: [], described: 0 };
  const todo: HeldAdmin[] = [];
  const blocked: string[] = [];
  for (const s of seen) {
    if (sameAddress(s.admin, nominee)) {
      console.log(`  [done] ${s.label}: admin is already ${nominee}`);
      result.accepted.push(s.label);
      continue;
    }
    if (!sameAddress(s.pendingAdmin, nominee)) {
      blocked.push(`${s.label} has not nominated ${nominee} (pending: ${s.pendingAdmin})`);
      continue;
    }
    const c = attach(s);
    try {
      await provider.call({ from: nominee, to: s.address, data: c.interface.encodeFunctionData("acceptAdmin", []) });
      todo.push(s);
    } catch (err) {
      const data = (err as { data?: string }).data;
      const parsed = data ? c.interface.parseError(data) : null;
      if (parsed?.name !== "Timelock__TooEarly") throw err;
      blocked.push(`${s.label} can accept from ${new Date(Number(parsed.args[0]) * 1000).toISOString()}`);
    }
  }
  if (blocked.length > 0) {
    throw new Error(`handover --accept: ${blocked.join("; ")}. Nothing was sent or written`);
  }
  const acting = new Acting(
    sameAddress(nominee, me) ? [] : todo.map((s) => s.address),
    nonces,
    "handover-accept",
    [],
    new Map(todo.map((s) => [s.address.toLowerCase(), nominee])),
  );
  for (const s of todo) {
    if (await acting.call(attach(s), s.label, "acceptAdmin", [], `${s.label}.acceptAdmin() by ${nominee}`, true)) result.accepted.push(s.label);
    else result.outstanding.push(s.label);
  }
  acting.report();
  result.described = acting.described.length;
  console.log(
    result.described > 0
      ? `[evm-handover] ${result.described} acceptAdmin call(s) written for ${nominee}; run \`handover --verify\` once the batch has executed`
      : `[evm-handover] ${result.accepted.length} contract(s) answer with ${nominee}; run \`handover --verify\` to record it`,
  );
  return result;
}

async function verify(manifest: ChainDeploymentManifest, path: string, seen: HeldAdmin[], me: string): Promise<HandoverResult> {
  const target = manifest.admin?.pending;
  const result: HandoverResult = { nominated: [], accepted: [], outstanding: [], described: 0 };
  for (const s of seen) {
    const label = `${s.label} at ${s.address}`;
    if (target && sameAddress(s.admin, target)) {
      console.log(`  [accepted] ${label}: admin is ${s.admin}`);
      result.accepted.push(s.label);
    } else if (sameAddress(s.admin, me)) {
      console.log(`  [outstanding] ${label}: admin is still the deployer${target ? `, ${target} has not accepted` : ""}`);
      result.outstanding.push(s.label);
    } else {
      console.log(`  [other] ${label}: admin is ${s.admin}`);
      result.outstanding.push(s.label);
    }
  }

  // The chain is the fact: one admin on every contract is the record, whatever nominee is on file
  // (it may have been re-pointed, and accepted, before any run recorded the new one).
  const admins = new Set(seen.map((s) => s.admin.toLowerCase()));
  const agreed = admins.size === 1 ? seen[0]!.admin : undefined;
  if (agreed && !(manifest.admin?.current && sameAddress(agreed, manifest.admin.current))) {
    manifest.admin = { current: agreed, acceptedAt: new Date().toISOString() };
    await writeManifest(path, manifest);
    result.accepted = seen.map((s) => s.label);
    result.outstanding = [];
    const was = target && !sameAddress(agreed, target) ? ` (not the recorded nominee ${target})` : "";
    console.log(`[evm-handover] every contract answers with ${agreed}${was}; recorded as current`);
  } else if (target) {
    console.log(`[evm-handover] ${result.accepted.length} accepted, ${result.outstanding.length} outstanding; manifest unchanged`);
  } else {
    console.log(
      agreed
        ? `[evm-handover] no nomination recorded; every contract answers with ${agreed}`
        : `[evm-handover] no nomination recorded, and the contracts disagree about their admin`,
    );
  }
  return result;
}
