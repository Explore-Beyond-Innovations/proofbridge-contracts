// One real AdManager payout on a local Stellar network, for scripts/verifier-sample-drill.sh.
//
// Test-only: it holds fixed BLS keys. The maker and the bridger each register a BLS key in the
// deployed registry (their own account authorizes it, with the key's proof of possession), the
// maker creates an ad and locks an order, both co-sign one settlement message, and the bridger's
// payout carries a real Groth16 deposit proof from the circuits repo's test prover (`pbprove`,
// development keys). There is no second chain here: the order chain's tree is the prover's own
// [genesis, order], so its root is one no chain holds, vouched for by the two signatures alone.
//
//   tsx scripts/sample-trade.ts --manifest <m.json> --network <n> --peer <chainId> --circuits <dir>
//       --maker <identity> --bridger <identity> --sender <identity> --salt <n> [--second-key]
//
// `--second-key` registers a second maker key first and locks with it (slot 1), so the pinned slot
// in the envelope is not zero. Prints one JSON line: { orderHash, unlockTx, root, signerSlot }.
//
// For scripts/fund-drill.sh, which needs an order that is still locked at its deadline:
//   --deadline-in <s>  the order's deadline, in seconds from now (default 6 hours)
//   --lock-only        stop after the lock: no proof, no payout. Prints { orderHash, params }
//   --hold <file>      build the payout but do not send it: its arguments go to <file>
//   --release <file> --network <n> --sender <identity>   send a held payout. Prints { unlockTx }

import { execFileSync, spawnSync } from "child_process";
import { createRequire } from "module";
import { StrKey } from "@stellar/stellar-sdk";
import { GENESIS_ROOT } from "../src/deploy-core.js";

const sdk = createRequire(createRequire(import.meta.url).resolve("@stellar/stellar-sdk"));
// The BLS curve and keccak the Stellar SDK already depends on: no new dependency for a test script.
const { bls12_381: bls } = sdk("@noble/curves/bls12-381.js") as { bls12_381: any };
const { keccak_256 } = sdk("@noble/hashes/sha3.js") as { keccak_256: (b: Uint8Array) => Uint8Array };

const POP_TAG = "28cc1b6c54f422c03457077ba8814710c3ddb07ee5b4a068e990bb90c5622007";
const SETTLE_TAG = "3d7bf6a386b1a08577b287b9c96a47ad90915165c3075b0d7765ff247a046df5";
const DST_POP = "BLS_POP_BLS12381G2_XMD:SHA-256_SSWU_RO_POP_";
const DST_SIG = "BLS_SIG_BLS12381G2_XMD:SHA-256_SSWU_RO_POP_";
// One set of keys per --salt: a key already in the registry cannot be registered again.
const SALT = BigInt(process.argv.includes("--salt") ? process.argv[process.argv.indexOf("--salt") + 1]! : 0) << 32n;
const SK = { maker: 0x1111n + SALT, makerSecond: 0x3333n + SALT, bridger: 0x4444n + SALT };

const arg = (name: string): string | undefined => {
  const i = process.argv.indexOf(name);
  return i < 0 ? undefined : process.argv[i + 1];
};
const need = (name: string): string => arg(name) ?? (console.error(`sample-trade: ${name} is required`), process.exit(2));
const NET = need("--network");
const hx = (b: Uint8Array) => Buffer.from(b).toString("hex");
const un = (h: string) => Uint8Array.from(Buffer.from(h.replace(/^0x/, ""), "hex"));
const be = (v: bigint | number | string, bytes: number) => BigInt(v).toString(16).padStart(bytes * 2, "0");
const b32 = (strkey: string) => hx(strkey.startsWith("C") ? StrKey.decodeContract(strkey) : StrKey.decodeEd25519PublicKey(strkey));
const addressOf = (identity: string) => execFileSync("stellar", ["keys", "address", identity], { encoding: "utf8" }).trim();

/** A contract call. Returns the value it gave back and, when sent, the transaction's hash. */
function call(id: string, source: string, send: boolean, fn: string, args: string[]): { value: any; tx?: string } {
  const r = spawnSync("stellar", ["contract", "invoke", "--id", id, "--source-account", source, "--network", NET, "--send", send ? "yes" : "no", "--", fn, ...args], { encoding: "utf8" });
  if (r.status !== 0) throw new Error(`${fn} failed: ${r.stderr.trim().split("\n").slice(-4).join(" | ")}`);
  const last = r.stdout.trim().split("\n").pop() ?? "";
  return { value: last ? JSON.parse(last) : null, tx: /Signing transaction: ([0-9a-f]{64})/.exec(r.stderr)?.[1] };
}

const g1 = (sk: bigint) => hx(bls.G1.Point.BASE.multiply(sk).toBytes(false));
const g2 = (msgHex: string, dst: string, ...sks: bigint[]) => {
  const h = bls.G2.hashToCurve(un(msgHex), { DST: dst });
  return hx(sks.map((sk) => h.multiply(sk)).reduce((a, b) => a.add(b)).toBytes(false));
};
/** keccak of the key as the EVM registry lays it out: each 48-byte coordinate left-padded to 64. */
const commitment = (pk: string) => hx(keccak_256(un("0".repeat(32) + pk.slice(0, 96) + "0".repeat(32) + pk.slice(96))));

function pbprove(circuits: string, args: string[]): string {
  return execFileSync("go", ["run", "-C", `${circuits}/events-groth16`, "./cmd/pbprove", ...args], { encoding: "utf8", stdio: ["ignore", "pipe", "inherit"] }).trim().replace(/^0x/, "");
}
const word = (out: string, i: number) => out.slice(i * 64, i * 64 + 64);

async function main() {
  const fs = await import("fs");
  const release = arg("--release");
  if (release) {
    // A payout held earlier: the same call, sent now (inside the extension a yes gave).
    const held = JSON.parse(fs.readFileSync(release, "utf8")) as { adManager: string; args: string[] };
    const unlock = call(held.adManager, need("--sender"), true, "unlock", held.args);
    if (!unlock.tx) throw new Error("the unlock went through but its hash was not printed");
    console.log(JSON.stringify({ unlockTx: unlock.tx }));
    return;
  }
  const m = JSON.parse(fs.readFileSync(need("--manifest"), "utf8"));
  const peer = need("--peer");
  const circuits = need("--circuits");
  const [maker, bridger, sender] = [need("--maker"), need("--bridger"), need("--sender")];
  const [makerG, bridgerG] = [addressOf(maker), addressOf(bridger)];
  const [makerB, bridgerB] = [b32(makerG), b32(bridgerG)];
  const { adManager, blsKeyRegistry: registry, merkleManager } = Object.fromEntries(Object.entries(m.contracts).map(([k, v]: any) => [k, v.address]));
  const chainId = String(m.chain.chainId);
  const now = Math.floor(Date.now() / 1000);

  /** Register one BLS key for `identity`'s own account; returns the slot it took. */
  const register = (identity: string, g: string, account: string, sk: bigint): number => {
    const nonce = Number(call(registry, identity, false, "nonce_of", ["--account", account]).value ?? 0);
    const pk = g1(sk);
    const pop = g2(POP_TAG + be(chainId, 32) + b32(registry) + account + pk + be(nonce, 32), DST_POP, sk);
    return Number(call(registry, identity, true, "register", [
      "--account", account, "--owner", JSON.stringify({ Stellar: g }), "--bls_pub_key", pk, "--pop", pop, "--nonce", String(nonce), "--deadline", String(now + 3600),
    ]).value);
  };
  let signerSlot = register(maker, makerG, makerB, SK.maker);
  let skMaker = SK.maker;
  if (process.argv.includes("--second-key")) {
    signerSlot = register(maker, makerG, makerB, SK.makerSecond);
    skMaker = SK.makerSecond;
  }
  const bridgerSlot = register(bridger, bridgerG, bridgerB, SK.bridger);

  // The ad pays out native XLM; the route to the peer's token was set by the drill.
  const xlm = m.tokens.find((t: any) => t.kind === "NATIVE");
  const adToken = xlm.addressBytes32.replace(/^0x/, "");
  const orderToken = call(adManager, maker, false, "token_route", ["--token", adToken, "--peer_chain_id", peer]).value as string;
  const chain = call(adManager, maker, false, "get_chain", ["--chain_id", peer]).value as { order_portal: string };
  const fees = call(adManager, maker, false, "fee_config", []).value as { lp_bps: number; protocol_bps: number };
  const salt = need("--salt");
  const adId = call(adManager, maker, true, "create_ad", [
    "--creator", makerG, "--salt", be(salt, 32), "--ad_token", adToken, "--initial_amount", "50000000",
    "--order_chain_id", peer, "--ad_recipient", makerB, "--settlement_signer", makerB,
  ]).value as string;
  const params = JSON.stringify({
    ad_chain_token: adToken, ad_creator: makerB, ad_decimals: xlm.decimals, ad_id: adId, ad_recipient: makerB,
    ad_settlement_signer: makerB, amount: "10000000", bridger: bridgerB, deadline: now + Number(arg("--deadline-in") ?? 6 * 3600),
    lp_fee_bps: fees.lp_bps, order_chain_id: peer, order_chain_token: orderToken, order_decimals: xlm.decimals,
    order_recipient: bridgerB, protocol_fee_bps: fees.protocol_bps, salt, src_order_portal: chain.order_portal,
  });
  const orderHash = call(adManager, maker, false, "hash_order", ["--params", params]).value as string;
  call(adManager, maker, true, "lock_for_order", ["--caller", makerG, "--params", params, "--signer_slot", String(signerSlot)]);
  if (process.argv.includes("--lock-only")) {
    console.log(JSON.stringify({ orderHash, params }));
    return;
  }

  // The order chain's tree, as the prover builds it: the genesis entry, then this order.
  const nf = pbprove(circuits, ["nullifiers", orderHash]);
  const [orderNf, adNf, secret] = [word(nf, 0), word(nf, 1), word(nf, 2)];
  const out = pbprove(circuits, ["deposit", "--prev", "1", adNf, orderHash, "true", secret, orderHash]);
  // abi.encode(bytes proof, bytes32[5] public inputs): the root is input 2, the older root input 4.
  const at = (offsetWord: number) => (parseInt(word(out, offsetWord), 16) / 32) | 0;
  const proofAt = at(0);
  const proof = out.slice((proofAt + 1) * 64, (proofAt + 1) * 64 + parseInt(word(out, proofAt), 16) * 2);
  const pubAt = at(1) + 1;
  const [root, prevRoot] = [word(out, pubAt + 2), word(out, pubAt + 4)];
  if (prevRoot !== GENESIS_ROOT) throw new Error(`the prover linked from ${prevRoot}, not the genesis root`);

  // Both parties sign one message; the escrow hands it on behind its own fields.
  const adRoot = call(merkleManager, maker, false, "get_root", []).value as string;
  const pkMaker = g1(skMaker);
  const signed = be(peer, 16) + be(chainId, 16) + orderHash + root + adRoot + commitment(pkMaker) + adNf + orderNf;
  const preimage = SETTLE_TAG + be(peer, 32) + be(chainId, 32) + signed.slice(64);
  const cosig = "04" + signed + be(signerSlot, 4) + be(bridgerSlot, 4) + pkMaker + g1(SK.bridger) + g2(preimage, DST_SIG, skMaker, SK.bridger);

  const unlockArgs = ["--params", params, "--nullifier_hash", adNf, "--target_root", root, "--prev_root", prevRoot, "--proof", proof, "--cosig_data", cosig];
  const hold = arg("--hold");
  if (hold) {
    fs.writeFileSync(hold, JSON.stringify({ adManager, args: unlockArgs }));
    console.log(JSON.stringify({ orderHash, params, root, signerSlot, held: hold }));
    return;
  }
  const unlock = call(adManager, sender, true, "unlock", unlockArgs);
  if (!unlock.tx) throw new Error("the unlock went through but its hash was not printed");
  console.log(JSON.stringify({ orderHash, unlockTx: unlock.tx, root, signerSlot }));
}

main().catch((e) => {
  console.error(e instanceof Error ? e.message : e);
  process.exit(1);
});
