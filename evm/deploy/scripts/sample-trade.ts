#!/usr/bin/env -S tsx
// Test-only (verifier-sample-check.sh): one real trade between two local chains, both payouts.
// Chain A is the ad chain, chain B the order chain. Both parties' BLS keys are registered with the
// wallet's own signature and the key's proof of possession, the bridger deposits on B, the maker
// locks on A, both co-sign one settlement message, and each payout carries a real Groth16 deposit
// proof from the circuits repo's test prover (`pbprove`, development keys). Not part of the CLI.
//
//   tsx scripts/sample-trade.ts --rpc-a <url> --rpc-b <url> --manifest-a <file> --manifest-b <file>
//       --maker <key> --bridger <key> --sender <key> --circuits <circuits checkout> [--repin]
//
// --repin: the maker registers a second key and re-pins the order to it before the payout, which is
// then co-signed with the FIRST key (the slot pinned at the lock).
// --hold-order-unlock <file>: the payout on the order chain is not sent. The order and the ready
// unlock call are written to <file> instead, for a run that wants a refund request first
// (fund-check.sh, through scripts/fund-objection.ts).
// Prints one JSON line: the order hash and the two unlock transactions.

import { execFileSync } from "child_process";
import * as fs from "fs";
import { createRequire } from "module";
import { ethers } from "ethers";
import { readManifest } from "@proofbridge/deployment-manifest";
import { getAbi } from "../src/artifacts.js";
import { evmAddressToBytes32 as b32 } from "../src/common.js";
import { GENESIS_ROOT } from "../src/verifier-sample.js";

// BLS12-381 from the copy ethers itself depends on: the package has no BLS dependency of its own.
const require_ = createRequire(import.meta.url);
const { bls12_381: bls } = createRequire(require_.resolve("ethers"))("@noble/curves/bls12-381") as { bls12_381: any };

const POP_TAG = ethers.id("ProofBridge.BLSKeyRegistry.PoP.v1");
const DST_POP = "BLS_POP_BLS12381G2_XMD:SHA-256_SSWU_RO_POP_";
const SETTLE_TAG = ethers.id("ProofBridge.Settlement.v1");
const DST_SIG = "BLS_SIG_BLS12381G2_XMD:SHA-256_SSWU_RO_POP_";
const KEY_LEG = ethers.id("KeyLeg(uint256 chainId,bytes32 registry,uint256 nonce)");
const REGISTER_KEY = ethers.id("RegisterKey(bytes32 account,bytes32 keyCommitment,KeyLeg[] legs,uint64 deadline)KeyLeg(uint256 chainId,bytes32 registry,uint256 nonce)");
const REPIN_ORDER = ethers.id("RepinOrder(bytes32 account,bytes32 orderHash,uint32 fromSlot,uint32 toSlot,KeyLeg[] legs)KeyLeg(uint256 chainId,bytes32 registry,uint256 nonce)");
const SK_MAKER = 0x1111n;
const SK_MAKER_2 = 0x2222n;
const SK_BRIDGER = 0x4444n;
const coder = ethers.AbiCoder.defaultAbiCoder();

function flag(name: string, optional = false): string {
  const i = process.argv.indexOf(name);
  const v = i === -1 ? undefined : process.argv[i + 1];
  if (!v && !optional) throw new Error(`sample-trade: ${name} is required`);
  return v ?? "";
}

const fp = (x: bigint) => ethers.zeroPadValue(ethers.toBeHex(x), 64);
/** EIP-2537 encodings: a G1 point is x||y, a G2 point x.c0||x.c1||y.c0||y.c1, each coordinate 64 bytes. */
const g1 = (p: any) => { const a = p.toAffine(); return ethers.concat([fp(a.x), fp(a.y)]); };
const g2 = (p: any) => { const a = p.toAffine(); return ethers.concat([fp(a.x.c0), fp(a.x.c1), fp(a.y.c0), fp(a.y.c1)]); };
const pkOf = (sk: bigint) => g1(bls.G1.ProjectivePoint.BASE.multiply(sk));
const toG2 = (msg: string, dst: string) => bls.G2.hashToCurve(ethers.getBytes(msg), { DST: dst });

interface Chain {
  provider: ethers.JsonRpcProvider;
  id: bigint;
  m: Awaited<ReturnType<typeof readManifest>>;
  at(key: "adManager" | "orderPortal" | "merkleManager" | "blsKeyRegistry", artifact: string, signer: ethers.Signer): ethers.Contract;
  wallet(key: string): ethers.NonceManager;
  now(): Promise<number>;
}

async function chain(rpc: string, manifest: string): Promise<Chain> {
  const provider = new ethers.JsonRpcProvider(rpc, undefined, { staticNetwork: true, cacheTimeout: -1 });
  const m = await readManifest(manifest);
  const wallets = new Map<string, ethers.NonceManager>();
  return {
    provider,
    id: (await provider.getNetwork()).chainId,
    m,
    at: (key, artifact, signer) => new ethers.Contract(m.contracts[key]!.address, getAbi(artifact, artifact), signer),
    wallet: (key) => wallets.get(key) ?? wallets.set(key, new ethers.NonceManager(new ethers.Wallet(key, provider))).get(key)!,
    now: async () => (await provider.getBlock("latest"))!.timestamp,
  };
}

const sent = async (p: Promise<ethers.TransactionResponse>) => (await (await p).wait())!;
const eventArg = (c: ethers.Contract, r: ethers.TransactionReceipt, name: string, arg: string): string =>
  String(r.logs.map((l) => { try { return c.interface.parseLog(l); } catch { return null; } }).find((l) => l?.name === name)!.args[arg]);

/** The wallet's EIP-712 signature over one key message, naming this registry alone. */
async function ownerAuth(c: Chain, registry: ethers.Contract, walletKey: string, structHash: (legsHash: string) => string, nonce: bigint) {
  const id = b32(await registry.getAddress());
  const legsHash = ethers.keccak256(ethers.keccak256(coder.encode(["bytes32", "uint256", "bytes32", "uint256"], [KEY_LEG, c.id, id, nonce])));
  const digest = ethers.keccak256(ethers.concat(["0x1901", await registry.getFunction("domainSeparator")(), structHash(legsHash)]));
  const sig = new ethers.SigningKey(walletKey).sign(digest);
  return { scheme: 0, legs: [{ chainId: c.id, registry: id, nonce }], sig: ethers.concat([sig.r, sig.s, ethers.toBeHex(sig.v, 1)]) };
}

/** Register `sk`'s key for the wallet's account unless it is there already; returns its slot. */
async function register(c: Chain, walletKey: string, sk: bigint): Promise<number> {
  const registry = c.at("blsKeyRegistry", "BLSKeyRegistry", c.wallet(walletKey));
  const account = b32(new ethers.Wallet(walletKey).address);
  const pk = pkOf(sk);
  try {
    return Number(await registry.getFunction("slotOfKey")(account, ethers.keccak256(pk)));
  } catch {
    // not registered yet
  }
  const nonce = BigInt(await registry.getFunction("nonceOf")(account));
  const deadline = BigInt((await c.now()) + 3600);
  const auth = await ownerAuth(c, registry, walletKey, (legs) => ethers.keccak256(coder.encode(["bytes32", "bytes32", "bytes32", "bytes32", "uint64"], [REGISTER_KEY, account, ethers.keccak256(pk), legs, deadline])), nonce);
  const popMsg = ethers.concat([POP_TAG, ethers.toBeHex(c.id, 32), b32(await registry.getAddress()), account, pk, ethers.toBeHex(nonce, 32)]);
  const r = await sent(registry.getFunction("register")(account, auth, pk, g2(toG2(popMsg, DST_POP).multiply(sk)), nonce, deadline));
  return Number(eventArg(registry, r, "KeyRegistered", "slotId"));
}

/** Every order hash a chain's tree holds after the genesis entry, in order. */
async function leaves(c: Chain): Promise<string[]> {
  const mm = c.at("merkleManager", "MerkleManager", c.provider as unknown as ethers.Signer);
  const logs = await mm.queryFilter(mm.filters.DepositHashAppended!(), 0);
  return logs.map((l) => String((l as ethers.EventLog).args.orderHash)).slice(1);
}

function pbprove(circuits: string, args: string[]): string {
  return execFileSync("go", ["run", "-C", `${circuits}/events-groth16`, "./cmd/pbprove", ...args], { encoding: "utf8", stdio: ["ignore", "pipe", "inherit"] }).trim();
}

async function main(): Promise<void> {
  const [A, B] = [await chain(flag("--rpc-a"), flag("--manifest-a")), await chain(flag("--rpc-b"), flag("--manifest-b"))];
  const [makerKey, bridgerKey, senderKey, circuits] = [flag("--maker"), flag("--bridger"), flag("--sender"), flag("--circuits")];
  const repin = process.argv.includes("--repin");
  const maker = new ethers.Wallet(makerKey).address;
  const bridger = new ethers.Wallet(bridgerKey).address;
  const tokenOf = (c: Chain) => c.m.tokens.find((t) => t.pairKey === "pb")!.address;

  // Keys: each chain's verifier reads that chain's registry, so both parties register on both.
  const slots: Record<string, number> = {};
  for (const c of [A, B]) {
    slots[`maker@${c.id}`] = await register(c, makerKey, SK_MAKER);
    slots[`bridger@${c.id}`] = await register(c, bridgerKey, SK_BRIDGER);
  }
  if (repin) slots[`maker2@${A.id}`] = await register(A, makerKey, SK_MAKER_2);

  // The maker's ad on A, the bridger's funds on B.
  const adManager = A.at("adManager", "AdManager", A.wallet(makerKey));
  const portal = B.at("orderPortal", "OrderPortal", B.wallet(bridgerKey));
  const erc20 = ["function mint(address,uint256)", "function approve(address,uint256)"];
  const amount = 1000n * 10n ** 18n;
  const adToken = new ethers.Contract(tokenOf(A), erc20, A.wallet(makerKey));
  await sent(adToken.getFunction("mint")(maker, amount * 2n));
  await sent(adToken.getFunction("approve")(await adManager.getAddress(), ethers.MaxUint256));
  const orderToken = new ethers.Contract(tokenOf(B), erc20, B.wallet(bridgerKey));
  await sent(orderToken.getFunction("mint")(bridger, amount));
  await sent(orderToken.getFunction("approve")(await portal.getAddress(), ethers.MaxUint256));
  const salt = ethers.hexlify(ethers.randomBytes(32));
  const adRecipient = b32(ethers.Wallet.createRandom().address);
  const adId = eventArg(adManager, await sent(adManager.getFunction("createAd")(salt, tokenOf(A), amount * 2n, B.id, adRecipient, b32(maker))), "AdCreated", "adId");

  const fees = await adManager.getFunction("feeConfig")();
  const shared = {
    orderChainToken: b32(tokenOf(B)),
    adChainToken: b32(tokenOf(A)),
    amount,
    bridger: b32(bridger),
    orderRecipient: b32(ethers.Wallet.createRandom().address),
    adId,
    adCreator: b32(maker),
    adRecipient,
    salt: BigInt(salt),
    orderDecimals: 18,
    adDecimals: 18,
    deadline: BigInt(Math.max(await A.now(), await B.now()) + 86_400),
    adSettlementSigner: b32(maker),
    lpFeeBps: fees.lpBps,
    protocolFeeBps: fees.protocolBps,
  };
  const o = { ...shared, adChainId: A.id, adManager: b32(await adManager.getAddress()) };
  const a = { ...shared, orderChainId: B.id, srcOrderPortal: b32(await portal.getAddress()) };

  // The bridger deposits on B, the maker locks on A (pinning slot 0): one order hash on both legs.
  const orderHash = eventArg(portal, await sent(portal.getFunction("createOrder")(o)), "OrderCreated", "orderHash");
  const locked = eventArg(adManager, await sent(adManager.getFunction("lockForOrder")(a, slots[`maker@${A.id}`])), "OrderLocked", "orderHash");
  if (locked !== orderHash) throw new Error(`sample-trade: the two legs disagree on the order hash (${orderHash} / ${locked})`);

  let signerSlot = slots[`maker@${A.id}`]!;
  if (repin) {
    // The maker's consent to move the pin, filed on A's registry, then applied by the AdManager.
    const registry = A.at("blsKeyRegistry", "BLSKeyRegistry", A.wallet(makerKey));
    const to = slots[`maker2@${A.id}`]!;
    const auth = await ownerAuth(A, registry, makerKey, (legs) => ethers.keccak256(coder.encode(["bytes32", "bytes32", "bytes32", "uint32", "uint32", "bytes32"], [REPIN_ORDER, b32(maker), orderHash, signerSlot, to, legs])), 0n);
    await sent(registry.getFunction("approveRepin")(b32(maker), orderHash, signerSlot, to, auth, 0));
    await sent(adManager.getFunction("repinOrder")(a));
  }

  // Each side reads the other chain's root as it stands, and both sign the one message.
  const root = async (c: Chain) => String(await c.at("merkleManager", "MerkleManager", c.provider as unknown as ethers.Signer).getFunction("getRoot")());
  const [orderRoot, adRoot] = [await root(B), await root(A)];
  const [orderNf, adNf, secret] = coder.decode(["bytes32", "bytes32", "bytes32"], pbprove(circuits, ["nullifiers", orderHash])) as unknown as string[];
  const pkMaker = pkOf(SK_MAKER);
  const auth = {
    orderChainId: B.id, adChainId: A.id, orderHash, orderChainRoot: orderRoot, adChainRoot: adRoot,
    makerKeyCommitment: ethers.keccak256(pkMaker), adLegNullifier: adNf, orderLegNullifier: orderNf,
  };
  const preimage = ethers.concat([SETTLE_TAG, ethers.toBeHex(auth.orderChainId, 32), ethers.toBeHex(auth.adChainId, 32), orderHash, orderRoot, adRoot, auth.makerKeyCommitment, adNf!, orderNf!]);
  const h = toG2(preimage, DST_SIG);
  const agg = g2(h.multiply(SK_MAKER).add(h.multiply(SK_BRIDGER)));
  const AUTH = "tuple(uint256 orderChainId,uint256 adChainId,bytes32 orderHash,bytes32 orderChainRoot,bytes32 adChainRoot,bytes32 makerKeyCommitment,bytes32 adLegNullifier,bytes32 orderLegNullifier)";
  const pkg = (c: Chain) => coder.encode(["uint8", AUTH, "uint32", "uint32", "bytes", "bytes", "bytes"], [4, auth, slots[`maker@${c.id}`], slots[`bridger@${c.id}`], pkMaker, pkOf(SK_BRIDGER), agg]);

  // The deposit proofs: each leg proves the other chain's entry, linked from the genesis root.
  const prove = async (nullifier: string, isAd: boolean, source: Chain, wantRoot: string) => {
    const [proof, pub] = coder.decode(["bytes", "bytes32[]"], pbprove(circuits, ["deposit", "--prev", "1", nullifier, orderHash, String(isAd), secret!, ...(await leaves(source))])) as unknown as [string, string[]];
    if (pub[2] !== wantRoot) throw new Error(`sample-trade: the prover's root ${pub[2]} is not chain ${source.id}'s root ${wantRoot}`);
    return proof;
  };
  const proofA = await prove(adNf!, true, B, orderRoot);
  const proofB = await prove(orderNf!, false, A, adRoot);

  // A bearer package: a third party sends both payouts.
  const adUnlock = await sent((adManager.connect(A.wallet(senderKey)) as ethers.Contract).getFunction("unlock")(a, adNf, orderRoot, GENESIS_ROOT, proofA, pkg(A)));
  const held = flag("--hold-order-unlock", true);
  if (held) {
    // The maker is left unpaid on the order chain: the order and its ready payout go to the file.
    const text = (v: unknown) => JSON.stringify(v, (_k, x) => (typeof x === "bigint" ? x.toString() : x));
    fs.writeFileSync(held, text({ orderHash, deadline: shared.deadline, order: o, unlock: [o, orderNf, adRoot, GENESIS_ROOT, proofB, pkg(B)] }));
    console.log(JSON.stringify({ orderHash, adUnlockTx: adUnlock.hash, orderUnlockTx: null, held, orderRoot, adRoot, repinned: repin, signerSlot }));
    return;
  }
  const orderUnlock = await sent((portal.connect(B.wallet(senderKey)) as ethers.Contract).getFunction("unlock")(o, orderNf, adRoot, GENESIS_ROOT, proofB, pkg(B)));
  console.log(JSON.stringify({ orderHash, adUnlockTx: adUnlock.hash, orderUnlockTx: orderUnlock.hash, orderRoot, adRoot, repinned: repin, signerSlot }));
}

main().catch((err) => {
  console.error(err);
  process.exit(1);
});
