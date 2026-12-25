import { test, before, after } from "node:test";
import assert from "node:assert/strict";
import * as fs from "fs";
import * as os from "os";
import * as path from "path";
import { ethers } from "ethers";
import { readManifest } from "@proofbridge/deployment-manifest";
import { deployCore, GENESIS_ROOT as DEPLOY_GENESIS_ROOT } from "../src/deploy-core.js";
import { attachContract, contractFactory, deployedCode } from "../src/artifacts.js";
import { evmAddressToBytes32 } from "../src/common.js";
import { verifierSample } from "../src/one-registry.js";
import { GENESIS_ROOT, KEY_NOTE, UNPINNED, checkSample, readUnlock, rootEnvelope, sampleContext, verifierSampleFrom, whyNot, type SampleChecks } from "../src/verifier-sample.js";
import { A1, K0, startAnvil, withEnv, type Anvil } from "./helpers/anvil.js";
import { startCappedRpc } from "./helpers/capped-rpc.js";

// `verifier-sample` against the real escrows the CLI deploys on Anvil. The payouts are real `unlock`
// transactions; what stands in are the three things an unlock asks: the proof verifier (the test
// MockVerifier's code planted at its address), the key registry (MockKeyRegistry) and the root
// verifier (MockRootVerifier, or PinRootVerifier which reads the envelope). The envelope the escrow
// really built is taken from the transaction's own trace, so "byte for byte" is compared, not argued.
// The real verifier and real co-signatures are scripts/verifier-sample-check.sh's subject.

const CLEAN: Record<string, string | undefined> = {
  DEPLOY_ENV: undefined,
  DISPUTE_ARBITER: undefined,
  PROTOCOL_FEE_POOL: undefined,
  LP_FEE_BPS: undefined,
  PROTOCOL_FEE_BPS: undefined,
  STELLAR_EVENT_VK: undefined,
  LOCAL_EVM_CHAIN_IDS: undefined,
};
const PEER = 777n;
const OTHER = 778n;
const K1 = "0x59c6995e998f97a5a0044966f0945389dc9e86dae88c7a8412f4603b6b78690d"; // anvil #1: the bridger
const RECIPIENT = "0x00000000000000000000000000000000000000aa";
const b32 = evmAddressToBytes32;
const fe = (n: number) => ethers.zeroPadValue(ethers.toBeHex(n), 32);

let a: Anvil;
const tmp = fs.mkdtempSync(path.join(os.tmpdir(), "evm-verifier-sample-"));
let M = "";
let admin: ethers.NonceManager;
let bridger: ethers.NonceManager;
let adManager: ethers.Contract;
let portal: ethers.Contract;
let registry: ethers.Contract;
let token: ethers.Contract;
let yes = "";
let no = "";
let adId = "";
let n = 0;

const opts = (escrow: string, tx?: string) => ({ rpcUrl: a.url, manifest: M, escrow, peer: String(PEER), tx });
const block = async () => Number(await a.provider.send("eth_blockNumber", []));
const sent = async (p: Promise<ethers.TransactionResponse>) => (await (await p).wait())!;
const signer = (k: string) => new ethers.NonceManager(new ethers.Wallet(k, new ethers.JsonRpcProvider(a.url, undefined, { staticNetwork: true, cacheTimeout: -1 })));
const deploy = async (file: string, name: string, args: unknown[]) => {
  const c = await contractFactory(file, name, admin as unknown as ethers.Wallet).deploy(...args);
  await c.waitForDeployment();
  return await c.getAddress();
};

/** The metadata of the `isRootValid` call the escrow made inside `tx`, from the node's trace. */
async function envelopeSent(tx: string): Promise<string> {
  const trace = await a.provider.send("debug_traceTransaction", [tx, { tracer: "callTracer" }]);
  const iface = new ethers.Interface(["function isRootValid(uint256,bytes32,bytes) view returns (bool)"]);
  const found: string[] = [];
  const walk = (c: { input?: string; calls?: unknown[] }) => {
    if (c.input?.startsWith(iface.getFunction("isRootValid")!.selector)) found.push(String(iface.decodeFunctionData("isRootValid", c.input)[2]));
    for (const k of c.calls ?? []) walk(k as { input?: string; calls?: unknown[] });
  };
  walk(trace);
  assert.equal(found.length, 1, "one isRootValid call in the payout");
  return found[0]!;
}

async function adParams(overrides: Record<string, unknown> = {}) {
  const now = (await a.provider.getBlock("latest"))!.timestamp;
  const fees = await adManager.getFunction("feeConfig")();
  return {
    orderChainToken: fe(0x70),
    adChainToken: b32(await token.getAddress()),
    amount: 1000n,
    bridger: b32(A1),
    orderChainId: PEER,
    srcOrderPortal: fe(0x90),
    orderRecipient: b32(RECIPIENT),
    adId,
    adCreator: b32(await admin.getAddress()),
    adRecipient: fe(0xad),
    salt: BigInt(++n),
    orderDecimals: 18,
    adDecimals: 18,
    deadline: BigInt(now + 7200),
    adSettlementSigner: b32(await admin.getAddress()),
    lpFeeBps: fees.lpBps,
    protocolFeeBps: fees.protocolBps,
    ...overrides,
  };
}

/** Lock an order on the AdManager at `slot`; the unlock is `payAd`. */
async function lockAd(slot = 0, overrides: Record<string, unknown> = {}) {
  const p = await adParams(overrides);
  const r = await sent(adManager.getFunction("lockForOrder")(p, slot));
  const orderHash = r.logs.map((l) => adManager.interface.parseLog(l)).find((l) => l?.name === "OrderLocked")!.args.orderHash as string;
  return { p, orderHash, lockedAt: BigInt((await a.provider.getBlock(r.blockNumber))!.timestamp) };
}
const payAd = async (p: unknown, nullifier: string, root: string, cosig = "0x") => (await sent(adManager.getFunction("unlock")(p, nullifier, root, GENESIS_ROOT, "0x", cosig))).hash;

async function portalOrder() {
  const now = (await a.provider.getBlock("latest"))!.timestamp;
  const p = {
    orderChainToken: b32(await token.getAddress()),
    adChainToken: fe(0x71),
    amount: 500n,
    bridger: b32(A1),
    orderRecipient: b32(RECIPIENT),
    adChainId: PEER,
    adManager: fe(0x91),
    adId: "ad-on-the-peer",
    adCreator: fe(0xc1),
    adRecipient: b32("0x00000000000000000000000000000000000000bb"),
    salt: BigInt(++n),
    orderDecimals: 18,
    adDecimals: 18,
    deadline: BigInt(now + 7200),
    adSettlementSigner: fe(0xc2),
    lpFeeBps: 0,
    protocolFeeBps: 0,
  };
  const r = await sent((portal.connect(bridger) as ethers.Contract).getFunction("createOrder")(p));
  return { p, createdAt: BigInt((await a.provider.getBlock(r.blockNumber))!.timestamp) };
}

before(async () => {
  a = await startAnvil(31337);
  await withEnv({ ...CLEAN, EVENT_VK: path.join(tmp, "no-vk") }, async () => {
    M = (await deployCore({ rpcUrl: a.url, privateKey: K0, env: "local", manifestOut: path.join(tmp, "a.json") })).manifestPath;
  });
  admin = signer(K0);
  bridger = signer(K1);
  const m = await readManifest(M);
  adManager = attachContract(m.contracts.adManager.address, "AdManager", "AdManager", admin as unknown as ethers.Wallet);
  portal = attachContract(m.contracts.orderPortal.address, "OrderPortal", "OrderPortal", admin as unknown as ethers.Wallet);
  // The proof verifier is fixed in the escrows: the permissive mock's code is planted at its address.
  await a.provider.send("anvil_setCode", [m.contracts.verifier.address, deployedCode("MockVerifier", "MockVerifier")]);
  await a.provider.send("anvil_setStorageAt", [m.contracts.verifier.address, "0x0", fe(1)]);
  yes = await deploy("MockRootVerifier", "MockRootVerifier", [true]);
  no = await deploy("MockRootVerifier", "MockRootVerifier", [false]);
  const reg = await deploy("MockKeyRegistry", "MockKeyRegistry", []);
  registry = attachContract(reg, "MockKeyRegistry", "MockKeyRegistry", admin as unknown as ethers.Wallet);
  token = attachContract(await deploy("MockERC20", "MockERC20", ["Test", "TST", 0, 18]), "MockERC20", "MockERC20", admin as unknown as ethers.Wallet);
  const me = await admin.getAddress();
  // Setup mode: the admin wires a route to PEER on both escrows, with the stand-ins.
  await sent(adManager.getFunction("setKeyRegistry")(reg));
  for (const [escrow, peerEscrow, peerToken] of [[adManager, fe(0x90), fe(0x70)], [portal, fe(0x91), fe(0x71)]] as const) {
    await sent(escrow.getFunction("setPeerEscrow")(PEER, peerEscrow));
    await sent(escrow.getFunction("setRouteTiming")(PEER, { minWindow: 60, buffer: 3600 }));
    await sent(escrow.getFunction("setTokenRoute")(await token.getAddress(), PEER, peerToken));
    await sent(escrow.getFunction("setRootVerifier")(PEER, yes, ethers.ZeroHash, "0x"));
  }
  // The maker (the admin's key) with slots 0 and 1, and one funded ad.
  await sent(registry.getFunction("set")(b32(me), true));
  await sent(registry.getFunction("setSlotExpiry")(b32(me), 1, 0));
  await sent(token.getFunction("mint")(me, 10n ** 9n));
  await sent(token.getFunction("mint")(A1, 10n ** 9n));
  await sent(token.getFunction("approve")(await adManager.getAddress(), ethers.MaxUint256));
  await sent((token.connect(bridger) as ethers.Contract).getFunction("approve")(await portal.getAddress(), ethers.MaxUint256));
  const r = await sent(adManager.getFunction("createAd")(fe(1), await token.getAddress(), 10n ** 6n, PEER, fe(0xad), b32(me)));
  adId = r.logs.map((l) => adManager.interface.parseLog(l)).find((l) => l?.name === "AdCreated")!.args.adId as string;
});
after(() => {
  a?.stop();
  fs.rmSync(tmp, { recursive: true, force: true });
});

/** Rejects with `re`, and no block was added. */
async function refused(run: () => Promise<unknown>, re: RegExp): Promise<void> {
  const b0 = await block();
  await assert.rejects(run(), re);
  assert.equal(await block(), b0, "nothing sent");
}

test("AdManager: the envelope is the one the escrow sent its verifier, and the setting reads back through the CLI's own parser", async () => {
  const { p, orderHash, lockedAt } = await lockAd(1);
  // Time moves on between the lock and the payout: the envelope carries the lock's time.
  await a.provider.send("evm_increaseTime", [600]);
  const root = fe(0xa001);
  const tx = await payAd(p, fe(11), root, "0xc0ffee");
  const b0 = await block();
  const s = await verifierSampleFrom(opts("AdManager", tx));
  assert.equal(await block(), b0, "nothing sent");
  assert.equal(s.envelope, await envelopeSent(tx), "byte for byte the envelope of the payout");
  assert.deepEqual(
    { ...s.fields },
    { settlementSigner: p.adSettlementSigner, bridger: p.bridger, orderHash, pinnedSlot: 1, altSlot: 1, openedAt: lockedAt, nullifierHash: fe(11), side: 1, prevRoot: GENESIS_ROOT, cosigData: "0xc0ffee" },
  );
  assert.equal(s.name, `VERIFIER_SAMPLE_ADMANAGER_${PEER}`);
  assert.deepEqual(verifierSample("AdManager", PEER, { [s.name]: s.value }), [root, s.envelope]);
  // The pair is what the setter's own check takes: in the book, and the verifier says yes to it.
  assert.equal(await adManager.getFunction("isRootAccepted")(PEER, root), true);
  assert.deepEqual([s.checks.wired, s.checks.wiredSays, s.checks.candidate], [yes, true, null]);
});

test("AdManager after a re-pin: the new slot is the pin and the slot pinned at the lock is the other one", async () => {
  const { p, orderHash } = await lockAd(0);
  await sent(registry.getFunction("setRepin")(p.adSettlementSigner, orderHash, 0, 1));
  await sent(adManager.getFunction("repinOrder")(p));
  const tx = await payAd(p, fe(12), fe(0xa002));
  const s = await verifierSampleFrom(opts("AdManager", tx));
  assert.deepEqual([s.fields.pinnedSlot, s.fields.altSlot], [1, 0]);
  assert.equal(s.envelope, await envelopeSent(tx));
  // A verifier that reads the pin out of the envelope agrees with each slot in its place.
  const pin1 = await deploy("PinRootVerifier", "PinRootVerifier", [1]);
  const pin0 = await deploy("PinRootVerifier", "PinRootVerifier", [0]);
  assert.equal((await verifierSampleFrom({ ...opts("AdManager", tx), candidate: pin1 })).checks.candidateSays, true);
  await refused(() => verifierSampleFrom({ ...opts("AdManager", tx), candidate: pin0 }), /the candidate verifier, 0x[0-9a-fA-F]{40}, answers no/);
});

test("OrderPortal: no slot is pinned, the side is the order leg, and the time is the deposit's", async () => {
  const { p, createdAt } = await portalOrder();
  await a.provider.send("evm_increaseTime", [300]);
  const root = fe(0xb001);
  const tx = (await sent(portal.getFunction("unlock")(p, fe(21), root, GENESIS_ROOT, "0x", "0xabcd"))).hash;
  const s = await verifierSampleFrom(opts("OrderPortal", tx));
  assert.equal(s.envelope, await envelopeSent(tx), "byte for byte the envelope of the payout");
  assert.deepEqual([s.fields.pinnedSlot, s.fields.altSlot, s.fields.side, s.fields.openedAt], [UNPINNED, UNPINNED, 0, createdAt]);
  assert.equal(s.name, `VERIFIER_SAMPLE_ORDERPORTAL_${PEER}`);
  assert.deepEqual(verifierSample("OrderPortal", PEER, { [s.name]: s.value }), [root, s.envelope]);
  // The same transaction is not an AdManager payout.
  await refused(() => verifierSampleFrom(opts("AdManager", tx)), /is not a direct call of AdManager\.unlock/);
});

test("without --tx: the most recent payout whose sample is usable, skipping one that is not", async () => {
  const first = await lockAd(0);
  const usable = await payAd(first.p, fe(31), fe(0xa031));
  // The newest payout was made under a root a pin-reading candidate refuses (its pin is slot 1).
  const second = await lockAd(1);
  const newest = await payAd(second.p, fe(32), fe(0xa032));
  assert.equal((await verifierSampleFrom(opts("AdManager"))).tx, newest);
  const pin0 = await deploy("PinRootVerifier", "PinRootVerifier", [0]);
  assert.equal((await verifierSampleFrom({ ...opts("AdManager"), candidate: pin0 })).tx, usable);
  await refused(() => verifierSampleFrom({ ...opts("AdManager"), candidate: no }), /none of the \d+ most recent payouts from chain 777 gives a usable sample/);
  await refused(() => verifierSampleFrom({ ...opts("AdManager"), peer: String(OTHER) }), /no RootAccepted event for chain 778: looked back from block \d+ to block \d+ \(\d+ blocks\)\. No trade has paid on this route/);
});

test("refused: a payout under the genesis root", async () => {
  const { p } = await lockAd(0);
  const tx = await payAd(p, fe(41), GENESIS_ROOT);
  await refused(() => verifierSampleFrom(opts("AdManager", tx)), /made under the genesis root 0x5fbf.*never takes it as a sample; nothing was printed/);
});

test("refused: the verifier wired now says no, named, with the note on keys; a candidate that says no is named too", async () => {
  const { p } = await lockAd(0);
  const tx = await payAd(p, fe(51), fe(0xa051));
  await refused(() => verifierSampleFrom({ ...opts("AdManager", tx), candidate: no }), new RegExp(`the candidate verifier, ${no}, answers no to this root and envelope\\. A verifier judges both parties' keys as they stood when the order opened`));
  await sent(adManager.getFunction("setRootVerifier")(PEER, no, ethers.ZeroHash, "0x"));
  try {
    await refused(() => verifierSampleFrom(opts("AdManager", tx)), new RegExp(`the verifier wired now, ${no}, answers no`));
    await refused(() => verifierSampleFrom({ ...opts("AdManager", tx), candidate: yes }), new RegExp(`the verifier wired now, ${no}, answers no`));
  } finally {
    await sent(adManager.getFunction("setRootVerifier")(PEER, yes, ethers.ZeroHash, "0x"));
  }
  // An address that is not a verifier at all: the call reverts, and that is said.
  const notAVerifier = await token.getAddress();
  await refused(() => verifierSampleFrom({ ...opts("AdManager", tx), candidate: notAVerifier }), /the candidate verifier, 0x[0-9a-fA-F]{40}, does not answer isRootValid \(the call reverts\)/);
});

test("a paused route: refused with no candidate to ask, printed once a candidate accepts it", async () => {
  const { p } = await lockAd(0);
  const tx = await payAd(p, fe(61), fe(0xa061));
  await sent(adManager.getFunction("setRootVerifier")(PEER, ethers.ZeroAddress, ethers.ZeroHash, "0x"));
  try {
    assert.equal(await adManager.getFunction("routePaused")(PEER), true);
    await refused(() => verifierSampleFrom(opts("AdManager", tx)), /has no root verifier for chain 777 \(the route is paused or was never wired\) and no --candidate was named/);
    const s = await verifierSampleFrom({ ...opts("AdManager", tx), candidate: yes });
    assert.deepEqual([s.checks.wired, s.checks.candidate, s.checks.candidateSays], [null, yes, true]);
    assert.equal(s.envelope, await envelopeSent(tx));
  } finally {
    await sent(adManager.getFunction("setRootVerifier")(PEER, yes, ethers.ZeroHash, "0x"));
  }
});

test("refused: not a payout of this escrow from this chain", async () => {
  const { p } = await lockAd(0);
  const lockTx = (await a.provider.getBlock("latest"))!.transactions[0]!;
  const tx = await payAd(p, fe(71), fe(0xa071));
  await refused(() => verifierSampleFrom(opts("AdManager", lockTx)), /is not a direct call of AdManager\.unlock/);
  await refused(() => verifierSampleFrom(opts("OrderPortal", tx)), /is not a direct call of OrderPortal\.unlock/);
  await refused(() => verifierSampleFrom({ ...opts("AdManager", tx), peer: String(OTHER) }), /paid an order from chain 777, not chain 778/);
  await refused(() => verifierSampleFrom(opts("AdManager", fe(0xdead))), /is not on this chain/);
  // The order opened before the block the search starts at: said, not guessed.
  const late = BigInt(await block());
  await refused(() => verifierSampleFrom({ ...opts("AdManager", tx), fromBlock: late }), /found no OrderLocked event for order 0x[0-9a-f]{64}: looked back from the payout's block \d+ to block \d+ \(1 blocks\).*pass --from-block/);
});

test("refused: a reverted transaction", async () => {
  const { p } = await lockAd(0);
  await payAd(p, fe(81), fe(0xa081));
  // The same payout again reverts (the order is settled); it is sent with its own gas so it is mined.
  const data = adManager.interface.encodeFunctionData("unlock", [p, fe(81), fe(0xa081), GENESIS_ROOT, "0x", "0x"]);
  const r = await (await admin.sendTransaction({ to: await adManager.getAddress(), data, gasLimit: 500_000 })).wait().catch((e: { receipt?: ethers.TransactionReceipt }) => e.receipt!);
  assert.equal(r!.status, 0);
  await refused(() => verifierSampleFrom(opts("AdManager", r!.hash)), /reverted: nothing was paid by it/);
});

test("refused: malformed arguments", async () => {
  await refused(() => verifierSampleFrom(opts("MerkleManager", fe(1))), /--escrow is AdManager or OrderPortal/);
  await refused(() => verifierSampleFrom({ ...opts("AdManager", fe(1)), peer: "0x1" }), /--peer must be a chain id/);
  await refused(() => verifierSampleFrom(opts("AdManager", "0x1234")), /--tx must be 32 bytes of hex/);
  await refused(() => verifierSampleFrom({ ...opts("AdManager", fe(1)), candidate: "0xnope" }), /--candidate is not an address/);
});

test("refused: a root the book does not hold", () => {
  const c: SampleChecks = { escrow: "AdManager", peer: PEER, root: fe(5), inBook: false, wired: A1, wiredSays: true, candidate: null, candidateSays: null };
  assert.match(whyNot(c) ?? "", /AdManager does not hold root 0x0+5 in its book for chain 777 \(isRootAccepted is false\)/);
  assert.equal(whyNot({ ...c, inBook: true }), undefined, "the same sample with the root in the book is usable");
  assert.match(whyNot({ ...c, inBook: true, wiredSays: false }) ?? "", new RegExp(KEY_NOTE.slice(0, 40)));
});

test("the genesis root and the envelope's layout are the contracts' own", async () => {
  // One definition in this CLI, held to the shared vector the contracts' tests read.
  const parity = JSON.parse(fs.readFileSync(new URL("../../../test-vectors/groth16/parity.json", import.meta.url), "utf8"));
  assert.equal(GENESIS_ROOT, `0x${parity.genesis_root}`);
  assert.equal(GENESIS_ROOT, DEPLOY_GENESIS_ROOT);
  // The MerkleManager's first root is the tree holding the genesis entry alone.
  const m = await readManifest(M);
  const mm = attachContract(m.contracts.merkleManager.address, "MerkleManager", "MerkleManager", admin as unknown as ethers.Wallet);
  assert.equal(await mm.getFunction("getRootAtIndex")(1), GENESIS_ROOT);
  // Eleven head words, then the co-signature bytes: the first word is the version.
  const env = rootEnvelope({ settlementSigner: fe(1), bridger: fe(2), orderHash: fe(3), pinnedSlot: 4, altSlot: 5, openedAt: 6n, nullifierHash: fe(7), side: 1, prevRoot: fe(9), cosigData: "0xaa" });
  assert.equal(ethers.dataLength(env), 11 * 32 + 64);
  assert.equal(ethers.dataSlice(env, 0, 32), fe(1));
});

// A hosted node caps how many blocks one log query may span. The order opened, and was re-pinned,
// thousands of blocks before its payout, and the payout is thousands of blocks old.
test("a node that caps the range of a log query: the events are found far back, in pages, stopping at the answer", async () => {
  const { p, orderHash, lockedAt } = await lockAd(0);
  const lockBlock = await block();
  await sent(registry.getFunction("setRepin")(p.adSettlementSigner, orderHash, 0, 1));
  await sent(adManager.getFunction("repinOrder")(p));
  await a.provider.send("anvil_mine", ["0xbb8", "0x1"]); // 3000 blocks, one second each
  const root = fe(0xa0c1);
  const tx = await payAd(p, fe(0x7001), root);
  const payBlock = await block();
  await a.provider.send("anvil_mine", ["0xbb8", "0x1"]);
  const capped = await startCappedRpc(a.url, 1000);
  const tight = await startCappedRpc(a.url, 100);
  try {
    // The default page (2000) is over this node's cap: refused once, halved, and kept at the half.
    const s = await verifierSampleFrom({ ...opts("AdManager", tx), rpcUrl: capped.url });
    assert.equal(s.envelope, await envelopeSent(tx));
    assert.deepEqual([s.fields.openedAt, s.fields.pinnedSlot, s.fields.altSlot], [lockedAt, 1, 0]);
    assert.equal(capped.refused, 1);
    assert.ok(capped.spans.slice(1).every((n) => n <= 1000), capped.spans.join(","));
    // Newest first, and no further back than the page that holds the answer.
    assert.ok(capped.lowest > lockBlock - 1000, `reached block ${capped.lowest}, the lock is at ${lockBlock}`);
    // Without --tx the same payout is found from the head, 3000 blocks on, and the search stops there.
    capped.lowest = Infinity;
    const latest = await verifierSampleFrom({ ...opts("AdManager"), rpcUrl: capped.url, logPage: 500 });
    assert.equal(latest.tx, tx);
    assert.equal(capped.refused, 1, "a page under the cap is never refused");
    assert.ok(capped.lowest > lockBlock - 500 && capped.lowest <= payBlock, `reached block ${capped.lowest}`);
    // A much tighter node: the page is halved until it fits (2000, 1000, ... 63), then the whole span is read.
    const b0 = await block();
    await assert.rejects(
      verifierSampleFrom({ ...opts("AdManager"), peer: String(OTHER), rpcUrl: tight.url }),
      new RegExp(`no RootAccepted event for chain ${OTHER}: looked back from block ${b0} to block \\d+ \\(\\d+ blocks\\)`),
    );
    assert.equal(tight.refused, 5);
    assert.ok(tight.lowest <= 3, `the search went back to the deploy block (reached ${tight.lowest})`);
  } finally {
    capped.stop();
    tight.stop();
  }
  await assert.rejects(verifierSampleFrom({ ...opts("AdManager", tx), logPage: 0 }), /--log-page must be a whole number of blocks/);
});

const PAGE = 10;
/** A portal order opened exactly `gap` blocks before its payout. With --tx its opening is the only log search. */
async function portalPaidAfter(gap: number, k: number) {
  const { p, createdAt } = await portalOrder();
  const opened = await block();
  if (gap > 1) await a.provider.send("anvil_mine", [ethers.toQuantity(gap - 1), "0x1"]);
  const tx = (await sent(portal.getFunction("unlock")(p, fe(0x9e00 + k), fe(0x9f00 + k), GENESIS_ROOT, "0x", "0x"))).hash;
  const paid = await block();
  assert.equal(paid - opened, gap, "the opening sits where the case puts it");
  return { tx, opened, paid, createdAt };
}
/** The log queries one run made through a node that refuses more than PAGE blocks. */
async function searched<T>(run: (rpcUrl: string) => Promise<T>) {
  const node = await startCappedRpc(a.url, PAGE);
  try {
    const out = await run(node.url);
    return { out, spans: node.spans, lowest: node.lowest, refused: node.refused };
  } finally {
    node.stop();
  }
}

// Pages are [end - PAGE + 1, end], then end moves to one below the page: no block twice, none skipped.
test("the opening event on a page edge: the lowest block of a page, and the highest block of the next one", async () => {
  const page = (tx: string) => (rpcUrl: string) => verifierSampleFrom({ ...opts("OrderPortal", tx), rpcUrl, logPage: PAGE });
  // The lowest block of the first page: found in one query of exactly PAGE blocks.
  const low = await portalPaidAfter(PAGE - 1, 1);
  let r = await searched(page(low.tx));
  assert.equal(r.out.fields.openedAt, low.createdAt);
  assert.deepEqual([r.spans, r.lowest, r.refused], [[PAGE], low.opened, 0]);
  // One block lower, the highest block of the second page: a second query, starting right under the first.
  const high = await portalPaidAfter(PAGE, 2);
  r = await searched(page(high.tx));
  assert.equal(r.out.fields.openedAt, high.createdAt);
  assert.deepEqual([r.spans, r.lowest, r.refused], [[PAGE, PAGE], high.paid - 2 * PAGE + 1, 0]);
  // The lowest block of the second page.
  const low2 = await portalPaidAfter(2 * PAGE - 1, 3);
  r = await searched(page(low2.tx));
  assert.equal(r.out.fields.openedAt, low2.createdAt);
  assert.deepEqual([r.spans, r.lowest, r.refused], [[PAGE, PAGE], low2.opened, 0]);
});

// The lower bound is the manifest's deploy block, or --from-block: that block is read, none below it.
test("the opening event on the search's lower bound: the deploy block and --from-block are read, and nothing below them", async () => {
  // Whole pages end one block above the bound, so the bound is a page of one block. Here it is the deploy block.
  const alone = await portalPaidAfter(2 * PAGE, 4);
  const m = JSON.parse(fs.readFileSync(M, "utf8"));
  m.contracts.merkleManager.deployBlock = String(alone.opened);
  const manifest = path.join(tmp, "deployed-at-the-order.json");
  fs.writeFileSync(manifest, JSON.stringify(m));
  let r = await searched((rpcUrl) => verifierSampleFrom({ ...opts("OrderPortal", alone.tx), manifest, rpcUrl, logPage: PAGE }));
  assert.equal(r.out.fields.openedAt, alone.createdAt);
  assert.deepEqual([r.spans, r.lowest, r.refused], [[PAGE, PAGE, 1], alone.opened, 0]);
  // The bound inside a page: the last page is cut at it.
  const cut = await portalPaidAfter(PAGE + 3, 5);
  const from = (fromBlock: number) => (rpcUrl: string) => verifierSampleFrom({ ...opts("OrderPortal", cut.tx), rpcUrl, logPage: PAGE, fromBlock: BigInt(fromBlock) });
  r = await searched(from(cut.opened));
  assert.equal(r.out.fields.openedAt, cut.createdAt);
  assert.deepEqual([r.spans, r.lowest, r.refused], [[PAGE, 4], cut.opened, 0]);
  // A bound one block above the opening: not found, and the opening's block was never asked for.
  for (const [o, spans] of [[cut, [PAGE, 3]], [alone, [PAGE, PAGE]]] as const) {
    const node = await startCappedRpc(a.url, PAGE);
    try {
      await assert.rejects(
        verifierSampleFrom({ ...opts("OrderPortal", o.tx), rpcUrl: node.url, logPage: PAGE, fromBlock: BigInt(o.opened + 1) }),
        new RegExp(`found no OrderCreated event for order 0x[0-9a-f]{64}: looked back from the payout's block ${o.paid} to block ${o.opened + 1} \\(${o.paid - o.opened} blocks\\)`),
      );
      assert.deepEqual([node.spans, node.lowest, node.refused], [spans, o.opened + 1, 0]);
    } finally {
      node.stop();
    }
  }
});

// The book is read from the chain, per peer. A payout always leaves its root in the book, so the
// command cannot be led to a missing one; the check itself is asked here, of the real escrow.
test("the book lookup is the escrow's own: a root it holds for this peer, one it never took, and the same root asked for another peer", async () => {
  const { p } = await lockAd(0);
  const root = fe(0xa0d1);
  const tx = await payAd(p, fe(0x7002), root);
  const ctx = await sampleContext(opts("AdManager", tx));
  const u = await readUnlock(ctx, tx);
  const held = await checkSample(ctx, u);
  assert.equal(held.inBook, true);
  assert.equal(whyNot(held), undefined);
  // A root no payout was made under.
  const never = await checkSample(ctx, { ...u, root: fe(0xdead) });
  assert.equal(never.inBook, false);
  assert.match(whyNot(never)!, new RegExp(`AdManager does not hold root ${fe(0xdead)} in its book for chain ${PEER} \\(isRootAccepted is false\\)`));
  // The paid root, asked for a chain it was not paid under.
  const other = await checkSample(await sampleContext({ ...opts("AdManager", tx), peer: String(OTHER) }), u);
  assert.equal(other.inBook, false);
  assert.match(whyNot(other)!, new RegExp(`does not hold root ${root} in its book for chain ${OTHER}`));
});
