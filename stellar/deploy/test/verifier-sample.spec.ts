import { test, after, beforeEach } from "node:test";
import assert from "node:assert/strict";
import * as fs from "fs";
import * as os from "os";
import * as path from "path";
import { randomBytes } from "crypto";
import { Account, Keypair, Operation, StrKey, TransactionBuilder, nativeToScVal, xdr } from "@stellar/stellar-sdk";
import { buildManifest } from "../src/manifest.js";
import { sampleFlags } from "../src/escrow-chain.js";
import { GENESIS_ROOT as DEPLOY_GENESIS_ROOT } from "../src/deploy-core.js";
import { GENESIS_ROOT, KEY_NOTE, UNPINNED, rootEnvelope, verifierSampleFrom } from "../src/verifier-sample.js";

// `verifier-sample` against the stand-in chain (test/helpers/fake-chain): a past `unlock`
// transaction is served as the real CLI serves one (`tx fetch envelope|result|events`), and the
// verifier answers yes only to the exact envelope bytes the escrow would have sent, assembled here
// field by field. A real network, real escrows and a real unlock are scripts/verifier-sample-drill.sh's subject.

const HERE = path.dirname(new URL(import.meta.url).pathname);
const tmp = fs.mkdtempSync(path.join(os.tmpdir(), "stellar-verifier-sample-"));
after(() => fs.rmSync(tmp, { recursive: true, force: true }));

const DEP = Keypair.random().publicKey();
const cid = () => StrKey.encodeContract(randomBytes(32));
const C = {
  verifier: cid(), merkleManager: cid(), wNativeToken: cid(), adManager: cid(), orderPortal: cid(),
  blsKeyRegistry: cid(), counterpartyVerifier: cid(), disputeManager: cid(),
};
const [AD, OP, CV] = [C.adManager, C.orderPortal, C.counterpartyVerifier];
const OTHER_VERIFIER = cid();
const LOG = path.join(tmp, "calls.log");
const STATE = path.join(tmp, "state.json");
const MANIFEST = path.join(tmp, "1000001.json");
const PASS = "Standalone Network ; February 2017";
const PEER = "31337";
const h = (b: number) => b.toString(16).padStart(2, "0").repeat(32);
const [SIGNER, BRIDGER, ORDER, NULLIFIER, ROOT, PREV, TX] = [h(0x51), h(0xb2), h(0x0d), h(0x07), h(0xa7), h(0x99), h(0xee)];
const COSIG = "c0ffee".repeat(40);
const LOCKED_AT = 1_797_000_123;

type Tx = { envelope: string; result?: Record<string, unknown>; events?: unknown[] };
type State = { address: string; passphrase: string; log: string; seq: Record<string, string>; views: Record<string, unknown>; instance: Record<string, never>; txs: Record<string, Tx> };
let st: State;
const save = () => fs.writeFileSync(STATE, JSON.stringify(st));
const calls = () => (fs.existsSync(LOG) ? fs.readFileSync(LOG, "utf8").trim().split("\n").filter(Boolean) : []);

const bytes = (hex: string) => xdr.ScVal.scvBytes(Buffer.from(hex, "hex"));
/** The order as the escrow's `OrderParams` map; only the fields the envelope reads matter here. */
function params(chainField: string, chain = PEER): xdr.ScVal {
  const fields: Record<string, xdr.ScVal> = {
    ad_settlement_signer: bytes(SIGNER),
    bridger: bytes(BRIDGER),
    [chainField]: nativeToScVal(BigInt(chain), { type: "u128" }),
    ad_id: nativeToScVal("ad-1"),
    amount: nativeToScVal(1000n, { type: "u128" }),
  };
  return xdr.ScVal.scvMap(Object.keys(fields).sort().map((k) => new xdr.ScMapEntry({ key: xdr.ScVal.scvSymbol(k), val: fields[k]! })));
}
/** An `unlock` transaction on `contract`, as it sits on chain. */
function unlockTx(contract: string, chainField: string, o: { fn?: string; root?: string; chain?: string } = {}): string {
  return new TransactionBuilder(new Account(DEP, "7"), { fee: "100", networkPassphrase: PASS })
    .addOperation(Operation.invokeContractFunction({
      contract,
      function: o.fn ?? "unlock",
      args: [params(chainField, o.chain), bytes(NULLIFIER), bytes(o.root ?? ROOT), bytes(PREV), bytes("ab".repeat(100)), bytes(COSIG)],
    }))
    .setTimeout(0)
    .build()
    .toEnvelope()
    .toXDR("base64");
}
const unlocked = (contract: string, order = ORDER, nullifier = NULLIFIER) => ({
  ext: "v0", contract_id: contract, type: "contract",
  body: { v0: { topics: [{ symbol: "ord_unlck" }, { bytes: order }], data: { vec: [{ bytes: h(0x44) }, { bytes: nullifier }] } } },
});
const record = (o: Record<string, unknown> = {}) => ({ status: "Filled", locked_at: LOCKED_AT, registry_epoch: 1, timing_version: 1, prev_slot: 0, pinned_slot: 2, repinned: false, ...o });

/** The envelope the escrow packs, built here on its own: 1 + 32*3 + 4 + 4 + 8 + 32 + 1 + 32 bytes, then the co-signature. */
function expected(pinned: number, alt: number, side: number, openedAt = LOCKED_AT): string {
  const head = Buffer.alloc(8 + 8);
  head.writeUInt32BE(pinned, 0);
  head.writeUInt32BE(alt, 4);
  head.writeBigUInt64BE(BigInt(openedAt), 8);
  return Buffer.concat([
    Buffer.from([1]), Buffer.from(SIGNER + BRIDGER + ORDER, "hex"), head, Buffer.from(NULLIFIER, "hex"), Buffer.from([side]), Buffer.from(PREV + COSIG, "hex"),
  ]).toString("hex");
}
const yesTo = (verifier: string, envelope: string, root = ROOT) => `${verifier} is_root_valid --source_chain_id ${PEER} --root ${root} --metadata ${envelope}`;

/** One paid AdManager order from PEER (slot 2 pinned), in the book, and the wired verifier accepting its exact envelope. */
function chain(): State {
  return {
    address: DEP, passphrase: PASS, log: LOG, seq: {}, instance: {},
    views: {
      [`${AD} get_order --order_hash ${ORDER}`]: record(),
      [`${AD} is_root_accepted --chain_id ${PEER} --root ${ROOT}`]: true,
      [`${AD} root_verifier --chain_id ${PEER}`]: CV,
      [yesTo(CV, expected(2, 2, 1))]: true,
      [`${CV} is_root_valid`]: false,
      [`${OP} get_order --order_hash ${ORDER}`]: record({ pinned_slot: 0 }),
      [`${OP} is_root_accepted --chain_id ${PEER} --root ${ROOT}`]: true,
      [`${OP} root_verifier --chain_id ${PEER}`]: CV,
    },
    txs: { [TX]: { envelope: unlockTx(AD, "order_chain_id"), events: [unlocked(AD)] } },
  };
}

Object.assign(process.env, {
  PATH: `${path.join(HERE, "helpers", "fake-chain")}:${process.env.PATH}`,
  FAKE_CHAIN_STATE: STATE,
  FAKE_CHAIN_REQUIRE: path.join(HERE, ".."),
  STELLAR_NETWORK: "pb-fake",
  STELLAR_SOURCE_ACCOUNT: DEP,
});
fs.writeFileSync(MANIFEST, JSON.stringify(buildManifest({
  chainName: "s", chainId: 1000001n, env: "local", commit: "unknown", deployer: DEP, contracts: C, tokens: [],
}), null, 2));

beforeEach(() => {
  fs.rmSync(LOG, { force: true });
  st = chain();
  save();
});

const sample = (o: Partial<Parameters<typeof verifierSampleFrom>[0]> = {}) => verifierSampleFrom({ manifest: MANIFEST, escrow: "AdManager", peer: PEER, tx: TX, ...o });
/** Rejects with `re`, and nothing was built or sent. */
async function refused(run: () => Promise<unknown>, re: RegExp): Promise<void> {
  await assert.rejects(run(), re);
  assert.deepEqual(calls(), [], "nothing built, nothing sent");
}

test("AdManager: the envelope is the escrow's packing of the payout, accepted by the wired verifier, and the one setting line reads back through the CLI's own parser", async () => {
  const printed: string[] = [];
  const log = console.log;
  console.log = (...a: unknown[]) => void printed.push(a.join(" "));
  const s = await sample().finally(() => (console.log = log));
  // Stdout is the setting and nothing else.
  assert.deepEqual(printed, [`VERIFIER_SAMPLE_ADMANAGER_31337=${ROOT}:${expected(2, 2, 1)}`]);
  assert.equal(s.envelope, expected(2, 2, 1));
  assert.equal(s.envelope.length / 2, 1 + 32 * 3 + 4 + 4 + 8 + 32 + 1 + 32 + COSIG.length / 2);
  assert.deepEqual(s.fields, { settlementSigner: SIGNER, bridger: BRIDGER, orderHash: ORDER, pinnedSlot: 2, altSlot: 2, openedAt: BigInt(LOCKED_AT), nullifierHash: NULLIFIER, side: 1, prevRoot: PREV, cosigData: COSIG });
  assert.deepEqual(s.setting, { name: "VERIFIER_SAMPLE_ADMANAGER_31337", value: `${ROOT}:${s.envelope}` });
  assert.deepEqual(sampleFlags("AdManager", PEER, { [s.setting.name]: s.setting.value }), ["--sample_root", ROOT, "--sample_envelope", s.envelope]);
  // It is this escrow's and this peer's alone: the other escrow reads no sample from it.
  assert.equal(sampleFlags("OrderPortal", PEER, { [s.setting.name]: s.setting.value })[3], "");
  assert.deepEqual([s.checks.wired, s.checks.wiredSays, s.checks.candidate], [CV, true, null]);
  assert.deepEqual(calls(), [], "nothing built, nothing sent");
});

test("AdManager after a re-pin: the new slot is the pin and the slot pinned at the lock is the other one", async () => {
  st.views[`${AD} get_order --order_hash ${ORDER}`] = record({ pinned_slot: 3, prev_slot: 1, repinned: true });
  st.views[yesTo(CV, expected(3, 1, 1))] = true;
  save();
  const s = await sample();
  assert.deepEqual([s.fields.pinnedSlot, s.fields.altSlot], [3, 1]);
  assert.equal(s.envelope, expected(3, 1, 1));
});

test("OrderPortal: no slot is pinned and the side is the order leg, whatever the record's slot fields hold", async () => {
  st.txs[TX] = { envelope: unlockTx(OP, "ad_chain_id"), events: [unlocked(OP)] };
  st.views[yesTo(CV, expected(UNPINNED, UNPINNED, 0))] = true;
  save();
  const s = await sample({ escrow: "OrderPortal" });
  assert.equal(s.envelope, expected(0xffffffff, 0xffffffff, 0));
  assert.deepEqual([s.fields.pinnedSlot, s.fields.altSlot, s.fields.side], [UNPINNED, UNPINNED, 0]);
  assert.equal(s.setting.name, "VERIFIER_SAMPLE_ORDERPORTAL_31337");
});

test("a paused route: refused with no candidate to ask, printed once a candidate accepts it", async () => {
  st.views[`${AD} root_verifier --chain_id ${PEER}`] = null;
  st.views[yesTo(OTHER_VERIFIER, expected(2, 2, 1))] = true;
  save();
  await refused(() => sample(), /AdManager has no root verifier for chain 31337 \(the route is paused or was never wired\) and no --candidate was named/);
  const s = await sample({ candidate: OTHER_VERIFIER });
  assert.deepEqual([s.checks.wired, s.checks.candidate, s.checks.candidateSays], [null, OTHER_VERIFIER, true]);
});

test("refused: the wired verifier says no, named, with the note on keys; so does a candidate; a verifier that does not answer is said to fail", async () => {
  // The candidate answers no to everything; the wired one still says yes.
  st.views[`${OTHER_VERIFIER} is_root_valid`] = false;
  save();
  await refused(() => sample({ candidate: OTHER_VERIFIER }), new RegExp(`the candidate verifier, ${OTHER_VERIFIER}, answers no to this root and envelope\\. ${KEY_NOTE.slice(0, 60)}`));
  // The wired verifier no longer accepts this payout (its yes was for another opening time).
  delete st.views[yesTo(CV, expected(2, 2, 1))];
  st.views[yesTo(CV, expected(2, 2, 1, LOCKED_AT + 1))] = true;
  save();
  await refused(() => sample(), new RegExp(`the verifier wired now, ${CV}, answers no to this root and envelope\\. A verifier judges both parties' keys as they stood when the order opened`));
  // A contract with no is_root_valid at all.
  delete st.views[`${CV} is_root_valid`];
  save();
  await refused(() => sample(), new RegExp(`the verifier wired now, ${CV}, does not answer is_root_valid \\(the call fails\\)`));
});

test("refused: a payout under the genesis root, and a root the book does not hold", async () => {
  st.txs[TX] = { envelope: unlockTx(AD, "order_chain_id", { root: GENESIS_ROOT }), events: [unlocked(AD)] };
  st.views[`${AD} is_root_accepted --chain_id ${PEER} --root ${GENESIS_ROOT}`] = true;
  st.views[`${CV} is_root_valid`] = true;
  save();
  await refused(() => sample(), /made under the genesis root 5fbf.*never takes it as a sample; nothing was printed/);
  st = chain();
  st.views[`${AD} is_root_accepted --chain_id ${PEER} --root ${ROOT}`] = false;
  save();
  await refused(() => sample(), new RegExp(`AdManager does not hold root ${ROOT} in its book for chain 31337 \\(is_root_accepted is false\\); nothing was printed`));
});

test("refused: not a payout of this escrow from this chain", async () => {
  await refused(() => sample({ escrow: "OrderPortal" }), new RegExp(`is not a direct call of OrderPortal\\.unlock on ${OP} \\(it calls unlock on ${AD}\\)`));
  await refused(() => sample({ peer: "1000002" }), /paid an order from chain 31337, not chain 1000002/);
  st.txs[TX] = { envelope: unlockTx(AD, "order_chain_id", { fn: "lock_for_order" }), events: [unlocked(AD)] };
  save();
  await refused(() => sample(), /is not a direct call of AdManager\.unlock .*it calls lock_for_order/);
  // The payout's event is missing, or is another contract's.
  st.txs[TX] = { envelope: unlockTx(AD, "order_chain_id"), events: [unlocked(OP)] };
  save();
  await refused(() => sample(), /has no ord_unlck event from AdManager for its nullifier/);
  // The escrow holds no record of the order the event names.
  st = chain();
  st.views[`${AD} get_order --order_hash ${ORDER}`] = record({ status: "None", locked_at: 0 });
  save();
  await refused(() => sample(), /AdManager holds no record of order 0d0d.*no opening time/);
});

test("refused: a transaction the RPC does not have, and one that failed", async () => {
  await refused(() => sample({ tx: h(0x12) }), /transaction 1212.* could not be read from the "pb-fake" RPC \(.*not found.*\)\. An RPC keeps transactions for a limited time/);
  st.txs[TX]!.result = { tx_failed: [{ op_inner: { invoke_host_function: "trapped" } }] };
  save();
  await refused(() => sample(), /transaction eeee.* did not succeed \(tx_failed\): nothing was paid by it/);
});

test("refused: malformed arguments", async () => {
  await refused(() => sample({ escrow: "MerkleManager" }), /--escrow is AdManager or OrderPortal/);
  await refused(() => sample({ peer: "0x1" }), /--peer must be a chain id/);
  await refused(() => sample({ tx: "1234" }), /--tx must be a transaction hash/);
  await refused(() => sample({ candidate: DEP }), /--candidate must be a contract id/);
});

test("the genesis root is one definition in this CLI, held to the shared vector the contracts' tests read", () => {
  const parity = JSON.parse(fs.readFileSync(new URL("../../../test-vectors/groth16/parity.json", import.meta.url), "utf8"));
  assert.equal(GENESIS_ROOT, parity.genesis_root);
  assert.equal(GENESIS_ROOT, DEPLOY_GENESIS_ROOT);
});

test("the envelope's layout: one version byte, fixed-width fields, big-endian numbers, then the co-signature", () => {
  const env = rootEnvelope({ settlementSigner: h(1), bridger: h(2), orderHash: h(3), pinnedSlot: 0x01020304, altSlot: 5, openedAt: 0x0a0b0c0d0e0fn, nullifierHash: h(7), side: 1, prevRoot: h(9), cosigData: "aabb" });
  assert.equal(env, "01" + h(1) + h(2) + h(3) + "01020304" + "00000005" + "00000a0b0c0d0e0f" + h(7) + "01" + h(9) + "aabb");
});
