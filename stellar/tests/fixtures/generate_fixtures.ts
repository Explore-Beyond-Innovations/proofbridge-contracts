/**
 * Generate proof fixtures for Stellar/Soroban integration tests.
 *
 * Computes the EIP-712 order hash the same way the Stellar contracts do
 * (full 32-byte addresses, not truncated to 20 bytes like EVM).
 *
 * Proofs are Groth16 over BLS12-381 from the gnark linked-root events circuit on its development
 * keys (proof_circuits/events-groth16). `linkprove/` is pbprove's deposit with the genesis entry
 * put first, as every chain's tree has it. The verifier's VK is read from fixtures/parity.json,
 * a copy this script makes of test-vectors/groth16/parity.json (or of PB_PARITY).
 *
 * Produces binary files that Rust tests load via include_bytes!:
 *   - proof_bridger.bin          (384 bytes)
 *   - proof_ad_creator.bin       (384 bytes)
 *   - public_inputs_bridger.bin  (160 bytes)
 *   - public_inputs_ad_creator.bin (160 bytes)
 *   - proof_*_b*.bin             a second order in the same tree, linked to the first order's
 *                                root or to the genesis root
 *   - parity.json                the circuit's vectors and VK
 *   - test_params.json           (JSON with all test parameters)
 *
 * Run from tests/fixtures:
 *   npx tsx generate_fixtures.ts
 */

import { AbiCoder, keccak256 as ethersKeccak256 } from "ethers";
import { execFileSync } from "child_process";
import * as fs from "fs";
import * as path from "path";

// ---------- constants ----------

// The gnark prover (the monorepo layout: proof_circuits beside contracts).
const PROVER_DIR = path.resolve(__dirname, "../../../../proof_circuits/events-groth16");
// The genesis-first prover: its go.mod points at PROVER_DIR.
const LINKPROVE_DIR = path.resolve(__dirname, "linkprove");
// The circuit's vectors and VK the Rust tests read.
const PARITY_SRC =
  process.env.PB_PARITY ?? path.resolve(__dirname, "../../../test-vectors/groth16/parity.json");
// BLS12-381 scalar field order r: the escrows reduce order hashes mod r.
const R = BigInt("0x73eda753299d7d483339d80809a1d80553bda402fffe5bfeffffffff00000001");

const OUTPUT_DIR = path.resolve(__dirname);

// ---------- Stellar strkey encoding ----------

const BASE32_ALPHABET = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";

function base32Encode(data: Uint8Array): string {
  let bits = 0;
  let value = 0;
  let result = "";
  for (const byte of data) {
    value = (value << 8) | byte;
    bits += 8;
    while (bits >= 5) {
      result += BASE32_ALPHABET[(value >>> (bits - 5)) & 0x1f];
      bits -= 5;
    }
  }
  if (bits > 0) {
    result += BASE32_ALPHABET[(value << (5 - bits)) & 0x1f];
  }
  return result;
}

function crc16xmodem(data: Uint8Array): number {
  let crc = 0x0000;
  for (const byte of data) {
    crc ^= byte << 8;
    for (let i = 0; i < 8; i++) {
      if (crc & 0x8000) {
        crc = ((crc << 1) ^ 0x1021) & 0xffff;
      } else {
        crc = (crc << 1) & 0xffff;
      }
    }
  }
  return crc;
}

// Stellar strkey version bytes
const STRKEY_ED25519_PUBLIC = 6 << 3; // 48 → 'G' prefix
const STRKEY_CONTRACT = 2 << 3;       // 16 → 'C' prefix

function encodeStrkey(versionByte: number, payload: Buffer): string {
  const body = Buffer.concat([Buffer.from([versionByte]), payload]);
  const checksum = crc16xmodem(body);
  const full = Buffer.concat([body, Buffer.from([checksum & 0xff, (checksum >> 8) & 0xff])]);
  return base32Encode(full);
}

/** Encode 32-byte hex as Stellar G... (ed25519 public key) address */
function toStellarAccountAddress(hex32: string): string {
  return encodeStrkey(STRKEY_ED25519_PUBLIC, hexToBytes32(hex32));
}

/** Encode 32-byte hex as Stellar C... (contract) address */
function toStellarContractAddress(hex32: string): string {
  return encodeStrkey(STRKEY_CONTRACT, hexToBytes32(hex32));
}

// ---------- EIP-712 constants (matching proofbridge-core/src/eip712.rs) ----------

// keccak256("EIP712Domain(string name,string version)")
const DOMAIN_TYPEHASH_MIN = keccak256(
  Buffer.from("EIP712Domain(string name,string version)")
);
// keccak256("Proofbridge")
const NAME_HASH = keccak256(Buffer.from("Proofbridge"));
// keccak256("1")
const VERSION_HASH = keccak256(Buffer.from("1"));
// keccak256 of the 19-field order type string (test-vectors/order-hash-v2.json)
const ORDER_TYPEHASH = keccak256(
  Buffer.from(
    "Order(bytes32 orderChainToken,bytes32 adChainToken,uint256 amount,bytes32 bridger,uint256 orderChainId,bytes32 orderPortal,bytes32 orderRecipient,uint256 adChainId,bytes32 adManager,string adId,bytes32 adCreator,bytes32 adRecipient,uint256 salt,uint8 orderDecimals,uint8 adDecimals,uint256 deadline,bytes32 adSettlementSigner,uint16 lpFeeBps,uint16 protocolFeeBps)"
  )
);

// ---------- helpers ----------

function keccak256(data: Buffer): Buffer {
  // ethers keccak256 returns hex string, convert to Buffer
  return Buffer.from(
    ethersKeccak256(data).replace(/^0x/, ""),
    "hex"
  );
}

function hex32(x: bigint): string {
  return "0x" + x.toString(16).padStart(64, "0");
}

// The order hash reduced mod r, as the escrows' field_mod does.
function modOrderHash(orderHash: string): string {
  return hex32(BigInt(orderHash) % R);
}

function pbprove(...args: string[]): string {
  return execFileSync("go", ["run", "./cmd/pbprove", ...args], {
    cwd: PROVER_DIR,
    encoding: "utf8",
    maxBuffer: 1 << 24,
  }).trim();
}

/** The first 16 bytes of keccak256(maker ‖ salt) as a version-8 UUID. */
function deriveAdId(makerHex: string, saltHex: string): string {
  const h = Buffer.from(ethersKeccak256(makerHex + saltHex.slice(2)).slice(2), "hex").subarray(0, 16);
  h[6] = (h[6]! & 0x0f) | 0x80;
  h[8] = (h[8]! & 0x3f) | 0x80;
  return h.toString("hex").replace(/^(.{8})(.{4})(.{4})(.{4})(.{12})$/, "$1-$2-$3-$4-$5");
}

function linkprove(...args: string[]): string {
  return execFileSync("go", ["run", ".", ...args], {
    cwd: LINKPROVE_DIR,
    encoding: "utf8",
    maxBuffer: 1 << 24,
  }).trim();
}

type Proved = { proof: Buffer; root: string; prevRoot: string };

// abi.decode(out, (bytes, bytes32[])): the proof, its root (public input 2) and the older root it
// links to (public input 4).
function decodeProof(out: string): Proved {
  const [proof, pub] = AbiCoder.defaultAbiCoder().decode(["bytes", "bytes32[]"], out);
  if (pub.length !== 5) throw new Error(`the prover returned ${pub.length} public inputs, not 5`);
  return { proof: Buffer.from(proof.replace(/^0x/, ""), "hex"), root: pub[2], prevRoot: pub[4] };
}

// A deposit proof in the tree [genesis, leaves...] (all on the claimed side). `prev` is the width
// of the older root, genesis included; left out, it is every entry before the claimed one.
function depositProof(
  nullifier: string,
  orderHash: string,
  isAd: boolean,
  secret: string,
  leaves: string[] = [orderHash],
  prev?: number
): Proved {
  const flag = prev === undefined ? [] : ["--prev", String(prev)];
  return decodeProof(
    linkprove("deposit", ...flag, nullifier, orderHash, String(isAd), secret, ...leaves)
  );
}

// (domain-0 nullifier = the maker's, domain-1 nullifier = the bridger's) for a fixed secret.
function nullifiers(orderHash: string, secret: string): { d0: string; d1: string } {
  const [d0, d1] = AbiCoder.defaultAbiCoder().decode(
    ["bytes32", "bytes32", "bytes32"],
    pbprove("nullifiers", orderHash, secret)
  );
  return { d0, d1 };
}


function hexToBytes32(hex: string): Buffer {
  const clean = hex.replace(/^0x/i, "").padStart(64, "0");
  return Buffer.from(clean, "hex");
}

// ABI encode address: full 32 bytes (Stellar-compatible, NOT truncated to 20 bytes)
function abiEncodeAddress(bytes32Hex: string): Buffer {
  return hexToBytes32(bytes32Hex);
}

// ABI encode uint256: u128 → 32 bytes big-endian
function abiEncodeUint256(value: bigint): Buffer {
  const buf = Buffer.alloc(32, 0);
  const hex = value.toString(16).padStart(64, "0");
  Buffer.from(hex, "hex").copy(buf);
  return buf;
}

// Compute EIP-712 domain separator (minimal: name + version only)
function domainSeparator(): Buffer {
  const data = Buffer.concat([DOMAIN_TYPEHASH_MIN, NAME_HASH, VERSION_HASH]);
  return keccak256(data);
}

// Compute struct hash for Order (matching Stellar contract's eip712.rs)
function structHashOrder(params: {
  orderChainToken: string;
  adChainToken: string;
  amount: bigint;
  bridger: string;
  orderChainId: bigint;
  orderPortal: string;
  orderRecipient: string;
  adChainId: bigint;
  adManager: string;
  adId: string;
  adCreator: string;
  adRecipient: string;
  salt: bigint;
  orderDecimals: number;
  adDecimals: number;
  deadline: bigint;
  adSettlementSigner: string;
  lpFeeBps: number;
  protocolFeeBps: number;
}): Buffer {
  const data = Buffer.concat([
    ORDER_TYPEHASH,
    abiEncodeAddress(params.orderChainToken),
    abiEncodeAddress(params.adChainToken),
    abiEncodeUint256(params.amount),
    abiEncodeAddress(params.bridger),
    abiEncodeUint256(params.orderChainId),
    abiEncodeAddress(params.orderPortal),
    abiEncodeAddress(params.orderRecipient),
    abiEncodeUint256(params.adChainId),
    abiEncodeAddress(params.adManager),
    keccak256(Buffer.from(params.adId)),
    abiEncodeAddress(params.adCreator),
    abiEncodeAddress(params.adRecipient),
    abiEncodeUint256(params.salt),
    abiEncodeUint256(BigInt(params.orderDecimals)),
    abiEncodeUint256(BigInt(params.adDecimals)),
    abiEncodeUint256(params.deadline),
    abiEncodeAddress(params.adSettlementSigner),
    abiEncodeUint256(BigInt(params.lpFeeBps)),
    abiEncodeUint256(BigInt(params.protocolFeeBps)),
  ]);
  return keccak256(data);
}

// Compute EIP-712 typed data hash
function hashTypedDataV4(structHash: Buffer): Buffer {
  const prefix = Buffer.from([0x19, 0x01]);
  const data = Buffer.concat([prefix, domainSeparator(), structHash]);
  return keccak256(data);
}

// Build public_inputs bytes (160 bytes)
function buildPublicInputs(
  nullifierHash: string,
  orderHashMod: string,
  targetRoot: string,
  chainFlag: number,
  prevRoot: string
): Buffer {
  const buf = Buffer.alloc(160);
  hexToBytes32(prevRoot).copy(buf, 128);
  hexToBytes32(nullifierHash).copy(buf, 0);
  hexToBytes32(orderHashMod).copy(buf, 32);
  hexToBytes32(targetRoot).copy(buf, 64);
  const flagBuf = Buffer.alloc(32, 0);
  flagBuf[31] = chainFlag;
  flagBuf.copy(buf, 96);
  return buf;
}

// ---------- main ----------

async function main() {
  // ----- Test Parameters -----
  // Deterministic secret
  const secretHex =
    "0x220397148885a7c7651c5862e1583322f68c2f0ea26945c0d2a5faa8e5941820";

  // Deterministic 32-byte addresses (used in both fixture generator and Rust test)
  // Raw hex is used for EIP-712 hashing; Stellar strkey is used in JSON output
  const adManagerHex = "0x" + "a1".repeat(32);   // ad-manager contract
  const orderPortalHex = "0x" + "b2".repeat(32); // order-portal contract

  // Token hex (contracts → C... addresses)
  const orderChainTokenHex = "0x" + "c3".repeat(32);
  const adChainTokenHex = "0x" + "d4".repeat(32);

  // User hex (ed25519 keys → G... addresses)
  const bridgerHex = "0x" + "e5".repeat(32);
  const orderRecipientHex = "0x" + "f6".repeat(32);
  const adCreatorHex = "0x" + "17".repeat(32);
  const adRecipientHex = "0x" + "28".repeat(32);

  // Stellar strkey addresses for JSON output
  const adManagerAddr = toStellarContractAddress(adManagerHex);
  const orderPortalAddr = toStellarContractAddress(orderPortalHex);
  const orderChainToken = toStellarContractAddress(orderChainTokenHex);
  const adChainToken = toStellarContractAddress(adChainTokenHex);
  const bridger = toStellarAccountAddress(bridgerHex);
  const orderRecipient = toStellarAccountAddress(orderRecipientHex);
  const adCreator = toStellarAccountAddress(adCreatorHex);
  const adRecipient = toStellarAccountAddress(adRecipientHex);
  const amount = BigInt(1000000);
  const orderChainId = BigInt(1);
  const adChainId = BigInt(2);
  // The ad manager derives the id from the maker and a salt (`proofbridge_core::ad_id`).
  const adSalt = ethersKeccak256(Buffer.from("test-ad-1"));
  const adId = deriveAdId(adCreatorHex, adSalt);
  const salt = BigInt(12345);
  const orderDecimals = 7;
  const adDecimals = 7;
  const deadline = BigInt(4102444800); // 2100-01-01
  // A split case: the settlement signer is not the custody address (ad_creator), the only shape
  // in which a wrong envelope slot shows.
  const adSettlementSignerHex = "0x" + "39".repeat(32);
  const adSettlementSigner = toStellarAccountAddress(adSettlementSignerHex);

  // ----- Compute order hash using Stellar-compatible EIP-712 -----
  // Ad-manager computes: hash_order(params, config.chain_id, contract_address_to_bytes32)
  //   where config.chain_id = adChainId, contract_address = adManagerAddr
  // The struct hash uses: orderChainId, srcOrderPortal(=orderPortalAddr), adChainId, adManager(=adManagerAddr)
  // Raw hex addresses for EIP-712 hashing (must match contract's hash computation)
  const orderParamsHex = {
    orderChainToken: orderChainTokenHex,
    adChainToken: adChainTokenHex,
    amount,
    bridger: bridgerHex,
    orderChainId,
    orderPortal: orderPortalHex,
    orderRecipient: orderRecipientHex,
    adChainId,
    adManager: adManagerHex,
    adId,
    adCreator: adCreatorHex,
    adRecipient: adRecipientHex,
    salt,
    orderDecimals,
    adDecimals,
    deadline,
    adSettlementSigner: adSettlementSignerHex,
    lpFeeBps: 0,
    protocolFeeBps: 0,
  };

  const structHash = structHashOrder(orderParamsHex);
  const orderHashBuf = hashTypedDataV4(structHash);
  const orderHash = "0x" + orderHashBuf.toString("hex");
  console.log("Order hash (Stellar-compatible):", orderHash);

  const orderHashMod = modOrderHash(orderHash);
  console.log("Order hash (mod r):", orderHashMod);

  // ----- Nullifiers and deposit proofs, each in the tree [genesis, this order] -----
  const genesisRoot = linkprove("genesis");
  console.log("Genesis root:", genesisRoot);
  // leaf domain 1 = the ORDER chain's leaf (the bridger unlocks on the ad chain, chain_flag 1);
  // leaf domain 0 = the AD chain's leaf (the maker unlocks on the order chain, chain_flag 0).
  const { d0: adCreatorNullifier, d1: bridgerNullifier } = nullifiers(orderHash, secretHex);
  console.log("Generating bridger proof (chain_flag=1)...");
  const bridger1 = depositProof(bridgerNullifier, orderHash, true, secretHex);
  console.log("Generating ad creator proof (chain_flag=0)...");
  const adCreator0 = depositProof(adCreatorNullifier, orderHash, false, secretHex);
  const orderRoot = bridger1.root;
  const adRoot = adCreator0.root;
  console.log("Ad root (domain 0):", adRoot);
  console.log("Order root (domain 1):", orderRoot);

  for (const p of [bridger1, adCreator0]) {
    if (p.prevRoot !== genesisRoot) throw new Error("the first order must link to the genesis root");
  }
  const bridgerPubInputs = buildPublicInputs(bridgerNullifier, orderHashMod, orderRoot, 1, genesisRoot);
  const adCreatorPubInputs = buildPublicInputs(adCreatorNullifier, orderHashMod, adRoot, 0, genesisRoot);

  console.log("\nWriting fixtures to:", OUTPUT_DIR);
  fs.writeFileSync(path.join(OUTPUT_DIR, "proof_bridger.bin"), bridger1.proof);
  fs.writeFileSync(path.join(OUTPUT_DIR, "proof_ad_creator.bin"), adCreator0.proof);
  fs.writeFileSync(path.join(OUTPUT_DIR, "public_inputs_bridger.bin"), bridgerPubInputs);
  fs.writeFileSync(path.join(OUTPUT_DIR, "public_inputs_ad_creator.bin"), adCreatorPubInputs);

  // The UltraHonk VK stays for the Honk verifier's negative-vector test only, while that verifier ships.
  const vkSrc = path.resolve(__dirname, "../../../../proof_circuits/events-noir/target/vk");
  if (fs.existsSync(vkSrc)) fs.copyFileSync(vkSrc, path.join(OUTPUT_DIR, "vk"));

  // ----- The same order at the launch fee split (30 / 20): the fee rides in the hash -----
  const FEE_LP = 30;
  const FEE_PROTOCOL = 20;
  const feeHash =
    "0x" +
    hashTypedDataV4(
      structHashOrder({ ...orderParamsHex, lpFeeBps: FEE_LP, protocolFeeBps: FEE_PROTOCOL })
    ).toString("hex");
  const { d1: feeNullifier } = nullifiers(feeHash, secretHex);
  console.log("Generating fee-variant bridger proof...");
  const feeProof = depositProof(feeNullifier, feeHash, true, secretHex);
  fs.writeFileSync(path.join(OUTPUT_DIR, "proof_bridger_fees.bin"), feeProof.proof);
  const fees = {
    lpFeeBps: FEE_LP,
    protocolFeeBps: FEE_PROTOCOL,
    orderHash: feeHash,
    orderRoot: feeProof.root,
    bridgerNullifier: feeNullifier,
  };

  // ----- A second order (another salt) in the same tree: [genesis, first, second] -----
  // Its proof links either to the first order's root (width 2) or to the genesis root (width 1).
  const SALT_B = BigInt(12346);
  const hashB =
    "0x" + hashTypedDataV4(structHashOrder({ ...orderParamsHex, salt: SALT_B })).toString("hex");
  const nB = nullifiers(hashB, secretHex);
  console.log("Generating the second order's linked proofs...");
  const both = [orderHash, hashB];
  const bFromFirst = depositProof(nB.d1, hashB, true, secretHex, both, 2);
  const bFromGenesis = depositProof(nB.d1, hashB, true, secretHex, both, 1);
  const bAdFromFirst = depositProof(nB.d0, hashB, false, secretHex, both, 2);
  const bAdFromGenesis = depositProof(nB.d0, hashB, false, secretHex, both, 1);
  if (bFromFirst.prevRoot !== orderRoot || bAdFromFirst.prevRoot !== adRoot) {
    throw new Error("the second order's older root must be the first order's root");
  }
  if (bFromGenesis.prevRoot !== genesisRoot || bAdFromGenesis.prevRoot !== genesisRoot) {
    throw new Error("the genesis-linked proofs must name the genesis root");
  }
  fs.writeFileSync(path.join(OUTPUT_DIR, "proof_bridger_b.bin"), bFromFirst.proof);
  fs.writeFileSync(path.join(OUTPUT_DIR, "proof_bridger_b_genesis.bin"), bFromGenesis.proof);
  fs.writeFileSync(path.join(OUTPUT_DIR, "proof_ad_creator_b.bin"), bAdFromFirst.proof);
  fs.writeFileSync(path.join(OUTPUT_DIR, "proof_ad_creator_b_genesis.bin"), bAdFromGenesis.proof);
  const second = {
    salt: SALT_B.toString(),
    orderHash: hashB,
    orderRoot: bFromFirst.root,
    adRoot: bAdFromFirst.root,
    bridgerNullifier: nB.d1,
    adCreatorNullifier: nB.d0,
  };

  fs.copyFileSync(PARITY_SRC, path.join(OUTPUT_DIR, "parity.json"));

  // Write test params (Stellar strkey addresses for display, used by Rust tests)
  const testParams = {
    secret: secretHex,
    orderHash,
    orderHashMod,
    adRoot,
    orderRoot,
    fees,
    genesisRoot,
    second,
    bridgerNullifier,
    adCreatorNullifier,
    elementIndex: 2,
    width: 2,
    // Contract addresses (Stellar C... format, must match register_at in Rust test)
    contractAddresses: {
      adManager: adManagerAddr,
      orderPortal: orderPortalAddr,
    },
    // Order params (Stellar addresses: C... for contracts/tokens, G... for users)
    orderParams: {
      orderChainToken,
      adChainToken,
      amount: amount.toString(),
      bridger,
      orderChainId: orderChainId.toString(),
      orderPortal: orderPortalAddr,
      orderRecipient,
      adChainId: adChainId.toString(),
      adManager: adManagerAddr,
      adId,
      adSalt,
      adCreator,
      adRecipient,
      salt: salt.toString(),
      orderDecimals,
      adDecimals,
      deadline: deadline.toString(),
      adSettlementSigner,
      lpFeeBps: 0,
      protocolFeeBps: 0,
    },
    chainIds: {
      orderChainId: Number(orderChainId),
      adChainId: Number(adChainId),
    },
  };

  fs.writeFileSync(
    path.join(OUTPUT_DIR, "test_params.json"),
    JSON.stringify(testParams, null, 2)
  );

  console.log("\nFixtures generated successfully!");
  console.log("  proof_bridger.bin:", bridger1.proof.length, "bytes");
  console.log("  proof_ad_creator.bin:", adCreator0.proof.length, "bytes");
  console.log("  public_inputs_bridger.bin:", bridgerPubInputs.length, "bytes");
  console.log(
    "  public_inputs_ad_creator.bin:",
    adCreatorPubInputs.length,
    "bytes"
  );
  process.exit(0);
}

main().catch((err) => {
  console.error("Error generating fixtures:", err);
  process.exit(1);
});
