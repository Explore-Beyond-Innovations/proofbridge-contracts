/**
 * Generate proof fixtures for Stellar/Soroban integration tests.
 *
 * Computes the EIP-712 order hash the same way the Stellar contracts do
 * (full 32-byte addresses, not truncated to 20 bytes like EVM).
 *
 * Proofs are Groth16 over BLS12-381 from the gnark events circuit on its development keys
 * (proof_circuits/events-groth16, `pbprove`); the verifier's VK is read from
 * test-vectors/groth16/parity.json.
 *
 * Produces binary files that Rust tests load via include_bytes!:
 *   - event_claim_{2,3,4,5}.bin / public_inputs_event_{2,3,4,5}.bin (event claims, same circuit)
 *   - proof_bridger.bin          (384 bytes)
 *   - proof_ad_creator.bin       (384 bytes)
 *   - public_inputs_bridger.bin  (128 bytes)
 *   - public_inputs_ad_creator.bin (128 bytes)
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

type Proved = { proof: Buffer; root: string };

// abi.decode(out, (bytes, bytes32[])): the proof and its root (public input 2).
function decodeProof(out: string): Proved {
  const [proof, pub] = AbiCoder.defaultAbiCoder().decode(["bytes", "bytes32[]"], out);
  return { proof: Buffer.from(proof.replace(/^0x/, ""), "hex"), root: pub[2] };
}

// A deposit proof in a one-leaf tree (the side-bound root an escrow's first append makes).
function depositProof(nullifier: string, orderHash: string, isAd: boolean, secret: string): Proved {
  return decodeProof(pbprove("deposit", nullifier, orderHash, String(isAd), secret, orderHash));
}

// A secret-free event claim: `subject`'s leaf under `domain`.
function eventProof(domain: number, subject: string): Proved {
  return decodeProof(pbprove("event", String(domain), subject));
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

// Build public_inputs bytes (128 bytes)
function buildPublicInputs(
  nullifierHash: string,
  orderHashMod: string,
  targetRoot: string,
  chainFlag: number
): Buffer {
  const buf = Buffer.alloc(128);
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

  // ----- Nullifiers and deposit proofs, each in a one-leaf side-bound tree -----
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

  const bridgerPubInputs = buildPublicInputs(bridgerNullifier, orderHashMod, orderRoot, 1);
  const adCreatorPubInputs = buildPublicInputs(adCreatorNullifier, orderHashMod, adRoot, 0);

  console.log("\nWriting fixtures to:", OUTPUT_DIR);
  fs.writeFileSync(path.join(OUTPUT_DIR, "proof_bridger.bin"), bridger1.proof);
  fs.writeFileSync(path.join(OUTPUT_DIR, "proof_ad_creator.bin"), adCreator0.proof);
  fs.writeFileSync(path.join(OUTPUT_DIR, "public_inputs_bridger.bin"), bridgerPubInputs);
  fs.writeFileSync(path.join(OUTPUT_DIR, "public_inputs_ad_creator.bin"), adCreatorPubInputs);

  // The UltraHonk VK stays for the Honk verifier's negative-vector test only, while that verifier ships.
  const vkSrc = path.resolve(__dirname, "../../../../proof_circuits/events-noir/target/vk");
  if (fs.existsSync(vkSrc)) fs.copyFileSync(vkSrc, path.join(OUTPUT_DIR, "vk"));

  // ----- Event claims: the same order's leaf under each event domain, no secret -----
  const eventRoots: Record<string, string> = {};
  // 5 = FORFEIT (2.3g): the primary's BridgerForfeit ruling, the one dispute outcome the follower
  // acts on differently from a cancel.
  for (const domain of [2, 3, 4, 5]) {
    console.log(`Generating event claim (domain ${domain})...`);
    const claim = eventProof(domain, orderHash);
    fs.writeFileSync(path.join(OUTPUT_DIR, `event_claim_${domain}.bin`), claim.proof);
    fs.writeFileSync(
      path.join(OUTPUT_DIR, `public_inputs_event_${domain}.bin`),
      buildPublicInputs("0x0", orderHashMod, claim.root, domain)
    );
    eventRoots[domain] = claim.root;
  }

  // ----- 2.5c: a CANCEL claim bound to a DIFFERENT order (the subject shifted by one) -----
  {
    const hashBig = BigInt(orderHashMod);
    const foreignMod = hex32(hashBig > 1n ? hashBig - 1n : hashBig + 1n);
    console.log("Generating FOREIGN event claim (domain 2, shifted subject)...");
    const claim = eventProof(2, foreignMod);
    fs.writeFileSync(path.join(OUTPUT_DIR, "event_claim_2_foreign.bin"), claim.proof);
    eventRoots["2foreign"] = claim.root;
  }

  // ----- 2.1b: a registration leaf (domain 4) for the vector maker's account + key -----
  // Subject = keccak256(TAG ‖ dstChainId ‖ dstRegistryId ‖ account32 ‖ keyCommitment ‖ epoch),
  // every field 32 bytes (proofbridge_core::cross_contract::registration_subject /
  // RegistrationSubject.sol), minted for the vectors' Stellar registry at epoch 0.
  console.log("Generating registration claim (domain 4)...");
  const blsVectors = JSON.parse(
    fs.readFileSync(path.resolve(__dirname, "../../../test-vectors/bls-encodings.json"), "utf8")
  );
  const regVec = blsVectors.registration.makerOnStellarTestnet;
  const regChain = blsVectors.chains.stellarTestnet;
  const regTag = keccak256(Buffer.from("ProofBridge.BLSKeyRegistry.RegistrationLeaf.v1"));
  const regChainId = Buffer.from(BigInt(regChain.chainId).toString(16).padStart(64, "0"), "hex");
  const regRegistryId = hexToBytes32(regChain.registryId);
  const regAccount = hexToBytes32(regVec.account);
  const regCommitment = hexToBytes32(regVec.commitment);
  const regEpoch = Buffer.alloc(32, 0);
  const regSubject =
    "0x" +
    keccak256(
      Buffer.concat([regTag, regChainId, regRegistryId, regAccount, regCommitment, regEpoch])
    ).toString("hex");
  const regSubjectMod = modOrderHash(regSubject);
  const regClaim = eventProof(4, regSubject);
  fs.writeFileSync(path.join(OUTPUT_DIR, "registration_claim.bin"), regClaim.proof);
  fs.writeFileSync(
    path.join(OUTPUT_DIR, "public_inputs_registration.bin"),
    buildPublicInputs("0x0", regSubjectMod, regClaim.root, 4)
  );
  const registration = {
    dstChainId: regChain.chainId,
    dstRegistryId: regChain.registryId,
    account: regVec.account,
    blsCommitment: "0x" + regCommitment.toString("hex"),
    epoch: "0",
    subject: regSubject,
    subjectMod: regSubjectMod,
    root: regClaim.root,
  };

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
  console.log("Generating fee-variant SETTLED claim (domain 3)...");
  const feeSettled = eventProof(3, feeHash);
  fs.writeFileSync(path.join(OUTPUT_DIR, "event_claim_3_fees.bin"), feeSettled.proof);
  console.log("Generating fee-variant CANCEL claim (domain 2)...");
  const feeCancel = eventProof(2, feeHash);
  fs.writeFileSync(path.join(OUTPUT_DIR, "event_claim_2_fees.bin"), feeCancel.proof);
  const fees = {
    lpFeeBps: FEE_LP,
    protocolFeeBps: FEE_PROTOCOL,
    orderHash: feeHash,
    orderRoot: feeProof.root,
    bridgerNullifier: feeNullifier,
    settledRoot: feeSettled.root,
    cancelRoot: feeCancel.root,
  };

  // Write test params (Stellar strkey addresses for display, used by Rust tests)
  const testParams = {
    secret: secretHex,
    orderHash,
    orderHashMod,
    adRoot,
    orderRoot,
    eventRoots,
    fees,
    registration,
    bridgerNullifier,
    adCreatorNullifier,
    elementIndex: 1,
    width: 1,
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
