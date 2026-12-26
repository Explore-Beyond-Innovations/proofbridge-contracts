#!/usr/bin/env -S tsx
// Test-only (fund-drill.sh): write a peer manifest for a chain that does not exist, so `link` can
// wire a real route on a local network with no second chain. Its contract addresses are random;
// its one token carries the local native token's pairKey. Same env and VK as the local manifest.
//
//   tsx scripts/stand-in-peer.ts <local-manifest> <peer-manifest-out> <peer chain id>
import * as fs from "fs";
import { randomBytes } from "crypto";
import { StrKey } from "@stellar/stellar-sdk";
import { buildManifest } from "../src/manifest.js";

const [local, out, peerId] = process.argv.slice(2);
if (!local || !out || !peerId) throw new Error("stand-in-peer: <local-manifest> <peer-manifest-out> <peer chain id>");
const m = JSON.parse(fs.readFileSync(local, "utf8"));
const native = m.tokens.find((t: { kind: string }) => t.kind === "NATIVE");
if (!native) throw new Error("stand-in-peer: the local manifest has no native token; run deploy-test-tokens first");
const c = () => StrKey.encodeContract(randomBytes(32));
const peer = buildManifest({
  chainName: `stand-in-${peerId}`, chainId: BigInt(peerId), env: m.meta.env, commit: "unknown", deployer: m.meta.deployer,
  vk: { vkSha256: m.meta.vkSha256 },
  contracts: { verifier: c(), merkleManager: c(), wNativeToken: c(), adManager: c(), orderPortal: c() },
  tokens: [{ pairKey: native.pairKey, symbol: "pXLM", name: "stand-in peer token", contractId: c(), kind: "SEP41", decimals: native.decimals }],
});
fs.writeFileSync(out, JSON.stringify(peer, null, 2));
