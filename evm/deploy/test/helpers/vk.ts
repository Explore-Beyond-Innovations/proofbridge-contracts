import * as fs from "fs";
import * as path from "path";
import { evmRoot } from "../../src/common.js";

// The parity file's VK and proofs: the DevSeed key EventsGroth16Vk.sol bakes.
export const PARITY = JSON.parse(fs.readFileSync(path.join(evmRoot(), "..", "test-vectors", "groth16", "parity.json"), "utf8"));

/** Writes the bundle-shaped vk.json (the parity file's vk_soroban) to `file`; returns the path. */
export function writeVk(file: string, vk: unknown = PARITY.vk_soroban): string {
  fs.writeFileSync(file, JSON.stringify(vk));
  return file;
}
