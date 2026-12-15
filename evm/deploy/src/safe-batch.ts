import * as fs from "fs";
import * as path from "path";
import { ethers } from "ethers";

/**
 * Safe Transaction Builder batch files (format "1.0"), for an admin that is a Safe.
 *
 * Shape and checksum follow safe-global/safe-wallet-monorepo `apps/tx-builder`
 * (`src/typings/models.ts`, `src/lib/checksum.ts`). A call whose inputs the builder can parse from
 * strings (`src/utils.ts` `parseInputValue`) carries `contractMethod` + `contractInputsValues`, so
 * signers see decoded fields; anything holding a tuple carries raw `data`.
 */

export interface ContractInput {
  internalType: string;
  name: string;
  type: string;
  components?: ContractInput[];
}

export interface ContractMethod {
  inputs: ContractInput[];
  name: string;
  payable: boolean;
}

export interface BatchTransaction {
  to: string;
  value: string;
  data?: string;
  contractMethod?: ContractMethod;
  contractInputsValues?: Record<string, string>;
}

export interface BatchFile {
  version: "1.0";
  chainId: string;
  createdAt: number;
  meta: {
    name: string;
    description?: string;
    txBuilderVersion?: string;
    createdFromSafeAddress?: string;
    createdFromOwnerAddress?: string;
    checksum?: string;
  };
  transactions: BatchTransaction[];
}

/** One admin call: the contract, the function's ABI fragment, and its arguments as ethers takes them. */
export interface SafeCall {
  to: string;
  fragment: ethers.FunctionFragment;
  args: readonly unknown[];
}

const ELEMENTARY = /^(address|bool|string|bytes([1-9]|[12][0-9]|3[0-2])?|u?int(8|16|24|32|40|48|56|64|72|80|88|96|104|112|120|128|136|144|152|160|168|176|184|192|200|208|216|224|232|240|248|256)?)$/;

/** Whether the builder can take `p` as a string field: an elementary type, or a 1-D array of non-string elementary types. */
export function builderParses(p: ethers.ParamType): boolean {
  if (p.isTuple()) return false;
  if (p.isArray()) {
    const child = p.arrayChildren!;
    return !child.isArray() && !child.isTuple() && child.baseType !== "string" && ELEMENTARY.test(child.type);
  }
  return ELEMENTARY.test(p.type);
}

function inputName(p: ethers.ParamType, i: number): string {
  return p.name || String(i);
}

function fieldValue(p: ethers.ParamType, v: unknown): string {
  if (p.isArray()) return `[${(v as unknown[]).map((x) => fieldValue(p.arrayChildren!, x)).join(",")}]`;
  if (p.baseType === "bool") return v ? "true" : "false";
  if (p.baseType === "address") return ethers.getAddress(String(v));
  if (p.baseType.startsWith("bytes")) return ethers.hexlify(v as ethers.BytesLike);
  if (p.baseType.startsWith("uint") || p.baseType.startsWith("int")) return BigInt(v as ethers.BigNumberish).toString();
  return String(v);
}

function toInput(p: ethers.ParamType): ContractInput {
  const base: ContractInput = { internalType: p.type, name: p.name, type: p.type };
  return p.components ? { ...base, components: p.components.map(toInput) } : base;
}

/** The builder's entry for one call: decoded fields when it can parse them, raw `data` otherwise. */
export function batchTransaction(call: SafeCall): BatchTransaction {
  const to = ethers.getAddress(call.to);
  if (!call.fragment.inputs.every(builderParses)) {
    return { to, value: "0", data: ethers.Interface.from([call.fragment]).encodeFunctionData(call.fragment, call.args) };
  }
  const contractInputsValues: Record<string, string> = {};
  call.fragment.inputs.forEach((p, i) => (contractInputsValues[inputName(p, i)] = fieldValue(p, call.args[i])));
  return {
    to,
    value: "0",
    contractMethod: { inputs: call.fragment.inputs.map(toInput), name: call.fragment.name, payable: call.fragment.payable },
    contractInputsValues,
  };
}

type Json = string | number | boolean | null | Json[] | { [k: string]: Json };

// A port of the builder's serializeJSONObject, quirks included: it is what the app hashes.
function serialize(json: Json): string {
  const s = (v: unknown) => JSON.stringify(v, (_k, x) => (x === undefined ? null : x));
  if (Array.isArray(json)) return `[${json.map(serialize).join(",")}]`;
  if (typeof json === "object" && json !== null) {
    const keys = Object.keys(json).sort();
    return `{${s(keys)}${keys.map((k) => `${serialize(json[k]!)},`).join("")}}`;
  }
  return s(json);
}

/** The builder's checksum: keccak256 of the key-sorted serialisation, `meta.name` nulled and `meta.checksum` removed. */
export function batchChecksum(batch: BatchFile): string {
  const { checksum: _drop, ...meta } = batch.meta;
  return ethers.keccak256(ethers.toUtf8Bytes(serialize({ ...batch, meta: { ...meta, name: null } } as unknown as Json)));
}

export function buildBatch(opts: { chainId: bigint; safe: string; name: string; description?: string; calls: SafeCall[]; createdAt?: number }): BatchFile {
  const batch: BatchFile = {
    version: "1.0",
    chainId: opts.chainId.toString(),
    createdAt: opts.createdAt ?? Date.now(),
    meta: {
      name: opts.name,
      ...(opts.description ? { description: opts.description } : {}),
      createdFromSafeAddress: ethers.getAddress(opts.safe),
      createdFromOwnerAddress: "",
    },
    transactions: opts.calls.map(batchTransaction),
  };
  batch.meta.checksum = batchChecksum(batch);
  return batch;
}

function parseField(p: ethers.ParamType, v: string): unknown {
  if (p.isArray()) {
    const inner = v.trim().replace(/^\[/, "").replace(/\]$/, "").trim();
    return inner === "" ? [] : inner.split(",").map((x) => parseField(p.arrayChildren!, x.trim().replace(/["']/g, "")));
  }
  if (p.baseType === "bool") {
    if (!/^(true|false|1|0)$/i.test(v.trim())) throw new Error(`not a bool: ${v}`);
    return /^(true|1)$/i.test(v.trim());
  }
  if (p.baseType.startsWith("uint") || p.baseType.startsWith("int")) return BigInt(v.trim());
  return v;
}

/** The calldata a batch entry stands for: `data` if set (the builder's own precedence), else the decoded fields encoded. */
export function calldataOf(tx: BatchTransaction): string {
  if (tx.data) return tx.data;
  if (!tx.contractMethod) throw new Error(`batch entry to ${tx.to} has neither data nor contractMethod`);
  const fragment = ethers.FunctionFragment.from({ type: "function", name: tx.contractMethod.name, inputs: tx.contractMethod.inputs, outputs: [] });
  const values = fragment.inputs.map((p, i) => parseField(p, tx.contractInputsValues?.[inputName(p, i)] ?? ""));
  return ethers.Interface.from([fragment]).encodeFunctionData(fragment, values);
}

export function batchDir(): string {
  return process.env.EVM_BATCH_DIR ?? process.cwd();
}

/** Batch files in `dir` for the same Safe and chain. Nothing on disk says whether one was executed. */
export function earlierBatches(safe: string, chainId: bigint, dir = batchDir()): string[] {
  if (!fs.existsSync(dir)) return [];
  return fs
    .readdirSync(dir)
    .filter((f) => f.endsWith(".safe-batch.json"))
    .filter((f) => {
      try {
        const b = JSON.parse(fs.readFileSync(path.join(dir, f), "utf8")) as BatchFile;
        return b.chainId === chainId.toString() && b.meta.createdFromSafeAddress?.toLowerCase() === safe.toLowerCase();
      } catch {
        return false; // not one of ours
      }
    })
    .sort();
}

/** Write `batch` as `<tag>-<chainId>-<ms>[-<safe prefix>].safe-batch.json` in `dir`; returns the path. */
export function writeBatch(batch: BatchFile, tag: string, suffix = "", dir = batchDir()): string {
  fs.mkdirSync(dir, { recursive: true });
  const file = path.join(dir, `${tag}-${batch.chainId}-${batch.createdAt}${suffix}.safe-batch.json`);
  fs.writeFileSync(file, JSON.stringify(batch, null, 2) + "\n");
  return file;
}
