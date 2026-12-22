import * as http from "http";
import type { AddressInfo } from "net";

// A hosted node in front of Anvil: every call is passed on, except an `eth_getLogs` over more than
// `maxBlocks` blocks, which is refused the way providers refuse it. Each log query is recorded.

export interface CappedRpc {
  url: string;
  /** The block span of each `eth_getLogs` asked, refused or not, in order. */
  spans: number[];
  refused: number;
  /** The lowest block any accepted log query reached. */
  lowest: number;
  stop(): void;
}

async function rpc(url: string, body: unknown): Promise<any> {
  const r = await fetch(url, { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify(body) });
  return r.json();
}

export async function startCappedRpc(upstream: string, maxBlocks: number): Promise<CappedRpc> {
  const out: CappedRpc = { url: "", spans: [], refused: 0, lowest: Infinity, stop: () => server.close() };
  const one = async (req: { id: unknown; method: string; params?: any[] }) => {
    if (req.method === "eth_getLogs") {
      const f = req.params?.[0] ?? {};
      const head = async () => Number((await rpc(upstream, { jsonrpc: "2.0", id: 1, method: "eth_blockNumber", params: [] })).result);
      const at = async (b: unknown) => (typeof b === "string" && b.startsWith("0x") ? Number(b) : b === "earliest" ? 0 : await head());
      const from = await at(f.fromBlock);
      const span = (await at(f.toBlock)) - from + 1;
      out.spans.push(span);
      if (span > maxBlocks) {
        out.refused++;
        return { jsonrpc: "2.0", id: req.id, error: { code: -32005, message: `query exceeds max block range ${maxBlocks}` } };
      }
      out.lowest = Math.min(out.lowest, from);
    }
    return rpc(upstream, req);
  };
  const server = http.createServer((req, res) => {
    let body = "";
    req.on("data", (c) => (body += c));
    req.on("end", async () => {
      const parsed = JSON.parse(body);
      const answer = Array.isArray(parsed) ? await Promise.all(parsed.map(one)) : await one(parsed);
      res.writeHead(200, { "content-type": "application/json" });
      res.end(JSON.stringify(answer));
    });
  });
  await new Promise<void>((r) => server.listen(0, "127.0.0.1", r));
  out.url = `http://127.0.0.1:${(server.address() as AddressInfo).port}`;
  return out;
}
