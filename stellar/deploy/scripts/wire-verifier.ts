// The setter `link` uses for a root verifier, for one escrow, for scripts/verifier-sample-drill.sh:
// it reads the escrow's sample from the environment (VERIFIER_SAMPLE_<ESCROW>_<peer>) exactly as
// `link` does. Under the timelock it proposes; the proposal's id is printed.
//
//   tsx scripts/wire-verifier.ts <manifest> <AdManager|OrderPortal> <peer> <verifier C...>
import { readFileSync } from "fs";
import { Acting, readView } from "../src/stellar-cli.js";
import { stellarEscrowChain } from "../src/escrow-chain.js";
import { timelockedOf } from "../src/timelock.js";

const [manifest, name, peer, verifier] = process.argv.slice(2);
const m = JSON.parse(readFileSync(manifest!, "utf8"));
const escrow = m.contracts[name === "AdManager" ? "adManager" : "orderPortal"].address as string;
const acting = new Acting([], "wire-verifier", timelockedOf(m.contracts));
const sent = stellarEscrowChain(acting, readView).setRootVerifier(escrow, name!, peer!, verifier!);
console.log(sent ? "sent" : `proposed ${acting.pending[0]?.id ?? ""}`);
