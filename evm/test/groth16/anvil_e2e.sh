#!/usr/bin/env bash
# Deploys EventsGroth16Verifier to a Prague Anvil (anvil --hardfork prague -p $PORT) and checks every fixture proof
# in real transactions: eth_call, eth_estimateGas, a sent tx, the pairing call's gas from a trace; then a wrong root.
set -euo pipefail
cd "$(dirname "$0")/../.."
# Builds only the verifier (the full tree needs node_modules and the via-IR escrows).
export FOUNDRY_SRC=src/verifiers FOUNDRY_TEST=test/groth16 FOUNDRY_SCRIPT=test/groth16
RPC=${RPC:-http://127.0.0.1:8645}
KEY=0xac0974bec39a17e36ba4a6b4d238ff944bacb478cbed5efcae784d7bf4f2ff80 # anvil dev account 0 (public test key)
F=../test-vectors/groth16/parity.json
ADDR=$(forge create src/verifiers/EventsGroth16Verifier.sol:EventsGroth16Verifier --rpc-url "$RPC" --private-key "$KEY" --broadcast --json | jq -r .deployedTo)
echo "verifier=$ADDR code_bytes=$(( ($(cast code "$ADDR" --rpc-url "$RPC" | wc -c) - 3) / 2 ))"
SIG="verify(bytes,bytes32[])"
for i in 0 1 2 3 4; do
  name=$(jq -r ".proofs[$i].name" $F)
  proof=0x$(jq -r ".proofs[$i].proof" $F)
  pubs="[$(jq -r ".proofs[$i].public_inputs | map(\"0x\"+.) | join(\",\")" $F)]"
  ok=$(cast call "$ADDR" "$SIG" "$proof" "$pubs" --rpc-url "$RPC")
  est=$(cast estimate "$ADDR" "$SIG" "$proof" "$pubs" --rpc-url "$RPC")
  tx=$(cast send "$ADDR" "$SIG" "$proof" "$pubs" --rpc-url "$RPC" --private-key "$KEY" --json)
  h=$(echo "$tx" | jq -r .transactionHash)
  pair=$(cast rpc debug_traceTransaction "$h" '{"tracer":"callTracer"}' --rpc-url "$RPC" | jq -r '[.calls[] | select(.to=="0x000000000000000000000000000000000000000f")][0] | "\(.gasUsed) out=\(.output)"')
  echo "$name: eth_call=$ok estimate=$est tx_status=$(echo "$tx" | jq -r .status) tx_gasUsed=$(cast to-dec "$(echo "$tx" | jq -r .gasUsed)") pairing_gasUsed=$pair"
done
bad=$(jq -r '.proofs[0].public_inputs | map("0x"+.) | .[2]="0x0000000000000000000000000000000000000000000000000000000000000001" | join(",")' $F)
echo "wrong-root eth_call=$(cast call "$ADDR" "$SIG" 0x$(jq -r '.proofs[0].proof' $F) "[$bad]" --rpc-url "$RPC")"
# An older root the proof was not made for: the same proof against a different real root of its tree.
neg=$(jq -r '.link_negatives[0].public_inputs | map("0x"+.) | join(",")' $F)
echo "wrong-older-root eth_call=$(cast call "$ADDR" "$SIG" 0x$(jq -r '.link_negatives[0].proof' $F) "[$neg]" --rpc-url "$RPC")"
