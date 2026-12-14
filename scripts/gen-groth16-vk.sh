#!/usr/bin/env bash
set -euo pipefail

# Builds the gnark artefacts the deploy CLIs need from the circuits checkout (CIRCUITS_COMMIT), on the
# development setup (DevSeed, insecure until the ceremony):
#   <circuits>/events-groth16/target/vk.json  the VK as raw points (what the Soroban verifier is constructed with)
#   <circuits>/events-groth16/target/vk.bin   gnark's binary VK
# and refuses if that VK is not the one evm/src/verifiers/EventsGroth16Vk.sol bakes or test-vectors/groth16/parity.json carries.
#
# Usage: scripts/gen-groth16-vk.sh    (Go on PATH; CIRCUITS_DIR if the circuits are not at ../proof_circuits)

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
CIRC="${CIRCUITS_DIR:-$ROOT/../proof_circuits}/events-groth16"
OUT="$CIRC/target"
[ -f "$CIRC/go.mod" ] || { echo "missing $CIRC: check out proofbridge-circuits at CIRCUITS_COMMIT next to this repo"; exit 1; }

TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"' EXIT
mkdir -p "$OUT"
(cd "$CIRC" && go run ./cmd/fixtures -orders "$ROOT/test-vectors/order-hash-v2.json" -json "$TMP/parity.json" \
  -vk-sol "$TMP/EventsGroth16Vk.sol" -vk-bin "$TMP/vk.bin" >/dev/null)

cmp -s "$TMP/EventsGroth16Vk.sol" "$ROOT/evm/src/verifiers/EventsGroth16Vk.sol" ||
  { echo "::error::evm/src/verifiers/EventsGroth16Vk.sol does not bake the circuit's VK: regenerate the fixtures"; exit 1; }
jq -c .vk_soroban "$TMP/parity.json" > "$TMP/vk.json"
[ "$(jq -c .vk_soroban "$ROOT/test-vectors/groth16/parity.json")" = "$(cat "$TMP/vk.json")" ] ||
  { echo "::error::test-vectors/groth16/parity.json carries another VK than the circuit's: regenerate the fixtures"; exit 1; }

cp "$TMP/vk.json" "$TMP/vk.bin" "$OUT/"
echo "wrote $OUT/vk.json and $OUT/vk.bin (VK matches EventsGroth16Vk.sol and parity.json)"
