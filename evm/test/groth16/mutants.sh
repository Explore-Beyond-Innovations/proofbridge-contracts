#!/usr/bin/env bash
# Mutates EventsGroth16Verifier.sol one check at a time and runs its tests; a survivor means no test covers the check.
set -uo pipefail
cd "$(dirname "$0")/../.."
f=src/verifiers/EventsGroth16Verifier.sol
orig="$(mktemp)"; cp "$f" "$orig"
scratch="$(mktemp -d)"
trap 'cp "$orig" "$f"; rm -rf "$orig" "$scratch"' EXIT
export FOUNDRY_SRC=src/verifiers FOUNDRY_TEST=test/groth16 FOUNDRY_SCRIPT=test/groth16
export FOUNDRY_OUT="$scratch/out" FOUNDRY_CACHE_PATH="$scratch/cache"
# The parity test deploys the hasher from ./out, which this scratch out path cannot read.
run() { forge test --no-match-test test_nullifiersMatchTheParityFile >"$scratch/log" 2>&1; }
run || { echo "baseline is red; nothing to measure"; grep -m3 -E '^\[FAIL|Error' "$scratch/log"; exit 2; }

mutants=(
  "canonical-input check|if (s >= R) revert NonCanonicalInput();|"
  "proof length check|if (proof.length != PROOF_BYTES) revert BadProofLength();|"
  "pairing failure returns false|if (!ok) revert PrecompileFailed();\n        return result == 1;|return ok \&\& result == 1;"
  "accept any pairing output|return result == 1;|return result != 2;"
  "drop the C·δ pair|_put(input, 1280, Vk.NEG_DELTA);|"
  "public inputs ignored|uint256 s = i == 0 ? 1 : uint256(inputs[i - 1]);|uint256 s = i == 0 ? 1 : 0;"
  "G2 limbs unswapped|calldatacopy(add(d, 16), add(p.offset, 48), 48)\n            calldatacopy(add(d, 80), p.offset, 48)|calldatacopy(add(d, 16), p.offset, 48)\n            calldatacopy(add(d, 80), add(p.offset, 48), 48)"
)
killed=0; survived=0
for m in "${mutants[@]}"; do
  IFS='|' read -r name from to <<<"$m"
  cp "$orig" "$f"
  python3 - "$f" "$from" "${to:-}" <<'PY'
import sys
p = sys.argv[1]
a, b = (x.replace("\\n", "\n").replace("\\&", "&") for x in sys.argv[2:4])
s = open(p).read()
assert s.count(a) == 1, f"anchor not found once: {a}"
open(p, "w").write(s.replace(a, b))
PY
  [ $? -eq 0 ] || { echo "anchor missing for: $name"; exit 2; }
  if run; then
    echo "SURVIVED: $name"; survived=$((survived + 1))
  else
    echo "killed:   $name ($(grep -m1 -E '^\[FAIL' "$scratch/log" | cut -c1-90))"; killed=$((killed + 1))
  fi
done
echo "killed=$killed survived=$survived"
