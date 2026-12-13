#!/usr/bin/env bash
# Mutates src/lib.rs one check at a time and runs the native tests; a survivor means no test covers the check.
set -uo pipefail
cd "$(dirname "$0")/.."
f=src/lib.rs
orig="$(mktemp)"; cp "$f" "$orig"
log="$(mktemp)"
trap 'cp "$orig" "$f"; rm -f "$orig" "$log"' EXIT
run() { CARGO_BUILD_JOBS=2 cargo test --release --test events -- verifies_events_proofs_native refuses_a_vk_without_ic >"$log" 2>&1; }
run || { echo "baseline is red; nothing to measure"; exit 2; }

mutants=(
  "canonical-input check|if v >= r {|if false {"
  "proof length check|if proof_bytes.len() != PROOF_BYTES {|if false {"
  "input count check|if public_inputs.len() != n * 32 {|if false {"
  "pairing result ignored|if bls.pairing_check(lhs, rhs) {|if { let _ = bls.pairing_check(lhs, rhs); true } {"
  "public inputs ignored|scalars.push_back(Bls12381Fr::from_u256(v));|scalars.push_back(Bls12381Fr::from_u256(U256::from_u32(&env, 0)));"
  "A not negated|soroban_sdk::vec![&env, -a, vk.alpha, vk_x, c]|soroban_sdk::vec![&env, a, vk.alpha, vk_x, c]"
  "empty IC accepted|if vk.ic.is_empty()|if false"
)
killed=0; survived=0
for m in "${mutants[@]}"; do
  IFS='|' read -r name from to <<<"$m"
  cp "$orig" "$f"
  python3 - "$f" "$from" "$to" <<'PY'
import sys
p, a, b = sys.argv[1:]
s = open(p).read()
assert s.count(a) == 1, f"anchor not found once: {a}"
open(p, "w").write(s.replace(a, b))
PY
  [ $? -eq 0 ] || { echo "anchor missing for: $name"; exit 2; }
  if run; then
    echo "SURVIVED: $name"; survived=$((survived + 1))
  else
    echo "killed:   $name ($(grep -m1 -E 'panicked|error(\[|:)' "$log" | cut -c1-100))"; killed=$((killed + 1))
  fi
done
echo "killed=$killed survived=$survived"
