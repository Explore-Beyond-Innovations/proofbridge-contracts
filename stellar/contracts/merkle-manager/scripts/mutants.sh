#!/usr/bin/env bash
# Mutates the BLS12-381 field modulus, the domain tag, the hasher and the peak fold one at a time; a survivor means no test covers it.
set -uo pipefail
cd "$(dirname "$0")/../../.."
scratch="$(mktemp -d)"
files=(contracts/merkle-manager/src/mmr.rs lib/proofbridge-core/src/cross_contract.rs)
for f in "${files[@]}"; do cp "$f" "$scratch/$(basename "$f").orig"; done
restore() { local x; for x in "${files[@]}"; do cp "$scratch/$(basename "$x").orig" "$x"; done; }
trap 'restore; rm -rf "$scratch"' EXIT
run() { cargo test -p merkle-manager >"$scratch/log" 2>&1; }
run || { echo "baseline is red; nothing to measure"; exit 2; }

mutants=(
  "field modulus = BN254's|lib/proofbridge-core/src/cross_contract.rs|    Bls12381Fr::from_bytes(data.clone()).to_bytes()|    soroban_sdk::crypto::bn254::Bn254Fr::from_bytes(data.clone()).to_bytes()"
  "domain tag off by one|contracts/merkle-manager/src/mmr.rs|0x96, 0xb6, 0xe4, 0xec,|0x96, 0xb6, 0xe4, 0xed,"
  "fold: stale entry reused after a merge|contracts/merkle-manager/src/mmr.rs|storage::get_fold(env, k + 1 + above.trailing_zeros())|storage::get_fold(env, k + above.trailing_zeros())"
  "fold: wrong order|contracts/merkle-manager/src/mmr.rs|        inputs.push_back(bytes32_to_u256(env, \&taller));\n        inputs.push_back(bytes32_to_u256(env, \&new_peak));|        inputs.push_back(bytes32_to_u256(env, \&new_peak));\n        inputs.push_back(bytes32_to_u256(env, \&taller));"
  "fold: not stored|contracts/merkle-manager/src/mmr.rs|    storage::set_fold(env, k, \&acc);|    let _ = \&acc;"
  "hasher = BN254 Poseidon2 for branches|contracts/merkle-manager/src/mmr.rs|    let result: U256 = poseidon2_hash::<4, Bls12381Fr>(env, \&inputs);\n    u256_to_bytes32(env, \&result)\n}\n\n/// Leaf-side|    let result: U256 = poseidon2_hash::<4, soroban_sdk::crypto::bn254::Bn254Fr>(env, \&inputs);\n    u256_to_bytes32(env, \&result)\n}\n\n/// Leaf-side"
)
killed=0; survived=0
for m in "${mutants[@]}"; do
  IFS='|' read -r name f from to <<<"$m"
  restore
  python3 - "$f" "$from" "$to" <<'PY'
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
    echo "killed:   $name ($(grep -m1 -E 'panicked|^test .* FAILED|error\[' "$scratch/log" | cut -c1-100))"; killed=$((killed + 1))
  fi
done
echo "killed=$killed survived=$survived"
