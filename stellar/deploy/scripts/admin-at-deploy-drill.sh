#!/usr/bin/env bash
set -u

# The admin is set when a contract is created, shown on a real local network.
#
# Deploys with the CLI while every `stellar` call it makes is logged, then checks, for each of the
# six contracts that used to have a separate setup step (MerkleManager, AdManager, OrderPortal,
# BLSKeyRegistry, CounterpartyVerifier, DisputeManager):
#   - the tool sent no `initialize`, and passed the arguments in the call that creates the contract;
#   - the network's record of the creating transaction shows the admin (or registry) stored by it;
#   - the contract answers with that admin (or registry);
#   - a call of `initialize`, or of the constructor again, is refused by the network.
# The network runs with testnet's limits, and each creating transaction's size is printed.
#
#   ./scripts/admin-at-deploy-drill.sh
#
# Needs docker, the wasm built per package and the events VK. DRILL_WASM_DIR and DRILL_EVENT_VK
# point at them; DRILL_RPC_PORT (default 8043) is the localnet's host port; DRILL_DIR keeps the
# work files. Exit code = number of failed checks.

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
WASM="${DRILL_WASM_DIR:-$HERE/../target/wasm32v1-none/release}"
VK="${DRILL_EVENT_VK:-${CIRCUITS_DIR:-$HERE/../../../proof_circuits}/events-groth16/target/vk.json}"
WORK="${DRILL_DIR:-$(mktemp -d)}"
NET="${DRILL_NETWORK:-pb-admin-drill}"; CONTAINER="${DRILL_CONTAINER:-pb-admin-drill}"
PORT="${DRILL_RPC_PORT:-8043}"
TAG="${DRILL_QUICKSTART:-testing@sha256:c1feb4fd799bb80b8d09f1131533ceefd78b12e8a0dce9242088a0db475ff805}"
export STELLAR_CONFIG_HOME="${STELLAR_CONFIG_HOME:-$WORK/stellar-config}"; mkdir -p "$STELLAR_CONFIG_HOME"
RPC=http://localhost:$PORT/rpc; PASS="Standalone Network ; February 2017"
fails=0; pass(){ echo "PASS  $*"; }; fail(){ echo "FAIL  $*"; fails=$((fails+1)); }
[ -f "$WASM/merkle_manager.wasm" ] && [ -f "$VK" ] || { echo "wasm ($WASM) or VK ($VK) missing"; exit 2; }
REAL="$(command -v stellar)" || { echo "no stellar CLI on PATH"; exit 2; }

docker info >/dev/null 2>&1 || export DOCKER_HOST=unix:///var/run/docker.sock
docker info >/dev/null 2>&1 || { echo "docker is not reachable"; exit 2; }
# Only the container this run starts is stopped, by id; a name already in use is refused.
[ -z "$(docker ps -aq --filter "name=^stellar-$CONTAINER\$")" ] || { echo "a container named stellar-$CONTAINER exists; set DRILL_CONTAINER"; exit 2; }
stellar container start -t "$TAG" --protocol-version "${DRILL_PROTOCOL:-30}" --name "$CONTAINER" -p "$PORT:8000" --limits testnet >/dev/null 2>&1 || { echo "could not start the localnet container"; exit 2; }
CID=$(docker ps -q --filter "name=^stellar-$CONTAINER\$")
[ -n "$CID" ] || { echo "the localnet container did not come up"; exit 2; }
trap 'docker stop '"$CID"' >/dev/null 2>&1; docker rm '"$CID"' >/dev/null 2>&1' EXIT
for i in $(seq 1 90); do curl -s $RPC -X POST -H 'content-type: application/json' -d '{"jsonrpc":"2.0","id":1,"method":"getHealth"}' 2>/dev/null | grep -q healthy && break; sleep 2; done
stellar network add "$NET" --rpc-url $RPC --network-passphrase "$PASS" >/dev/null 2>&1 || true
stellar keys generate aad-deployer --overwrite --network "$NET" >/dev/null 2>&1 </dev/null || true
ok=0; for i in $(seq 1 15); do stellar keys fund aad-deployer --network "$NET" >/dev/null 2>&1 && { ok=1; break; }; sleep 2; done
[ $ok = 1 ] || { echo "could not fund aad-deployer"; exit 2; }
DEP=$(stellar keys address aad-deployer)
mkdir -p "$WORK/m" "$WORK/log" "$WORK/bin"; MA="$WORK/m/1000001.json"; L="$WORK/log"; CALLS="$L/calls.log"; : > "$CALLS"
cd "$HERE"

# A `stellar` that writes down each call and what the CLI printed for it, then runs the real one.
cat > "$WORK/bin/stellar" <<EOF
#!/usr/bin/env bash
echo "CALL \$*" >> "$CALLS"
"$REAL" "\$@" 2> >(tee -a "$CALLS" >&2); rc=\$?
echo "EXIT \$rc" >> "$CALLS"
exit \$rc
EOF
chmod +x "$WORK/bin/stellar"

echo "== 1. deploy with the CLI on a network with testnet's limits"
env PATH="$WORK/bin:$PATH" STELLAR_NETWORK="$NET" STELLAR_SOURCE_ACCOUNT=aad-deployer STELLAR_DEPLOYMENTS_DIR="$WORK/m" DEPLOY_ENV=local \
    STELLAR_BATCH_DIR="$WORK/batches" STELLAR_WASM_DIR="$WASM" STELLAR_EVENT_VK="$VK" pnpm -s run deploy > $L/1.log 2>&1 \
  && pass "deployed: the manifest is written" || { fail "deploy: $(grep -m2 -iE 'error' $L/1.log | tr '\n' ' ' | cut -c1-240)"; exit $fails; }
stellar network settings --network "$NET" --output json 2>/dev/null | node -e '
  const s = JSON.parse(require("fs").readFileSync(0, "utf8")).updated_entry, f = (k) => s.find((e) => k in e)[k];
  const c = f("contract_compute_v0"), l = f("contract_ledger_cost_v0");
  console.log(`      limits per transaction: ${c.tx_max_instructions} instructions, ${l.tx_max_write_bytes} bytes written, ${l.tx_max_write_ledger_entries} entries written`);'

echo "== 2. what each creating transaction did, and what the network says to a setup call"
pnpm -s exec tsx scripts/creation-check.ts "$CALLS" "$MA" "$NET" "$RPC" "$DEP" 2> $L/2.err; rc=$?
[ $rc = 0 ] || { [ -s $L/2.err ] && echo "      $(tail -1 $L/2.err | cut -c1-240)"; fails=$((fails + (rc > 0 ? rc : 1))); }

echo "== 3. each contract answers with its admin (the deployer) or its registry"
addr(){ node -p "require('$MA').contracts.$1.address"; }
view(){ stellar contract invoke --id "$(addr $1)" --source-account aad-deployer --network "$NET" --send no -- "${@:2}" 2>/dev/null | tail -1; }
for c in adManager orderPortal; do
  [ "$(view $c get_config | node -p 'JSON.parse(require("fs").readFileSync(0,"utf8")).admin')" = "$DEP" ] && pass "$c.get_config().admin is the deployer" || fail "$c admin: $(view $c get_config | cut -c1-120)"
done
for c in merkleManager disputeManager; do
  [ "$(view $c get_admin)" = "\"$DEP\"" ] && pass "$c.get_admin() is the deployer" || fail "$c admin: $(view $c get_admin)"
done
[ "$(view blsKeyRegistry admin)" = "\"$DEP\"" ] && pass "blsKeyRegistry.admin() is the deployer" || fail "registry admin: $(view blsKeyRegistry admin)"
[ "$(view counterpartyVerifier registry)" = "\"$(addr blsKeyRegistry)\"" ] && pass "counterpartyVerifier.registry() is the deployed registry" || fail "verifier registry: $(view counterpartyVerifier registry)"

echo "fails: $fails"
exit $fails
