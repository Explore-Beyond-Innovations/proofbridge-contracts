#!/usr/bin/env bash
set -u

# `rent status` and `rent extend` on a local Stellar network, against the real contracts.
#
# Deploys the protocol with the CLI, then: status before (every entry is fresh, so under the
# margin), a dry run (nothing changes, nothing is paid), an extension paid by an account that is
# not the admin, status after, and a second run that finds nothing to do. The cost of the run is
# read twice: what the command printed and what left the payer's balance.
#
# Then a verifier the manifest does not name: a route is wired, a second verifier is put in use on
# it with the setter `timelock execute` runs, and `rent` lists and extends it from the chain alone.
#
# Then an archived entry. A local network gives new entries the same minimum life as a public one
# scaled down (120,960 ledgers, a day and a half at one ledger a second), so nothing archives on
# its own in a drill. The network's minimum life for NEW entries is voted down to 40 ledgers the
# way the quickstart image applies its own settings (a settings upgrade through its core's admin
# port), one more contract is deployed from code not yet on the network, and 40 ledgers later its
# instance and its code are archived. The command restores and extends both. What stands in: the
# vote; a public network archives an entry by time alone.
#
#   ./scripts/rent-drill.sh
#
# Needs docker, the wasm built per package (`stellar contract build --optimize --package <p>` in
# contracts/stellar) and the events VK. DRILL_WASM_DIR and DRILL_EVENT_VK point at them;
# DRILL_RPC_PORT (default 8045) is the localnet's host port; DRILL_DIR keeps the work files.
# Exit code = number of failed checks.

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
WASM="${DRILL_WASM_DIR:-$HERE/../target/wasm32v1-none/release}"
VK="${DRILL_EVENT_VK:-${CIRCUITS_DIR:-$HERE/../../../proof_circuits}/events-groth16/target/vk.json}"
WORK="${DRILL_DIR:-$(mktemp -d)}"
NET="${DRILL_NETWORK:-pb-rent-drill}"; CONTAINER="${DRILL_CONTAINER:-pb-rent-drill}"
PORT="${DRILL_RPC_PORT:-8045}"
TAG="${DRILL_QUICKSTART:-testing@sha256:c1feb4fd799bb80b8d09f1131533ceefd78b12e8a0dce9242088a0db475ff805}"
export STELLAR_CONFIG_HOME="${STELLAR_CONFIG_HOME:-$WORK/stellar-config}"; mkdir -p "$STELLAR_CONFIG_HOME"
RPC=http://localhost:$PORT/rpc; PASS="Standalone Network ; February 2017"
fails=0; pass(){ echo "PASS  $*"; }; fail(){ echo "FAIL  $*"; fails=$((fails+1)); }
[ -f "$WASM/ad_manager.wasm" ] && [ -f "$VK" ] || { echo "wasm ($WASM) or VK ($VK) missing"; exit 2; }

docker info >/dev/null 2>&1 || export DOCKER_HOST=unix:///var/run/docker.sock
docker info >/dev/null 2>&1 || { echo "docker is not reachable"; exit 2; }
# Only the container this run starts is stopped, by id; a name already in use is refused.
[ -z "$(docker ps -aq --filter "name=^stellar-$CONTAINER\$")" ] || { echo "a container named stellar-$CONTAINER exists; set DRILL_CONTAINER"; exit 2; }
stellar container start -t "$TAG" --protocol-version "${DRILL_PROTOCOL:-30}" --name "$CONTAINER" -p "$PORT:8000" --limits unlimited >/dev/null 2>&1 || { echo "could not start the localnet container"; exit 2; }
CID=$(docker ps -q --filter "name=^stellar-$CONTAINER\$")
[ -n "$CID" ] || { echo "the localnet container did not come up"; exit 2; }
trap 'docker stop '"$CID"' >/dev/null 2>&1; docker rm '"$CID"' >/dev/null 2>&1' EXIT
for i in $(seq 1 60); do curl -s $RPC -X POST -H 'content-type: application/json' -d '{"jsonrpc":"2.0","id":1,"method":"getHealth"}' 2>/dev/null | grep -q healthy && break; sleep 2; done
stellar network add "$NET" --rpc-url $RPC --network-passphrase "$PASS" >/dev/null 2>&1 || true
# The payer is its own account: it holds funds and is the admin of nothing.
for k in rent-deployer rent-payer; do
  stellar keys generate $k --overwrite --network "$NET" >/dev/null 2>&1 </dev/null || true
  ok=0; for i in $(seq 1 10); do stellar keys fund $k --network "$NET" >/dev/null 2>&1 && { ok=1; break; }; sleep 2; done
  [ $ok = 1 ] || { echo "could not fund $k"; exit 2; }
done
DEP=$(stellar keys address rent-deployer); PAYER=$(stellar keys address rent-payer)
mkdir -p "$WORK/m" "$WORK/log"; MA="$WORK/m/1000001.json"; L="$WORK/log"
cd "$HERE"
R(){ env STELLAR_NETWORK="$NET" STELLAR_SOURCE_ACCOUNT=rent-deployer STELLAR_DEPLOYMENTS_DIR="$WORK/m" DEPLOY_ENV=local \
       STELLAR_BATCH_DIR="$WORK/batches" STELLAR_WASM_DIR="$WASM" STELLAR_EVENT_VK="$VK" node "$HERE/node_modules/tsx/dist/cli.mjs" "$HERE/bin/cli.ts" "$@"; }
# The rent command is given the network and nothing else: no source account, no admin.
RENT(){ env -u STELLAR_SOURCE_ACCOUNT STELLAR_NETWORK="$NET" node "$HERE/node_modules/tsx/dist/cli.mjs" "$HERE/bin/cli.ts" rent "$@"; }
bal(){ stellar ledger entry fetch account --account "$1" --network "$NET" --output json 2>/dev/null | node -p "JSON.parse(require('fs').readFileSync(0,'utf8')).entries[0].val.account.balance"; }
xlm(){ node -p "(Number(process.argv[1])/1e7).toFixed(7)" "$1"; }
count(){ grep -c "$1" "$2" || true; }

echo "== 1. deploy the protocol with the CLI"
R deploy > $L/1.log 2>&1 || { fail "deploy: $(grep -m2 -iE 'error' $L/1.log | tr '\n' ' ' | cut -c1-240)"; exit $fails; }
N=$(node -p "Object.keys(require('$MA').contracts).length"); AGENT=$(node -p "require('$MA').wasmHashes.agentAccount")
[ "$N" = "8" ] && [ -n "$AGENT" ] && pass "8 contracts in the manifest, and the agent-account code hash $AGENT" || fail "manifest: $N contracts, agent code '$AGENT'"

echo "== 2. status before: fresh entries are under the margin (exit 1); no key is used"
RENT status --in "$MA" > $L/2.out 2> $L/2.err; rc=$?
cat $L/2.out
[ $rc = 1 ] && [ "$(count ' LOW ' $L/2.out)" = "16" ] && [ "$(count '^  code of ' $L/2.out)" = "8" ] \
  && pass "status exits 1: 8 contract instances and 8 code entries (7 behind the contracts, 1 agent account), all LOW; the built-in native token has no code entry" \
  || fail "status before: exit $rc, $(count ' LOW ' $L/2.out) LOW rows, $(tail -1 $L/2.err | cut -c1-200)"

echo "== 3. dry run, with a bare address as the payer: priced, nothing sent"
B0=$(bal rent-payer)
RENT extend --dry-run --payer "$PAYER" --in "$MA" > $L/3.out 2> $L/3.err; rc=$?
grep -E '^\[rent\] dry run' $L/3.out
RENT status --in "$MA" > $L/3s.out 2>/dev/null
[ $rc = 1 ] && [ "$(count 'dry-run\] would extend' $L/3.out)" = "16" ] && [ "$(bal rent-payer)" = "$B0" ] && [ "$(count ' LOW ' $L/3s.out)" = "16" ] \
  && pass "dry run exits 1 (nothing is safe yet), prices 16 extensions, the payer's balance is unchanged and every entry is still LOW" \
  || fail "dry run: exit $rc, $(tail -1 $L/3.err | cut -c1-200)"

echo "== 4. extend, paid by an account that is not the admin"
RENT extend --payer rent-payer --in "$MA" > $L/4.out 2> $L/4.err; rc=$?
grep -E '^\s+\[(extend|restore|FAILED|REFUSED)\]|^\[rent\] (sent|all|[0-9])' $L/4.out
B1=$(bal rent-payer); PAID=$(sed -n 's/.*paid \([0-9.]*\) XLM in all.*/\1/p' $L/4.out)
[ "$PAYER" != "$DEP" ] && [ $rc = 0 ] && [ "$(count '\[extend\]' $L/4.out)" = "16" ] && [ "$(xlm $((B0 - B1)))" = "$PAID" ] \
  && pass "extend exits 0: 16 transactions, $PAID XLM printed as paid, and exactly that left the payer's balance" \
  || fail "extend: exit $rc, printed '$PAID', balance fell $(xlm $((B0 - B1))), $(tail -1 $L/4.err | cut -c1-200)"

echo "== 5. status after (exit 0), and a second run: nothing to do, nothing paid"
RENT status --in "$MA" > $L/5.out 2>/dev/null; rc=$?
cat $L/5.out
T=$(node -p "120*17280")
[ $rc = 0 ] && [ "$(count ' ok ' $L/5.out)" = "16" ] && [ "$(awk '{for(i=1;i<=NF;i++) if ($i=="ok") print $(i+1)}' $L/5.out | awk -v t=$T '$1 < t-200 || $1 > t {bad=1} END{print bad+0}')" = "0" ] \
  && pass "status exits 0: all 16 entries ok, each within 200 ledgers of the target of $T" || fail "status after: exit $rc"
RENT extend --payer rent-payer --in "$MA" > $L/5b.out 2>/dev/null; rc=$?
[ $rc = 0 ] && grep -q 'nothing to extend: no transaction was sent' $L/5b.out && [ "$(bal rent-payer)" = "$B1" ] \
  && pass "second run exits 0, sends nothing, and the payer's balance is unchanged" || fail "second run: exit $rc"

echo "== 5b. a second verifier put in use on a route: the chain names it, the manifest does not"
# What `timelock execute` of set_root_verifier leaves behind: a verifier in use that no manifest
# names. The setter is called directly here, while the contracts are still in setup: once the
# delay is on it is 24 hours or 7 days, which a drill cannot wait out. The call is the same one.
PEER=1000002; ZERO=$(printf '00%.0s' $(seq 32))
AD=$(node -p "require('$MA').contracts.adManager.address"); OP=$(node -p "require('$MA').contracts.orderPortal.address")
CV=$(node -p "require('$MA').contracts.counterpartyVerifier.address"); REG=$(node -p "require('$MA').contracts.blsKeyRegistry.address")
wire(){ stellar contract invoke --id "$1" --source-account rent-deployer --network "$NET" --send yes -- set_root_verifier --chain_id $PEER --module "$2" --sample_root $ZERO --sample_envelope-file-path /dev/null >> $L/5b.log 2>&1; }
# As link leaves a route: the manifest's verifier on both escrows.
wire "$AD" "$CV" && wire "$OP" "$CV" || fail "wiring the manifest's verifier: $(tail -1 $L/5b.log | cut -c1-200)"
RENT status --in "$MA" > $L/5c.out 2> $L/5c.err; rc=$?
[ $rc = 0 ] && [ "$(count ' ok ' $L/5c.out)" = "16" ] && ! grep -q 'in use' $L/5c.out \
  && pass "status exits 0 with the route wired: the verifier and registry in use are the manifest's, so still 16 entries, none listed twice" \
  || fail "status with the route wired: exit $rc, $(count ' ok ' $L/5c.out) ok, $(grep -m1 UNREAD $L/5c.out | cut -c1-200) $(tail -1 $L/5c.err | cut -c1-200)"
# A second verifier from the same code, with its registry set: by initialize, or when it is created
# on code that takes the registry there (a deploy without it is then refused, and gives no id).
CV2=$(stellar contract deploy --wasm "$WASM/counterparty_verifier.wasm" --source rent-deployer --network "$NET" 2>>$L/5b.log | tail -1)
if [ -n "$CV2" ]; then stellar contract invoke --id "$CV2" --source-account rent-deployer --network "$NET" --send yes -- initialize --registry "$REG" >> $L/5b.log 2>&1
else CV2=$(stellar contract deploy --wasm "$WASM/counterparty_verifier.wasm" --source rent-deployer --network "$NET" -- --registry "$REG" 2>>$L/5b.log | tail -1); fi
[ "$(stellar contract invoke --id "$CV2" --source-account "$DEP" --network "$NET" --send no -- registry 2>>$L/5b.log | tail -1 | tr -d '"')" = "$REG" ] || fail "the second verifier does not name the registry: $(tail -1 $L/5b.log | cut -c1-200)"
cp "$MA" "$WORK/m/before-swap.json"
wire "$AD" "$CV2" || fail "wiring the second verifier: $(tail -1 $L/5b.log | cut -c1-200)"
cmp -s "$MA" "$WORK/m/before-swap.json" && ! grep -q "$CV2" "$MA" && pass "the second verifier $CV2 is in use on the AdManager for chain $PEER, and the manifest is unchanged" || fail "the manifest changed, or names the second verifier"
RENT status --in "$MA" > $L/5d.out 2> $L/5d.err; rc=$?
grep -E 'in use|^\[rent\] [0-9]' $L/5d.out
[ $rc = 1 ] && grep -qE "verifier in use \(AdManager, peer $PEER\) +contract +LOW .*$CV2" $L/5d.out && [ "$(count ' ok ' $L/5d.out)" = "16" ] \
  && pass "status exits 1: the verifier in use is listed by its address, LOW (a fresh entry), beside the 16 from the manifest" \
  || fail "status after the swap: exit $rc, $(grep -c 'in use' $L/5d.out) in-use rows, $(tail -1 $L/5d.err | cut -c1-200)"
RENT extend --payer rent-payer --in "$MA" > $L/5e.out 2> $L/5e.err; rc=$?
grep -E '^\s+\[(extend|restore|FAILED|REFUSED)\]' $L/5e.out
[ $rc = 0 ] && [ "$(count '\[extend\]' $L/5e.out)" = "1" ] && grep -q "\[extend\].*$CV2" $L/5e.out && grep -q 'all 17 entries are at or past the margin' $L/5e.out \
  && pass "extend exits 0: one transaction, for the verifier in use; all 17 entries are now at the margin" || fail "extend after the swap: exit $rc, $(tail -1 $L/5e.err | cut -c1-200)"

echo "== 6. an archived entry: the minimum life of new entries voted down to 40 ledgers, one more contract deployed from new code"
docker exec -i "$CID" bash -s 40 "${DRILL_PROTOCOL:-30}" > $L/6v.log 2>&1 <<'VOTE'
set -eu
PASS="Standalone Network ; February 2017"
KEYS=$(stellar-core convert-id "$(printf "$PASS" | sha256sum | cut -f1 -d' ')" | awk -F': ' '/strKey: /{print $2}' | tail -2)
SK=$(printf "$KEYS" | head -1); ID=$(printf "$KEYS" | tail -1)
SEQ=$(curl -s "http://localhost:8000/accounts/$ID" | jq -r .sequence)
jq --argjson m "$1" '{updated_entry: [.updated_entry[] | select(.state_archival) | .state_archival.min_persistent_ttl = $m]}' \
  "/opt/stellar/core/etc/config-settings/p$2/unlimited.json" > /tmp/short.json
OUT=$(echo "$SK" | stellar-core get-settings-upgrade-txs "$ID" "$SEQ" "$PASS" --xdr "$(stellar-xdr encode --type ConfigUpgradeSet < /tmp/short.json)" --signtxs)
N=$(echo "$OUT" | wc -l)
echo "$OUT" | { for i in $(seq 1 $(( (N - 1) / 2 ))); do read tx; read txid; curl -sG http://localhost:11626/tx --data-urlencode "blob=$tx"; sleep 3; done
  read key; curl -sG 'http://localhost:11626/upgrades?mode=set&upgradetime=1970-01-01T00:00:00Z' --data-urlencode "configupgradesetkey=$key"; }
VOTE
minttl(){ stellar network settings --network "$NET" --output json 2>/dev/null | node -p "JSON.parse(require('fs').readFileSync(0,'utf8')).updated_entry.find(e=>e.state_archival).state_archival.min_persistent_ttl"; }
for i in $(seq 1 20); do [ "$(minttl)" = "40" ] && break; sleep 2; done
[ "$(minttl)" = "40" ] && pass "the network's minimum life for new entries is now 40 ledgers" || { fail "the vote did not take: $(tail -2 $L/6v.log | tr '\n' ' ' | cut -c1-200)"; echo "fails: $fails"; exit $fails; }
# The same code with one unused section added: other bytes, so a code entry the network has not seen.
cp "$WASM/counterparty_verifier.wasm" "$WORK/extra.wasm"; printf '\x00\x05\x04rent' >> "$WORK/extra.wasm"
EXTRA=$(stellar contract deploy --wasm "$WORK/extra.wasm" --source rent-deployer --network "$NET" 2>/dev/null | tail -1)
EXTRAHASH=$(sha256sum "$WORK/extra.wasm" | cut -d' ' -f1)
MB="$WORK/m/with-extra.json"
node -e "
const { StrKey } = require('$HERE/node_modules/@stellar/stellar-sdk');
const m = require('$MA');
m.tokens.push({ pairKey: 'DRILL', symbol: 'DRILL', name: 'drill', address: '$EXTRA', addressBytes32: '0x' + Buffer.from(StrKey.decodeContract('$EXTRA')).toString('hex'), kind: 'SEP41', decimals: 7, assetIssuer: null, isTestToken: true });
require('fs').writeFileSync('$MB', JSON.stringify(m, null, 2));"
live(){ stellar ledger entry fetch "$@" --network "$NET" --output json 2>/dev/null | node -p "const d=JSON.parse(require('fs').readFileSync(0,'utf8')); d.entries[0].liveUntilLedgerSeq < d.latestLedger"; }
for i in $(seq 1 60); do [ "$(live contract-data --contract "$EXTRA" --instance)" = "true" ] && [ "$(live contract-code --wasm-hash "$EXTRAHASH")" = "true" ] && break; sleep 2; done
RENT status --in "$MB" > $L/6.out 2>/dev/null; rc=$?
grep -E 'DRILL|^\[rent\] [0-9]' $L/6.out
[ $rc = 1 ] && [ "$(count ' ARCHIVED ' $L/6.out)" = "2" ] && [ "$(count ' ok ' $L/6.out)" = "17" ] \
  && pass "status exits 1: the new contract's instance and its code are ARCHIVED, the 17 others still ok" || fail "status with the archived entries: exit $rc, $(count ' ARCHIVED ' $L/6.out) archived"
stellar contract invoke --id "$EXTRA" --source-account rent-payer --network "$NET" --send no -- is_root_valid --source_chain_id 1 --root "$(printf '00%.0s' $(seq 32))" --metadata 00 > $L/6c.out 2>&1
C0=$?
# An archived contract is not blocked: the network restores it as part of the call, and the caller pays.
[ $C0 = 0 ] && pass "a call of the archived contract still simulates: the network restores it within the call, at the caller's cost" \
  || fail "a simulated call of the archived contract: exit $C0, $(tail -1 $L/6c.out | cut -c1-200)"

echo "== 7. extend: each archived entry is restored, then extended"
B2=$(bal rent-payer)
RENT extend --payer rent-payer --in "$MB" > $L/7.out 2> $L/7.err; rc=$?
grep -E '^\s+\[(extend|restore|FAILED|REFUSED)\]|^\[rent\] (sent|all|[0-9])' $L/7.out
B3=$(bal rent-payer); PAID2=$(sed -n 's/.*paid \([0-9.]*\) XLM in all.*/\1/p' $L/7.out)
ORDER=$(grep -oE '^\s+\[(restore|extend)\]' $L/7.out | tr -d ' []' | tr '\n' ' ')
[ $rc = 0 ] && [ "$ORDER" = "restore extend restore extend " ] && [ "$(xlm $((B2 - B3)))" = "$PAID2" ] \
  && pass "extend exits 0: restore then extend for the instance, restore then extend for the code; $PAID2 XLM paid, the same as left the balance" \
  || fail "restore: exit $rc, order '$ORDER', printed '$PAID2', balance fell $(xlm $((B2 - B3))), $(tail -1 $L/7.err | cut -c1-200)"
RENT status --in "$MB" > $L/7s.out 2>/dev/null; rc=$?
grep -E 'DRILL' $L/7s.out
[ $rc = 0 ] && [ "$(count ' ok ' $L/7s.out)" = "19" ] && pass "status exits 0: all 19 entries ok" || fail "status after the restore: exit $rc"
# The network's own word that the contract is back: a call of it is simulated again.
stellar contract invoke --id "$EXTRA" --source-account rent-payer --network "$NET" --send no -- is_root_valid --source_chain_id 1 --root "$(printf '00%.0s' $(seq 32))" --metadata 00 > $L/7c.out 2>&1
echo "   a simulated call of the contract: while archived exit $C0 ($(tail -1 $L/6c.out | cut -c1-120)); after exit $? ($(tail -1 $L/7c.out | cut -c1-120))"

echo "fails: $fails"
exit $fails
