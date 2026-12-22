#!/usr/bin/env bash
# `verifier-sample` on a local Stellar network, against real payouts.
#
# Deploys the contracts with the CLI, makes two real AdManager payouts (scripts/sample-trade.ts: real
# BLS keys in the registry, the real CounterpartyVerifier, a real Groth16 proof; the second locks
# with the maker's second key), and runs the command on each. The envelope it prints is compared,
# byte for byte, with the one the escrow handed its verifier in that transaction (the network's own
# record of the call). Then the timelock is turned on, the route paused, and the printed line is
# given to the setter `link` uses (scripts/wire-verifier.ts), which proposes the call.
#
# What stands in: the route is wired by direct calls, not `link` (there is no second chain here);
# the order chain's root is the prover's own. What a local network cannot show: the setter running
# after its 24 hours. The ledger's clock is the wall clock and the delay is fixed in the contract.
#
# Needs docker, the wasm built per package, go, and the circuits repo (CIRCUITS_DIR). DRILL_DIR
# keeps the work files; DRILL_RPC_PORT (default 8041) is the localnet's host port.
# Exit code = number of failed checks.

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
WASM="${DRILL_WASM_DIR:-$HERE/../target/wasm32v1-none/release}"
CIRCUITS="${CIRCUITS_DIR:-$HERE/../../../proof_circuits}"
VK="${DRILL_EVENT_VK:-$CIRCUITS/events-groth16/target/vk.json}"
WORK="${DRILL_DIR:-$(mktemp -d)}"
NET="${DRILL_NETWORK:-pb-sample-drill}"; CONTAINER="${DRILL_CONTAINER:-pb-sample-drill}"
PORT="${DRILL_RPC_PORT:-8041}"; PEER=31337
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
for k in vs-deployer vs-maker vs-bridger vs-maker2 vs-bridger2 vs-sender; do
  stellar keys generate $k --overwrite --network "$NET" >/dev/null 2>&1 </dev/null || true
  ok=0; for i in $(seq 1 10); do stellar keys fund $k --network "$NET" >/dev/null 2>&1 && { ok=1; break; }; sleep 2; done
  [ $ok = 1 ] || { echo "could not fund $k"; exit 2; }
done
DEP=$(stellar keys address vs-deployer)
mkdir -p "$WORK/m" "$WORK/log"; MA="$WORK/m/1000001.json"; L="$WORK/log"
cd "$HERE"

echo "== 1. deploy with the CLI, then wire one route to chain $PEER by hand"
R(){ env STELLAR_NETWORK="$NET" STELLAR_SOURCE_ACCOUNT=vs-deployer STELLAR_DEPLOYMENTS_DIR="$WORK/m" DEPLOY_ENV=local \
       STELLAR_BATCH_DIR="$WORK/batches" STELLAR_WASM_DIR="$WASM" STELLAR_EVENT_VK="$VK" "$@"; }
R pnpm -s run deploy > $L/1.log 2>&1 && R pnpm -s run deploy-test-tokens >> $L/1.log 2>&1 || { fail "deploy: $(grep -m2 -iE 'error' $L/1.log | tr '\n' ' ' | cut -c1-240)"; exit $fails; }
addr(){ node -p "require('$MA').contracts.$1.address"; }
AD=$(addr adManager); OP=$(addr orderPortal); CV=$(addr counterpartyVerifier)
XLM=$(node -p "require('$MA').tokens.find(t=>t.kind==='NATIVE').addressBytes32.slice(2)")
view(){ stellar contract invoke --id $1 --source-account vs-deployer --network "$NET" --send no -- "${@:2}" 2>/dev/null | tail -1; }
send(){ stellar contract invoke --id $1 --source-account vs-deployer --network "$NET" --send yes -- "${@:2}" >/dev/null 2>&1; }
ZERO=$(printf '00%.0s' $(seq 32)); PEERADDR=$(printf '00%.0s' $(seq 12))$(printf 'ab%.0s' $(seq 20)); : > "$WORK/empty"
# No sample: the zero root and an empty envelope (passed as an empty file; the CLI takes no empty value).
send $AD set_chain --order_chain_id $PEER --order_portal $PEERADDR \
  && send $AD set_root_verifier --chain_id $PEER --module $CV --sample_root $ZERO --sample_envelope-file-path "$WORK/empty" \
  && send $AD set_route_timing --chain_id $PEER --timing '{"buffer":3600,"min_window":300}' \
  && send $AD set_token_route --ad_token $XLM --order_chain_id $PEER --order_token $PEERADDR \
  && [ "$(view $AD root_verifier --chain_id $PEER)" = "\"$CV\"" ] && pass "AdManager: chain $PEER wired, its root verifier is the deployed CounterpartyVerifier" || { fail "wiring the route"; exit $fails; }

echo "== 2. two real payouts: registered BLS keys, a co-signed root, a Groth16 proof"
trade(){ env STELLAR_NETWORK="$NET" pnpm -s exec tsx scripts/sample-trade.ts --manifest "$MA" --network "$NET" --peer $PEER --circuits "$CIRCUITS" --sender vs-sender "$@"; }
T1=$(trade --maker vs-maker --bridger vs-bridger --salt 1 2> $L/2a.log | tail -1)
T2=$(trade --maker vs-maker2 --bridger vs-bridger2 --salt 2 --second-key 2> $L/2b.log | tail -1)
j(){ node -p "try{JSON.parse(process.argv[1]).$2}catch(e){''}" "$1"; }
TX1=$(j "$T1" unlockTx); TX2=$(j "$T2" unlockTx)
[ -n "$TX1" ] && [ -n "$TX2" ] && [ "$(j "$T2" signerSlot)" = "1" ] && pass "two orders locked and paid (the second pinned to slot 1): $TX1 $TX2" || { fail "trades: $(tail -2 $L/2a.log $L/2b.log | tr '\n' ' ' | cut -c1-300)"; exit $fails; }

echo "== 3. verifier-sample on each payout: no key (the source account is a bare address)"
VS(){ env STELLAR_NETWORK="$NET" STELLAR_SOURCE_ACCOUNT="$DEP" pnpm -s cli verifier-sample --in "$MA" "$@"; }
# The envelope the escrow handed its verifier, from the network's record of that call.
traced(){ stellar tx fetch events --hash $1 --network "$NET" --output json | node -p "const b=JSON.parse(require('fs').readFileSync(0,'utf8')).diagnostic_events.map(e=>e.event.body.v0).find(b=>b.topics[0].symbol==='fn_call'&&b.topics[2]?.symbol==='is_root_valid'); b.data.vec[1].bytes+':'+b.data.vec[2].bytes"; }
n=0; for TX in $TX1 $TX2; do n=$((n+1))
  VS --escrow AdManager --peer $PEER --tx $TX > $L/3-$n.out 2> $L/3-$n.err; rc=$?
  LINE=$(cat $L/3-$n.out); SET="${LINE#VERIFIER_SAMPLE_ADMANAGER_$PEER=}"; ROOT="${SET%%:*}"; ENV="${SET#*:}"
  [ $rc = 0 ] && [ "$(wc -l < $L/3-$n.out)" = "1" ] && [ "$SET" != "$LINE" ] && [ -n "$ENV" ] && [ "$SET" = "$(traced $TX)" ] \
    && pass "payout $n: one line printed, VERIFIER_SAMPLE_ADMANAGER_$PEER=<root>:<envelope>; root and envelope ($(( ${#ENV} / 2 )) bytes) equal to what the escrow sent its verifier" \
    || fail "payout $n: exit $rc, $(tail -1 $L/3-$n.err | cut -c1-200)"
done
grep -q "pinned 1, also accepted 1" $L/3-2.err && pass "payout 2: the envelope carries the pinned slot 1" || fail "payout 2 slots: $(grep slots $L/3-2.err)"
[ "$(view $AD is_root_accepted --chain_id $PEER --root $ROOT)" = "true" ] && [ "$(view $CV is_root_valid --source_chain_id $PEER --root $ROOT --metadata $ENV)" = "true" ] \
  && pass "read from the chain directly: the root is in the book and the verifier accepts the printed pair" || fail "direct reads of the printed pair"
FLIP=$(node -p "const e='$ENV'; e.slice(0,130)+(e.slice(130,132)==='00'?'ff':'00')+e.slice(132)")
[ "$(view $CV is_root_valid --source_chain_id $PEER --root $ROOT --metadata $ENV)" = "true" ] && [ "$(view $CV is_root_valid --source_chain_id $PEER --root $ROOT --metadata $FLIP)" = "false" ] \
  && pass "the same pair with one order-hash byte changed: the verifier says no" || fail "a changed envelope was accepted"

echo "== 4. refusals on the real chain: nothing printed"
no(){ local want="$1"; shift; VS "$@" > $L/4.out 2> $L/4.err; rc=$?
  [ $rc != 0 ] && [ ! -s $L/4.out ] && grep -q "$want" $L/4.err && pass "refused, nothing printed: $want" || fail "expected '$want': exit $rc, $(tail -1 $L/4.err | cut -c1-200)"; }
no "is not a direct call of OrderPortal.unlock" --escrow OrderPortal --peer $PEER --tx $TX1
no "paid an order from chain $PEER, not chain 777" --escrow AdManager --peer 777 --tx $TX1
no "could not be read from the \"$NET\" RPC" --escrow AdManager --peer $PEER --tx $(printf 'ab%.0s' $(seq 32))

echo "== 5. the timelock on, the route paused"
R pnpm -s cli timelock activate --confirm --in "$MA" > $L/5.log 2>&1 || fail "timelock activate: $(grep -m1 -i error $L/5.log | cut -c1-200)"
R pnpm -s cli brake unwire --peer $PEER --in "$MA" >> $L/5.log 2>&1
[ "$(view $AD route_paused --chain_id $PEER)" = "true" ] && [ "$(view $AD root_verifier --chain_id $PEER)" = "null" ] && pass "brake unwire: the route is paused, no verifier is wired" || fail "unwire: $(grep -m1 -i error $L/5.log | cut -c1-200)"
no "has no root verifier for chain $PEER (the route is paused or was never wired) and no --candidate was named" --escrow AdManager --peer $PEER --tx $TX2
VS --escrow AdManager --peer $PEER --tx $TX2 --candidate $CV > $L/5.out 2> $L/5.err \
  && [ "$(cat $L/5.out)" = "$LINE" ] && pass "with --candidate (the verifier to put back): the same sample, accepted by it" || fail "candidate: $(tail -1 $L/5.err | cut -c1-200)"

echo "== 6. the printed line, set in the environment of the setter link uses"
# The old global names are refused, and nothing is proposed.
R env ROOT_VERIFIER_SAMPLE_ROOT=$ROOT pnpm -s exec tsx scripts/wire-verifier.ts "$MA" AdManager $PEER $CV > $L/6o.log 2>&1
[ $? != 0 ] && grep -q "ROOT_VERIFIER_SAMPLE_ROOT is no longer read.*VERIFIER_SAMPLE_ADMANAGER_$PEER" $L/6o.log && pass "the old global variable is refused, naming VERIFIER_SAMPLE_ADMANAGER_$PEER" || fail "old variable: $(tail -1 $L/6o.log | cut -c1-200)"
R env "$LINE" pnpm -s exec tsx scripts/wire-verifier.ts "$MA" AdManager $PEER $CV > $L/6.log 2>&1; rc=$?
ID=$(sed -n 's/^proposed //p' $L/6.log); ETA=$(view $AD timelock_eta --id "$ID"); NOW=$(date +%s)
[ $rc = 0 ] && [ -n "$ID" ] && grep -q "\[verifier\] AdManager peer $PEER: sample given: 24 hours if the route is paused" $L/6.log && [ "$(( ETA - NOW ))" -gt 86000 ] && [ "$(( ETA - NOW ))" -le 86400 ] \
  && pass "the setter read the sample and proposed the call: it can run from $(( ETA - NOW )) s out (24 hours)" || fail "propose: exit $rc, eta '$ETA', $(grep -m1 -i error $L/6.log | cut -c1-200)"
# The proposal is for exactly the printed root and envelope: running those arguments finds it (too early), not "never proposed".
ARGS=$(node -p "JSON.stringify({chain_id:'$PEER',module:'$CV',sample_root:'$ROOT',sample_envelope:'$ENV'})")
R pnpm -s cli timelock execute --contract AdManager --fn set_root_verifier --args "$ARGS" --in "$MA" > $L/6x.log 2>&1
[ $? != 0 ] && grep -q "Error(Contract, #94)" $L/6x.log && [ "$(view $AD root_verifier --chain_id $PEER)" = "null" ] && pass "run now with the printed root and envelope: refused as too early (contract error #94), the route stays paused. The run after 24 hours is not shown here" || fail "early run: $(grep -m1 -o 'Error(Contract, #[0-9]*)\|no pending proposal[^;]*' $L/6x.log)"
# The OrderPortal reads no sample from the AdManager's line: its proposal is the long path.
R env "$LINE" pnpm -s exec tsx scripts/wire-verifier.ts "$MA" OrderPortal $PEER $CV > $L/6p.log 2>&1
grep -q "\[verifier\] OrderPortal peer $PEER: no sample: the long path" $L/6p.log && grep -q "^proposed [0-9a-f]\{64\}" $L/6p.log && pass "the same environment, OrderPortal: no sample read, the long path, proposed (an empty envelope the CLI takes)" || fail "OrderPortal: $(tail -1 $L/6p.log | cut -c1-200)"

echo "fails: $fails"
exit $fails
