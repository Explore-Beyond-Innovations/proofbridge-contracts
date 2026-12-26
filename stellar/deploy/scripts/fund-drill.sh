#!/usr/bin/env bash
set -u

# The objection fund, deployed and run by the CLI against a real local network.
#
# `deploy` without `--fund` creates no fund; `deploy --fund` adds one beside the escrows. `link`
# sets its caps (and sends it no money). Then real orders: the maker locks on the AdManager
# (scripts/sample-trade.ts: real BLS keys, the real CounterpartyVerifier), the order passes its
# deadline, a refund is requested, and the operator tells the fund to object: the bond leaves the
# fund. The arbiter says yes, the bridger's payout lands (a real Groth16 proof), and the bond is
# back. Refused on the way: a stranger, a paused fund, the day's cap, the per-objection cap. The
# operator cannot withdraw; the admin's withdrawal waits 24 hours. A lowered cap lands at once
# under the delay, a raised one is proposed. A corrected raise voids the one before it, and a raise
# a lowering voided is cancelled and proposed again. `brake remove-operator` stops the old key, a
# re-run of `deploy` does not put it back, and `fund set-operator` names a new one. `brake
# all-stop` pauses the escrows and the registry and leaves the fund running: it still objects.
#
#   ./scripts/fund-drill.sh
#
# What stands in: the peer chain (scripts/stand-in-peer.ts writes its manifest; the order chain's
# root is the prover's own) and the arbiter, here one key (arbiter-drill.sh runs the committee).
# What a local network cannot show: the withdrawal and the raised cap running after their 24
# hours. The ledger's clock is the wall clock and the delay is fixed in the contract.
#
# Needs docker, the wasm built per package (test_token.wasm too), go, and the circuits repo
# (CIRCUITS_DIR). DRILL_DIR keeps the work files; DRILL_RPC_PORT (default 8047) is the localnet's
# host port. Exit code = number of failed checks.

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
WASM="${DRILL_WASM_DIR:-$HERE/../target/wasm32v1-none/release}"
CIRCUITS="${CIRCUITS_DIR:-$HERE/../../../proof_circuits}"
VK="${DRILL_EVENT_VK:-$CIRCUITS/events-groth16/target/vk.json}"
WORK="${DRILL_DIR:-$(mktemp -d)}"
NET="${DRILL_NETWORK:-pb-fund-drill}"; CONTAINER="${DRILL_CONTAINER:-pb-fund-drill}"
PORT="${DRILL_RPC_PORT:-8047}"; PEER=31337
TAG="${DRILL_QUICKSTART:-testing@sha256:c1feb4fd799bb80b8d09f1131533ceefd78b12e8a0dce9242088a0db475ff805}"
export STELLAR_CONFIG_HOME="${STELLAR_CONFIG_HOME:-$WORK/stellar-config}"; mkdir -p "$STELLAR_CONFIG_HOME"
RPC=http://localhost:$PORT/rpc; PASS="Standalone Network ; February 2017"
# One bond on the route (1 XLM), and how long an order has before its deadline.
BOND=10000000; DEADLINE_IN="${DRILL_DEADLINE_IN:-75}"
fails=0; pass(){ echo "PASS  $*"; }; fail(){ echo "FAIL  $*"; fails=$((fails+1)); }
[ -f "$WASM/objection_fund.wasm" ] && [ -f "$WASM/test_token.wasm" ] && [ -f "$VK" ] || { echo "wasm ($WASM: objection_fund.wasm, test_token.wasm) or VK ($VK) missing"; exit 2; }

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
for k in fd-deployer fd-operator fd-arbiter fd-maker fd-bridger fd-sender fd-stranger; do
  stellar keys generate $k --overwrite --network "$NET" >/dev/null 2>&1 </dev/null || true
  ok=0; for i in $(seq 1 10); do stellar keys fund $k --network "$NET" >/dev/null 2>&1 && { ok=1; break; }; sleep 2; done
  [ $ok = 1 ] || { echo "could not fund $k"; exit 2; }
done
DEP=$(stellar keys address fd-deployer); OPR=$(stellar keys address fd-operator); ARB=$(stellar keys address fd-arbiter); NEWOP=$(stellar keys address fd-stranger)
mkdir -p "$WORK/m" "$WORK/log"; MA="$WORK/m/1000001.json"; PM="$WORK/peer.json"; L="$WORK/log"
cd "$HERE"

R(){ env STELLAR_NETWORK="$NET" STELLAR_SOURCE_ACCOUNT=fd-deployer STELLAR_DEPLOYMENTS_DIR="$WORK/m" DEPLOY_ENV=local \
       STELLAR_BATCH_DIR="$WORK/batches" STELLAR_WASM_DIR="$WASM" STELLAR_EVENT_VK="$VK" DISPUTE_ARBITER="$ARB" OBJECTION_FUND_OPERATOR="$OPR" "$@"; }
addr(){ node -p "require('$MA').contracts.$1?.address ?? ''"; }
view(){ stellar contract invoke --id $1 --source-account fd-deployer --network "$NET" --send no -- "${@:2}" 2>/dev/null | tail -1; }
# A call sent from the named identity; its output is kept for the checks.
sendAs(){ local who=$1 id=$2; shift 2; stellar contract invoke --id $id --source-account $who --network "$NET" --send yes -- "$@" > $L/send.log 2>&1; }
seqOf(){ stellar ledger entry fetch account --account "$1" --network "$NET" --output json 2>/dev/null | node -p "JSON.parse(require('fs').readFileSync(0,'utf8')).entries[0].val.account.seq_num"; }
count(){ grep -c -- "$1" "$2"; }
errOf(){ grep -oE 'Error\(Contract, #[0-9]+\)' "$1" | head -1; }

echo "== 1. deploy: no fund without --fund; --fund adds one beside the escrows it found"
R pnpm -s cli deploy > $L/1a.log 2>&1 || { fail "deploy: $(grep -m2 -iE 'error' $L/1a.log | tr '\n' ' ' | cut -c1-240)"; exit $fails; }
[ "$(count '\[skip\] ObjectionFund' $L/1a.log)" = "1" ] && [ -z "$(addr objectionFund)" ] && ! grep -q objection_fund $L/1a.log \
  && pass "deploy without --fund: one [skip] line, no fund in the manifest" || fail "deploy without --fund: $(grep -m2 ObjectionFund $L/1a.log | tr '\n' ' ')"
AD=$(addr adManager); OP=$(addr orderPortal); DM=$(addr disputeManager); WN=$(addr wNativeToken)
R pnpm -s cli deploy --fund > $L/1b.log 2>&1 || { fail "deploy --fund: $(grep -m2 -iE 'error' $L/1b.log | tr '\n' ' ' | cut -c1-240)"; exit $fails; }
F=$(addr objectionFund)
[ -n "$F" ] && [ "$(count '\[deploy\]' $L/1b.log)" = "1" ] && grep -q "\[fund\] ObjectionFund operator: $OPR" $L/1b.log && grep -q "\[deploy\] ObjectionFund: $F" $L/1b.log && [ "$(addr adManager)" = "$AD" ] && [ "$(addr orderPortal)" = "$OP" ] \
  && pass "deploy --fund: the fund is the one contract created, and it is in the manifest ($F)" || fail "deploy --fund: fund '$F', $(grep -c '\[deploy\]' $L/1b.log) contract(s) created"
[ "$(view $F ad_manager)" = "\"$AD\"" ] && [ "$(view $F order_portal)" = "\"$OP\"" ] && pass "the fund names the manifest's AdManager and OrderPortal" || fail "fund escrows: $(view $F ad_manager) $(view $F order_portal)"
[ "$(view $F get_operator)" = "\"$OPR\"" ] && [ "$(view $F get_admin)" = "\"$DEP\"" ] && [ "$OPR" != "$DEP" ] && pass "operator is OBJECTION_FUND_OPERATOR, admin is the deployer, and they differ" || fail "operator $(view $F get_operator), admin $(view $F get_admin)"

echo "== 2. link sets the caps and sends the fund nothing; the drill funds it"
R pnpm -s cli deploy-test-tokens > $L/2t.log 2>&1 && pnpm -s exec tsx scripts/stand-in-peer.ts "$MA" "$PM" $PEER || { fail "tokens / peer manifest: $(tail -2 $L/2t.log | tr '\n' ' ' | cut -c1-240)"; exit $fails; }
KEY=$(node -p "require('$MA').tokens.find(t=>t.kind==='NATIVE').pairKey")
caps(){ printf '{"%s":{"perObjection":"%s","perDay":"%s"}}' "$KEY" "$1" "$2"; }
LINK(){ R env ROUTE_MIN_WINDOW_S=0 DISPUTE_BOND_FLOOR=$BOND OBJECTION_FUND_CAPS="$1" pnpm -s cli link --peer "$PM"; }
capsNow(){ view $F caps --token $WN | node -p "const c=JSON.parse(require('fs').readFileSync(0,'utf8')); c.per_objection+' '+c.per_day"; }
bal(){ view $F balance --token $WN | tr -d '"'; }
spent(){ view $F spent_today --token $WN | tr -d '"'; }
LINK "$(caps $BOND $((2*BOND)))" > $L/2a.log 2>&1 || { fail "link: $(grep -m2 -iE 'error' $L/2a.log | tr '\n' ' ' | cut -c1-240)"; exit $fails; }
[ "$(capsNow)" = "$BOND $((2*BOND))" ] && grep -q "\[link\] ObjectionFund.set_caps(\"$KEY\"" $L/2a.log && pass "link set the caps: $BOND per objection, $((2*BOND)) per day" || fail "caps after link: $(capsNow)"
grep -q "\[check\] ObjectionFund names this chain's AdManager and OrderPortal" $L/2a.log && grep -q "\[check\] ObjectionFund operator: $OPR" $L/2a.log && pass "link checked the fund's escrows and operator" || fail "link's fund checks: $(grep ObjectionFund $L/2a.log | head -3 | tr '\n' ' ')"
[ "$(bal)" = "0" ] && grep -q "WARNING: ObjectionFund holds 0 of \"$KEY\"" $L/2a.log && pass "link sent the fund nothing and warned that it cannot cover one bond" || fail "balance $(bal); $(grep -m1 'ObjectionFund holds' $L/2a.log)"
sendAs fd-deployer $WN transfer --from fd-deployer --to $F --amount $((5*BOND)) || fail "funding the fund: $(tail -1 $L/send.log)"
LINK "$(caps $BOND $((2*BOND)))" > $L/2b.log 2>&1; rc=$?
[ $rc = 0 ] && grep -q "\[skip\] ObjectionFund.set_caps(\"$KEY\") already set" $L/2b.log && ! grep -q "\[link\] ObjectionFund" $L/2b.log && grep -q "ObjectionFund holds $((5*BOND)) of \"$KEY\" (raw): 5 bond(s)" $L/2b.log && ! grep -q WARNING $L/2b.log \
  && pass "link again: caps skipped, nothing sent to the fund, balance $((5*BOND)) covers 5 bonds, no warning" || fail "second link: exit $rc, $(grep -E 'ObjectionFund|\[link\]' $L/2b.log | head -3 | tr '\n' ' ')"

echo "== 3. four real orders locked on the AdManager, each past its deadline, a refund requested for each"
trade(){ env STELLAR_NETWORK="$NET" pnpm -s exec tsx scripts/sample-trade.ts --manifest "$MA" --network "$NET" --peer $PEER --circuits "$CIRCUITS" --sender fd-sender --maker fd-maker --bridger fd-bridger --deadline-in $DEADLINE_IN "$@"; }
j(){ node -p "try{JSON.parse(process.argv[1]).$2}catch(e){''}" "$1"; }
TB=$(trade --salt 2 --lock-only 2> $L/3b.log | tail -1); TC=$(trade --salt 3 --lock-only 2> $L/3c.log | tail -1); TD=$(trade --salt 4 --lock-only 2> $L/3d.log | tail -1)
# The last order to start has the last deadline: the wait below is counted from here.
T0=$(date +%s)
TA=$(trade --salt 1 --hold "$WORK/heldA.json" 2> $L/3a.log | tail -1)
OA=$(j "$TA" orderHash); OB=$(j "$TB" orderHash); OC=$(j "$TC" orderHash); OD=$(j "$TD" orderHash)
j "$TA" params > "$WORK/pA.json"; j "$TB" params > "$WORK/pB.json"; j "$TC" params > "$WORK/pC.json"; j "$TD" params > "$WORK/pD.json"
[ -n "$OA" ] && [ -n "$OB" ] && [ -n "$OC" ] && [ -n "$OD" ] && [ -f "$WORK/heldA.json" ] && pass "orders A, B, C, D locked; A's payout (a real proof) is built and held back" || { fail "trades: $(tail -2 $L/3a.log $L/3b.log $L/3c.log $L/3d.log | tr '\n' ' ' | cut -c1-300)"; exit $fails; }
# An unsigned objection from <source> on order <A|B|C|D>, with <bond> stated.
objection(){ pnpm -s exec tsx scripts/fund-objection.ts --network "$NET" --fund $F --escrow $AD --source $1 --params "$(cat "$WORK/p$2.json")" \
  --order-hash "$(eval echo \$O$2)" --evidence "$(eval echo \$O$2)" --bond-token $WN --bond ${3:-$BOND} --token $WN --amount 10000000 2>/dev/null | tail -1; }
# Simulated, signed by <source>, sent. Empty when it landed; else the contract's error or the result code.
object(){ local x sim sg; x=$(objection "$@"); [ -n "$x" ] || { echo "not built"; return; }
  sim=$(stellar tx simulate --source-account $1 --network "$NET" "$x" 2> $L/sim.err) || { errOf $L/sim.err | grep . || tail -1 $L/sim.err | cut -c1-160; return; }
  sg=$(stellar tx sign --sign-with-key $1 --network "$NET" "$sim" 2>/dev/null) || { echo "not signed"; return; }
  stellar tx send --network "$NET" "$sg" > $L/send.log 2>&1 && return 0; grep -oE 'Tx[A-Z][A-Za-z]+' $L/send.log | head -1 | grep . || tail -1 $L/send.log | cut -c1-160; }
e=$(object fd-operator A); [ -n "$e" ] && [ "$(bal)" = "$((5*BOND))" ] && pass "before the deadline the escrow takes no objection: refused ($e), no bond left the fund" || fail "objection before the deadline: '$e', balance $(bal)"
w=$(( T0 + DEADLINE_IN + 15 - $(date +%s) )); [ $w -gt 0 ] && sleep $w
for o in A B C D; do sendAs fd-sender $AD claim_cancel --params "$(cat "$WORK/p$o.json")" || fail "refund request for $o: $(errOf $L/send.log)"; done
disputed(){ view $DM is_disputed --order_hash $1; }
[ "$(disputed $OA)" = "false" ] && pass "refund requested for A, B, C and D; no objection yet" || fail "A is already disputed"

echo "== 4. the operator tells the fund to object on A: the bond leaves; the arbiter says yes; the bond is back"
e=$(object fd-operator A)
[ -z "$e" ] && [ "$(bal)" = "$((4*BOND))" ] && [ "$(spent)" = "$BOND" ] && [ "$(disputed $OA)" = "true" ] && [ "$(view $DM initiator_of --order_hash $OA)" = "\"$F\"" ] \
  && pass "objection on A: sent, the fund is the filer, its balance $((5*BOND)) -> $((4*BOND)), spent today $BOND" || fail "objection on A: '$e', balance $(bal), spent $(spent), disputed $(disputed $OA)"
sendAs fd-arbiter $DM resolve_dispute --order_hash $OA --outcome 2 || fail "the arbiter's yes: $(errOf $L/send.log)"
U=$(env STELLAR_NETWORK="$NET" pnpm -s exec tsx scripts/sample-trade.ts --release "$WORK/heldA.json" --network "$NET" --sender fd-sender 2> $L/4u.log | tail -1)
[ -n "$(j "$U" unlockTx)" ] && [ "$(bal)" = "$((5*BOND))" ] && pass "the arbiter said yes, the bridger's payout landed ($(j "$U" unlockTx)), and the bond is back: balance $((5*BOND))" || fail "after the yes: payout '$(j "$U" unlockTx)', balance $(bal), $(tail -1 $L/4u.log | cut -c1-200)"

echo "== 5. refused: a stranger, a paused fund, the day's cap"
e=$(object fd-stranger B); [ -n "$e" ] && [ "$(disputed $OB)" = "false" ] && [ "$(bal)" = "$((5*BOND))" ] && [ "$(spent)" = "$BOND" ] && pass "a stranger's objection on B: refused ($e), nothing spent" || fail "stranger: '$e', disputed $(disputed $OB), balance $(bal)"
R pnpm -s cli brake pause --contract ObjectionFund --in "$MA" > $L/5p.log 2>&1; rc=$?
[ $rc = 0 ] && [ "$(view $F is_paused)" = "true" ] && pass "brake pause --contract ObjectionFund: paused" || fail "brake pause: exit $rc, $(tail -1 $L/5p.log | cut -c1-200)"
e=$(object fd-operator B); [ "$e" = "Error(Contract, #3)" ] && [ "$(disputed $OB)" = "false" ] && pass "the operator's objection while paused: refused (contract error #3, Paused)" || fail "paused: '$e'"
sendAs fd-deployer $F unpause || fail "unpause: $(errOf $L/send.log)"
e=$(object fd-operator B); [ -z "$e" ] && [ "$(spent)" = "$((2*BOND))" ] && [ "$(bal)" = "$((4*BOND))" ] && [ "$(disputed $OB)" = "true" ] && pass "unpaused, the operator objects on B: the day's second bond, spent today $((2*BOND)) (the day's cap)" || fail "objection on B: '$e', spent $(spent)"
e=$(object fd-operator C); [ "$e" = "Error(Contract, #6)" ] && [ "$(disputed $OC)" = "false" ] && [ "$(bal)" = "$((4*BOND))" ] && pass "a third objection the same day, on C: refused (contract error #6, OverDailyCap)" || fail "day cap: '$e', balance $(bal)"

echo "== 6. the operator cannot withdraw; deploy again changes nothing"
sendAs fd-operator $F withdraw --token $WN --to "$OPR" --amount $BOND; rc=$?
[ $rc -ne 0 ] && [ "$(bal)" = "$((4*BOND))" ] && pass "withdraw from the operator's key: refused, balance unchanged" || fail "operator withdraw: exit $rc, balance $(bal)"
s0=$(seqOf "$DEP"); R pnpm -s cli deploy > $L/6.log 2>&1; rc=$?
[ $rc = 0 ] && [ "$(addr objectionFund)" = "$F" ] && grep -q "\[reuse\] ObjectionFund: $F" $L/6.log && ! grep -q "\[note\]" $L/6.log \
  && [ "$(count '\[deploy\]' $L/6.log)" = "0" ] && [ "$(count '\[wire\]' $L/6.log)" = "0" ] && [ "$(seqOf "$DEP")" = "$s0" ] && [ "$(node -p "require('$MA').replacedContracts?.length ?? 0")" = "0" ] \
  && pass "deploy again, without --fund: the fund is reused, nothing is created, sent or listed as replaced (the deployer's sequence number is unchanged)" \
  || fail "re-deploy: exit $rc, fund $(addr objectionFund), created $(count '\[deploy\]' $L/6.log), wired $(count '\[wire\]' $L/6.log), seq $s0 -> $(seqOf "$DEP")"

echo "== 6b. brake all-stop: the escrows and the registry pause; the fund keeps running and still objects"
# Room for one more bond today, while a raise is still sent at once.
LINK "$(caps $BOND $((3*BOND)))" > $L/6c.log 2>&1; [ "$(capsNow)" = "$BOND $((3*BOND))" ] || fail "raising the day's cap before the delay: caps $(capsNow)"
R pnpm -s cli brake all-stop --in "$MA" > $L/6s.log 2>&1; rc=$?
[ $rc = 0 ] && [ "$(count '\[brake-all-stop\] [A-Za-z]*\.pause()' $L/6s.log)" = "3" ] && ! grep -q "ObjectionFund.pause" $L/6s.log && grep -q "\[skip\] ObjectionFund is left running on purpose" $L/6s.log && [ "$(view $F is_paused)" = "false" ] \
  && pass "brake all-stop: AdManager, OrderPortal and BLSKeyRegistry paused; the fund is skipped by name and is not paused" || fail "all-stop: exit $rc, $(count '\.pause()' $L/6s.log) paused, fund paused $(view $F is_paused)"
R pnpm -s cli brake all-stop --in "$MA" > $L/6t.log 2>&1; rc=$?
[ $rc = 0 ] && [ "$(count 'is already paused' $L/6t.log)" = "3" ] && [ "$(view $F is_paused)" = "false" ] && pass "all-stop again: the chain shows the three as paused, and the fund still is not" || fail "second all-stop: exit $rc, $(count 'is already paused' $L/6t.log) already paused"
e=$(object fd-operator D); [ -z "$e" ] && [ "$(disputed $OD)" = "true" ] && [ "$(bal)" = "$((3*BOND))" ] && [ "$(view $DM initiator_of --order_hash $OD)" = "\"$F\"" ] \
  && pass "with the rest stopped, the operator's objection on D goes through: the fund is the filer, its balance $((4*BOND)) -> $((3*BOND))" || fail "objection on D after all-stop: '$e', disputed $(disputed $OD), balance $(bal)"
for c in $AD $OP $(addr blsKeyRegistry); do sendAs fd-deployer $c unpause || fail "unpause $c: $(errOf $L/send.log)"; done

echo "== 7. under the 24-hour delay: a lowered cap lands at once, a raised one and a withdrawal wait"
R pnpm -s cli timelock activate --confirm --in "$MA" > $L/7a.log 2>&1; rc=$?
[ $rc = 0 ] && [ "$(view $F timelock_active)" = "true" ] && pass "timelock activate: the fund's delay is on with the rest" || fail "activate: exit $rc, fund $(view $F timelock_active)"
# Under the delay link proposes the route's own setters again (exit 2); the fund's lines are the ones read here.
LINK "$(caps $((BOND-1)) $((2*BOND)))" > $L/7b.log 2>&1
[ "$(capsNow)" = "$((BOND-1)) $((2*BOND))" ] && grep -q "\[link\] ObjectionFund.set_caps" $L/7b.log && ! grep -q "\[propose\] ObjectionFund" $L/7b.log && pass "link with a lower per-objection cap: sent at once, not proposed ($(capsNow))" || fail "lowering: caps $(capsNow), $(grep -m1 'ObjectionFund.set_caps' $L/7b.log | cut -c1-200)"
e=$(object fd-operator C); [ "$e" = "Error(Contract, #5)" ] && [ "$(disputed $OC)" = "false" ] && pass "the operator's objection on C, one bond against a cap one unit under it: refused (contract error #5, OverObjectionCap)" || fail "per-objection cap: '$e'"
LINK "$(caps $BOND $((4*BOND)))" > $L/7c.log 2>&1; rc=$?
[ $rc = 2 ] && grep -q "\[propose\] ObjectionFund.set_caps" $L/7c.log && ! grep -q "\[link\] ObjectionFund.set_caps(\"$KEY\", per_objection=$BOND " $L/7c.log && [ "$(capsNow)" = "$((BOND-1)) $((2*BOND))" ] && pass "link with higher caps: proposed (exit 2), the caps on chain are unchanged" || fail "raise: exit $rc, caps $(capsNow), $(grep -m1 'ObjectionFund.set_caps' $L/7c.log | cut -c1-200)"
# The id of the caps proposal a link run printed.
pidOf(){ grep -oE '\[propose\] ObjectionFund.set_caps.*proposal [0-9a-f]{64}' "$1" | grep -oE '[0-9a-f]{64}$' | head -1; }
# The chain's own storage: was raise <id> made at or before the token's last lowering (so it can never run)?
voided(){ STELLAR_NET="$NET" node -e '
  const { xdr, Address } = require("@stellar/stellar-sdk"); const { createHash } = require("crypto"); const { execFileSync } = require("child_process");
  const [fund, token, id] = process.argv.slice(1);
  const key = (name, bytes) => xdr.ScVal.scvVec([xdr.ScVal.scvSymbol(name), xdr.ScVal.scvBytes(bytes)]).toXDR("base64");
  const read = (k) => JSON.parse(execFileSync("stellar", ["ledger", "entry", "fetch", "contract-data", "--contract", fund, "--key-xdr", k, "--network", process.env.STELLAR_NET, "--output", "json"], { encoding: "utf8" })).entries[0]?.val.contract_data.val;
  const made = read(key("tleta", Buffer.from(id, "hex")))?.vec[2].u64;
  const braked = read(key("tlbrake", createHash("sha256").update(xdr.ScVal.scvVec([xdr.ScVal.scvSymbol("set_caps"), new Address(token).toScVal()]).toXDR()).digest()))?.u64;
  console.log(made === undefined ? "none" : braked !== undefined && BigInt(made) <= BigInt(braked));' "$F" "$WN" "$1" 2>/dev/null; }
P1=$(pidOf $L/7c.log)
grep -q "\[link\] ObjectionFund.set_caps(\"$KEY\", per_objection=$((BOND-1)) per_day=$((2*BOND))) - the caps as they are, to void any other raise" $L/7c.log && [ "$(voided "$P1")" = "false" ] \
  && pass "before proposing, link sent the caps as they are (voiding any earlier raise); the new raise is not voided" || fail "the void before the raise: raise '$P1' voided $(voided "$P1"), $(grep -m1 'caps as they are' $L/7c.log | cut -c1-160)"
LINK "$(caps $BOND $((3*BOND)))" > $L/7d.log 2>&1; rc=$?; P2=$(pidOf $L/7d.log)
[ $rc = 2 ] && [ -n "$P2" ] && [ "$P2" != "$P1" ] && [ "$(voided "$P1")" = "true" ] && [ "$(voided "$P2")" = "false" ] && [ "$(view $F timelock_eta --id "$P1")" != "0" ] \
  && pass "a corrected raise: the first one still holds its id but can no longer run (voided), the corrected one waits" || fail "corrected raise: exit $rc, first '$P1' voided $(voided "$P1"), second '$P2' voided $(voided "$P2")"
LINK "$(caps $BOND $((3*BOND)))" > $L/7e.log 2>&1
grep -q "\[pending\] ObjectionFund.set_caps(\"$KEY\".*proposal $P2" $L/7e.log && ! grep -q "ObjectionFund.*\(caps as they are\|cancel_action\)" $L/7e.log && [ "$(voided "$P2")" = "false" ] \
  && pass "link again with the same raise: it waits, and nothing is sent to the fund" || fail "waiting raise: $(grep -m2 'ObjectionFund.set_caps\|cancel_action' $L/7e.log | tr '\n' ' ' | cut -c1-240)"
LINK "$(caps $((BOND-1)) $((2*BOND-1)))" > $L/7f.log 2>&1
[ "$(capsNow)" = "$((BOND-1)) $((2*BOND-1))" ] && [ "$(voided "$P2")" = "true" ] && pass "a lowering lands at once and voids the waiting raise" || fail "lowering over a waiting raise: caps $(capsNow), voided $(voided "$P2")"
ETA2=$(view $F timelock_eta --id "$P2"); LINK "$(caps $BOND $((3*BOND)))" > $L/7g.log 2>&1; rc=$?
[ $rc = 2 ] && grep -q "the waiting raise $P2 was voided by a later lowering and can never run: cancel, then propose again" $L/7g.log && grep -q "\[link\] ObjectionFund.cancel_action($P2)" $L/7g.log \
  && [ "$(pidOf $L/7g.log)" = "$P2" ] && [ "$(voided "$P2")" = "false" ] && [ "$(view $F timelock_eta --id "$P2")" -gt "$ETA2" ] \
  && pass "the same raise asked for again: link says it was voided, cancels it and proposes it again (a new 24 hours, not voided)" \
  || fail "voided raise: exit $rc, voided $(voided "$P2"), eta $ETA2 -> $(view $F timelock_eta --id "$P2"), $(grep -m1 'voided' $L/7g.log | cut -c1-200)"
sendAs fd-deployer $F withdraw --token $WN --to "$DEP" --amount $BOND; rc=$?
[ $rc -ne 0 ] && [ "$(bal)" = "$((3*BOND))" ] && pass "withdraw from the admin, not proposed: refused ($(errOf $L/send.log))" || fail "admin withdraw sent directly: exit $rc, balance $(bal)"
WARGS="{\"token\":\"$WN\",\"to\":\"$DEP\",\"amount\":\"$BOND\"}"
R pnpm -s cli timelock propose --contract ObjectionFund --fn withdraw --args "$WARGS" --in "$MA" > $L/7p.log 2>&1; rc=$?
PID=$(grep -oE 'id [0-9a-f]{64}' $L/7p.log | head -1 | cut -d' ' -f2); ETA=$(view $F timelock_eta --id "$PID"); NOW=$(date +%s)
[ $rc = 0 ] && [ -n "$PID" ] && [ "$ETA" -ge $((NOW + 86000)) ] && [ "$ETA" -le $((NOW + 86500)) ] && pass "timelock propose withdraw: accepted, executable in 24 hours ($(( (ETA - NOW) / 3600 )) h from now)" || fail "propose withdraw: exit $rc, id '$PID', eta '$ETA'"
R pnpm -s cli timelock execute --contract ObjectionFund --fn withdraw --args "$WARGS" --in "$MA" > $L/7x.log 2>&1; rc=$?
[ $rc -ne 0 ] && [ "$(bal)" = "$((3*BOND))" ] && pass "timelock execute withdraw now: refused ($(errOf $L/7x.log)), balance unchanged" || fail "early withdraw: exit $rc, balance $(bal)"

echo "== 8. brake remove-operator: the old key can no longer object; deploy does not put it back; fund set-operator names a new key"
R pnpm -s cli brake remove-operator --in "$MA" > $L/8.log 2>&1; rc=$?
[ $rc = 0 ] && [ "$(view $F get_operator)" = "null" ] && pass "brake remove-operator: sent at once under the delay, the fund has no operator" || fail "remove-operator: exit $rc, operator $(view $F get_operator), $(tail -1 $L/8.log | cut -c1-200)"
e=$(object fd-operator C $((BOND-1))); [ "$e" = "Error(Contract, #2)" ] && [ "$(disputed $OC)" = "false" ] && pass "the old operator's objection: refused (contract error #2, NoOperator)" || fail "old operator: '$e'"
R pnpm -s cli brake remove-operator --in "$MA" > $L/8b.log 2>&1; rc=$?
[ $rc = 0 ] && grep -q "\[skip\] ObjectionFund has no operator" $L/8b.log && pass "brake remove-operator again: nothing to pull" || fail "second remove-operator: exit $rc"
# The old key is still in the setting: a re-run of deploy says so and does not put it back.
R pnpm -s cli deploy > $L/8d.log 2>&1; rc=$?
[ $rc = 0 ] && grep -q "\[note\] ObjectionFund's operator on chain is none, OBJECTION_FUND_OPERATOR is $OPR: deploy does not change" $L/8d.log && [ "$(view $F get_operator)" = "null" ] \
  && pass "deploy again with the old key still in the setting: a [note], and the fund still has no operator" || fail "deploy after the brake: exit $rc, operator $(view $F get_operator), $(grep -m1 note $L/8d.log | cut -c1-160)"
R pnpm -s cli fund set-operator --operator "$DEP" --in "$MA" > $L/8s.log 2>&1; rc=$?
[ $rc = 0 ] && [ "$(view $F get_operator)" = "\"$DEP\"" ] && pass "fund set-operator on this local stack takes the admin's own key (outside local it is refused)" || fail "set-operator to the admin, local: exit $rc"
R pnpm -s cli fund set-operator --operator "$NEWOP" --in "$MA" > $L/8t.log 2>&1; rc=$?
[ $rc = 0 ] && [ "$(view $F get_operator)" = "\"$NEWOP\"" ] && grep -q "\[fund-set-operator\] ObjectionFund.set_operator($NEWOP)" $L/8t.log && pass "fund set-operator --operator <new key>: sent at once under the delay, the fund's operator is the new key" || fail "set-operator: exit $rc, operator $(view $F get_operator), $(tail -1 $L/8t.log | cut -c1-200)"
R pnpm -s cli fund set-operator --operator "$NEWOP" --in "$MA" > $L/8u.log 2>&1; rc=$?
[ $rc = 0 ] && grep -q "\[skip\] ObjectionFund.set_operator already $NEWOP" $L/8u.log && pass "fund set-operator with the same key again: skipped" || fail "second set-operator: exit $rc"
R pnpm -s cli brake all-stop --in "$MA" > $L/8c.log 2>&1; rc=$?
[ $rc = 0 ] && [ "$(count '\[brake-all-stop\] [A-Za-z]*\.pause()' $L/8c.log)" = "3" ] && grep -q "\[skip\] ObjectionFund is left running on purpose" $L/8c.log && [ "$(view $F is_paused)" = "false" ] \
  && pass "brake all-stop under the delay: the three pause at once, the fund is left running" || fail "all-stop: exit $rc, fund paused $(view $F is_paused)"

echo
[ $fails -eq 0 ] && echo "ALL PASS" || echo "$fails FAILED"
exit $fails
