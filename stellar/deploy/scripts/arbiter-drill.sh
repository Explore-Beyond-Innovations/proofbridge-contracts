#!/usr/bin/env bash
set -u

# The arbiter as a 4-of-7 committee account, against a real local network: a classic account with
# seven signers of weight 1, every threshold 4 and master weight 0, named as arbiter by the deploy
# CLI. Disputes are opened on the real DisputeManager by a plain account standing in for the escrow
# (no order, no escrowed funds: the arbiter's path reads neither). The CLI's `arbiter answer` files
# are signed with `stellar tx sign` and sent with `stellar tx send`: four members land an answer;
# three signatures, five signatures, signatures made for another order or another answer, the
# other answer after the first has landed, an expired file and a suspended arbiter are each refused.
#
# Which answer wins depends on the wasm: a DisputeManager that refuses a yes from the arbiter
# (`ArbiterCannotSettle`, the code before the dispute redesign) is drilled with "no" as the winner
# and the yes refused by the CLI; one that takes it is drilled with "yes" winning and "no" losing.
#
#   ./scripts/arbiter-drill.sh
#
# Needs docker, the wasm built per package (`stellar contract build --optimize --package <p>` in
# contracts/stellar) and the events VK. DRILL_WASM_DIR and DRILL_EVENT_VK point at them;
# DRILL_RPC_PORT (default 8020) is the localnet's host port; DRILL_QUICKSTART is the image tag.
# Exit code = number of failed checks.

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
WASM="${DRILL_WASM_DIR:-$HERE/../target/wasm32v1-none/release}"
VK="${DRILL_EVENT_VK:-$HERE/../../../proof_circuits/events-groth16/target/vk.json}"
WORK="${DRILL_DIR:-$(mktemp -d)}"
NET="${DRILL_NETWORK:-pb-arb-drill}"; CONTAINER="${DRILL_CONTAINER:-pb-arb-drill}"
PORT="${DRILL_RPC_PORT:-8020}"
TAG="${DRILL_QUICKSTART:-testing@sha256:c1feb4fd799bb80b8d09f1131533ceefd78b12e8a0dce9242088a0db475ff805}"
export STELLAR_CONFIG_HOME="${STELLAR_CONFIG_HOME:-$WORK/stellar-config}"; mkdir -p "$STELLAR_CONFIG_HOME"
RPC=http://localhost:$PORT/rpc; PASS="Standalone Network ; February 2017"
fails=0; pass(){ echo "PASS  $*"; }; fail(){ echo "FAIL  $*"; fails=$((fails+1)); }
[ -f "$WASM/dispute_manager.wasm" ] && [ -f "$VK" ] || { echo "wasm ($WASM) or VK ($VK) missing"; exit 2; }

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
for k in arb-deployer arb-committee; do
  stellar keys generate $k --overwrite --network "$NET" >/dev/null 2>&1 </dev/null || true
  ok=0; for i in $(seq 1 10); do stellar keys fund $k --network "$NET" >/dev/null 2>&1 && { ok=1; break; }; sleep 2; done
  [ $ok = 1 ] || { echo "could not fund $k"; exit 2; }
done
for i in 1 2 3 4 5 6 7; do stellar keys generate arb-m$i --overwrite --network "$NET" >/dev/null 2>&1 </dev/null || true; done
stellar keys generate arb-outsider --overwrite --network "$NET" >/dev/null 2>&1 </dev/null || true
DEP=$(stellar keys address arb-deployer); COM=$(stellar keys address arb-committee)
mkdir -p "$WORK/m" "$WORK/log"; MA="$WORK/m/1000001.json"; L="$WORK/log"; BAT="$WORK/batches"
cd "$HERE"

echo "== 1. the committee account: 7 signers of weight 1, every threshold 4, master key 0"
for i in 1 2 3 4 5 6 7; do
  stellar tx new set-options --source arb-committee --signer "$(stellar keys address arb-m$i)" --signer-weight 1 --network "$NET" >/dev/null 2>&1 || { echo "could not add signer $i"; exit 2; }
done
stellar tx new set-options --source arb-committee --master-weight 0 --low-threshold 4 --med-threshold 4 --high-threshold 4 --network "$NET" >/dev/null 2>&1 || { echo "could not set the thresholds"; exit 2; }
acct(){ stellar ledger entry fetch account --account "$1" --network "$NET" --output json 2>/dev/null | node -p "const a=JSON.parse(require('fs').readFileSync(0,'utf8')).entries[0].val.account; $2"; }
[ "$(acct arb-committee 'a.thresholds+" "+a.signers.length+" "+a.signers.every(s=>s.weight===1)')" = "00040404 7 true" ] && pass "$COM: thresholds 00/04/04/04 (master 0), 7 signers of weight 1" || fail "committee account: $(acct arb-committee 'a.thresholds+" "+a.signers.length')"
cseq(){ acct arb-committee 'a.seq_num'; }

echo "== 2. deploy with the committee named as arbiter (DISPUTE_ARBITER); the admin is another account"
R(){ env STELLAR_NETWORK="$NET" STELLAR_SOURCE_ACCOUNT=arb-deployer STELLAR_DEPLOYMENTS_DIR="$WORK/m" DEPLOY_ENV=local \
       STELLAR_BATCH_DIR="$BAT" STELLAR_WASM_DIR="$WASM" STELLAR_EVENT_VK="$VK" "$@"; }
# The arbiter command reads no key: it runs with a source account name that has none.
ARB(){ env STELLAR_NETWORK="$NET" STELLAR_SOURCE_ACCOUNT="$DEP" STELLAR_BATCH_DIR="$BAT" pnpm -s cli arbiter "$@" --in "$MA"; }
R env DISPUTE_ARBITER="$COM" pnpm -s run deploy > $L/2.log 2>&1 || { fail "deploy: $(grep -m2 -iE 'error' $L/2.log | tr '\n' ' ' | cut -c1-240)"; exit $fails; }
DM=$(node -p "require('$MA').contracts.disputeManager.address"); WN=$(node -p "require('$MA').contracts.wNativeToken.address")
view(){ stellar contract invoke --id $DM --source-account arb-deployer --network "$NET" --send no -- "$@" 2>/dev/null | tail -1; }
send(){ stellar contract invoke --id $DM --source-account arb-deployer --network "$NET" --send yes -- "$@" >/dev/null 2>&1; }
[ "$(view get_arbiter)" = "\"$COM\"" ] && [ "$(view get_admin)" = "\"$DEP\"" ] && [ "$COM" != "$DEP" ] && pass "DisputeManager: arbiter is the committee account, admin is the deployer" || fail "arbiter $(view get_arbiter), admin $(view get_admin)"
send set_escrow --escrow "$DEP" --allowed true && send set_dispute_params --chain_id 777 --params '{"challenge_period":86400,"bond_floor":"5"}' || fail "stand-in escrow / route params"
OA=$(printf 'a1%.0s' $(seq 32)); OB=$(printf 'b2%.0s' $(seq 32)); OC=$(printf 'c3%.0s' $(seq 32)); OD=$(printf 'd4%.0s' $(seq 32))
open(){ send open_dispute --escrow "$DEP" --order_hash $1 --peer_chain_id 777 --filer "$DEP" --evidence $1 --deadline $(( $(date +%s) + 3600 )) --buffer 3600 --token "$WN" --amount 1000 --payer "$DEP"; }
open $OA && open $OB && [ "$(view is_disputed --order_hash $OA)" = "true" ] && [ "$(view is_disputed --order_hash $OB)" = "true" ] && pass "disputes open on orders A and B" || fail "opening the disputes"
ruling(){ view get_dispute --order_hash $1 | node -p "JSON.parse(require('fs').readFileSync(0,'utf8')).ruling"; }
signWith(){ local x; x=$(cat "$1"); shift; for k in "$@"; do x=$(stellar tx sign --sign-with-key "$k" --network "$NET" "$x" 2>/dev/null) || return 1; done; echo "$x"; }
# Empty when the send went through; else the result code (TxBadAuth, ...) or the CLI's error line.
sendErr(){ local o; o=$(stellar tx send --network "$NET" "$1" 2>&1) && return 0; echo "$o" | grep -oE 'Tx[A-Z][A-Za-z]+' | head -1 | grep . || echo "$o" | grep -m1 -i error | cut -c1-200; }
fileOf(){ grep -o "$2 file for the committee: .*\.xdr" "$1" | tail -1 | sed 's/.*: //'; }
graft(){ pnpm -s exec tsx scripts/graft-signatures.ts "$1" "$2"; }
nfiles(){ find "$BAT" -name '*.xdr' 2>/dev/null | wc -l; }

echo "== 3. arbiter answer --answer both for order A: no key, nothing sent"
s0=$(cseq); ARB answer --order $OA --answer both --committee "$COM" > $L/3.log 2>&1; rc=$?
if [ $rc -eq 0 ]; then
  WIN=yes; LOSE=no; WINN=2
  WA=$(fileOf $L/3.log YES); LA=$(fileOf $L/3.log NO)
  [ -f "$WA" ] && [ -f "$LA" ] && [ "$(cseq)" = "$s0" ] && pass "this wasm takes a yes: two files written, sequence number unchanged" || fail "answer both: files '$WA' '$LA'"
  grep -q "Sequence number: $(( s0 + 1 )) (the committee account's next)" "${WA%.xdr}.summary.txt" && grep -q "Sequence number: $(( s0 + 1 )) (the committee account's next)" "${LA%.xdr}.summary.txt" && pass "both files carry the SAME sequence number $(( s0 + 1 ))" || fail "sequence numbers in the summaries"
else
  WIN=no; LOSE=""; WINN=1
  grep -q "the chain refuses it (.*Error(Contract, #12)" $L/3.log && [ "$(nfiles)" = "0" ] && pass "this wasm refuses a yes from the arbiter (contract error #12, ArbiterCannotSettle): the CLI refuses to prepare it, no file written" || fail "answer both: exit $rc, $(grep -m1 Error $L/3.log | cut -c1-200)"
  ARB answer --order $OA --answer no --committee "$COM" > $L/3n.log 2>&1 || fail "answer no: $(grep -m1 Error $L/3n.log | cut -c1-200)"
  WA=$(fileOf $L/3n.log NO); LA=""
  [ -f "$WA" ] && [ "$(cseq)" = "$s0" ] && pass "the no file is written, sequence number unchanged" || fail "no file '$WA'"
fi
echo "      winning answer in this run: $WIN"
SUM="${WA%.xdr}.summary.txt"
grep -q "DisputeManager $DM" "$SUM" && grep -q "$OA" "$SUM" && grep -q "threshold 4, 7 signer(s) of weight 1" "$SUM" && grep -q "Transaction hash: $(stellar tx hash --network "$NET" "$(cat "$WA")")" "$SUM" && pass "the summary names the contract, the order, the 4-of-7 account and the transaction's own hash" || fail "summary: $(head -20 "$SUM" | tr '\n' '|')"
ARB inspect --file "$WA" > $L/3i.log 2>&1 && grep -q "this answer can still land" $L/3i.log && pass "inspect: the $WIN file can still land" || fail "inspect: $(tail -1 $L/3i.log | cut -c1-200)"
nb=$(nfiles); ARB answer --order $OB --answer no --committee "$COM" > $L/3b.log 2>&1; rc=$?
[ $rc -ne 0 ] && grep -q "are not sent yet" $L/3b.log && [ "$(nfiles)" = "$nb" ] && pass "order B while A's files wait: refused, no file (they hold the next sequence number)" || fail "order B unsent guard: exit $rc"
ARB answer --order $OB --answer no --committee "$COM" --sequence-from $(( s0 + 1 )) > $L/3c.log 2>&1; NB=$(fileOf $L/3c.log NO)
[ -f "$NB" ] && pass "order B's no, prepared for the same sequence number with --sequence-from" || fail "order B file: $(grep -m1 Error $L/3c.log | cut -c1-200)"

echo "== 4. too few and too many signatures are refused"
e=$(sendErr "$(signWith "$WA" arb-m1 arb-m2 arb-m3)"); [ "$e" = "TxBadAuth" ] && pass "3 of 7: TxBadAuth" || fail "3 signatures: '$e'"
e=$(sendErr "$(signWith "$WA" arb-m1 arb-m2 arb-m3 arb-m4 arb-m5)"); [ "$e" = "TxBadAuthExtra" ] && pass "5 of 7: TxBadAuthExtra (exactly the threshold's signatures are wanted)" || fail "5 signatures: '$e'"
e=$(sendErr "$(signWith "$WA" arb-m1 arb-m2 arb-m3 arb-outsider)"); case "$e" in TxBadAuth*) pass "3 members and an outsider: $e";; *) fail "outsider: '$e'";; esac
e=$(sendErr "$(signWith "$WA" arb-committee arb-m1 arb-m2 arb-m3)"); case "$e" in TxBadAuth*) pass "3 members and the account's own master key (weight 0): $e";; *) fail "master key: '$e'";; esac
[ "$(cseq)" = "$s0" ] && [ "$(ruling $OA)" = "0" ] && pass "the refused sends left the sequence number and the dispute alone" || fail "refused sends changed state: seq $s0 -> $(cseq), ruling $(ruling $OA)"

echo "== 5. signatures for one thing do not work for another"
e=$(sendErr "$(graft "$(signWith "$NB" arb-m1 arb-m2 arb-m3 arb-m4)" "$WA")"); [ "$e" = "TxBadAuth" ] && pass "4 signatures made for order B's file, presented with order A's transaction: TxBadAuth" || fail "cross-order: '$e'"
if [ -n "$LOSE" ]; then
  e=$(sendErr "$(graft "$(signWith "$LA" arb-m1 arb-m2 arb-m3 arb-m4)" "$WA")"); [ "$e" = "TxBadAuth" ] && pass "4 signatures made for A's $LOSE, presented with A's $WIN: TxBadAuth" || fail "cross-answer: '$e'"
fi
[ "$(cseq)" = "$s0" ] && [ "$(ruling $OA)" = "0" ] && pass "still nothing recorded" || fail "state changed: seq $s0 -> $(cseq), ruling $(ruling $OA)"

echo "== 6. four members sign $WIN: sent, and the contract records it"
SIGNED=$(signWith "$WA" arb-m7 arb-m2 arb-m5 arb-m4)
e=$(sendErr "$SIGNED"); [ -z "$e" ] && [ "$(ruling $OA)" = "$WINN" ] && [ "$(cseq)" = "$(( s0 + 1 ))" ] && pass "4 of 7 (members 7, 2, 5, 4): sent, get_dispute(A).ruling = $WINN, sequence $s0 -> $(( s0 + 1 ))" || fail "$WIN with 4: '$e', ruling $(ruling $OA), seq $(cseq)"

echo "== 7. what can no longer land"
s1=$(cseq)
if [ -n "$LOSE" ]; then
  e=$(sendErr "$(signWith "$LA" arb-m1 arb-m3 arb-m6 arb-m7)"); [ "$e" = "TxBadSeq" ] && [ "$(ruling $OA)" = "$WINN" ] && pass "A's $LOSE file with 4 signatures: TxBadSeq (its sequence number is used), ruling still $WINN" || fail "$LOSE after $WIN: '$e', ruling $(ruling $OA)"
  ARB inspect --file "$LA" > $L/7i.log 2>&1; rc=$?
  [ $rc -eq 1 ] && grep -q "CANNOT LAND: the dispute on order $OA is already answered ($WIN)" $L/7i.log && pass "inspect on the $LOSE file: exit 1, already answered ($WIN)" || fail "inspect $LOSE: exit $rc, $(tail -1 $L/7i.log | cut -c1-200)"
fi
# The RPC may answer a resend of a transaction it just applied as a duplicate; either way it must not apply twice.
e=$(sendErr "$SIGNED"); [ "$(cseq)" = "$s1" ] && { [ "$e" = "TxBadSeq" ] || [ -z "$e" ]; } && pass "the sent file resent: not applied again (${e:-answered as the earlier send})" || fail "resend: '$e', seq $s1 -> $(cseq)"
e=$(sendErr "$(signWith "$NB" arb-m1 arb-m2 arb-m3 arb-m4)"); [ "$e" = "TxBadSeq" ] && [ "$(ruling $OB)" = "0" ] && pass "order B's file for that same sequence number, 4 signatures: TxBadSeq, B unanswered" || fail "B stale: '$e'"
nb=$(nfiles); ARB answer --order $OA --answer no --committee "$COM" > $L/7a.log 2>&1; rc=$?
[ $rc -ne 0 ] && grep -q "already answered ($WIN)" $L/7a.log && [ "$(nfiles)" = "$nb" ] && pass "arbiter answer for A again: refused, no file" || fail "second answer for A: exit $rc, $(grep -m1 Error $L/7a.log | cut -c1-200)"

echo "== 8. order B prepared again takes the account's next sequence number; 4 other members sign no"
ARB answer --order $OB --answer no --committee "$COM" > $L/8.log 2>&1; NB2=$(fileOf $L/8.log NO)
[ -f "$NB2" ] && grep -q "Sequence number: $(( s1 + 1 )) (the committee account's next)" "${NB2%.xdr}.summary.txt" && pass "B's no, prepared again without --sequence-from: the spent files no longer hold a number" || fail "B again: $(grep -m1 Error $L/8.log | cut -c1-200)"
e=$(sendErr "$(signWith "$NB2" arb-m3 arb-m4 arb-m5 arb-m6)"); [ -z "$e" ] && [ "$(ruling $OB)" = "1" ] && pass "4 of 7 (members 3-6): sent, get_dispute(B).ruling = 1 (MutualRefund)" || fail "B no: '$e', ruling $(ruling $OB)"

echo "== 9. a file past its expiry"
open $OC || fail "open C"
ARB answer --order $OC --answer no --committee "$COM" --valid-for 20 > $L/9.log 2>&1; NC=$(fileOf $L/9.log NO)
s2=$(cseq); SC=$(signWith "$NC" arb-m1 arb-m2 arb-m3 arb-m4); sleep 30
e=$(sendErr "$SC"); [ "$e" = "TxTooLate" ] && [ "$(cseq)" = "$s2" ] && [ "$(ruling $OC)" = "0" ] && pass "4 signatures on a file 10 s past its maxTime: TxTooLate, sequence and dispute untouched" || fail "expired: '$e'"
ARB inspect --file "$NC" > $L/9i.log 2>&1; rc=$?
[ $rc -eq 1 ] && grep -q "CANNOT LAND: the file expired" $L/9i.log && pass "inspect: exit 1, the file expired" || fail "inspect expired: exit $rc, $(tail -1 $L/9i.log | cut -c1-200)"

echo "== 10. the admin's brake: suspend_arbiter"
ARB answer --order $OC --answer no --committee "$COM" > $L/10.log 2>&1; NC2=$(fileOf $L/10.log NO)
[ -f "$NC2" ] && pass "C's no prepared again (the expired file holds no sequence number)" || fail "C again: $(grep -m1 Error $L/10.log | cut -c1-200)"
SC2=$(signWith "$NC2" arb-m1 arb-m2 arb-m3 arb-m4)
send suspend_arbiter && [ "$(view get_arbiter)" = "null" ] && pass "the admin pulled suspend_arbiter: no arbiter on chain" || fail "suspend_arbiter: arbiter $(view get_arbiter)"
s3=$(cseq); e=$(sendErr "$SC2"); [ -n "$e" ] && [ "$(ruling $OC)" = "0" ] && pass "4 valid signatures after the brake: not recorded ($e); sequence $s3 -> $(cseq)" || fail "after brake: '$e', ruling $(ruling $OC)"
nb=$(nfiles); ARB answer --order $OC --answer no --committee "$COM" > $L/10b.log 2>&1; rc=$?
[ $rc -ne 0 ] && grep -q "the arbiter is suspended (the admin's brake was pulled 1 time(s))" $L/10b.log && [ "$(nfiles)" = "$nb" ] && pass "arbiter answer after the brake: refused, no file" || fail "answer after brake: exit $rc, $(grep -m1 Error $L/10b.log | cut -c1-200)"
send set_arbiter --arbiter "$COM"; [ "$(view get_arbiter)" = "null" ] && pass "the suspended account cannot be named again (set_arbiter fails)" || fail "a suspended arbiter was named again: $(view get_arbiter)"
echo; echo "work dir: $WORK"; echo "winning answer: $WIN"; echo "fails: $fails"; exit $fails
