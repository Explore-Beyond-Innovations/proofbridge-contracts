#!/usr/bin/env bash
# The arbiter as a 5-of-7 committee Safe, end to end on one Anvil: the canonical Safe v1.4.1 code
# (planted, as in handover-check.sh), 7 owners, threshold 5, named as arbiter by the deploy CLI.
# Disputes are opened on the real DisputeManager by a plain key standing in for the escrow (no
# order, no funds: the arbiter's path does not read them). The CLI's `arbiter answer` files are run
# through the Safe with the test-only scripts/safe-exec.ts: five owners land a yes; then the no for
# the same order, four signatures, signatures made for another order or another answer, a
# non-owner's signature, a stale nonce and a suspended arbiter are each refused.
# Run from contracts/evm/deploy with `out/` built. Exit = FAILs.
set -u
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
WORK="${ARBITER_CHECK_DIR:-$(mktemp -d)}"
MN="test test test test test test test test test test test junk"
K0=0xac0974bec39a17e36ba4a6b4d238ff944bacb478cbed5efcae784d7bf4f2ff80   # anvil #0: deployer, admin, stand-in escrow
A0=0xf39Fd6e51aad88F6F4ce6aB8827279cffFb92266
A1=0x70997970C51812dc3A010C7d01b50e0d17dc79C8                           # anvil #1: the objector named in the filings
PA=${ARBITER_CHECK_PORT:-8611}; RPC=http://127.0.0.1:$PA
fails=0; pass(){ echo "PASS  $*"; }; fail(){ echo "FAIL  $*"; fails=$((fails+1)); }
mkdir -p "$WORK/a" "$WORK/log"; BAT="$WORK/batches"; mkdir -p "$BAT"; L="$WORK/log"
anvil --port $PA --chain-id 31337 --silent & PID_A=$!
trap 'kill $PID_A 2>/dev/null' EXIT
sleep 3
cd "$HERE"
# The committee: anvil #2..#8 are the seven members, #9 is an outsider.
key(){ cast wallet private-key --mnemonic "$MN" --mnemonic-index "$1"; }
addr(){ cast wallet address --mnemonic "$MN" --mnemonic-index "$1"; }
for i in 2 3 4 5 6 7 8 9; do eval "K$i=$(key $i)"; eval "M$i=$(addr $i)"; done
Z=0x0000000000000000000000000000000000000000

echo "== 1. plant the canonical Safe v1.4.1 and create the 5-of-7 committee Safe"
FIX="$HERE/scripts/fixtures/safe-v1.4.1.json"; fix(){ node -p "require('$FIX').contracts.$1.$2"; }
for c in Safe SafeProxyFactory MultiSendCallOnly CompatibilityFallbackHandler; do
  cast rpc --rpc-url $RPC anvil_setCode "$(fix $c address)" "$(fix $c code)" > /dev/null
  [ "$(cast keccak "$(cast code --rpc-url $RPC "$(fix $c address)")")" = "$(fix $c codeHash)" ] && pass "$c: code hash is safe-deployments' $(fix $c codeHash | cut -c1-10)" || fail "$c code hash"
done
INIT=$(cast calldata "setup(address[],uint256,address,bytes,address,address,uint256,address)" "[$M2,$M3,$M4,$M5,$M6,$M7,$M8]" 5 $Z 0x "$(fix CompatibilityFallbackHandler address)" $Z 0 $Z)
SAFE=$(cast call --rpc-url $RPC "$(fix SafeProxyFactory address)" "createProxyWithNonce(address,bytes,uint256)(address)" "$(fix Safe address)" "$INIT" 0)
cast send --rpc-url $RPC --private-key $K0 "$(fix SafeProxyFactory address)" "createProxyWithNonce(address,bytes,uint256)" "$(fix Safe address)" "$INIT" 0 > /dev/null
[ "$(cast call --rpc-url $RPC $SAFE 'getThreshold()(uint256)')" = "5" ] && [ "$(cast call --rpc-url $RPC $SAFE 'getOwners()(address[])' | tr ',' '\n' | wc -l)" = "7" ] && pass "Safe $SAFE: 7 owners, threshold 5" || fail "Safe setup"

echo "== 2. deploy with the Safe named as arbiter; a plain key stands in for the escrow"
A(){ env EVM_RPC_URL=$RPC EVM_ADMIN_PRIVATE_KEY=$K0 EVM_DEPLOYMENTS_DIR="$WORK/a" DEPLOY_ENV=local EVM_BATCH_DIR="$BAT" "$@"; }
# The arbiter command reads no key: it is run without one.
ARB(){ env -u EVM_ADMIN_PRIVATE_KEY EVM_RPC_URL=$RPC EVM_DEPLOYMENTS_DIR="$WORK/a" EVM_BATCH_DIR="$BAT" pnpm -s cli arbiter "$@"; }
A env DISPUTE_ARBITER=$SAFE pnpm -s run deploy > $L/2.log 2>&1 || fail "deploy: $(grep -m1 -i error $L/2.log | cut -c1-160)"
MA="$WORK/a/31337.json"; DM=$(node -p "require('$MA').contracts.disputeManager.address")
[ "$(cast call --rpc-url $RPC $DM 'arbiter()(address)')" = "$SAFE" ] && pass "DisputeManager.arbiter() is the Safe" || fail "arbiter is $(cast call --rpc-url $RPC $DM 'arbiter()(address)')"
[ "$(cast call --rpc-url $RPC $DM 'admin()(address)')" = "$A0" ] && pass "the admin is a different address (the deployer)" || fail "admin"
S(){ cast send --rpc-url $RPC --private-key $K0 "$@" > /dev/null 2>&1; }
S $DM 'setEscrow(address,bool)' $A0 true && S $DM 'setDisputeParams(uint256,(uint64,uint128))' 777 '(86400,5)' || fail "stand-in escrow / route params"
open(){ S $DM 'openDispute(bytes32,uint256,address,bytes32,address,uint256)' $1 777 $A1 $(cast keccak evidence) $Z 1000 --value 5; }
OA=$(cast keccak order-A); OB=$(cast keccak order-B); OC=$(cast keccak order-C)
open $OA && open $OB && [ "$(cast call --rpc-url $RPC $DM 'isDisputed(bytes32)(bool)' $OA)" = "true" ] && pass "disputes open on orders A and B" || fail "opening the disputes"
ruling(){ cast call --rpc-url $RPC $DM 'disputes(bytes32)(address,uint64,uint8,uint128,bytes32,address)' $1 | sed -n 3p; }
SX(){ pnpm -s exec tsx scripts/safe-exec.ts --rpc $RPC --safe $SAFE --sender $K0 --direct "$@"; }
fileOf(){ grep -o "$2 file for the committee: .*\.safe-batch\.json" "$1" | tail -1 | sed 's/.*: //'; }
nonce(){ cast call --rpc-url $RPC $SAFE 'nonce()(uint256)'; }

echo "== 3. arbiter answer --answer both: two files, no key, nothing sent"
b0=$(cast block-number --rpc-url $RPC); ARB answer --order $OA --answer both --committee $SAFE > $L/3.log 2>&1; rc=$?
YA=$(fileOf $L/3.log YES); NA=$(fileOf $L/3.log NO)
[ $rc -eq 0 ] && [ -f "$YA" ] && [ -f "$NA" ] && [ "$YA" != "$NA" ] && [ "$(cast block-number --rpc-url $RPC)" = "$b0" ] && pass "two files written (exit 0), no block mined" || fail "answer both: exit $rc, files '$YA' '$NA': $(grep -m1 -i error $L/3.log | cut -c1-160)"
dataOf(){ node -e "const b=require('$1');const t=b.transactions[0];console.log(t.contractInputsValues.orderHash+' '+t.contractInputsValues.outcome+' '+t.to+' '+b.meta.createdFromSafeAddress)"; }
[ "$(dataOf $YA)" = "$OA 2 $DM $SAFE" ] && [ "$(dataOf $NA)" = "$OA 1 $DM $SAFE" ] && pass "yes = resolveDispute(A, 2), no = resolveDispute(A, 1), both to the DisputeManager, both for the Safe" || fail "file contents: $(dataOf $YA) / $(dataOf $NA)"
CD=$(cast calldata 'resolveDispute(bytes32,uint8)' $OA 2)
H=$(cast call --rpc-url $RPC $SAFE 'getTransactionHash(address,uint256,bytes,uint8,uint256,uint256,uint256,address,address,uint256)(bytes32)' $DM 0 $CD 0 0 0 0 $Z $Z 0)
grep -q "Safe transaction hash: $H" "${YA%.safe-batch.json}.summary.txt" && pass "the summary's Safe transaction hash is the Safe's own getTransactionHash ($H)" || fail "summary hash is not $H"
grep -q "5 of 7 owners" "${YA%.safe-batch.json}.summary.txt" && grep -q "$OA" "${YA%.safe-batch.json}.summary.txt" && pass "the summary names the 5-of-7 Safe and the order" || fail "summary text"
ARB answer --order $OB --answer yes --committee $SAFE > $L/3b.log 2>&1; YB=$(fileOf $L/3b.log YES)
[ -f "$YB" ] && grep -q "WARNING: .* already holds 2 file(s)" $L/3b.log && pass "a file for order B at the same nonce: written, with the warning that files for one nonce compete" || fail "order B file: $(tail -2 $L/3b.log | cut -c1-160)"
ARB inspect --file "$YA" > $L/3c.log 2>&1 && grep -q "this answer can still land" $L/3c.log && pass "inspect: the yes file can still land" || fail "inspect: $(tail -1 $L/3c.log)"

echo "== 4. four signatures, one short of the threshold, are refused"
SX --batch "$YA" --owners $K2,$K3,$K4,$K5 > $L/4.log 2>&1; rc=$?
[ $rc -ne 0 ] && grep -q "GS020" $L/4.log && [ "$(ruling $OA)" = "0" ] && [ "$(nonce)" = "0" ] && pass "4 of 7: GS020 (signatures too short), no answer recorded, Safe nonce still 0" || fail "4 signatures: exit $rc, $(head -3 $L/4.log | tr '\n' ' ')"

echo "== 5. signatures for one thing do not work for another"
SX --batch "$YA" --sign-batch "$YB" --owners $K2,$K3,$K4,$K5,$K6 > $L/5a.log 2>&1; rc=$?
[ $rc -ne 0 ] && grep -q "GS026" $L/5a.log && [ "$(ruling $OA)" = "0" ] && pass "5 signatures made for order B's yes, used on order A's yes: GS026 (not owners' signatures of this hash)" || fail "cross-order signatures: exit $rc, $(head -3 $L/5a.log | tr '\n' ' ')"
SX --batch "$NA" --sign-batch "$YA" --owners $K2,$K3,$K4,$K5,$K6 > $L/5b.log 2>&1; rc=$?
[ $rc -ne 0 ] && grep -q "GS026" $L/5b.log && [ "$(ruling $OA)" = "0" ] && pass "5 signatures made for A's yes, used on A's no: GS026" || fail "cross-answer signatures: exit $rc, $(head -3 $L/5b.log | tr '\n' ' ')"
SX --batch "$YA" --owners $K2,$K3,$K4,$K5,$K9 > $L/5c.log 2>&1; rc=$?
[ $rc -ne 0 ] && grep -q "GS026" $L/5c.log && [ "$(ruling $OA)" = "0" ] && pass "4 members and an outsider: GS026" || fail "outsider signature: exit $rc, $(head -3 $L/5c.log | tr '\n' ' ')"
cast send --rpc-url $RPC --private-key $K2 $DM 'resolveDispute(bytes32,uint8)' $OA 2 > $L/5d.log 2>&1; rc=$?
[ $rc -ne 0 ] && [ "$(ruling $OA)" = "0" ] && pass "a member calling the contract alone is refused (not the arbiter)" || fail "a lone member's call was not refused"

echo "== 6. five members sign yes: executed, and the contract records it"
SX --batch "$YA" --owners $K8,$K3,$K6,$K4,$K2 > $L/6.log 2>&1; rc=$?
[ $rc -eq 0 ] && [ "$(ruling $OA)" = "2" ] && [ "$(nonce)" = "1" ] && pass "5 of 7 (members 8, 3, 6, 4, 2): executed, disputes(A).ruling = 2 (TradeProceeds), Safe nonce 0 -> 1" || fail "yes with 5: exit $rc, ruling $(ruling $OA), $(head -3 $L/6.log | tr '\n' ' ')"
grep -q "$H" $L/6.log && pass "the hash the five signed is the one the summary printed" || fail "signed hash differs from the summary's"
[ "$(cast logs --rpc-url $RPC --address $DM 'DisputeRuled(bytes32,uint8,uint64)' --json | node -p "JSON.parse(require('fs').readFileSync(0,'utf8')).length")" = "1" ] && pass "one DisputeRuled event" || fail "DisputeRuled events"

echo "== 7. the no file for the same order can no longer land"
SX --batch "$NA" --owners $K2,$K5,$K7,$K8,$K3 --nonce 0 > $L/7a.log 2>&1; rc=$?
[ $rc -ne 0 ] && grep -q "GS026" $L/7a.log && pass "the no file with 5 signatures for the nonce it was prepared at (0): GS026, that nonce is spent" || fail "no at the old nonce: exit $rc, $(head -3 $L/7a.log | tr '\n' ' ')"
SX --batch "$NA" --owners $K2,$K5,$K7,$K8,$K3 > $L/7b.log 2>&1; rc=$?
[ $rc -ne 0 ] && grep -q "GS013" $L/7b.log && [ "$(ruling $OA)" = "2" ] && [ "$(nonce)" = "1" ] && pass "even re-signed by 5 for the current nonce: GS013 (the contract refuses a second answer), ruling still 2" || fail "no re-signed: exit $rc, $(head -3 $L/7b.log | tr '\n' ' ')"
ARB inspect --file "$NA" > $L/7c.log 2>&1; rc=$?
[ $rc -eq 1 ] && grep -q "CANNOT LAND: the dispute on order $OA is already answered (yes)" $L/7c.log && pass "inspect on the no file: exit 1, already answered (yes)" || fail "inspect no: exit $rc, $(tail -1 $L/7c.log | cut -c1-160)"
nb=$(ls $BAT | wc -l); ARB answer --order $OA --answer no --committee $SAFE > $L/7d.log 2>&1; rc=$?
[ $rc -ne 0 ] && grep -q "already answered (yes)" $L/7d.log && [ "$(ls $BAT | wc -l)" = "$nb" ] && pass "arbiter answer for A again: refused, no file" || fail "second answer for A: exit $rc"

echo "== 8. order B: its file was for nonce 0, which A used; prepared again, 5 sign no (through MultiSendCallOnly this time)"
SX --batch "$YB" --owners $K2,$K3,$K4,$K5,$K6 --nonce 0 > $L/8a.log 2>&1; rc=$?
[ $rc -ne 0 ] && grep -q "GS026" $L/8a.log && [ "$(ruling $OB)" = "0" ] && pass "B's signatures for nonce 0: GS026 after A's answer used that nonce" || fail "B stale: exit $rc, $(head -3 $L/8a.log | tr '\n' ' ')"
nb=$(ls $BAT | wc -l); ARB answer --order $OB --answer no --committee $SAFE --nonce 0 > $L/8b.log 2>&1; rc=$?
[ $rc -ne 0 ] && grep -q "already at nonce 1" $L/8b.log && [ "$(ls $BAT | wc -l)" = "$nb" ] && pass "preparing for a spent nonce is refused, no file" || fail "--nonce 0: exit $rc, $(tail -1 $L/8b.log | cut -c1-160)"
ARB answer --order $OB --answer no --committee $SAFE > $L/8c.log 2>&1; NB=$(fileOf $L/8c.log NO)
grep -q "Safe nonce:   1 (the Safe's current nonce)" "${NB%.safe-batch.json}.summary.txt" && pass "B's no prepared again, for nonce 1" || fail "B re-prepared: $(tail -2 $L/8c.log | cut -c1-160)"
pnpm -s exec tsx scripts/safe-exec.ts --rpc $RPC --safe $SAFE --sender $K0 --batch "$NB" --owners $K4,$K5,$K6,$K7,$K8 > $L/8d.log 2>&1; rc=$?
grep -q "$(grep -o 'as a batch of one: 0x[0-9a-f]*' "${NB%.safe-batch.json}.summary.txt" | sed 's/.*: //')" $L/8d.log && pass "the hash the five signed is the summary's batch-of-one hash" || fail "batch-of-one hash differs from the summary's"
[ $rc -eq 0 ] && [ "$(ruling $OB)" = "1" ] && [ "$(nonce)" = "2" ] && pass "5 of 7 (members 4-8), as the Transaction Builder's MultiSend of one: disputes(B).ruling = 1 (MutualRefund)" || fail "B no: exit $rc, ruling $(ruling $OB), $(head -3 $L/8d.log | tr '\n' ' ')"

echo "== 9. the period over, and the admin's brake"
open $OC; ARB answer --order $OC --answer yes --committee $SAFE > $L/9a.log 2>&1; YC=$(fileOf $L/9a.log YES)
SNAP=$(cast rpc --rpc-url $RPC evm_snapshot | tr -d '"')
cast rpc --rpc-url $RPC evm_increaseTime 86400 > /dev/null && cast rpc --rpc-url $RPC evm_mine > /dev/null
SX --batch "$YC" --owners $K2,$K3,$K4,$K5,$K6 > $L/9b.log 2>&1; rc=$?
[ $rc -ne 0 ] && grep -q "GS013" $L/9b.log && [ "$(ruling $OC)" = "0" ] && pass "5 signatures after the dispute period: GS013, nothing recorded" || fail "late answer: exit $rc, $(head -3 $L/9b.log | tr '\n' ' ')"
ARB inspect --file "$YC" > $L/9c.log 2>&1; rc=$?
[ $rc -eq 1 ] && grep -q "CANNOT LAND: the dispute period for order $OC ended" $L/9c.log && pass "inspect: exit 1, the period ended" || fail "inspect late: exit $rc"
cast rpc --rpc-url $RPC evm_revert $SNAP > /dev/null
S $DM 'suspendArbiter()' && [ "$(cast call --rpc-url $RPC $DM 'arbiter()(address)')" = "$Z" ] && pass "the admin pulled suspendArbiter: no arbiter on chain" || fail "suspendArbiter"
SX --batch "$YC" --owners $K2,$K3,$K4,$K5,$K6 > $L/9d.log 2>&1; rc=$?
[ $rc -ne 0 ] && grep -q "GS013" $L/9d.log && [ "$(ruling $OC)" = "0" ] && pass "5 valid signatures after the brake: GS013 (the Safe is no longer the arbiter)" || fail "after brake: exit $rc, $(head -3 $L/9d.log | tr '\n' ' ')"
nb=$(ls $BAT | wc -l); ARB answer --order $OC --answer both --committee $SAFE > $L/9e.log 2>&1; rc=$?
[ $rc -ne 0 ] && grep -q "or the arbiter was suspended" $L/9e.log && [ "$(ls $BAT | wc -l)" = "$nb" ] && pass "arbiter answer after the brake: refused, no file" || fail "answer after brake: exit $rc"
cast send --rpc-url $RPC --private-key $K0 $DM 'setArbiter(address)' $SAFE > $L/9f.log 2>&1; rc=$?
[ $rc -ne 0 ] && pass "the suspended Safe cannot be named again (setArbiter reverts)" || fail "a suspended arbiter was named again"
echo; echo "work dir: $WORK"; echo "fails: $fails"; exit $fails
