#!/usr/bin/env bash
# The objection fund, end to end on two Anvils of its own: `deploy --fund` creates it on the order
# chain, `link` sets its caps, and one real trade (scripts/sample-trade.ts: registered BLS keys, a
# co-signed package, real Groth16 proofs) leaves the maker unpaid there. The bridger asks for the
# deposit back, `brake all-stop` pauses the escrows and leaves the fund running, the fund's operator
# makes the fund object, the arbiter says yes, the maker is paid
# and the bond is back in the fund. On the way: an objection by a stranger, over each cap and while
# paused is refused; the operator cannot withdraw; the admin's withdraw waits 24 hours; the brake
# removes the operator, a rerun of deploy does not put it back and `fund set-operator` names a new one.
# Run from contracts/evm/deploy with `out/` built, Go installed, and CIRCUITS_DIR at a circuits
# checkout (default: ../../../proof_circuits). Exit = FAILs.
set -u
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
WORK="${FUND_CHECK_DIR:-$(mktemp -d)}"
CIRCUITS="${CIRCUITS_DIR:-$HERE/../../../proof_circuits}"
MN="test test test test test test test test test test test junk"
K0=0xac0974bec39a17e36ba4a6b4d238ff944bacb478cbed5efcae784d7bf4f2ff80   # anvil #0: deployer, admin, arbiter (local), sender
A0=0xf39Fd6e51aad88F6F4ce6aB8827279cffFb92266
PA=${FUND_CHECK_PORT_A:-$((20000 + RANDOM % 20000))}; PB=${FUND_CHECK_PORT_B:-$((PA + 1))}
RA=http://127.0.0.1:$PA; RB=http://127.0.0.1:$PB
fails=0; pass(){ echo "PASS  $*"; }; fail(){ echo "FAIL  $*"; fails=$((fails+1)); }
[ -d "$CIRCUITS/events-groth16" ] || { echo "no circuits checkout at $CIRCUITS (set CIRCUITS_DIR)"; exit 2; }
mkdir -p "$WORK/a" "$WORK/b" "$WORK/log" "$WORK/bat"; L="$WORK/log"
anvil --port $PA --chain-id 31337 --silent & PID_A=$!
anvil --port $PB --chain-id 31338 --silent & PID_B=$!
trap 'kill $PID_A $PID_B 2>/dev/null' EXIT
sleep 3
cd "$HERE"
key(){ cast wallet private-key --mnemonic "$MN" --mnemonic-index "$1"; }
addr(){ cast wallet address --mnemonic "$MN" --mnemonic-index "$1"; }
KM=$(key 1); KB=$(key 2)     # the maker, the bridger
KO=$(key 3); AO=$(addr 3)    # the fund's operator (the relayer's key)
KS=$(key 4)                  # a stranger
KN=$(key 5); AN=$(addr 5)    # the operator named after the brake
A9=0x00000000000000000000000000000000000f00d1   # where the admin's withdrawal goes: an empty account
Z=0x0000000000000000000000000000000000000000
BOND=1000000000000000        # the route's flat bond: 0.001 of the coin
# Chain A is the ad chain, without a fund. Chain B is the order chain, with one.
A(){ env EVM_RPC_URL=$RA EVM_ADMIN_PRIVATE_KEY=$K0 EVM_DEPLOYMENTS_DIR="$WORK/a" DEPLOY_ENV=local DISPUTE_BOND_FLOOR=$BOND EVM_BATCH_DIR="$WORK/bat" "$@"; }
B(){ env EVM_RPC_URL=$RB EVM_ADMIN_PRIVATE_KEY=$K0 EVM_DEPLOYMENTS_DIR="$WORK/b" DEPLOY_ENV=local LOCAL_EVM_CHAIN_IDS=31338 DISPUTE_BOND_FLOOR=$BOND OBJECTION_FUND_OPERATOR=$AO EVM_BATCH_DIR="$WORK/bat" "$@"; }
MA="$WORK/a/31337.json"; MB="$WORK/b/31338.json"; HELD="$WORK/held.json"
at(){ node -p "require('$1').contracts.$2 ? require('$1').contracts.$2.address : 'none'"; }
nonceB(){ cast nonce $A0 --rpc-url $RB; }
callB(){ cast call --rpc-url $RB "$@"; }
# One step of the objection that needs the order itself; prints "ok" or the contract's refusal.
OBJ(){ local step=$1 k=$2; shift 2; pnpm -s exec tsx scripts/fund-objection.ts $step --rpc $RB --manifest $MB --held $HELD --key $k "$@" 2>> $L/obj.err; }
bal(){ cast balance --rpc-url $RB $FUND; }
caps(){ callB $FUND 'caps(address)(uint128,uint128)' $Z | awk '{print $1}' | tr '\n' ' ' | sed 's/ $//'; }
warpB(){ cast rpc --rpc-url $RB evm_increaseTime $1 > /dev/null && cast rpc --rpc-url $RB evm_mine > /dev/null; }

echo "== 1. deploy: chain A without the flag, chain B with --fund"
n0=$(nonceB); B pnpm -s cli deploy --fnud > $L/1z.log 2>&1; rc=$?
[ $rc -eq 2 ] && grep -q "deploy: unknown flag --fnud" $L/1z.log && [ "$(nonceB)" = "$n0" ] && pass "a mistyped --fnud is refused with the usage (exit 2, 0 txs)" || fail "mistyped flag: exit $rc"
A pnpm -s cli deploy > $L/1a.log 2>&1 && B pnpm -s cli deploy --fund > $L/1b.log 2>&1 || { fail "deploy: $(grep -hm1 -i error $L/1a.log $L/1b.log | cut -c1-200)"; exit $fails; }
[ "$(at $MA objectionFund)" = "none" ] && grep -q "\[skip\] ObjectionFund: not created" $L/1a.log && pass "chain A, no flag: no fund created, the run says so" || fail "chain A has a fund: $(at $MA objectionFund)"
FUND=$(at $MB objectionFund); OP=$(at $MB orderPortal); DM=$(at $MB disputeManager)
[ "$FUND" != "none" ] && [ "$(callB $FUND 'i_adManager()(address)')" = "$(at $MB adManager)" ] && [ "$(callB $FUND 'i_orderPortal()(address)')" = "$OP" ] && pass "chain B, --fund: the fund $FUND is in the manifest, bound to this chain's two escrows" || fail "fund wiring: $FUND"
[ "$(callB $FUND 'operator()(address)')" = "$AO" ] && [ "$(callB $FUND 'admin()(address)')" = "$A0" ] && pass "operator is OBJECTION_FUND_OPERATOR ($AO), admin is the deployer: two different keys" || fail "operator $(callB $FUND 'operator()(address)')"

echo "== 2. test tokens, link both ways: link sets the caps and sends the fund no money"
A pnpm -s cli deploy-test-tokens > $L/2a.log 2>&1 && B pnpm -s cli deploy-test-tokens > $L/2b.log 2>&1 && A pnpm -s cli link --peer $MB > $L/2c.log 2>&1 && B pnpm -s cli link --peer $MA > $L/2d.log 2>&1 \
  && pass "linked both ways" || { fail "tokens/link: $(grep -hm1 -i error $L/2*.log | cut -c1-200)"; exit $fails; }
grep -q "\[caps\] native: $BOND per objection, $((BOND * 10)) per day (raw), local default" $L/2d.log && [ "$(caps)" = "$BOND $((BOND * 10))" ] && pass "caps on chain: one bond ($BOND) per objection, ten a day (the local default)" || fail "caps: $(caps)"
grep -q "\[fund\] native: balance 0.0 (0 raw): WARNING, under one bond" $L/2d.log && [ "$(bal)" = "0" ] && pass "link warned the fund cannot cover one bond, and sent it nothing" || fail "balance warning: $(grep -m1 '\[fund\]' $L/2d.log)"
cast send --rpc-url $RB --private-key $K0 $FUND --value $((BOND * 10)) > /dev/null 2>&1; F0=$(bal)
[ "$F0" = "$((BOND * 10))" ] && pass "the fund is funded with a plain transfer: $F0 wei" || fail "funding: $F0"
n0=$(nonceB); B pnpm -s cli link --peer $MA > $L/2e.log 2>&1; rc=$?
[ $rc -eq 0 ] && [ "$(nonceB)" = "$n0" ] && grep -q '\[skip\] ObjectionFund.setCaps("native") already set' $L/2e.log && ! grep -q "WARNING, under one bond" $L/2e.log && pass "link again: exit 0, 0 txs, caps skipped, no balance warning" || fail "link rerun: exit $rc, txs $(( $(nonceB) - n0 ))"

echo "== 3. a real order, paid on the ad chain only; the bridger asks for the deposit back"
pnpm -s exec tsx scripts/sample-trade.ts --rpc-a $RA --rpc-b $RB --manifest-a $MA --manifest-b $MB --maker $KM --bridger $KB --sender $K0 --circuits "$CIRCUITS" --hold-order-unlock $HELD > $L/3.json 2> $L/3.err \
  && pass "order $(node -p "require('$L/3.json').orderHash") opened on both chains, the bridger paid on chain A, the maker not yet on chain B" || { fail "trade: $(grep -m1 -iE 'error|revert' $L/3.err | cut -c1-200)"; exit $fails; }
OH=$(node -p "require('$L/3.json').orderHash")
warpB 86460
[ "$(OBJ request $KB)" = "ok" ] && [ "$(OBJ status $KB)" = "3" ] && pass "past the deadline the bridger's claimRefund is taken: the order is Claimed (a refund request is open)" || fail "refund request: status $(OBJ status $KB)"
[ "$(OBJ quote $KB)" = "$Z $BOND" ] && pass "the route's own quote for this order: $BOND wei of the coin" || fail "quote: $(OBJ quote $KB)"

echo "== 4. refused: a stranger, over the per-objection cap, and while paused"
r=$(OBJ object $KS --bond $BOND); [ "$r" = "ObjectionFund__NotOperator()" ] && pass "a stranger's objection: $r" || fail "stranger: $r"
r=$(OBJ object $KO --bond $((BOND * 2))); [ "$r" = "ObjectionFund__OverObjectionCap($((BOND * 2)), $BOND)" ] && pass "the operator, two bonds in one objection: $r" || fail "over the per-objection cap: $r"
B pnpm -s cli brake pause --contract ObjectionFund > $L/4p.log 2>&1; rc=$?
r=$(OBJ object $KO --bond $BOND); [ $rc -eq 0 ] && [ "$r" = "EnforcedPause()" ] && pass "brake pause --contract ObjectionFund, then the operator: $r" || fail "paused: brake exit $rc, $r"
cast send --rpc-url $RB --private-key $K0 $FUND 'unpause()' > /dev/null 2>&1
[ "$(bal)" = "$F0" ] && [ "$(OBJ status $KO)" = "3" ] && pass "after the three refusals the fund holds what it held and the request is still open" || fail "state after refusals: $(bal), status $(OBJ status $KO)"

echo "== 5. all-stop leaves the fund running; the operator makes the fund object: the bond leaves the fund"
B pnpm -s cli brake all-stop > $L/5s.log 2>&1; rc=$?
[ $rc -eq 0 ] && [ "$(callB $FUND 'paused()(bool)')" = "false" ] && [ "$(callB $OP 'paused()(bool)')" = "true" ] && [ "$(callB $(at $MB adManager) 'paused()(bool)')" = "true" ] && grep -q "\[skip\] ObjectionFund is left running on purpose" $L/5s.log \
  && pass "brake all-stop: both escrows are paused, the fund is not, and the run says it was left running" || fail "all-stop: exit $rc, fund paused $(callB $FUND 'paused()(bool)'), portal paused $(callB $OP 'paused()(bool)')"
r=$(OBJ object $KO --bond $BOND)
[ "$r" = "ok" ] && [ "$(bal)" = "$((F0 - BOND))" ] && pass "objectOrder by the operator, under all-stop: the fund holds $BOND less" || fail "objection: $r, balance $(bal)"
# The stop is lifted for the rest of the run: the payout in step 7 needs the escrow.
for c in $OP $(at $MB adManager) $(at $MB blsKeyRegistry); do cast send --rpc-url $RB --private-key $K0 $c 'unpause()' > /dev/null 2>&1; done
[ "$(callB $DM 'initiatorOf(bytes32)(address)' $OH)" = "$FUND" ] && [ "$(OBJ status $KO)" = "5" ] && pass "the dispute module names the fund as the objector; the order is Disputed" || fail "objector $(callB $DM 'initiatorOf(bytes32)(address)' $OH), status $(OBJ status $KO)"
[ "$(callB $FUND 'spentToday(address)(uint256)' $Z | awk '{print $1}')" = "$BOND" ] && pass "spentToday is one bond" || fail "spentToday"

echo "== 6. the day cap: lowered through link (instant), the next objection is refused"
n0=$(nonceB); B env OBJECTION_FUND_CAPS="{\"native\":{\"perObjection\":\"$BOND\",\"perDay\":\"$BOND\"}}" pnpm -s cli link --peer $MA > $L/6.log 2>&1; rc=$?
[ $rc -eq 0 ] && [ "$(caps)" = "$BOND $BOND" ] && [ $(( $(nonceB) - n0 )) = "1" ] && pass "link with OBJECTION_FUND_CAPS: one transaction, caps now one bond a day" || fail "lowering: exit $rc, caps $(caps), txs $(( $(nonceB) - n0 ))"
r=$(OBJ object $KO --bond $BOND); [ "$r" = "ObjectionFund__OverDailyCap($BOND, $BOND, $BOND)" ] && pass "a second bond the same day: $r" || fail "over the day cap: $r"

echo "== 7. the arbiter says yes: the maker is paid and the bond is back in the fund"
cast send --rpc-url $RB --private-key $K0 $DM 'resolveDispute(bytes32,uint8)' $OH 2 > /dev/null 2>&1 || fail "resolveDispute"
r=$(OBJ unlock $K0)
[ "$r" = "ok" ] && [ "$(OBJ status $K0)" = "2" ] && pass "the held payout is sent on chain B: the order is Filled" || fail "unlock: $r, status $(OBJ status $K0)"
[ "$(bal)" = "$F0" ] && pass "the fund holds $F0 again: the bond came back" || fail "bond not back: $(bal) of $F0"

echo "== 8. the operator cannot withdraw"
cast send --rpc-url $RB --private-key $KO $FUND 'withdraw(address,address,uint256)' $Z $AO $BOND > $L/8.log 2>&1; rc=$?
[ $rc -ne 0 ] && [ "$(bal)" = "$F0" ] && pass "withdraw by the operator reverts; the fund holds the same" || fail "the operator withdrew: exit $rc, $(bal)"

echo "== 9. deploy again, without the flag: the fund is kept and nothing is sent"
n0=$(nonceB); B pnpm -s cli deploy > $L/9.log 2>&1; rc=$?
[ $rc -eq 0 ] && [ "$(nonceB)" = "$n0" ] && grep -q "\[reuse\] ObjectionFund: $FUND" $L/9.log && [ "$(at $MB objectionFund)" = "$FUND" ] && pass "redeploy: exit 0, 0 txs, the same fund in the manifest" || fail "redeploy: exit $rc, txs $(( $(nonceB) - n0 )), fund $(at $MB objectionFund)"

echo "== 10. the delay on: the admin's withdraw waits 24 hours"
B pnpm -s cli timelock activate --confirm > $L/10a.log 2>&1; rc=$?
[ $rc -eq 0 ] && [ "$(callB $FUND 'timelockActive()(bool)')" = "true" ] && grep -q "ObjectionFund: delay on" $L/10a.log && pass "timelock activate switched the fund's delay on with the rest" || fail "activate: exit $rc"
cast send --rpc-url $RB --private-key $K0 $FUND 'withdraw(address,address,uint256)' $Z $A9 $BOND > $L/10b.log 2>&1; rc=$?
[ $rc -ne 0 ] && [ "$(bal)" = "$F0" ] && pass "the admin's direct withdraw now reverts" || fail "direct withdraw went through"
W="[\"$Z\",\"$A9\",\"$BOND\"]"
B pnpm -s cli timelock propose --contract ObjectionFund --fn withdraw --args "$W" > $L/10c.log 2>&1 || fail "propose: $(grep -m1 -i error $L/10c.log | cut -c1-160)"
B pnpm -s cli timelock execute --contract ObjectionFund --fn withdraw --args "$W" > $L/10d.log 2>&1; rc=$?
[ $rc -ne 0 ] && grep -q "ObjectionFund.withdraw is executable from" $L/10d.log && [ "$(bal)" = "$F0" ] && pass "proposed; executing before the 24 hours is refused" || fail "early execute: exit $rc"
warpB 86400
B pnpm -s cli timelock execute --contract ObjectionFund --fn withdraw --args "$W" > $L/10e.log 2>&1; rc=$?
[ $rc -eq 0 ] && [ "$(bal)" = "$((F0 - BOND))" ] && [ "$(cast balance --rpc-url $RB $A9)" = "$BOND" ] && pass "after 24 hours the withdrawal runs: $BOND wei left the fund for $A9" || fail "execute: exit $rc, fund $(bal)"

echo "== 11. the brake: the operator is removed, and the old key can no longer object"
B pnpm -s cli brake remove-operator > $L/11a.log 2>&1; rc=$?
[ $rc -eq 0 ] && [ "$(callB $FUND 'operator()(address)')" = "$Z" ] && pass "brake remove-operator: sent at once with the delay on, the fund has no operator" || fail "remove-operator: exit $rc, operator $(callB $FUND 'operator()(address)')"
r=$(OBJ object $KO --bond $BOND); [ "$r" = "ObjectionFund__NotOperator()" ] && pass "the removed key's objection: $r" || fail "old operator: $r"
n0=$(nonceB); B pnpm -s cli brake remove-operator > $L/11b.log 2>&1; [ "$(nonceB)" = "$n0" ] && grep -q "nothing to pull" $L/11b.log && pass "the brake again: nothing to pull, 0 txs" || fail "brake rerun sent $(( $(nonceB) - n0 ))"
# A deploy rerun never puts a key back: B's setting still names the removed key.
n0=$(nonceB); B pnpm -s cli deploy > $L/11c.log 2>&1; rc=$?
[ $rc -eq 0 ] && [ "$(nonceB)" = "$n0" ] && [ "$(callB $FUND 'operator()(address)')" = "$Z" ] && grep -q "\[note\] ObjectionFund: the operator on chain is none (the zero address), OBJECTION_FUND_OPERATOR is $AO. deploy does not change the operator" $L/11c.log \
  && pass "deploy rerun with the old key still in the setting: 0 txs, still no operator, the note names fund set-operator" || fail "deploy after the brake: exit $rc, txs $(( $(nonceB) - n0 )), operator $(callB $FUND 'operator()(address)')"
n0=$(nonceB); B pnpm -s cli fund set-operator --operator 0xnope > $L/11d.log 2>&1; rc=$?
[ $rc -eq 1 ] && [ "$(nonceB)" = "$n0" ] && grep -q "not an address: 0xnope" $L/11d.log && pass "fund set-operator with a value that is no address is refused, 0 txs" || fail "bad --operator: exit $rc"
B pnpm -s cli fund set-operator --operator $AN > $L/11e.log 2>&1; rc=$?
[ $rc -eq 0 ] && [ "$(nonceB)" = "$((n0 + 1))" ] && [ "$(callB $FUND 'operator()(address)')" = "$AN" ] && pass "fund set-operator names the new key $AN: 1 tx, at once with the delay on" || fail "set-operator: exit $rc, operator $(callB $FUND 'operator()(address)')"
n0=$(nonceB); B pnpm -s cli fund set-operator --operator $AN > $L/11f.log 2>&1; rc=$?
[ $rc -eq 0 ] && [ "$(nonceB)" = "$n0" ] && grep -q "\[skip\] ObjectionFund.setOperator already $AN" $L/11f.log && pass "fund set-operator again: [skip], 0 txs" || fail "set-operator rerun: exit $rc, txs $(( $(nonceB) - n0 ))"
# The one trade is settled, so no second objection can go through: the new key gets past the
# operator check and is stopped later, the old key is stopped at it.
r=$(OBJ object $KN --bond $BOND); ro=$(OBJ object $KO --bond $BOND)
[ -n "$r" ] && [ "$r" != "ObjectionFund__NotOperator()" ] && [ "$ro" = "ObjectionFund__NotOperator()" ] && pass "the new key is past the operator check (stopped later, the trade is settled: $r); the old key: $ro" || fail "new key: '$r', old key: '$ro'"
echo; echo "work dir: $WORK"; echo "fails: $fails"; exit $fails
