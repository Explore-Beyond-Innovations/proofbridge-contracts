#!/usr/bin/env bash
# `verifier-sample`, end to end on two Anvils: the CLI deploys and links both chains, two real trades
# are paid (scripts/sample-trade.ts: registered BLS keys, a co-signed package, real Groth16 deposit
# proofs from the circuits repo's test prover), and the command rebuilds the sample from each payout.
# Its envelope is compared with the one the escrow sent its verifier (read from the node's trace).
# Then the timelock is switched on, the brake unwires the route, and the command's output is fed to
# `link` as its VERIFIER_SAMPLE_* setting: the AdManager's verifier is back after 24 hours while the
# OrderPortal's, given no sample, is given 7 days. A changed envelope is refused by the setter.
# Run from contracts/evm/deploy with `out/` built, Go installed, and CIRCUITS_DIR at a circuits
# checkout (default: ../../../proof_circuits). Exit = FAILs.
set -u
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
WORK="${SAMPLE_CHECK_DIR:-$(mktemp -d)}"
CIRCUITS="${CIRCUITS_DIR:-$HERE/../../../proof_circuits}"
MN="test test test test test test test test test test test junk"
K0=0xac0974bec39a17e36ba4a6b4d238ff944bacb478cbed5efcae784d7bf4f2ff80   # anvil #0: deployer, admin, sender of the payouts
PA=${SAMPLE_CHECK_PORT_A:-8621}; PB=${SAMPLE_CHECK_PORT_B:-8622}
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
KM=$(key 1); KB=$(key 2)   # anvil #1: the maker, #2: the bridger
A(){ env EVM_RPC_URL=$RA EVM_ADMIN_PRIVATE_KEY=$K0 EVM_DEPLOYMENTS_DIR="$WORK/a" DEPLOY_ENV=local EVM_BATCH_DIR="$WORK/bat" "$@"; }
B(){ env EVM_RPC_URL=$RB EVM_ADMIN_PRIVATE_KEY=$K0 EVM_DEPLOYMENTS_DIR="$WORK/b" DEPLOY_ENV=local LOCAL_EVM_CHAIN_IDS=31338 EVM_BATCH_DIR="$WORK/bat" "$@"; }
# The command reads no key: it is run without one.
SA(){ env -u EVM_ADMIN_PRIVATE_KEY EVM_RPC_URL=$RA EVM_DEPLOYMENTS_DIR="$WORK/a" pnpm -s cli verifier-sample "$@"; }
SB(){ env -u EVM_ADMIN_PRIVATE_KEY EVM_RPC_URL=$RB EVM_DEPLOYMENTS_DIR="$WORK/b" pnpm -s cli verifier-sample "$@"; }
MA="$WORK/a/31337.json"; MB="$WORK/b/31338.json"
addr(){ node -p "require('$1').contracts.$2.address"; }
field(){ node -p "require('$1').$2"; }
# The metadata of the one isRootValid call the escrow made inside a transaction, from its trace.
traced(){ cast rpc --rpc-url $1 debug_traceTransaction $2 '{"tracer":"callTracer"}' | node -e '
  const { ethers } = require("ethers"); const out = [];
  const iface = new ethers.Interface(["function isRootValid(uint256,bytes32,bytes)"]);
  const walk = (c) => { if ((c.input || "").startsWith("0xb4cd87c8")) out.push(iface.decodeFunctionData("isRootValid", c.input)[2]); (c.calls || []).forEach(walk); };
  walk(JSON.parse(require("fs").readFileSync(0, "utf8"))); if (out.length !== 1) process.exit(1); console.log(out[0]);'; }
envelopeOf(){ sed 's/^[^=]*=0x[0-9a-f]*://' "$1"; }
blockOf(){ cast block-number --rpc-url $1; }
rv(){ cast call --rpc-url $1 $2 'rootVerifier(uint256)(address)' $3; }

echo "== 1. deploy both chains, test tokens, link both ways (the CLI)"
A pnpm -s run deploy > $L/1a.log 2>&1 && B pnpm -s run deploy > $L/1b.log 2>&1 && A pnpm -s cli deploy-test-tokens > $L/1c.log 2>&1 && B pnpm -s cli deploy-test-tokens > $L/1d.log 2>&1 \
  && A pnpm -s cli link --peer $MB > $L/1e.log 2>&1 && B pnpm -s cli link --peer $MA > $L/1f.log 2>&1 && pass "deployed and linked" || { fail "deploy/link: $(grep -hm1 -i error $L/1*.log | cut -c1-200)"; exit $fails; }
AM=$(addr $MA adManager); OP=$(addr $MB orderPortal); CVA=$(addr $MA counterpartyVerifier); OPA=$(addr $MA orderPortal)
[ "$(rv $RA $AM 31338)" = "$CVA" ] && pass "AdManager on A reads chain 31338's roots through the CounterpartyVerifier $CVA" || fail "A's root verifier"

echo "== 2. two real trades, both payouts; the second is re-pinned and co-signed with the key pinned at the lock"
TRADE(){ pnpm -s exec tsx scripts/sample-trade.ts --rpc-a $RA --rpc-b $RB --manifest-a $MA --manifest-b $MB --maker $KM --bridger $KB --sender $K0 --circuits "$CIRCUITS" "$@"; }
TRADE > $L/2a.json 2> $L/2a.err && pass "trade 1 paid on both chains (order $(field $L/2a.json orderHash))" || { fail "trade 1: $(grep -m1 -iE 'error|revert' $L/2a.err | cut -c1-200)"; exit $fails; }
TRADE --repin > $L/2b.json 2> $L/2b.err && pass "trade 2 (re-pinned) paid on both chains (order $(field $L/2b.json orderHash))" || { fail "trade 2: $(grep -m1 -iE 'error|revert' $L/2b.err | cut -c1-200)"; exit $fails; }
T1A=$(field $L/2a.json adUnlockTx); T1B=$(field $L/2a.json orderUnlockTx); T2A=$(field $L/2b.json adUnlockTx)
R1=$(field $L/2a.json orderRoot); R2=$(field $L/2b.json orderRoot)

echo "== 3. the command on each payout: no key, nothing sent, the escrow's own envelope"
b0=$(blockOf $RA); SA --escrow AdManager --peer 31338 --tx $T1A > $L/3a.out 2> $L/3a.err; rc=$?
[ $rc -eq 0 ] && [ "$(blockOf $RA)" = "$b0" ] && [ "$(wc -l < $L/3a.out)" = "1" ] && grep -q "^VERIFIER_SAMPLE_ADMANAGER_31338=$R1:0x" $L/3a.out && pass "AdManager, trade 1: exit 0, no block mined, stdout is the one setting line for root $R1" || fail "AdManager sample: exit $rc, $(tail -1 $L/3a.err | cut -c1-200)"
[ "$(envelopeOf $L/3a.out)" = "$(traced $RA $T1A)" ] && pass "its envelope is byte for byte the one the AdManager sent its verifier in that payout ($(( ($(envelopeOf $L/3a.out | wc -c) - 3) / 2 )) bytes)" || fail "AdManager envelope differs from the traced one"
grep -q "verifier wired now $CVA: accepts it" $L/3a.err && grep -q "pinned 0, also accepted 0" $L/3a.err && pass "the real CounterpartyVerifier accepts it; slot 0 pinned" || fail "report: $(cat $L/3a.err | tr '\n' '|' | cut -c1-300)"
SB --escrow OrderPortal --peer 31337 --tx $T1B > $L/3b.out 2> $L/3b.err; rc=$?
[ $rc -eq 0 ] && [ "$(envelopeOf $L/3b.out)" = "$(traced $RB $T1B)" ] && grep -q "^VERIFIER_SAMPLE_ORDERPORTAL_31337=" $L/3b.out && grep -q "none pinned" $L/3b.err && pass "OrderPortal on B, trade 1: the traced envelope, no slot pinned, accepted by B's verifier" || fail "OrderPortal sample: exit $rc, $(tail -1 $L/3b.err | cut -c1-200)"
SA --escrow AdManager --peer 31338 --tx $T2A > $L/3c.out 2> $L/3c.err; rc=$?
[ $rc -eq 0 ] && [ "$(envelopeOf $L/3c.out)" = "$(traced $RA $T2A)" ] && grep -q "pinned 1, also accepted 0" $L/3c.err && pass "AdManager, trade 2: the traced envelope, pinned 1 and also accepted 0 (the re-pin), accepted by the verifier for a co-signature from slot 0" || fail "re-pinned sample: exit $rc, $(grep slots $L/3c.err) $(tail -1 $L/3c.err | cut -c1-200)"
SA --escrow AdManager --peer 31338 > $L/3d.out 2> $L/3d.err; rc=$?
[ $rc -eq 0 ] && cmp -s $L/3d.out $L/3c.out && pass "without --tx: the most recent payout (trade 2) is found from the RootAccepted events" || fail "latest: exit $rc"
SA --escrow OrderPortal --peer 31338 --tx $T1A > $L/3e.out 2> $L/3e.err; rc=$?
[ $rc -eq 1 ] && [ ! -s $L/3e.out ] && grep -q "is not a direct call of OrderPortal.unlock" $L/3e.err && pass "the AdManager's payout asked of the OrderPortal: exit 1, nothing on stdout" || fail "wrong escrow: exit $rc"

echo "== 4. the timelock on, the route unwired by the brake"
A pnpm -s cli timelock activate --confirm > $L/4a.log 2>&1 || fail "timelock activate: $(grep -m1 -i error $L/4a.log | cut -c1-200)"
A pnpm -s cli brake unwire --peer 31338 > $L/4b.log 2>&1 || fail "brake unwire: $(grep -m1 -i error $L/4b.log | cut -c1-200)"
Z=0x0000000000000000000000000000000000000000
[ "$(rv $RA $AM 31338)" = "$Z" ] && [ "$(rv $RA $OPA 31338)" = "$Z" ] && [ "$(cast call --rpc-url $RA $AM 'routePaused(uint256)(bool)' 31338)" = "true" ] && pass "both escrows on A: no verifier for 31338, the route is paused" || fail "unwire"
SA --escrow AdManager --peer 31338 --tx $T1A > $L/4c.out 2> $L/4c.err; rc=$?
[ $rc -eq 1 ] && [ ! -s $L/4c.out ] && grep -q "no --candidate was named" $L/4c.err && pass "on the paused route with no candidate: exit 1, nothing printed" || fail "paused, no candidate: exit $rc"
SA --escrow AdManager --peer 31338 --tx $T1A --candidate $CVA > $L/4d.out 2> $L/4d.err; rc=$?
[ $rc -eq 0 ] && cmp -s $L/4d.out $L/3a.out && grep -q "candidate verifier $CVA: accepts it" $L/4d.err && pass "with --candidate (the verifier about to be put back): the same setting, accepted" || fail "paused, candidate: exit $rc, $(tail -1 $L/4d.err | cut -c1-200)"

echo "== 5. a changed envelope is refused by the setter itself, never falling back to the long wait"
SNAP=$(cast rpc --rpc-url $RA evm_snapshot | tr -d '"')
# One byte of the nullifier (the envelope's eighth word) changed.
BAD=$(node -e 'const s=require("fs").readFileSync(process.argv[1],"utf8").trim(); const i=s.indexOf(":0x")+3+7*64+10; console.log(s.slice(0,i)+(s[i]==="f"?"0":"f")+s.slice(i+1))' $L/4d.out)
A env "$BAD" pnpm -s cli link --peer $MB > $L/5a.log 2>&1
cast rpc --rpc-url $RA evm_increaseTime 86400 > /dev/null && cast rpc --rpc-url $RA evm_mine > /dev/null
A env "$BAD" pnpm -s cli link --peer $MB > $L/5b.log 2>&1; rc=$?
REFUSED=$(cast sig 'SampleRefused(uint256,bytes32)')
[ $rc -ne 0 ] && grep -q "data=\"$REFUSED" $L/5b.log && [ "$(rv $RA $AM 31338)" = "$Z" ] && pass "one byte of the envelope changed: proposed, and after 24 hours the setter reverts SampleRefused ($REFUSED); no verifier wired" || fail "bad sample: exit $rc, $(grep -m1 -iE 'error|revert' $L/5b.log | cut -c1-200)"
cast rpc --rpc-url $RA evm_revert $SNAP > /dev/null

echo "== 6. the command's output as link's setting: 24 hours for the AdManager, 7 days for the OrderPortal (no sample)"
now(){ cast block --rpc-url $RA latest -f timestamp; }
etaOf(){ grep "\[propose\] $1.setRootVerifier" $2 | grep -o 'executable from [0-9TZ:.-]*' | sed 's/executable from //'; }
secs(){ date -u -d "$1" +%s; }
# Each proposal is timed by its own block: the two can land a second apart.
propAt(){ cast block --rpc-url $RA "$(cast logs --rpc-url $RA --address $1 --from-block $2 --json | jq -r '.[-1].blockNumber')" -f timestamp; }
b0=$(( $(cast block-number --rpc-url $RA) + 1 ))
A env "$(cat $L/4d.out)" pnpm -s cli link --peer $MB > $L/6a.log 2>&1; rc=$?; t0=$(propAt $AM $b0); tO=$(propAt $OPA $b0)
grep -q "\[verifier\] AdManager peer 31338: sample given" $L/6a.log && grep -q "\[verifier\] OrderPortal peer 31338: no sample" $L/6a.log && pass "link read the setting for the AdManager and none for the OrderPortal (exit $rc: calls are under the delay)" || fail "link did not read the sample: $(grep verifier $L/6a.log | head -2)"
da=$(( $(secs "$(etaOf AdManager $L/6a.log)") - t0 )); do_=$(( $(secs "$(etaOf OrderPortal $L/6a.log)") - tO ))
[ "$da" = "86400" ] && [ "$do_" = "604800" ] && pass "AdManager.setRootVerifier is executable 86400 s (24 h) after its proposal; OrderPortal's 604800 s (7 days)" || fail "delays: AdManager $da s, OrderPortal $do_ s"
# The chain's clock is set to the second: wall time passing between the steps must not count.
at(){ cast rpc --rpc-url $RA evm_setNextBlockTimestamp $1 > /dev/null && cast rpc --rpc-url $RA evm_mine > /dev/null; }
at $(( t0 + 86399 ))
A env "$(cat $L/4d.out)" pnpm -s cli link --peer $MB > $L/6b.log 2>&1
[ "$(now)" = "$(( t0 + 86399 ))" ] && [ "$(rv $RA $AM 31338)" = "$Z" ] && grep -q "\[pending\] AdManager.setRootVerifier" $L/6b.log && pass "one second short of 24 hours: still pending, nothing sent" || fail "executed early (chain time $(( $(now) - t0 )) s after the proposal)"
at $(( t0 + 86400 ))
A env "$(cat $L/4d.out)" pnpm -s cli link --peer $MB > $L/6c.log 2>&1
[ "$(rv $RA $AM 31338)" = "$CVA" ] && grep -q "\[execute\] AdManager.setRootVerifier" $L/6c.log && pass "at 24 hours: AdManager.setRootVerifier(31338, verifier, sampleRoot, sampleEnvelope) executed; the verifier is back" || fail "24 h execute: verifier $(rv $RA $AM 31338), $(grep -m1 -iE 'error|revert' $L/6c.log | cut -c1-200)"
[ "$(rv $RA $OPA 31338)" = "$Z" ] && grep -q "\[pending\] OrderPortal.setRootVerifier" $L/6c.log && pass "the OrderPortal, given no sample, still waits out its 7 days" || fail "OrderPortal: verifier $(rv $RA $OPA 31338)"
[ "$(cast call --rpc-url $RA $AM 'routePaused(uint256)(bool)' 31338)" = "false" ] && [ "$(cast call --rpc-url $RA $AM 'rootVerifierBackAt(uint256)(uint64)' 31338 | cut -d' ' -f1)" != "0" ] && pass "the AdManager's route is no longer paused, and records when its verifier came back" || fail "route state after the re-wire"
echo; echo "work dir: $WORK"; echo "fails: $fails"; exit $fails
