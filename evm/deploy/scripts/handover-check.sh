#!/usr/bin/env bash
# The deploy CLI's own check (#424): deploy → link → handover → accept → verify → link-describes,
# on two Anvils (a third, on Sepolia's id, for the testnet refusals), plus the edges its review
# found: a contract deployed after the handover is wired and named as needing its own handover; a handover with nothing to do leaves the manifest alone;
# a deploy on reuse records what the chain says; an unchanged redeploy after the handover is a
# clean exit 0; --to 0x0 is refused; (#466) a verifier on another registry, hand-wired for any
# peer, is refused by deploy and by link. Steps 11-17 hand chain B (timelock on) to a real 2-of-3
# Safe (the canonical v1.4.1 code, planted) and run the CLI's Transaction Builder batches through
# it: one owner is refused, two act. Run from contracts/evm/deploy with `out/` built. Exit = FAILs.
set -u
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
WORK="${HANDOVER_CHECK_DIR:-$(mktemp -d)}"
K0=0xac0974bec39a17e36ba4a6b4d238ff944bacb478cbed5efcae784d7bf4f2ff80   # anvil #0: the deployer
A0=0xf39Fd6e51aad88F6F4ce6aB8827279cffFb92266
K1=0x59c6995e998f97a5a0044966f0945389dc9e86dae88c7a8412f4603b6b78690d   # anvil #1: the "multisig"
A1=0x70997970C51812dc3A010C7d01b50e0d17dc79C8
PA=${HANDOVER_CHECK_PORT_A:-8591}; PB=${HANDOVER_CHECK_PORT_B:-8592}; PC=${HANDOVER_CHECK_PORT_C:-8593}
fails=0; pass(){ echo "PASS  $*"; }; fail(){ echo "FAIL  $*"; fails=$((fails+1)); }
mkdir -p "$WORK/a" "$WORK/b" "$WORK/c"
anvil --port $PA --chain-id 31337 --silent & PID_A=$!
anvil --port $PB --chain-id 31338 --silent & PID_B=$!
# Sepolia's id, so a testnet env passes the chain-id check and the notary checks behind it are reached.
anvil --port $PC --chain-id 11155111 --silent & PID_C=$!
trap 'kill $PID_A $PID_B $PID_C 2>/dev/null' EXIT
sleep 3
cd "$HERE"
BAT="$WORK/batches"; mkdir -p "$BAT"
A(){ env EVM_RPC_URL=http://127.0.0.1:$PA EVM_ADMIN_PRIVATE_KEY=$K0 EVM_DEPLOYMENTS_DIR="$WORK/a" DEPLOY_ENV=local EVM_BATCH_DIR="$BAT" "$@"; }
# A-4: chain B runs on 31338, which is not a default local id — declared, as a private devnet would be.
B(){ env EVM_RPC_URL=http://127.0.0.1:$PB EVM_ADMIN_PRIVATE_KEY=$K0 EVM_DEPLOYMENTS_DIR="$WORK/b" DEPLOY_ENV=local LOCAL_EVM_CHAIN_IDS=31338 EVM_BATCH_DIR="$BAT" "$@"; }
nonceA(){ cast nonce $A0 --rpc-url http://127.0.0.1:$PA; }
MA="$WORK/a/31337.json"; MB="$WORK/b/31338.json"
adminOf(){ node -p "require('$MA').admin.$1"; }
addrOf(){ node -p "require('$MA').contracts.$1.address"; }
L="$WORK/log"; mkdir -p "$L"

echo "== 1. ADMIN set to someone else is refused up front, zero transactions"
n0=$(nonceA); A env ADMIN=$A1 pnpm -s run deploy > $L/1.log 2>&1; rc=$?
[ $rc -ne 0 ] && grep -q "is not the deployer" $L/1.log && [ "$(nonceA)" = "$n0" ] && pass "deploy refused ADMIN (exit $rc, 0 txs)" || fail "ADMIN refusal: exit $rc, txs $(( $(nonceA) - n0 ))"

echo "== 1b. an unset DEPLOY_ENV, a real env without a separate anchor notary, or a real env on a local chain, is refused up front, zero transactions"
n0=$(nonceA); A env -u DEPLOY_ENV pnpm -s run deploy > $L/1b.log 2>&1; rc=$?
[ $rc -ne 0 ] && grep -q "DEPLOY_ENV is unset" $L/1b.log && [ "$(nonceA)" = "$n0" ] && pass "deploy refused an unset DEPLOY_ENV (exit $rc, 0 txs)" || fail "unset DEPLOY_ENV: exit $rc, txs $(( $(nonceA) - n0 ))"
C(){ env EVM_RPC_URL=http://127.0.0.1:$PC EVM_ADMIN_PRIVATE_KEY=$K0 EVM_DEPLOYMENTS_DIR="$WORK/c" DEPLOY_ENV=testnet DISPUTE_ARBITER=$A1 DISPUTE_FEE_POOL=$A1 "$@"; }
nonceC(){ cast nonce $A0 --rpc-url http://127.0.0.1:$PC; }
# C-24: on a testnet chain id, the notary must be named ...
n0=$(nonceC); C pnpm -s run deploy > $L/1c.log 2>&1; rc=$?
[ $rc -ne 0 ] && grep -q "ANCHOR_PUBLISHER is unset for DEPLOY_ENV=testnet" $L/1c.log && [ "$(nonceC)" = "$n0" ] && pass "deploy refused testnet without ANCHOR_PUBLISHER (exit $rc, 0 txs)" || fail "testnet without ANCHOR_PUBLISHER: exit $rc, txs $(( $(nonceC) - n0 )), $(grep -m1 -i error $L/1c.log | cut -c1-140)"
# ... (A-8) and may not be the deployer.
n0=$(nonceC); C env ANCHOR_PUBLISHER=$A0 pnpm -s run deploy > $L/1c2.log 2>&1; rc=$?
[ $rc -ne 0 ] && grep -q "ANCHOR_PUBLISHER names the deployer" $L/1c2.log && [ "$(nonceC)" = "$n0" ] && pass "deploy refused the deployer as notary outside local (exit $rc, 0 txs)" || fail "deployer as notary: exit $rc, txs $(( $(nonceC) - n0 )), $(grep -m1 -i error $L/1c2.log | cut -c1-140)"
# A-4: with every role named, testnet on Anvil (31337) is refused for the chain id alone.
n0=$(nonceA); A env DEPLOY_ENV=testnet ANCHOR_PUBLISHER=$A1 DISPUTE_ARBITER=$A1 DISPUTE_FEE_POOL=$A1 pnpm -s run deploy > $L/1d.log 2>&1; rc=$?
[ $rc -ne 0 ] && grep -q "DEPLOY_ENV=testnet but the RPC is chain 31337, which is a local chain" $L/1d.log && [ "$(nonceA)" = "$n0" ] && pass "deploy refused testnet on a local chain id (exit $rc, 0 txs)" || fail "testnet on 31337: exit $rc, txs $(( $(nonceA) - n0 )), $(grep -m1 -i error $L/1d.log | cut -c1-140)"

echo "== 2. deploy both, link both ways"
A pnpm -s run deploy > $L/2a.log 2>&1 && B pnpm -s run deploy > $L/2b.log 2>&1 && pass "both deployed" || fail "deploy: $(grep -m1 Error $L/2a.log $L/2b.log)"
[ "$(adminOf current)" = "$A0" ] && pass "admin.current is the deployer" || fail "admin block: $(node -p "JSON.stringify(require('$MA').admin)")"
A pnpm -s cli link --peer $MB > $L/2l.log 2>&1; rc=$?; [ $rc -eq 0 ] && ! grep -q "\[describe\]" $L/2l.log && pass "link A→B sent, exit 0" || fail "link A→B exit $rc"
B pnpm -s cli link --peer $MA > $L/2m.log 2>&1 && pass "link B→A sent" || fail "link B→A"
# C-1: a plain link (no flag) wires the root gate on both escrows; without it no unlock could settle.
for e in adManager orderPortal; do
  [ "$(cast call --rpc-url http://127.0.0.1:$PA $(addrOf $e) 'rootVerifier(uint256)(address)' 31338)" = "$(addrOf counterpartyVerifier)" ] && pass "plain link wired $e.rootVerifier(31338)" || fail "plain link left $e without a root verifier"
done

echo "== 2a. a retimed link writes a new timing version; the one live orders read stays"
A env ROUTE_BUFFER_S=3600 pnpm -s cli link --peer $MB > $L/2a.log 2>&1; rc=$?
V=$(cast call --rpc-url http://127.0.0.1:$PA $(addrOf adManager) 'timingVersion(uint256)(uint32)' 31338)
OLD=$(cast call --rpc-url http://127.0.0.1:$PA $(addrOf adManager) 'routeTimingAt(uint256,uint32)(uint64,uint64,uint64,uint64)' 31338 1 | sed -n 2p)
NEW=$(cast call --rpc-url http://127.0.0.1:$PA $(addrOf adManager) 'routeTimingAt(uint256,uint32)(uint64,uint64,uint64,uint64)' 31338 2 | sed -n 2p)
[ $rc -eq 0 ] && [ "$V" = "2" ] && [ "$OLD" = "1800" ] && [ "$NEW" = "3600" ] && pass "retimed link wrote version 2 (buffer 3600), version 1 kept 1800" || fail "retime: exit $rc, version $V, v1 buffer $OLD, v2 buffer $NEW"

echo "== 2b. (#466) a verifier on another registry, wired by hand for any peer, is refused by deploy and link"
RPA=http://127.0.0.1:$PA
A pnpm -s cli link --peer $MB > $L/2b0.log 2>&1 && [ "$(cast call --rpc-url $RPA $(addrOf adManager) 'rootVerifier(uint256)(address)' 31338)" = "$(addrOf counterpartyVerifier)" ] && pass "link wired the good verifier for 31338" || fail "link: $(grep -m1 -i error $L/2b0.log | cut -c1-120)"
# A second suite on the same chain, in its own manifest: the CLI links the registry's libraries.
mkdir -p "$WORK/a2"; env EVM_RPC_URL=$RPA EVM_ADMIN_PRIVATE_KEY=$K0 EVM_DEPLOYMENTS_DIR="$WORK/a2" DEPLOY_ENV=local pnpm -s run deploy > $L/2b-suite2.log 2>&1
REG2=$(node -p "require('$WORK/a2/31337.json').contracts.blsKeyRegistry.address" 2>/dev/null); BADV=$(node -p "require('$WORK/a2/31337.json').contracts.counterpartyVerifier.address" 2>/dev/null)
[ -n "$REG2" ] && [ -n "$BADV" ] && [ "$REG2" != "$(addrOf blsKeyRegistry)" ] && [ "$(cast call --rpc-url $RPA $BADV 'registry()(address)')" = "$REG2" ] && pass "a second registry and a verifier on it deployed" || fail "second registry/verifier: REG2=$REG2 BADV=$BADV"
cast send --rpc-url $RPA --private-key $K0 $(addrOf adManager) 'setRootVerifier(uint256,address)' 999 $BADV > /dev/null 2>&1
A pnpm -s run deploy > $L/2b1.log 2>&1; rc=$?
[ $rc -ne 0 ] && grep -q "AdManager peer 999: registry split" $L/2b1.log && pass "(a) deploy refused the hand-wired peer 999 (not in the manifest), exit $rc" || fail "(a) deploy: exit $rc, $(grep -m1 -i 'error\|split' $L/2b1.log | cut -c1-140)"
cast send --rpc-url $RPA --private-key $K0 $(addrOf adManager) 'setRootVerifier(uint256,address)' 999 $(addrOf counterpartyVerifier) > /dev/null 2>&1
cast send --rpc-url $RPA --private-key $K0 $(addrOf orderPortal) 'setRootVerifier(uint256,address)' 998 $BADV > /dev/null 2>&1
A pnpm -s cli link --peer $MB > $L/2b2.log 2>&1; rc=$?
[ $rc -ne 0 ] && grep -q "OrderPortal peer 998: registry split" $L/2b2.log && pass "(b) link refused a split on another listed peer, exit $rc" || fail "(b) link: exit $rc, $(grep -m1 -i 'error\|split' $L/2b2.log | cut -c1-140)"
cast send --rpc-url $RPA --private-key $K0 $(addrOf orderPortal) 'setRootVerifier(uint256,address)' 998 $(addrOf counterpartyVerifier) > /dev/null 2>&1
A pnpm -s run deploy > $L/2b3.log 2>&1 && A pnpm -s cli link --peer $MB > $L/2b4.log 2>&1 && pass "wiring restored: deploy and link pass again" || fail "restore: $(grep -m1 -i 'error\|split' $L/2b3.log $L/2b4.log | cut -c1-140)"

# The Registrar is deployed but not a MerkleManager manager until proof registration's T3 flip.
[ "$(cast call --rpc-url http://127.0.0.1:$PA $(addrOf merkleManager) 'isManager(address)(bool)' $(addrOf registrar))" = "false" ] && [ "$(cast call --rpc-url http://127.0.0.1:$PA $(addrOf merkleManager) 'isManager(address)(bool)' $(addrOf adManager))" = "true" ] && pass "MerkleManager: the escrows are managers, the Registrar is not (T3 flip)" || fail "MerkleManager manager set: Registrar should be off, AdManager on"

echo "== 3. --to 0x0 is refused; handover to $A1; rerun sends nothing"
n0=$(nonceA); A pnpm -s cli handover --to 0x0000000000000000000000000000000000000000 > $L/3z.log 2>&1; rc=$?
[ $rc -ne 0 ] && grep -q "is not a usable address" $L/3z.log && [ "$(nonceA)" = "$n0" ] && pass "--to 0x0 refused by name, 0 txs" || fail "--to 0x0: exit $rc, txs $(( $(nonceA) - n0 )), $(grep -m1 -i error $L/3z.log | cut -c1-120)"
n0=$(nonceA); A pnpm -s cli handover --to $A1 > $L/3.log 2>&1; rc=$?
[ $rc -eq 0 ] && [ "$(grep -c '\[nominate\]' $L/3.log)" = "6" ] && grep -q "no code on chain" $L/3.log && pass "6 nominated, EOA target named" || fail "handover: exit $rc, $(grep -c '\[nominate\]' $L/3.log) nominated"
[ "$(adminOf pending)" = "$A1" ] && pass "admin.pending recorded" || fail "pending: $(node -p "JSON.stringify(require('$MA').admin)")"
n0=$(nonceA); A pnpm -s cli handover --to $A1 > $L/3b.log 2>&1; rc=$?; [ $rc -eq 0 ] && [ "$(nonceA)" = "$n0" ] && [ "$(grep -c '\[pending\]' $L/3b.log)" = "6" ] && pass "handover rerun: exit 0, 6 pending, sends nothing" || fail "rerun: exit $rc, sent $(( $(nonceA) - n0 ))"

echo "== 4. the nominee accepts on all six; verify records it"
for key in merkleManager adManager orderPortal blsKeyRegistry rootAnchor disputeManager; do
  cast send --rpc-url http://127.0.0.1:$PA --private-key $K1 $(addrOf $key) "acceptAdmin()" > /dev/null 2>&1 || fail "acceptAdmin on $key"
done
A pnpm -s cli handover --verify > $L/4.log 2>&1; [ "$(grep -c '\[accepted\]' $L/4.log)" = "6" ] && [ "$(adminOf current)" = "$A1" ] && [ "$(adminOf pending)" = "undefined" ] && pass "verify: 6 accepted, current=$A1, pending cleared" || fail "verify: $(node -p "JSON.stringify(require('$MA').admin)")"
# The MerkleManager's manager list moves with the handover: only the new admin can edit it.
MMA=$(addrOf merkleManager); RPCA=http://127.0.0.1:$PA
[ "$(cast call --rpc-url $RPCA $MMA 'admin()(address)')" = "$A1" ] && cast call --rpc-url $RPCA --from $A1 $MMA 'setManager(address,bool)' $A1 true > /dev/null 2>&1 && ! cast call --rpc-url $RPCA --from $A0 $MMA 'setManager(address,bool)' $A0 true > /dev/null 2>&1 && pass "MerkleManager: only the new admin can setManager" || fail "MerkleManager manager list did not move with the handover"

echo "== 5. (H2) a handover rerun after full acceptance leaves the manifest alone"
cp $MA $WORK/ma.5; A pnpm -s cli handover --to $A1 > $L/5.log 2>&1; rc=$?
[ $rc -eq 0 ] && diff -q $MA $WORK/ma.5 >/dev/null && [ "$(adminOf current)" = "$A1" ] && pass "rerun: exit 0, manifest byte-identical, current still $A1" || fail "rerun rewrote the manifest: $(node -p "JSON.stringify(require('$MA').admin)")"

echo "== 6. (H6) an unchanged redeploy after the handover is a clean exit 0"
n0=$(nonceA); A pnpm -s run deploy > $L/6.log 2>&1; rc=$?
[ $rc -eq 0 ] && [ "$(nonceA)" = "$n0" ] && ! grep -q "\[describe\]" $L/6.log && pass "redeploy: exit 0, 0 txs, nothing described" || fail "redeploy: exit $rc, txs $(( $(nonceA) - n0 )), described $(grep -c '\[describe\]' $L/6.log)"
[ "$(adminOf current)" = "$A1" ] && pass "admin block left as it was (already true)" || fail "admin after redeploy: $(node -p "JSON.stringify(require('$MA').admin)")"

echo "== 7. (H3) a manifest whose admin block is stale is corrected from the chain"
node -e "const fs=require('fs'),m=JSON.parse(fs.readFileSync('$MA'));m.admin={current:'$A0'};fs.writeFileSync('$MA',JSON.stringify(m,null,2))"
A pnpm -s run deploy > $L/7.log 2>&1; [ "$(adminOf current)" = "$A1" ] && pass "stale current=deployer rewritten to the chain's $A1" || fail "stale block kept: $(node -p "JSON.stringify(require('$MA').admin)")"

echo "== 8. after the handover, link describes instead of sending"
cp $MA $WORK/ma.8; n0=$(nonceA); A env ANCHOR_DELAY_S=120 pnpm -s cli link --peer $MB > $L/8.log 2>&1; rc=$?
[ $rc -eq 2 ] && [ "$(nonceA)" = "$n0" ] && grep -q "RootAnchor.setAnchorDelay" $L/8.log && grep -q "data: 0x" $L/8.log && pass "link exit 2, 0 txs, setAnchorDelay described with calldata" || fail "link after handover: exit $rc, txs $(( $(nonceA) - n0 ))"
diff -q $MA $WORK/ma.8 >/dev/null && pass "manifest untouched by a described link" || fail "manifest changed by a described link"

echo "== 9. (H1) a contract deployed after the handover is wired now and named as needing a handover"
node -e "const fs=require('fs'),m=JSON.parse(fs.readFileSync('$MA'));delete m.contracts.disputeManager;m.disputeParams={};fs.writeFileSync('$MA',JSON.stringify(m,null,2))"
A pnpm -s run deploy > $L/9.log 2>&1; rc=$?
DM=$(addrOf disputeManager); ARB=$(cast call --rpc-url http://127.0.0.1:$PA $DM 'arbiter()(address)')
# The handed-over AdManager's link to the new module is the admin's call (§17: setup-only): described, exit 2.
[ $rc -eq 2 ] && [ "$ARB" = "$A0" ] && grep -q "\[describe\] AdManager.setDisputeManager($DM)" $L/9.log && pass "mixed deploy exit 2; new DisputeManager wired: arbiter set (local default: the deployer); AdManager.setDisputeManager left to the admin" || fail "mixed deploy: exit $rc, arbiter=$ARB"
[ "$(cast call --rpc-url http://127.0.0.1:$PA $DM 'admin()(address)')" = "$A0" ] && grep -q "have the deployer as admin" $L/9.log && pass "run says the new contract needs its own handover" || fail "no handover notice for the new contract"
[ "$(adminOf current)" = "$A1" ] && pass "admin.current still the multisig (the reused contracts agree)" || fail "admin after mixed deploy: $(node -p "JSON.stringify(require('$MA').admin)")"

echo "== 10. chain B, never handed over: link again sends nothing (every escrow wire is check-first)"
nonceB(){ cast nonce $A0 --rpc-url http://127.0.0.1:$PB; }
n0=$(nonceB); B pnpm -s cli link --peer $MA > $L/10.log 2>&1; rc=$?
[ $rc -eq 0 ] && [ "$(nonceB)" = "$n0" ] && ! grep -q "\[describe\]" $L/10.log && pass "chain B link: exit 0, 0 txs on chain B" || fail "chain B link: exit $rc, txs $(( $(nonceB) - n0 ))"
echo "== 11. chain B, timelock on: plant the canonical Safe v1.4.1 and create a 2-of-3 Safe"
addrOfB(){ node -p "require('$MB').contracts.$1.address"; }
RPB=http://127.0.0.1:$PB
SIX="merkleManager adManager orderPortal blsKeyRegistry rootAnchor disputeManager"
B pnpm -s cli timelock activate --confirm > $L/11a.log 2>&1 || fail "timelock activate on B: $(grep -m1 -i error $L/11a.log | cut -c1-120)"
FIX="$HERE/scripts/fixtures/safe-v1.4.1.json"; fix(){ node -p "require('$FIX').contracts.$1.$2"; }
for c in Safe SafeProxyFactory MultiSendCallOnly CompatibilityFallbackHandler; do
  cast rpc --rpc-url $RPB anvil_setCode "$(fix $c address)" "$(fix $c code)" > /dev/null
  [ "$(cast keccak "$(cast code --rpc-url $RPB "$(fix $c address)")")" = "$(fix $c codeHash)" ] && pass "$c at $(fix $c address): code hash is safe-deployments' $(fix $c codeHash | cut -c1-10)" || fail "$c code hash"
done
K2=0x5de4111afa1a4b94908f83103eb1f1706367c2e68ca870fc3fb9a804cdab365a; A2=0x3C44CdDdB6a900fa2b585dd299e03d12FA4293BC   # anvil #2-#4: the owners
K3=0x7c852118294e51e653712a81e05800f419141751be58f605c371e15141b007a6; A3=0x90F79bf6EB2c4f870365E785982E1f101E93b906
K4=0x47e179ec197488593b187f80a00eb0da91f1b9d0b13f8733639f19c30a34926a; A4=0x15d34AAf54267DB7D7c367839AAf71A00a2C6A65
Z=0x0000000000000000000000000000000000000000
INIT=$(cast calldata "setup(address[],uint256,address,bytes,address,address,uint256,address)" "[$A2,$A3,$A4]" 2 $Z 0x "$(fix CompatibilityFallbackHandler address)" $Z 0 $Z)
SAFE=$(cast call --rpc-url $RPB "$(fix SafeProxyFactory address)" "createProxyWithNonce(address,bytes,uint256)(address)" "$(fix Safe address)" "$INIT" 0)
cast send --rpc-url $RPB --private-key $K0 "$(fix SafeProxyFactory address)" "createProxyWithNonce(address,bytes,uint256)" "$(fix Safe address)" "$INIT" 0 > /dev/null
[ "$(cast call --rpc-url $RPB $SAFE 'getThreshold()(uint256)')" = "2" ] && [ "$(cast call --rpc-url $RPB $SAFE 'getOwners()(address[])')" = "[$A2, $A3, $A4]" ] && pass "Safe $SAFE: owners #2-#4, threshold 2" || fail "Safe setup: $(cast call --rpc-url $RPB $SAFE 'getOwners()(address[])' 2>&1)"
SX(){ pnpm -s exec tsx scripts/safe-exec.ts --rpc $RPB --safe $SAFE --sender $K0 "$@"; }
newest(){ grep -o "batch for .*: .*\.safe-batch\.json" "$1" | tail -1 | sed 's/.*: //'; }
calls(){ node -p "require('$1').transactions.map(t => t.contractMethod ? t.contractMethod.name : t.data.slice(0,10)).join(',')"; }
adminsB(){ for key in $SIX; do cast call --rpc-url $RPB $(addrOfB $key) 'admin()(address)'; done | sort -u | tr '\n' ' ' | sed 's/ $//'; }

echo "== 12. handover to the Safe: 6 nominations, each with the time it can be accepted from"
B pnpm -s cli handover --to $SAFE > $L/12.log 2>&1; rc=$?
[ $rc -eq 0 ] && [ "$(grep -c '\[nominate\]' $L/12.log)" = "6" ] && [ "$(grep -c '\[delay\]' $L/12.log)" = "6" ] && ! grep -q "no code on chain" $L/12.log && pass "6 nominated, 6 [delay] lines, the Safe has code" || fail "handover to the Safe: exit $rc, $(grep -c '\[delay\]' $L/12.log) delay lines"

echo "== 13. handover --accept inside the delay is refused and writes nothing"
nb=$(ls $BAT | wc -l); n0=$(cast nonce $A0 --rpc-url $RPB); B pnpm -s cli handover --accept > $L/13.log 2>&1; rc=$?
[ $rc -ne 0 ] && grep -q "can accept from" $L/13.log && [ "$(ls $BAT | wc -l)" = "$nb" ] && [ "$(cast nonce $A0 --rpc-url $RPB)" = "$n0" ] && pass "accept refused (exit $rc), names the time, no file, 0 txs" || fail "early accept: exit $rc, files $nb -> $(ls $BAT | wc -l), $(grep -m1 -i error $L/13.log | cut -c1-140)"

echo "== 14. after 24 h, --accept writes the Safe's batch: 6 acceptAdmin"
cast rpc --rpc-url $RPB evm_increaseTime 86400 > /dev/null && cast rpc --rpc-url $RPB evm_mine > /dev/null
B pnpm -s cli handover --accept > $L/14.log 2>&1; rc=$?; F14=$(newest $L/14.log)
[ $rc -eq 2 ] && [ -f "$F14" ] && [ "$(calls $F14)" = "acceptAdmin,acceptAdmin,acceptAdmin,acceptAdmin,acceptAdmin,acceptAdmin" ] && [ "$(node -p "require('$F14').meta.createdFromSafeAddress")" = "$SAFE" ] && pass "accept batch: exit 2, 6 acceptAdmin from $SAFE" || fail "accept batch: exit $rc, file '$F14'"

echo "== 15. the batch through the Safe: one owner is refused, two owners take the admin on all six"
SX --batch "$F14" --owners $K2 > $L/15a.log 2>&1; rc=$?
[ $rc -ne 0 ] && grep -q "GS020" $L/15a.log && [ "$(adminsB)" = "$A0" ] && pass "one signature: GS020, every admin still the deployer" || fail "one owner: exit $rc, $(cat $L/15a.log | head -2), admins $(adminsB)"
SX --batch "$F14" --owners $K3,$K2 > $L/15b.log 2>&1; rc=$?
[ $rc -eq 0 ] && [ "$(adminsB)" = "$SAFE" ] && pass "two signatures: one MultiSendCallOnly delegatecall, the Safe is admin of all six" || fail "two owners: exit $rc, $(head -2 $L/15b.log), admins $(adminsB)"
SX --batch "$F14" --owners $K3,$K2 --nonce 0 > $L/15c.log 2>&1; rc=$?
[ $rc -ne 0 ] && grep -q "GS026" $L/15c.log && pass "signatures for a spent nonce: GS026" || fail "stale nonce: exit $rc, $(head -2 $L/15c.log)"
B pnpm -s cli handover --verify > $L/15v.log 2>&1; [ "$(grep -c '\[accepted\]' $L/15v.log)" = "6" ] && [ "$(node -p "require('$MB').admin.current")" = "$SAFE" ] && pass "verify: 6 accepted, manifest current = the Safe" || fail "verify on B: $(grep -c accepted $L/15v.log) accepted"

echo "== 16. a timelocked change under the Safe: link proposes through a batch, and executes after 24 h"
B env ROUTE_BUFFER_S=3600 pnpm -s cli link --peer $MA > $L/16a.log 2>&1; rc=$?; F16=$(newest $L/16a.log)
[ $rc -eq 2 ] && [ "$(calls $F16)" = "proposeAction,proposeAction" ] && pass "link: exit 2, batch of 2 proposeAction (setRouteTiming on both escrows)" || fail "link proposes: exit $rc, file '$F16' calls $( [ -f "$F16" ] && calls $F16)"
SX --batch "$F16" --owners $K2,$K4 > $L/16b.log 2>&1 && pass "proposals executed through the Safe" || fail "proposals: $(head -2 $L/16b.log)"
B env ROUTE_BUFFER_S=3600 pnpm -s cli link --peer $MA > $L/16c.log 2>&1; rc=$?
[ $rc -eq 2 ] && [ "$(grep -c '\[pending\]' $L/16c.log)" = "2" ] && ! grep -q "\[describe\]" $L/16c.log && pass "link before the delay: 2 pending, nothing described" || fail "link early: exit $rc, $(grep -c '\[pending\]' $L/16c.log) pending"
cast rpc --rpc-url $RPB evm_increaseTime 86400 > /dev/null && cast rpc --rpc-url $RPB evm_mine > /dev/null
B env ROUTE_BUFFER_S=3600 pnpm -s cli link --peer $MA > $L/16d.log 2>&1; rc=$?
BUF=$(cast call --rpc-url $RPB $(addrOfB adManager) 'routeTimingAt(uint256,uint32)(uint64,uint64,uint64,uint64)' 31337 2 | sed -n 2p)
[ $rc -eq 0 ] && [ "$(grep -c '\[execute\]' $L/16d.log)" = "2" ] && [ "$BUF" = "3600" ] && pass "after 24 h the deployer's link executed both (anyone may): buffer 3600 on chain" || fail "link execute: exit $rc, $(grep -c '\[execute\]' $L/16d.log) executed, buffer $BUF"

echo "== 17. brake all-stop: one batch of 4 pauses, made by two owners"
B pnpm -s cli brake all-stop > $L/17.log 2>&1; rc=$?; F17=$(newest $L/17.log)
[ $rc -eq 2 ] && [ "$(calls $F17)" = "pause,pause,pause,pause" ] && pass "brake all-stop: exit 2, 4 pauses" || fail "all-stop: exit $rc, file '$F17'"
SX --batch "$F17" --owners $K4,$K3 > $L/17b.log 2>&1 || fail "all-stop through the Safe: $(head -2 $L/17b.log)"
ps=""; for key in adManager orderPortal rootAnchor blsKeyRegistry; do ps="$ps$(cast call --rpc-url $RPB $(addrOfB $key) 'paused()(bool)')"; done
[ "$ps" = "truetruetruetrue" ] && pass "both escrows, the RootAnchor and the registry are paused" || fail "paused: $ps"
echo; echo "fails: $fails"; exit $fails
