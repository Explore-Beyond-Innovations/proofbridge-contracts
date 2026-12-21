// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.34;

import {ModuleKitHelpers, UserOpData} from "modulekit/ModuleKit.sol";
import {Execution} from "modulekit/accounts/erc7579/lib/ExecutionLib.sol";

import {IAdManager} from "src/interfaces/IAdManager.sol";
import {ProofBridgeAgentPolicy} from "src/agent/ProofBridgeAgentPolicy.sol";
import {AgentRateLimit} from "src/agent/AgentRateLimit.sol";
import {AgentPolicyCodec} from "src/agent/AgentPolicyCodec.sol";
import {stdJson} from "forge-std/StdJson.sol";
import {AgentPolicyBase} from "./AgentPolicyBase.t.sol";
import {MockEscrow} from "./mocks/MockEscrow.sol";

/// The four enforcement paths (T-10), the volume accounting, and the things that turn the module
/// off. Each refusal is written as "this operation does not reach the escrow", because that is the
/// property that matters — not which error came back.
contract AgentPolicyEnforcementTest is AgentPolicyBase {
    using ModuleKitHelpers for *;

    function test_aLockWithinPolicyGoesThrough() public {
        _agentOp(lockCall(100_000)).execUserOps();

        assertEq(escrow.locks(), 1, "the escrow saw the lock");
        assertEq(
            module.agentBucket(instance.account, agentId, AD_TOKEN).level,
            CAPACITY - 100_000,
            "the agent's own allowance went down by the trade"
        );
        assertEq(
            module.accountBucket(instance.account, AD_TOKEN).level,
            ACCOUNT_CAPACITY - 100_000,
            "and so did the account-wide ceiling"
        );
    }

    /*//////////////////////////////////////////////////////////////
                         T-10: WHO MAY CONFIGURE
    //////////////////////////////////////////////////////////////*/

    function test_configurationFromAnyoneButTheAccountIsRefused() public {
        address stranger = makeAddr("stranger");
        vm.startPrank(stranger);
        // Not installed for the stranger's own "account", so every configuration path closes on the
        // same check. There is no owner here to impersonate: the account address is the authority.
        vm.expectRevert(ProofBridgeAgentPolicy.AgentPolicy__NotInstalled.selector);
        module.setAgentPolicy(agentId, defaultPolicy());
        vm.expectRevert(ProofBridgeAgentPolicy.AgentPolicy__NotInstalled.selector);
        module.setAccountLimit(AD_TOKEN, 1, 1);
        vm.expectRevert(ProofBridgeAgentPolicy.AgentPolicy__NotInstalled.selector);
        module.revokeAgent(agentId);
        vm.stopPrank();

        // And a stranger who installs the module on themselves cannot touch this account's rows.
        vm.startPrank(stranger);
        module.onInstall(bytes.concat(bytes32(TYPE_VALIDATOR)));
        // Their "account" holds no such policy, so there is nothing of theirs to revoke either.
        vm.expectRevert(ProofBridgeAgentPolicy.AgentPolicy__NoPolicyForAgent.selector);
        module.revokeAgent(agentId);
        vm.stopPrank();
        assertTrue(module.fingerprintOf(instance.account, agentId) != bytes32(0), "our policy is untouched");
    }

    /// C-9: every owner-only entry point, as a table. A stranger gets `NotInstalled` on each; a
    /// stranger who installed the module on itself only ever writes its own rows.
    function test_c9_everyOwnerOnlyEntryPointRefusesAStranger() public {
        bytes[] memory calls = _ownerOnlyCalls();
        address stranger = makeAddr("c9-stranger");
        for (uint256 i = 0; i < calls.length; ++i) {
            vm.prank(stranger);
            (bool ok, bytes memory err) = address(module).call(calls[i]);
            assertFalse(ok, string.concat("a stranger got through: ", vm.toString(bytes4(calls[i]))));
            assertEq(
                err,
                abi.encodeWithSelector(ProofBridgeAgentPolicy.AgentPolicy__NotInstalled.selector),
                string.concat("wrong refusal for ", vm.toString(bytes4(calls[i])))
            );
        }

        // Installed on itself, the stranger's writes land on its own rows. Ours stay as they were.
        bytes32 fingerprint = module.fingerprintOf(instance.account, agentId);
        uint256 budget = module.gasBudgetOf(instance.account, agentId);
        uint256 ceiling = module.accountBucket(instance.account, AD_TOKEN).level;
        // Kernel mounts its hook through an adapter, so the account may already have a forwarder.
        address forwarder = module.trustedForwarder(instance.account);
        vm.prank(stranger);
        module.onInstall(bytes.concat(bytes32(TYPE_VALIDATOR)));
        for (uint256 i = 0; i < calls.length; ++i) {
            vm.prank(stranger);
            (bool ok,) = address(module).call(calls[i]);
            ok; // some succeed on the stranger's own rows, some refuse: either way ours must not move
        }
        assertEq(module.fingerprintOf(instance.account, agentId), fingerprint, "policy untouched");
        assertFalse(module.isRevoked(instance.account, agentId), "not revoked");
        assertEq(module.gasBudgetOf(instance.account, agentId), budget, "budget untouched");
        assertEq(module.accountBucket(instance.account, AD_TOKEN).level, ceiling, "ceiling untouched");
        assertTrue(module.isTargetPinned(instance.account, address(escrow)), "target still pinned");
        assertEq(module.trustedForwarder(instance.account), forwarder, "our forwarder untouched");
    }

    /// C-9: `clearTrustedForwarder` has no install check on purpose (Kernel calls it after
    /// uninstall), so the property is that it only ever clears the caller's own entry.
    function test_c9_clearTrustedForwarderOnlyClearsTheCallersOwnEntry() public {
        address forwarder = makeAddr("c9-forwarder");
        _asAccount(abi.encodeCall(module.setTrustedForwarder, (forwarder)));
        vm.prank(makeAddr("c9-stranger"));
        module.clearTrustedForwarder();
        assertEq(module.trustedForwarder(instance.account), forwarder, "a stranger cleared our forwarder");
    }

    /// C-9 drift guard: every state-changing function in the module's ABI is either in the owner-only
    /// table above or named here as a mount/validation entry point. A new setter fails this until
    /// it is added to the table.
    function test_c9_theOwnerOnlyTableCoversTheWholeAbi() public view {
        string memory artifact = vm.readFile("out/ProofBridgeAgentPolicy.sol/ProofBridgeAgentPolicy.json");
        string[] memory writers = abi.decode(
            vm.parseJson(artifact, "$.abi[?(@.stateMutability!='view' && @.stateMutability!='pure')].name"), (string[])
        );
        bytes[] memory table = _ownerOnlyCalls();
        // Not owner-gated by design: install/uninstall act on the caller, validation and the hook
        // are the account's own 4337 calls, clearing a forwarder only clears the caller's entry, and a
        // custody account's direct check (plan 45) debits only the caller's own buckets.
        string[7] memory ungated = [
            "onInstall",
            "onUninstall",
            "validateUserOp",
            "preCheck",
            "postCheck",
            "clearTrustedForwarder",
            "authorizeDirect"
        ];
        assertGt(writers.length, ungated.length, "the ABI read found nothing");
        for (uint256 i = 0; i < writers.length; ++i) {
            bool known;
            for (uint256 j = 0; j < ungated.length; ++j) {
                if (keccak256(bytes(writers[i])) == keccak256(bytes(ungated[j]))) known = true;
            }
            for (uint256 j = 0; j < table.length && !known; ++j) {
                if (_nameOf(bytes4(table[j])) == keccak256(bytes(writers[i]))) known = true;
            }
            assertTrue(known, string.concat("state-changing function with no owner-only row: ", writers[i]));
        }
    }

    /// C-19: each refusal on the configuration and mount paths names its own error.
    function test_c19_everyConfigurationRefusalNamesItsError() public {
        vm.startPrank(instance.account);
        vm.expectRevert(ProofBridgeAgentPolicy.AgentPolicy__AlreadyInstalled.selector);
        module.onInstall(bytes.concat(bytes32(TYPE_VALIDATOR)));
        vm.expectRevert(ProofBridgeAgentPolicy.AgentPolicy__InstallDataTooShort.selector);
        module.onInstall(hex"01");
        vm.expectRevert(abi.encodeWithSelector(ProofBridgeAgentPolicy.AgentPolicy__UnsupportedModuleType.selector, 2));
        module.onInstall(bytes.concat(bytes32(uint256(2))));
        vm.expectRevert(ProofBridgeAgentPolicy.AgentPolicy__BadLimit.selector);
        module.setAccountLimit(AD_TOKEN, 0, 1);
        vm.expectRevert(ProofBridgeAgentPolicy.AgentPolicy__BadLimit.selector);
        module.setAccountLimit(AD_TOKEN, 1, 0);
        vm.expectRevert(ProofBridgeAgentPolicy.AgentPolicy__ZeroAgent.selector);
        module.setAgentPolicy(bytes32(0), defaultPolicy());
        vm.expectRevert(ProofBridgeAgentPolicy.AgentPolicy__AgentIdNotAnAddress.selector);
        module.setAgentPolicy(bytes32(uint256(1) << 160), defaultPolicy());
        vm.stopPrank();
    }

    /// C-19: an operation validated while the policy was live, then revoked before its hook ran
    /// (the bundle-ordering case), is refused at execution with its own error.
    function test_c19_aRevokeBetweenValidationAndExecutionIsNamed() public {
        UserOpData memory op = _agentOp(lockCall(1));
        vm.prank(instance.account);
        (bool validated, bytes memory answer) =
            address(module).call(abi.encodeWithSelector(module.validateUserOp.selector, op.userOp, op.userOpHash));
        assertTrue(validated);
        assertEq(uint160(abi.decode(answer, (uint256))), 0, "approved, so a marker waits");

        vm.prank(instance.account);
        module.revokeAgent(agentId);

        vm.prank(instance.account);
        vm.expectRevert(ProofBridgeAgentPolicy.AgentPolicy__RevokedBeforeExecution.selector);
        module.preCheck(address(0), 0, op.userOp.callData);
    }

    function _ownerOnlyCalls() internal view returns (bytes[] memory calls) {
        address[] memory targets = new address[](1);
        targets[0] = address(escrow);
        calls = new bytes[](7);
        calls[0] = abi.encodeCall(module.setTargets, (targets, false));
        calls[1] = abi.encodeCall(module.setAccountLimit, (AD_TOKEN, 1, 1));
        calls[2] = abi.encodeCall(module.setAgentGasBudget, (agentId, 0));
        calls[3] = abi.encodeCall(module.resetAgentTally, (agentId));
        calls[4] = abi.encodeCall(module.setAgentPolicy, (agentId, defaultPolicy()));
        calls[5] = abi.encodeCall(module.revokeAgent, (agentId));
        calls[6] = abi.encodeCall(module.setTrustedForwarder, (address(0xF0F0)));
    }

    /// The function name behind a table row's selector.
    function _nameOf(bytes4 sel) internal view returns (bytes32) {
        if (sel == module.setTargets.selector) return keccak256("setTargets");
        if (sel == module.setAccountLimit.selector) return keccak256("setAccountLimit");
        if (sel == module.setAgentGasBudget.selector) return keccak256("setAgentGasBudget");
        if (sel == module.resetAgentTally.selector) return keccak256("resetAgentTally");
        if (sel == module.setAgentPolicy.selector) return keccak256("setAgentPolicy");
        if (sel == module.revokeAgent.selector) return keccak256("revokeAgent");
        if (sel == module.setTrustedForwarder.selector) return keccak256("setTrustedForwarder");
        return bytes32(0);
    }

    /*//////////////////////////////////////////////////////////////
                         T-10: THE FOUR PATHS
    //////////////////////////////////////////////////////////////*/

    function test_anUnpinnedTargetIsRefused() public {
        MockEscrow other = new MockEscrow();
        UserOpData memory op = instance.getExecOps(address(other), 0, lockCall(1), address(module));
        op.userOp.signature = _sign(op.userOpHash, agentKey);
        instance.expect4337Revert();
        op.execUserOps();
        assertEq(other.locks(), 0);
    }

    function test_aSelectorOutsideThePolicyIsRefused() public {
        bytes memory withdraw = abi.encodeCall(MockEscrow.withdrawFromAd, ("ad-alpha", 1, address(this)));
        UserOpData memory op = _agentOp(withdraw);
        instance.expect4337Revert();
        op.execUserOps();
        assertEq(escrow.locks(), 0, "the escrow was never called");
    }

    /// Plan 12 D13: the lock is `(OrderParams, uint32 signerSlot)`. The policy reads the order, not
    /// the slot (the maker's own key choice), and refuses a lock in the old one-argument shape.
    function test_aLockWithoutTheSlotArgumentIsRefused() public {
        bytes memory oldShape = abi.encodeWithSelector(IAdManager.lockForOrder.selector, orderParams(1));
        UserOpData memory op = _agentOp(oldShape);
        instance.expect4337Revert();
        op.execUserOps();
        assertEq(escrow.locks(), 0, "the escrow was never called");
        // any slot the maker names passes the policy
        _agentOp(abi.encodeCall(IAdManager.lockForOrder, (orderParams(1), uint32(7)))).execUserOps();
        assertEq(escrow.locks(), 1);
    }

    function test_aTokenOffTheWhitelistIsRefused() public {
        bytes32 foreign = bytes32(uint256(0xdead));
        bytes memory call = abi.encodeCall(
            IAdManager.lockForOrder, (orderParams(1, foreign, ORDER_TOKEN, AD_ID, settlementSigner), uint32(0))
        );
        UserOpData memory op = _agentOp(call);
        instance.expect4337Revert();
        op.execUserOps();
        assertEq(escrow.locks(), 0);

        // ...and the order-side token is checked too, not just the one the cap is written against.
        call = abi.encodeCall(
            IAdManager.lockForOrder, (orderParams(1, AD_TOKEN, foreign, AD_ID, settlementSigner), uint32(0))
        );
        op = _agentOp(call);
        instance.expect4337Revert();
        op.execUserOps();
        assertEq(escrow.locks(), 0);
    }

    function test_anAdOutsideTheAgentsScopeIsRefused() public {
        _asAccount(
            abi.encodeCall(module.setAgentPolicy, (agentId, policyBytes(true, 0, MAX_PER_ORDER, CAPACITY, REFILL)))
        );

        // the ad the policy names still works
        _agentOp(lockCall(1)).execUserOps();
        assertEq(escrow.locks(), 1);

        bytes memory call = abi.encodeCall(
            IAdManager.lockForOrder, (orderParams(1, AD_TOKEN, ORDER_TOKEN, "ad-other", settlementSigner), uint32(0))
        );
        UserOpData memory op = _agentOp(call);
        instance.expect4337Revert();
        op.execUserOps();
        assertEq(escrow.locks(), 1, "the second lock never landed");
    }

    function test_aForeignSettlementSignerIsRefused() public {
        bytes memory call = abi.encodeCall(
            IAdManager.lockForOrder, (orderParams(1, AD_TOKEN, ORDER_TOKEN, AD_ID, bytes32(uint256(0xfeed))), uint32(0))
        );
        UserOpData memory op = _agentOp(call);
        instance.expect4337Revert();
        op.execUserOps();
        assertEq(escrow.locks(), 0);
    }

    function test_overThePerOrderCapIsRefused() public {
        UserOpData memory op = _agentOp(lockCall(MAX_PER_ORDER + 1));
        instance.expect4337Revert();
        op.execUserOps();
        assertEq(escrow.locks(), 0);

        // exactly at the cap is fine: the boundary belongs to the maker
        _agentOp(lockCall(MAX_PER_ORDER)).execUserOps();
        assertEq(escrow.locks(), 1);
    }

    /*//////////////////////////////////////////////////////////////
                           VOLUME ACCOUNTING
    //////////////////////////////////////////////////////////////*/

    function test_theBucketDrainsAndThenRefuses() public {
        // five locks at the cap is the whole capacity
        for (uint256 i = 0; i < CAPACITY / MAX_PER_ORDER; ++i) {
            _agentOp(lockCall(MAX_PER_ORDER)).execUserOps();
        }
        assertEq(module.agentBucket(instance.account, agentId, AD_TOKEN).level, 0);

        UserOpData memory op = _agentOp(lockCall(1));
        instance.expect4337Revert();
        op.execUserOps();
        assertEq(escrow.locks(), CAPACITY / MAX_PER_ORDER, "nothing more got through");
    }

    function test_theAllowanceComesBackWithTime() public {
        _agentOp(lockCall(MAX_PER_ORDER)).execUserOps();
        uint256 after1 = module.agentBucket(instance.account, agentId, AD_TOKEN).level;

        vm.warp(block.timestamp + 1000);
        _agentOp(lockCall(1)).execUserOps();
        assertEq(
            module.agentBucket(instance.account, agentId, AD_TOKEN).level,
            after1 + 1000 * REFILL - 1,
            "1000 seconds refilled at the configured rate, then one unit spent"
        );
    }

    function test_theAccountCeilingBindsWhenTheAgentStillHasRoom() public {
        // A second agent with the same generous per-agent limits: neither exhausts its own bucket,
        // and together they are stopped by the account's.
        (address agent2, uint256 key2) = makeAddrAndKey("agent-two");
        _asAccount(abi.encodeCall(module.setAgentPolicy, (bytes32(uint256(uint160(agent2))), defaultPolicy())));
        _asAccount(abi.encodeCall(module.setAgentGasBudget, (bytes32(uint256(uint160(agent2))), GAS_BUDGET)));

        for (uint256 i = 0; i < 5; ++i) {
            _agentOp(lockCall(MAX_PER_ORDER)).execUserOps();
        }
        assertEq(module.accountBucket(instance.account, AD_TOKEN).level, ACCOUNT_CAPACITY - CAPACITY);

        // agent two's own bucket is untouched and still full
        UserOpData memory op = instance.getExecOps(address(escrow), 0, lockCall(MAX_PER_ORDER), address(module));
        op.userOp.signature = _sign(op.userOpHash, key2);
        op.execUserOps();
        op = instance.getExecOps(address(escrow), 0, lockCall(MAX_PER_ORDER), address(module));
        op.userOp.signature = _sign(op.userOpHash, key2);
        op.execUserOps();
        op = instance.getExecOps(address(escrow), 0, lockCall(MAX_PER_ORDER), address(module));
        op.userOp.signature = _sign(op.userOpHash, key2);
        op.execUserOps();

        assertEq(module.accountBucket(instance.account, AD_TOKEN).level, 0, "the ceiling is spent");
        assertEq(
            module.agentBucket(instance.account, bytes32(uint256(uint160(agent2))), AD_TOKEN).level,
            CAPACITY - 3 * MAX_PER_ORDER,
            "agent two still has its own allowance left"
        );

        op = instance.getExecOps(address(escrow), 0, lockCall(1), address(module));
        op.userOp.signature = _sign(op.userOpHash, key2);
        instance.expect4337Revert();
        op.execUserOps();
        assertEq(escrow.locks(), 8, "the account-wide ceiling stopped an agent that had room");
    }

    /*//////////////////////////////////////////////////////////////
                          THE OFF SWITCHES
    //////////////////////////////////////////////////////////////*/

    function test_revokingKillsTheAgentAndTheTombstoneIsSticky() public {
        _asAccount(abi.encodeCall(module.revokeAgent, (agentId)));
        assertEq(module.fingerprintOf(instance.account, agentId), bytes32(0));

        UserOpData memory op = _agentOp(lockCall(1));
        instance.expect4337Revert();
        op.execUserOps();
        assertEq(escrow.locks(), 0);

        // and the owner cannot un-revoke by writing the policy again
        vm.prank(instance.account);
        vm.expectRevert(ProofBridgeAgentPolicy.AgentPolicy__AgentRevoked.selector);
        module.setAgentPolicy(agentId, defaultPolicy());
    }

    /// OE-100: an off-chain reader learns a policy's expiry from this view, not from the set logs.
    function test_policyMetaOfReportsTheLivePolicysFingerprintAndExpiry() public {
        uint64 expiry = uint64(block.timestamp + 1 days);
        bytes memory dated = policyBytes(false, expiry, MAX_PER_ORDER, CAPACITY, REFILL);
        _asAccount(abi.encodeCall(module.setAgentPolicy, (agentId, dated)));
        (bytes32 fingerprint, uint64 validUntil) = module.policyMetaOf(instance.account, agentId);
        assertEq(fingerprint, keccak256(dated));
        assertEq(validUntil, expiry);

        // written again with no expiry: the new fingerprint, and 0 for "never expires"
        bytes memory open = policyBytes(false, 0, MAX_PER_ORDER, CAPACITY, REFILL);
        _asAccount(abi.encodeCall(module.setAgentPolicy, (agentId, open)));
        (fingerprint, validUntil) = module.policyMetaOf(instance.account, agentId);
        assertEq(fingerprint, keccak256(open));
        assertEq(validUntil, 0);
    }

    /// 77-1: the relayer's expired-policy warning reads the past expiry; an expired policy is not "none".
    function test_policyMetaOfStillReportsAnExpiredPolicy() public {
        uint64 expiry = uint64(block.timestamp + 100);
        bytes memory dated = policyBytes(false, expiry, MAX_PER_ORDER, CAPACITY, REFILL);
        _asAccount(abi.encodeCall(module.setAgentPolicy, (agentId, dated)));

        vm.warp(expiry);
        (bytes32 fingerprint, uint64 validUntil) = module.policyMetaOf(instance.account, agentId);
        assertEq(fingerprint, keccak256(dated), "at the expiry");
        assertEq(validUntil, expiry, "at the expiry");

        vm.warp(expiry + 1 days);
        (fingerprint, validUntil) = module.policyMetaOf(instance.account, agentId);
        assertEq(fingerprint, keccak256(dated), "past the expiry");
        assertEq(validUntil, expiry, "past the expiry");
    }

    /// 77-2: with only the hook uninstalled the policy is suspended, not dead (the epoch holds), so it reads as set.
    function test_policyMetaOfReportsAPolicySuspendedByAnUnmountedHook() public {
        uint64 expiry = uint64(block.timestamp + 1 days);
        bytes memory dated = policyBytes(false, expiry, MAX_PER_ORDER, CAPACITY, REFILL);
        _asAccount(abi.encodeCall(module.setAgentPolicy, (agentId, dated)));
        instance.uninstallModule(TYPE_HOOK, address(module), bytes.concat(bytes32(TYPE_HOOK)));
        (bytes32 fingerprint, uint64 validUntil) = module.policyMetaOf(instance.account, agentId);
        assertEq(fingerprint, keccak256(dated));
        assertEq(validUntil, expiry);
    }

    function test_policyMetaOfReadsNothingOnceRevoked() public {
        _asAccount(
            abi.encodeCall(
                module.setAgentPolicy,
                (agentId, policyBytes(false, uint64(block.timestamp + 1 days), MAX_PER_ORDER, CAPACITY, REFILL))
            )
        );
        _asAccount(abi.encodeCall(module.revokeAgent, (agentId)));
        (bytes32 fingerprint, uint64 validUntil) = module.policyMetaOf(instance.account, agentId);
        assertEq(fingerprint, bytes32(0));
        assertEq(validUntil, 0, "the revoked policy's stored expiry does not show through");
    }

    function test_policyMetaOfReadsNothingForAStranger() public view {
        (bytes32 fingerprint, uint64 validUntil) = module.policyMetaOf(address(0xBEEF), agentId);
        assertEq(fingerprint, bytes32(0));
        assertEq(validUntil, 0);
        (fingerprint, validUntil) = module.policyMetaOf(instance.account, bytes32(uint256(0xdead)));
        assertEq(fingerprint, bytes32(0));
        assertEq(validUntil, 0);
    }

    function test_anExpiredPolicyIsRefused() public {
        uint64 expiry = uint64(block.timestamp + 100);
        _asAccount(
            abi.encodeCall(
                module.setAgentPolicy, (agentId, policyBytes(false, expiry, MAX_PER_ORDER, CAPACITY, REFILL))
            )
        );

        _agentOp(lockCall(1)).execUserOps();
        assertEq(escrow.locks(), 1, "in date");

        vm.warp(expiry + 1);
        UserOpData memory op = _agentOp(lockCall(1));
        instance.expect4337Revert();
        op.execUserOps();
        assertEq(escrow.locks(), 1, "expiry is enforced by the bundler from the validation result");
    }

    function test_theValidatorAloneRefuses() public {
        instance.uninstallModule(TYPE_HOOK, address(module), bytes.concat(bytes32(TYPE_HOOK)));
        UserOpData memory op = _agentOp(lockCall(1));
        instance.expect4337Revert();
        op.execUserOps();
        assertEq(escrow.locks(), 0, "without the hook nothing would debit, so nothing is allowed");
    }

    /*//////////////////////////////////////////////////////////////
                                BATCHES
    //////////////////////////////////////////////////////////////*/

    function test_aBatchOfTwoIsDebitedTwice() public {
        Execution[] memory calls = new Execution[](2);
        calls[0] = Execution({target: address(escrow), value: 0, callData: lockCall(400_000)});
        calls[1] = Execution({target: address(escrow), value: 0, callData: lockCall(600_000)});
        _agentBatch(calls).execUserOps();

        assertEq(escrow.locks(), 2);
        assertEq(
            module.agentBucket(instance.account, agentId, AD_TOKEN).level,
            CAPACITY - 1_000_000,
            "one operation, two calls, both debited"
        );
    }

    function test_aBatchWhoseSecondCallBreaksThePolicyIsRejectedWhole() public {
        Execution[] memory calls = new Execution[](2);
        calls[0] = Execution({target: address(escrow), value: 0, callData: lockCall(1)});
        calls[1] = Execution({target: address(escrow), value: 0, callData: lockCall(MAX_PER_ORDER + 1)});
        UserOpData memory op = _agentBatch(calls);
        instance.expect4337Revert();
        op.execUserOps();

        assertEq(escrow.locks(), 0, "the permitted call did not smuggle the other one through");
        assertEq(module.agentBucket(instance.account, agentId, AD_TOKEN).lastTs, 0, "and nothing was debited");
    }

    function test_aBatchCannotOutspendTheBucketByBeingSplitInTwo() public {
        // Each call fits the per-order cap and, judged against an untouched bucket, each fits the
        // allowance. Together they do not, which only shows up if the walk carries the bucket.
        _agentOp(lockCall(MAX_PER_ORDER)).execUserOps();
        vm.warp(block.timestamp + 1);

        Execution[] memory calls = new Execution[](5);
        for (uint256 i = 0; i < 5; ++i) {
            calls[i] = Execution({target: address(escrow), value: 0, callData: lockCall(MAX_PER_ORDER)});
        }
        UserOpData memory op = _agentBatch(calls);
        instance.expect4337Revert();
        op.execUserOps();
        assertEq(escrow.locks(), 1);
    }

    /*//////////////////////////////////////////////////////////////
                       THE REASON THE HOOK EXISTS
    //////////////////////////////////////////////////////////////*/

    function test_aRevertedExecutionCostsTheMakerNothing() public {
        _agentOp(lockCall(MAX_PER_ORDER)).execUserOps();
        AgentRateLimit.Bucket memory before = module.agentBucket(instance.account, agentId, AD_TOKEN);

        escrow.setFailNext(true);
        UserOpData memory op = _agentOp(lockCall(MAX_PER_ORDER));
        // The operation itself is valid — the agent may do this. The escrow is what refuses, which
        // is the case the hook exists for.
        instance.expect4337Revert();
        op.execUserOps();

        assertEq(escrow.locks(), 1, "the second call reverted inside the escrow");
        AgentRateLimit.Bucket memory afterFail = module.agentBucket(instance.account, agentId, AD_TOKEN);
        assertEq(afterFail.level, before.level, "a trade that did not happen did not spend the allowance");
        assertEq(
            module.accountBucket(instance.account, AD_TOKEN).level,
            ACCOUNT_CAPACITY - MAX_PER_ORDER,
            "and the ceiling is untouched too"
        );
    }

    /*//////////////////////////////////////////////////////////////
                          EPOCH AND VERSIONING
    //////////////////////////////////////////////////////////////*/

    function test_reinstallingOrphansEveryRowTheOldEpochWrote() public {
        instance.uninstallModule(TYPE_HOOK, address(module), bytes.concat(bytes32(TYPE_HOOK)));
        instance.uninstallModule(TYPE_VALIDATOR, address(module), bytes.concat(bytes32(TYPE_VALIDATOR)));

        address[] memory targets = new address[](1);
        targets[0] = address(escrow);
        instance.installModule(
            TYPE_VALIDATOR, address(module), bytes.concat(bytes32(TYPE_VALIDATOR), abi.encode(targets))
        );
        instance.installModule(TYPE_HOOK, address(module), bytes.concat(bytes32(TYPE_HOOK)));

        assertEq(module.fingerprintOf(instance.account, agentId), bytes32(0), "the old policy is unreachable");
        (bytes32 fingerprint, uint64 validUntil) = module.policyMetaOf(instance.account, agentId);
        assertEq(fingerprint, bytes32(0), "OE-100: the old epoch's policy reads as none");
        assertEq(validUntil, 0);
        UserOpData memory op = _agentOp(lockCall(1));
        instance.expect4337Revert();
        op.execUserOps();
        assertEq(escrow.locks(), 0);
    }

    function test_writingThePolicyAgainResetsTheAgentButNotTheAccountCeiling() public {
        _agentOp(lockCall(MAX_PER_ORDER)).execUserOps();
        assertEq(module.agentBucket(instance.account, agentId, AD_TOKEN).level, CAPACITY - MAX_PER_ORDER);

        _asAccount(abi.encodeCall(module.setAgentPolicy, (agentId, defaultPolicy())));

        assertEq(module.agentBucket(instance.account, agentId, AD_TOKEN).lastTs, 0, "the agent's spend is reset");
        assertEq(
            module.accountBucket(instance.account, AD_TOKEN).level,
            ACCOUNT_CAPACITY - MAX_PER_ORDER,
            "the aggregate keeps binding across the reset, or the reset would be a way to spend twice"
        );
    }

    function test_aPolicyNeedsAnAccountCeilingForEveryTokenItNames() public {
        bytes32 fresh = bytes32(uint256(0x3333));
        vm.prank(instance.account);
        vm.expectRevert(abi.encodeWithSelector(ProofBridgeAgentPolicy.AgentPolicy__NoAccountCeiling.selector, fresh));
        module.setAgentPolicy(bytes32(uint256(0xa9)), _policyForToken(fresh));
    }

    /*//////////////////////////////////////////////////////////////
                    TWO TOKEN LISTS AND ONE ACTION (v3)
    //////////////////////////////////////////////////////////////*/

    /// The order token is checked for membership only, so it needs no account ceiling; the ad token
    /// is spent from this account, so it does.
    function test_anOrderTokenNeedsNoCeilingButAnAdTokenDoes() public {
        bytes32 freshOrder = bytes32(uint256(0x4444));
        bytes memory policy = _policyWith(AD_TOKEN, freshOrder);
        vm.prank(instance.account);
        module.setAgentPolicy(bytes32(uint256(0xa9)), policy);
        assertEq(module.fingerprintOf(instance.account, bytes32(uint256(0xa9))), keccak256(policy));

        bytes32 freshAd = bytes32(uint256(0x3333));
        vm.prank(instance.account);
        vm.expectRevert(abi.encodeWithSelector(ProofBridgeAgentPolicy.AgentPolicy__NoAccountCeiling.selector, freshAd));
        module.setAgentPolicy(bytes32(uint256(0xaa)), _policyWith(freshAd, ORDER_TOKEN));
    }

    function test_anOrderTokenInNeitherListIsRefused() public {
        _assertRefused(AD_TOKEN, bytes32(uint256(0xdead)), ProofBridgeAgentPolicy.Refusal.TokenNotAllowed);
        _assertRefused(AD_TOKEN, ORDER_TOKEN, ProofBridgeAgentPolicy.Refusal.None);
    }

    /// The default policy lists AD_TOKEN as an ad token only and ORDER_TOKEN as an order token only.
    /// Each in the other's place is a miss.
    function test_aTokenInTheWrongListIsRefused() public {
        // the order-chain token is listed only in the ad tokens
        _assertRefused(AD_TOKEN, AD_TOKEN, ProofBridgeAgentPolicy.Refusal.TokenNotAllowed);
        // the ad-chain token is listed only in the order tokens
        _assertRefused(ORDER_TOKEN, ORDER_TOKEN, ProofBridgeAgentPolicy.Refusal.TokenNotAllowed);
        // and reversed, both at once
        _assertRefused(ORDER_TOKEN, AD_TOKEN, ProofBridgeAgentPolicy.Refusal.TokenNotAllowed);
    }

    /// A token may sit in both lists, and then serves either side.
    function test_aTokenInBothListsServesBothSides() public {
        _asAccount(abi.encodeCall(module.setAgentPolicy, (agentId, policyBothWays())));
        _assertRefused(AD_TOKEN, ORDER_TOKEN, ProofBridgeAgentPolicy.Refusal.None);
        _assertRefused(ORDER_TOKEN, AD_TOKEN, ProofBridgeAgentPolicy.Refusal.None);
        _assertRefused(AD_TOKEN, AD_TOKEN, ProofBridgeAgentPolicy.Refusal.None);
    }

    /// Order-token rows are keyed by the policy version, so a re-install drops the old list.
    function test_reinstallingDropsTheOldOrderTokens() public {
        bytes32 other = bytes32(uint256(0x5555));
        _asAccount(abi.encodeCall(module.setAgentPolicy, (agentId, _policyWith(AD_TOKEN, other))));
        _assertRefused(AD_TOKEN, other, ProofBridgeAgentPolicy.Refusal.None);
        _assertRefused(AD_TOKEN, ORDER_TOKEN, ProofBridgeAgentPolicy.Refusal.TokenNotAllowed);
    }

    /// The policy's one action is the only selector that passes; the call is refused before its
    /// arguments are read.
    function test_aSelectorOtherThanThePolicysActionIsRefusedByName() public view {
        bytes memory withdraw = abi.encodeCall(MockEscrow.withdrawFromAd, ("ad-alpha", 1, address(this)));
        (ProofBridgeAgentPolicy.Refusal why,) =
            module.preflight(instance.account, agentId, _executeSingle(address(escrow), withdraw));
        assertEq(uint8(why), uint8(ProofBridgeAgentPolicy.Refusal.ActionNotAllowed));
    }

    /// The cross-chain vector: Soroban's `PolicySet` carries `policySet`, `order-params` fingerprints
    /// those fields to `fingerprint`, and this module stores exactly that for `encoded`.
    function test_theSorobanEventFieldsFingerprintToWhatTheModuleStores() public {
        string memory v = vm.readFile("../test-vectors/agent-policy-cross-chain.json");
        uint256 i;
        for (; vm.keyExistsJson(v, string.concat(".cases[", vm.toString(i), "]")); ++i) {
            string memory at = string.concat(".cases[", vm.toString(i), "]");
            uint256 n;
            while (vm.keyExistsJson(v, string.concat(at, ".policySet.adTokens[", vm.toString(n), "]"))) {
                bytes32 token =
                    stdJson.readBytes32(v, string.concat(at, ".policySet.adTokens[", vm.toString(n), "].token"));
                _asAccount(abi.encodeCall(module.setAccountLimit, (token, ACCOUNT_CAPACITY, ACCOUNT_REFILL)));
                ++n;
            }
            bytes32 id = bytes32(uint256(0xc0 + i));
            bytes memory encoded = stdJson.readBytes(v, string.concat(at, ".encoded"));
            _asAccount(abi.encodeCall(module.setAgentPolicy, (id, encoded)));
            assertEq(
                module.fingerprintOf(instance.account, id),
                stdJson.readBytes32(v, string.concat(at, ".fingerprint")),
                stdJson.readString(v, string.concat(at, ".name"))
            );
        }
        assertEq(i, 2, "both cross-chain cases ran");
    }

    function _assertRefused(bytes32 adToken, bytes32 orderToken, ProofBridgeAgentPolicy.Refusal want) internal view {
        bytes memory call = abi.encodeCall(
            IAdManager.lockForOrder, (orderParams(1, adToken, orderToken, AD_ID, settlementSigner), uint32(0))
        );
        (ProofBridgeAgentPolicy.Refusal why,) =
            module.preflight(instance.account, agentId, _executeSingle(address(escrow), call));
        assertEq(uint8(why), uint8(want));
    }

    function _executeSingle(address target, bytes memory data) internal pure returns (bytes memory) {
        return abi.encodeWithSelector(bytes4(0xe9ae5c53), bytes32(0), abi.encodePacked(target, uint256(0), data));
    }

    function _policyWith(bytes32 adToken, bytes32 orderToken) internal view returns (bytes memory) {
        return bytes.concat(
            AgentPolicyCodec.DOMAIN,
            bytes1(AgentPolicyCodec.ACTION_LOCK_FOR_ORDER),
            bytes1(uint8(1)),
            adToken,
            bytes32(MAX_PER_ORDER),
            bytes32(CAPACITY),
            bytes32(REFILL),
            bytes1(uint8(1)),
            orderToken,
            hex"0000",
            bytes8(uint64(0)),
            settlementSigner
        );
    }

    function _policyForToken(bytes32 token) internal view returns (bytes memory) {
        return bytes.concat(
            AgentPolicyCodec.DOMAIN,
            bytes1(AgentPolicyCodec.ACTION_LOCK_FOR_ORDER),
            bytes1(uint8(1)),
            token,
            bytes32(uint256(1)),
            bytes32(uint256(1)),
            bytes32(uint256(1)),
            bytes1(uint8(1)),
            ORDER_TOKEN,
            hex"0000",
            bytes8(uint64(0)),
            settlementSigner
        );
    }
}
