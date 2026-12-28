// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.34;

import {CustodyAccountTest} from "../agent/CustodyAccount.t.sol";
import {IAdManager} from "src/interfaces/IAdManager.sol";
import {ProofBridgeAgentPolicy} from "src/agent/ProofBridgeAgentPolicy.sol";
import {ProofBridgeCustodyAccount} from "src/agent/ProofBridgeCustodyAccount.sol";
import {Clones} from "@openzeppelin/contracts/proxy/Clones.sol";
import {IERC20Errors} from "@openzeppelin/contracts/interfaces/draft-IERC6093.sol";

contract Sink {
    uint256 public hits;

    function hit() external payable {
        hits += 1;
    }

    function fail() external pure {
        revert("sink says no");
    }
}

/// Rows H2, H19 to H26, L3 and L6 to L9 of test/slither/README.md, on the real AdManager and policy module.
contract SlitherCustodyTest is CustodyAccountTest {
    address internal constant NATIVE = address(0xEeeeeEeeeEeEeeEeEeEeeEEEeeeeEeeeeeeeEEeE);
    address internal thief = makeAddr("thief");

    function _load() internal {
        vm.deal(address(account), 5 ether);
        adToken.mint(address(account), 1_000);
    }

    function _assertUntouched() internal view {
        assertEq(address(account).balance, 5 ether, "the account's ether moved");
        assertEq(adToken.balanceOf(address(account)), 1_000, "the account's tokens moved");
        assertEq(thief.balance, 0);
        assertEq(adToken.balanceOf(thief), 0);
    }

    /*//////////////////////////////////////////////////////////////
          H2: who may drive the account's calls and its ether
    //////////////////////////////////////////////////////////////*/

    function test_H2_execute_aStrangerCannotSendTheAccountsEtherOrTokens() public {
        _load();
        vm.startPrank(thief);
        vm.expectRevert(ProofBridgeCustodyAccount.CustodyAccount__NotOwner.selector);
        account.execute(thief, 5 ether, "");
        vm.expectRevert(ProofBridgeCustodyAccount.CustodyAccount__NotOwner.selector);
        account.execute(address(adToken), 0, abi.encodeCall(adToken.transfer, (thief, 1_000)));
        vm.stopPrank();
        _assertUntouched();
    }

    function test_H2_executeBatch_aStrangerCannotSendTheAccountsEtherOrTokens() public {
        _load();
        ProofBridgeCustodyAccount.Call[] memory calls = new ProofBridgeCustodyAccount.Call[](2);
        calls[0] = ProofBridgeCustodyAccount.Call(thief, 5 ether, "");
        calls[1] = ProofBridgeCustodyAccount.Call(address(adToken), 0, abi.encodeCall(adToken.transfer, (thief, 1_000)));
        vm.prank(thief);
        vm.expectRevert(ProofBridgeCustodyAccount.CustodyAccount__NotOwner.selector);
        account.executeBatch(calls);
        _assertUntouched();
    }

    function test_H2_sweep_aStrangerCannotSendTheAccountsEtherOrTokens() public {
        _load();
        vm.startPrank(thief);
        vm.expectRevert(ProofBridgeCustodyAccount.CustodyAccount__NotOwner.selector);
        account.sweep(NATIVE, thief, 5 ether);
        vm.expectRevert(ProofBridgeCustodyAccount.CustodyAccount__NotOwner.selector);
        account.sweep(address(adToken), thief, 1_000);
        vm.stopPrank();
        _assertUntouched();
    }

    /// The agent door takes no value and asks the policy first: a caller with no policy reaches no target.
    function test_H2_executeAsAgent_aStrangerReachesNoTarget() public {
        _load();
        Sink sink = new Sink();
        vm.startPrank(thief);
        vm.expectPartialRevert(ProofBridgeAgentPolicy.AgentPolicy__RefusedAtExecution.selector);
        account.executeAsAgent(address(adToken), abi.encodeCall(adToken.transfer, (thief, 1_000)));
        vm.expectPartialRevert(ProofBridgeAgentPolicy.AgentPolicy__RefusedAtExecution.selector);
        account.executeAsAgent(address(adManager), abi.encodeCall(IAdManager.withdrawFromAd, (AD, 1, thief)));
        vm.expectPartialRevert(ProofBridgeAgentPolicy.AgentPolicy__RefusedAtExecution.selector);
        account.executeAsAgent(address(sink), abi.encodeCall(Sink.hit, ()));
        vm.stopPrank();
        _assertUntouched();
        assertEq(sink.hits(), 0, "nothing was called");
        assertEq(adManager.availableLiquidity(AD), AD_FUNDS, "the ad is untouched");
    }

    /// The real agent's allowed call moves none of the ether at rest in the account.
    function test_H2_executeAsAgent_theAgentsLockCarriesNoEther() public {
        _load();
        vm.prank(agent);
        account.executeAsAgent(address(adManager), _lock(_order(AD, 100_000, 1)));
        assertEq(address(account).balance, 5 ether, "the lock carried ether");
        assertEq(address(adManager).balance, 0);
    }

    /// Control: the owner's own send works, so the refusals above are about the caller.
    function test_H2_theOwnerSendsEtherAndTokens() public {
        _load();
        address dest = makeAddr("dest");
        vm.startPrank(owner);
        account.execute(dest, 2 ether, "");
        account.sweep(NATIVE, dest, 3 ether);
        account.sweep(address(adToken), dest, 1_000);
        vm.stopPrank();
        assertEq(dest.balance, 5 ether);
        assertEq(adToken.balanceOf(dest), 1_000);
    }

    /// A pending owner has no power until it accepts.
    function test_H2_aPendingOwnerCannotActBeforeAccepting() public {
        _load();
        vm.prank(owner);
        account.transferOwnership(thief);
        vm.prank(thief);
        vm.expectRevert(ProofBridgeCustodyAccount.CustodyAccount__NotOwner.selector);
        account.execute(thief, 5 ether, "");
        _assertUntouched();
    }

    /*//////////////////////////////////////////////////////////////
                    L3: a batch where one call fails
    //////////////////////////////////////////////////////////////*/

    /// L3: one failing call undoes the whole batch and surfaces its reason. Only the owner can send a batch.
    function test_L3_aBatchWithOneFailingCallRevertsWhole() public {
        _load();
        Sink sink = new Sink();
        ProofBridgeCustodyAccount.Call[] memory calls = new ProofBridgeCustodyAccount.Call[](3);
        calls[0] = ProofBridgeCustodyAccount.Call(address(sink), 1 ether, abi.encodeCall(Sink.hit, ()));
        calls[1] = ProofBridgeCustodyAccount.Call(address(sink), 0, abi.encodeCall(Sink.fail, ()));
        calls[2] = ProofBridgeCustodyAccount.Call(address(sink), 1 ether, abi.encodeCall(Sink.hit, ()));
        vm.prank(owner);
        vm.expectRevert("sink says no");
        account.executeBatch(calls);
        assertEq(sink.hits(), 0, "the first call was undone");
        assertEq(address(sink).balance, 0, "no ether left the account");
        assertEq(address(account).balance, 5 ether);

        // The same batch without the failing call goes through.
        calls[1] = calls[0];
        vm.prank(owner);
        account.executeBatch(calls);
        assertEq(sink.hits(), 3);
        assertEq(address(sink).balance, 3 ether);
    }

    /*//////////////////////////////////////////////////////////////
                  L6 to L9: the unchecked zero addresses
    //////////////////////////////////////////////////////////////*/

    /// L6: transferOwnership(0) only withdraws a pending transfer. The owner stays and the role is not lost.
    function test_L6_transferOwnershipToZero_withdrawsThePendingTransferOnly() public {
        _load();
        address next = makeAddr("next");
        vm.startPrank(owner);
        account.transferOwnership(next);
        account.transferOwnership(address(0));
        vm.stopPrank();
        assertEq(account.pendingOwner(), address(0));
        assertEq(account.owner(), owner, "the owner is unchanged");

        vm.prank(next);
        vm.expectRevert(ProofBridgeCustodyAccount.CustodyAccount__NotPendingOwner.selector);
        account.acceptOwnership();
        // With nothing pending, a stranger cannot accept either: its address is never zero.
        vm.prank(thief);
        vm.expectRevert(ProofBridgeCustodyAccount.CustodyAccount__NotPendingOwner.selector);
        account.acceptOwnership();

        vm.prank(owner);
        account.execute(next, 1 ether, "");
        assertEq(next.balance, 1 ether, "the owner still acts");
    }

    /// L7: sweep to the zero address is refused by the account itself, for a token and for native ether.
    function test_L7_sweepToZero_isRefusedForTokenAndNative() public {
        _load();
        uint256 zeroBefore = address(0).balance;
        uint256 nativeBefore = address(account).balance;
        vm.startPrank(owner);
        vm.expectRevert(ProofBridgeCustodyAccount.CustodyAccount__ZeroAddress.selector);
        account.sweep(address(adToken), address(0), 1_000);
        vm.expectRevert(ProofBridgeCustodyAccount.CustodyAccount__ZeroAddress.selector);
        account.sweep(NATIVE, address(0), 2 ether);
        vm.stopPrank();
        assertEq(adToken.balanceOf(address(account)), 1_000, "the token stayed");
        assertEq(address(account).balance, nativeBefore, "the ether stayed");
        assertEq(address(0).balance, zeroBefore, "nothing landed on the zero address");
    }

    /// L8: the agent door with a zero target. The policy refuses it: zero is not a pinned target.
    function test_L8_executeAsAgent_zeroTargetIsRefusedByThePolicy() public {
        vm.prank(agent);
        vm.expectRevert(
            abi.encodeWithSelector(
                ProofBridgeAgentPolicy.AgentPolicy__RefusedAtExecution.selector,
                0,
                ProofBridgeAgentPolicy.Refusal.TargetNotPinned
            )
        );
        account.executeAsAgent(address(0), _lock(_order(AD, 100_000, 2)));
        assertEq(module.agentBucket(address(account), agentId, _b32(address(adToken))).lastTs, 0, "never debited");
    }

    /// L9: the factory address is fixed in the implementation. A clone made outside the factory cannot be set up or used.
    function test_L9_theFactoryIsPinned_andAStrayCloneIsInert() public {
        ProofBridgeCustodyAccount implementation = ProofBridgeCustodyAccount(payable(factory.implementation()));
        assertEq(implementation.factory(), address(factory), "the implementation names its factory");
        assertEq(account.factory(), address(factory), "and so does every clone");
        assertEq(implementation.owner(), address(0xdead), "the implementation has no usable owner");

        vm.startPrank(thief);
        ProofBridgeCustodyAccount stray = ProofBridgeCustodyAccount(payable(Clones.clone(address(implementation))));
        vm.expectRevert(ProofBridgeCustodyAccount.CustodyAccount__NotFactory.selector);
        stray.initialize(thief, _targets());
        vm.expectRevert(ProofBridgeCustodyAccount.CustodyAccount__NotOwner.selector);
        stray.execute(thief, 0, "");
        vm.stopPrank();
        assertFalse(factory.isAccount(address(stray)), "the factory does not vouch for it");

        // An implementation built with a zero factory: nobody can ever set up a clone of it. A deploy mistake, no funds at risk.
        ProofBridgeCustodyAccount orphanImpl = new ProofBridgeCustodyAccount(account.module(), address(0));
        ProofBridgeCustodyAccount orphan = ProofBridgeCustodyAccount(payable(Clones.clone(address(orphanImpl))));
        vm.prank(thief);
        vm.expectRevert(ProofBridgeCustodyAccount.CustodyAccount__NotFactory.selector);
        orphan.initialize(thief, _targets());
    }

    /*//////////////////////////////////////////////////////////////
                  L1: the policy's expiry, to the second
    //////////////////////////////////////////////////////////////*/

    /// L1: the agent acts in the last second before `validUntil` and is refused in the expiry's own second.
    function test_L1_policyExpiry_lastSecondAllowed_expirySecondRefused() public {
        vm.warp(validUntil - 1);
        vm.prank(agent);
        account.executeAsAgent(address(adManager), _lock(_order(AD, 100_000, 40)));
        assertEq(adManager.availableLiquidity(AD), AD_FUNDS - 100_000, "the last second's lock landed");

        for (uint256 at = validUntil; at <= uint256(validUntil) + 1; ++at) {
            vm.warp(at);
            vm.prank(agent);
            vm.expectRevert(
                abi.encodeWithSelector(
                    ProofBridgeAgentPolicy.AgentPolicy__RefusedAtExecution.selector,
                    type(uint256).max,
                    ProofBridgeAgentPolicy.Refusal.Expired
                )
            );
            account.executeAsAgent(address(adManager), _lock(_order(AD, 100_000, 41)));
        }
        assertEq(adManager.availableLiquidity(AD), AD_FUNDS - 100_000, "nothing landed from the expiry on");
    }

    /*//////////////////////////////////////////////////////////////
       H19 to H26: can a donation move a check in the agent policy
    //////////////////////////////////////////////////////////////*/

    function _pre(IAdManager.OrderParams memory p) internal view returns (uint8 refusal) {
        (ProofBridgeAgentPolicy.Refusal r,) =
            module.preflight(address(account), agentId, _execute(address(adManager), _lock(p)));
        return uint8(r);
    }

    /// Every verdict the policy gives on a spread of requests, and the buckets after a real lock and a refill.
    function _policyFlow() internal returns (bytes32) {
        bytes32 tok = _b32(address(adToken));
        uint8[5] memory verdicts;
        verdicts[0] = _pre(_order(AD, 100_000, 10));
        verdicts[1] = _pre(_order(AD, MAX_PER_ORDER + 1, 11));
        verdicts[2] = _pre(_order(OTHER_AD, 100, 12));
        IAdManager.OrderParams memory odd = _order(AD, 100_001, 13);
        odd.orderDecimals = 19; // 100,001 does not divide by ten
        verdicts[3] = _pre(odd);
        verdicts[4] = _pre(_order(AD, 0, 14));
        assertEq(verdicts[0], uint8(ProofBridgeAgentPolicy.Refusal.None), "the plain lock is allowed");
        assertEq(verdicts[1], uint8(ProofBridgeAgentPolicy.Refusal.OverPerOrderCap));
        assertEq(verdicts[2], uint8(ProofBridgeAgentPolicy.Refusal.AdNotInScope));
        assertEq(verdicts[3], uint8(ProofBridgeAgentPolicy.Refusal.AmountNotScalable));
        assertEq(verdicts[4], uint8(ProofBridgeAgentPolicy.Refusal.AmountNotScalable));

        for (uint256 i = 0; i < 5; ++i) {
            vm.prank(agent);
            account.executeAsAgent(address(adManager), _lock(_order(AD, MAX_PER_ORDER, 20 + i)));
        }
        uint256 drained = module.agentBucket(address(account), agentId, tok).level;
        uint8 overRate = _pre(_order(AD, 100_000, 30));
        vm.warp(block.timestamp + 1 hours);
        uint8 refilled = _pre(_order(AD, 100, 31));
        return keccak256(
            abi.encode(
                verdicts,
                drained,
                overRate,
                refilled,
                module.accountBucket(address(account), tok).level,
                adManager.availableLiquidity(AD)
            )
        );
    }

    /// H19 to H26: tokens and ether pushed into the account, the module and the escrow change no verdict and no bucket.
    function testFuzz_H19_H26_policyChecksIgnoreDonations(uint96 tokens, uint96 eth) public {
        tokens = uint96(bound(tokens, 1, type(uint88).max));
        eth = uint96(bound(eth, 1, type(uint88).max));
        uint256 snap = vm.snapshotState();
        bytes32 clean = _policyFlow();
        vm.revertToState(snap);

        address[3] memory to = [address(account), address(module), address(adManager)];
        for (uint256 i = 0; i < 3; ++i) {
            adToken.mint(to[i], tokens);
            vm.deal(to[i], to[i].balance + eth);
        }
        assertEq(_policyFlow(), clean, "a donation changed what the policy decided");
    }
}
