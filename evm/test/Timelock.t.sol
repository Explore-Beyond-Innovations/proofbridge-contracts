// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.34;

import {Artifacts, IBLSKeyRegistryFull, IMerkleManagerFull} from "test/utils/Artifacts.sol";
import {IBLSKeyRegistry} from "src/interfaces/IBLSKeyRegistry.sol";
import {Test} from "forge-std/Test.sol";
import {AdManager} from "src/AdManager.sol";
import {OrderPortal} from "src/OrderPortal.sol";
import {DisputeManager} from "src/DisputeManager.sol";
import {IAdminTimelock} from "src/interfaces/IAdminTimelock.sol";
import {IEscrow} from "src/interfaces/IEscrow.sol";
import {IAdManager} from "src/interfaces/IAdManager.sol";
import {IDisputeManager} from "src/interfaces/IDisputeManager.sol";
import {IKeyRegistry} from "src/interfaces/IKeyRegistry.sol";
import {IVerifier} from "src/interfaces/IVerifier.sol";
import {IMerkleManager} from "src/interfaces/IMerkleManager.sol";
import {IwNativeToken, wNativeToken} from "src/wNativeToken.sol";
import {TwoStepAdmin} from "src/libraries/TwoStepAdmin.sol";
import {RouteTiming} from "src/libraries/RouteTiming.sol";
import {Dispute} from "src/libraries/Dispute.sol";
import {Timelock} from "src/libraries/Timelock.sol";
import {IOrderPortal} from "src/interfaces/IOrderPortal.sol";
import {IVerifier as IV} from "src/interfaces/IVerifier.sol";

/// #586 (plan 2.6 doc 24, D1–D3): the 24-hour delay on admin setters and its one-time setup bypass,
/// on every contract that carries it.
contract TimelockTest is Test {
    AdManager internal adManager;
    OrderPortal internal portal;
    IMerkleManagerFull internal mmr;
    DisputeManager internal dm;

    address internal admin = makeAddr("admin");
    address internal stranger = makeAddr("stranger");
    address internal pool = makeAddr("pool");
    address internal token = makeAddr("token");
    uint256 internal constant CHAIN = 1000002;
    bytes32 internal constant PEER = bytes32(uint256(0xbeef));
    uint256 internal constant DELAY = 24 hours;
    uint256 internal constant TRUST_DELAY = 7 days;

    function setUp() public {
        mmr = Artifacts.merkleManager(admin, Artifacts.poseidon2());
        wNativeToken w = new wNativeToken("Wrapped Native Token", "WNATIVE", 18);
        address some = makeAddr("verifier");
        adManager = new AdManager(admin, IVerifier(some), IMerkleManager(address(mmr)), IwNativeToken(address(w)));
        portal = new OrderPortal(admin, IVerifier(some), IMerkleManager(address(mmr)), IwNativeToken(address(w)));
        dm = new DisputeManager(admin, IwNativeToken(address(w)));
    }

    /*//////////////////////////// the setter lists ////////////////////////////*/

    /// Every timelocked escrow setter, in an order whose preconditions hold when run in sequence.
    function _escrowCalls() internal view returns (bytes[] memory c) {
        c = new bytes[](5);
        c[0] = abi.encodeCall(IEscrow.setPeerEscrow, (CHAIN, PEER));
        c[1] = abi.encodeCall(IEscrow.setRootVerifier, (CHAIN, makeAddrView("rootVerifier"), bytes32(0), ""));
        c[2] = abi.encodeCall(IEscrow.setTokenRoute, (token, CHAIN, bytes32(uint256(7))));
        c[3] = abi.encodeCall(IEscrow.removeTokenRoute, (token, CHAIN));
        c[4] = abi.encodeCall(IEscrow.setRouteTiming, (CHAIN, RouteTiming.Timing(25 minutes, 1 hours)));
    }

    function _adManagerCalls() internal view returns (bytes[] memory c) {
        bytes[] memory e = _escrowCalls();
        c = new bytes[](e.length + 3);
        for (uint256 i = 0; i < e.length; i++) {
            c[i] = e[i];
        }
        c[e.length] = abi.encodeCall(IAdManager.setKeyRegistry, (IKeyRegistry(makeAddrView("registry"))));
        c[e.length + 1] = abi.encodeCall(IAdManager.setProtocolFeePool, (pool));
        c[e.length + 2] = abi.encodeCall(IAdManager.setFeeBps, (30, 20));
    }

    function _mmrCalls() internal view returns (bytes[] memory c) {
        c = new bytes[](1);
        c[0] = abi.encodeCall(IMerkleManagerFull.setManager, (makeAddrView("registrar"), true));
    }

    function _dmCalls() internal view returns (bytes[] memory c) {
        c = new bytes[](3);
        c[0] = abi.encodeCall(DisputeManager.setDisputeParams, (CHAIN, Dispute.Params(2 hours, 1)));
        c[1] = abi.encodeCall(DisputeManager.setArbiter, (makeAddrView("arbiter")));
        c[2] = abi.encodeCall(DisputeManager.setBondConfig, (token, CHAIN, Dispute.BondConfig(1, 50)));
    }

    /// The setters that decide which proofs are believed wait 7 days; every other one waits 24 hours.
    function _delayOf(bytes memory data) internal pure returns (uint256) {
        bytes4 s = bytes4(data);
        return s == IEscrow.setRootVerifier.selector || s == IMerkleManagerFull.setManager.selector
            || s == IAdManager.setKeyRegistry.selector
            ? TRUST_DELAY
            : DELAY;
    }

    function makeAddrView(string memory name) internal pure returns (address) {
        return address(uint160(uint256(keccak256(bytes(name)))));
    }

    /*//////////////////////////// every gate ////////////////////////////*/

    /// After activation every listed setter refuses the admin without a proposal, and runs from a
    /// stranger once its exact calldata has waited the delay. One list per contract.
    function test_everyTimelockedSetterIsGated() public {
        _assertGated(address(adManager), _adManagerCalls());
        _assertGated(address(portal), _escrowCalls());
        _assertGated(address(mmr), _mmrCalls());
        _assertGated(address(dm), _dmCalls());
    }

    function _assertGated(address target, bytes[] memory calls) internal {
        vm.prank(admin);
        IAdminTimelock(target).activateTimelock();
        for (uint256 i = 0; i < calls.length; i++) {
            vm.prank(admin);
            (bool ok, bytes memory ret) = target.call(calls[i]);
            assertFalse(ok, "a timelocked setter ran without a proposal");
            assertEq(
                ret,
                abi.encodeWithSelector(IAdminTimelock.Timelock__NotProposed.selector, keccak256(calls[i])),
                "refused for the wrong reason"
            );
            vm.prank(admin);
            IAdminTimelock(target).proposeAction(calls[i]);
        }
        uint256 t0 = vm.getBlockTimestamp();
        _runAll(target, calls, t0, DELAY);
        _runAll(target, calls, t0, TRUST_DELAY);
    }

    /// Each call under `delay`, proposed at `t0`: refused a second early, then run by a stranger on time.
    function _runAll(address target, bytes[] memory calls, uint256 t0, uint256 delay) internal {
        for (uint256 i = 0; i < calls.length; i++) {
            if (_delayOf(calls[i]) != delay) continue;
            vm.warp(t0 + delay - 1);
            (bool ok, bytes memory ret) = target.call(calls[i]);
            assertFalse(ok, "ran before its delay");
            assertEq(ret, abi.encodeWithSelector(IAdminTimelock.Timelock__TooEarly.selector, t0 + delay));
            assertEq(IAdminTimelock(target).timelockEta(keccak256(calls[i])), t0 + delay, "the contract's own eta");
            vm.warp(t0 + delay);
            vm.prank(stranger);
            (ok,) = target.call(calls[i]);
            assertTrue(ok, "a ripe proposal did not run");
            assertEq(IAdminTimelock(target).timelockEta(keccak256(calls[i])), 0, "the proposal was not consumed");
        }
    }

    /// The long delay is the longest exit a trade can still need, limit by limit. Raising any limit, or the
    /// hand-written 24 h extension, without the delay following turns this red.
    function test_theLongDelayCoversTheLongestExit() public pure {
        assertEq(RouteTiming.MAX_ORDER_WINDOW, 2 days, "the longest order window");
        assertEq(RouteTiming.MAX_BUFFER, 1 days, "the longest wait after a refund request");
        assertEq(Dispute.MAX_CHALLENGE_PERIOD, 3 days, "the longest dispute period");
        assertEq(Dispute.EXTENSION_PERIOD, 24 hours, "the extension a yes grants");
        assertEq(
            Timelock.TRUST_DELAY,
            uint256(RouteTiming.MAX_ORDER_WINDOW) + RouteTiming.MAX_BUFFER + Dispute.MAX_CHALLENGE_PERIOD
                + Dispute.EXTENSION_PERIOD,
            "the delay is the sum of the limits"
        );
        assertEq(Timelock.TRUST_DELAY, TRUST_DELAY, "2 + 1 + 3 + 1 = 7 days");
        assertEq(Timelock.DELAY, DELAY, "every other setter: 24 hours");
    }

    /// The long delay is on exactly three setters; the list here is the whole list.
    function test_onlyTheTrustSettersWaitTheLongDelay() public {
        bytes[] memory a = _adManagerCalls();
        uint256 long_;
        vm.startPrank(admin);
        for (uint256 i = 0; i < a.length; i++) {
            uint256 t0 = vm.getBlockTimestamp();
            adManager.proposeAction(a[i]);
            uint256 waits = adManager.timelockEta(keccak256(a[i])) - t0;
            assertEq(waits, _delayOf(a[i]), "this setter's delay");
            if (waits == TRUST_DELAY) long_++;
        }
        assertEq(long_, 2, "AdManager: the root verifier and the key registry");
        bytes[] memory e = _escrowCalls();
        long_ = 0;
        for (uint256 i = 0; i < e.length; i++) {
            portal.proposeAction(e[i]);
            if (portal.timelockEta(keccak256(e[i])) - vm.getBlockTimestamp() == TRUST_DELAY) long_++;
        }
        assertEq(long_, 1, "OrderPortal: the root verifier");
        bytes[] memory m = _mmrCalls();
        mmr.proposeAction(m[0]);
        assertEq(mmr.timelockEta(keccak256(m[0])) - vm.getBlockTimestamp(), TRUST_DELAY, "the appender list");
        bytes[] memory d = _dmCalls();
        for (uint256 i = 0; i < d.length; i++) {
            dm.proposeAction(d[i]);
            assertEq(dm.timelockEta(keccak256(d[i])) - vm.getBlockTimestamp(), DELAY, "the module: 24 hours");
        }
        vm.stopPrank();
    }

    /// §17: the dispute links and the escrow appenders are the admin's during setup and fixed at
    ///      activation; a ripe proposal does not open them. Disallowing an escrow stays a brake.
    function test_setupOnlySettersAreFixedAtActivation() public {
        address[4] memory targets = [address(adManager), address(dm), address(mmr), address(mmr)];
        bytes[4] memory calls = [
            abi.encodeCall(IAdManager.setDisputeManager, (IDisputeManager(address(dm)))),
            abi.encodeCall(DisputeManager.setEscrow, (address(adManager), true)),
            abi.encodeCall(IMerkleManagerFull.setEscrowAppender, (address(portal), true)),
            abi.encodeCall(IMerkleManagerFull.setEscrowAppender, (address(adManager), false))
        ];
        bytes4[4] memory errs = [
            IEscrow.Escrow__WiredAtDeploy.selector,
            DisputeManager.DisputeManager__WiredAtDeploy.selector,
            IMerkleManagerFull.MerkleManager__WiredAtDeploy.selector,
            IMerkleManagerFull.MerkleManager__WiredAtDeploy.selector
        ];
        for (uint256 i; i < 4; ++i) {
            vm.prank(stranger);
            (bool ok, bytes memory ret) = targets[i].call(calls[i]);
            assertFalse(ok, "a stranger used the setup window");
            assertEq(ret, abi.encodeWithSelector(TwoStepAdmin.NotAdmin.selector));
            uint256 snap = vm.snapshotState();
            vm.prank(admin);
            (ok,) = targets[i].call(calls[i]);
            assertTrue(ok, "the admin could not wire during setup");
            vm.revertToState(snap);
        }
        vm.startPrank(admin);
        dm.setEscrow(address(adManager), true);
        adManager.activateTimelock();
        dm.activateTimelock();
        mmr.activateTimelock();
        vm.stopPrank();
        for (uint256 i; i < 4; ++i) {
            vm.prank(admin);
            (bool ok, bytes memory ret) = targets[i].call(calls[i]);
            assertFalse(ok, "a setup-only setter ran after activation");
            assertEq(ret, abi.encodeWithSelector(errs[i]));
            vm.prank(admin);
            IAdminTimelock(targets[i]).proposeAction(calls[i]);
        }
        vm.warp(block.timestamp + DELAY);
        for (uint256 i; i < 4; ++i) {
            vm.prank(admin);
            (bool ok, bytes memory ret) = targets[i].call(calls[i]);
            assertFalse(ok, "a ripe proposal opened a setup-only setter");
            assertEq(ret, abi.encodeWithSelector(errs[i]));
            vm.prank(stranger);
            (ok,) = targets[i].call(calls[i]);
            assertFalse(ok, "a ripe proposal let a stranger run it");
        }

        assertTrue(dm.isEscrow(address(adManager)));
        vm.prank(admin);
        dm.setEscrow(address(adManager), false);
        assertFalse(dm.isEscrow(address(adManager)), "disallowing stays instant");
    }

    /// Before activation the same setters are the admin's, instantly: the setup bypass.
    function test_bootstrapIsAdminOnlyAndInstant() public {
        bytes[] memory calls = _adManagerCalls();
        for (uint256 i = 0; i < calls.length; i++) {
            vm.prank(stranger);
            (bool okStranger, bytes memory ret) = address(adManager).call(calls[i]);
            assertFalse(okStranger, "a stranger used the bypass");
            assertEq(ret, abi.encodeWithSelector(TwoStepAdmin.NotAdmin.selector));
            vm.prank(admin);
            (bool ok,) = address(adManager).call(calls[i]);
            assertTrue(ok, "the admin could not configure during setup");
        }
        assertFalse(adManager.timelockActive());
        (address p, uint16 lp, uint16 proto) = adManager.feeConfig();
        assertEq(p, pool);
        assertEq(lp, 30);
        assertEq(proto, 20);
    }

    /*//////////////////////////// the rules ////////////////////////////*/

    function _proposePeer() internal returns (bytes memory data, bytes32 id, uint256 eta) {
        data = abi.encodeCall(IEscrow.setPeerEscrow, (CHAIN, PEER));
        id = keccak256(data);
        eta = block.timestamp + DELAY;
        vm.expectEmit(address(adManager));
        emit IAdminTimelock.ActionProposed(id, eta, data);
        vm.prank(admin);
        adManager.proposeAction(data);
    }

    /// One second early is refused; at the delay exactly, anyone runs it, once.
    function test_theDelayIsAtLeast24Hours() public {
        (bytes memory data, bytes32 id, uint256 eta) = _proposePeer();
        assertEq(adManager.timelockEta(id), eta);
        assertEq(adManager.TIMELOCK_DELAY(), DELAY);

        vm.warp(eta - 1);
        vm.prank(admin);
        (bool early, bytes memory ret) = address(adManager).call(data);
        assertFalse(early, "ran before the delay");
        assertEq(ret, abi.encodeWithSelector(IAdminTimelock.Timelock__TooEarly.selector, eta));

        vm.warp(eta);
        vm.expectEmit(address(adManager));
        emit IAdminTimelock.ActionExecuted(id);
        vm.prank(stranger);
        adManager.setPeerEscrow(CHAIN, PEER);
        assertEq(adManager.peerEscrow(CHAIN), PEER);

        vm.prank(stranger);
        vm.expectRevert(abi.encodeWithSelector(IAdminTimelock.Timelock__NotProposed.selector, id));
        adManager.setPeerEscrow(CHAIN, PEER);
    }

    /// The proposal is the exact call: other arguments are another hash.
    function test_executeMustMatchTheProposalExactly() public {
        _proposePeer();
        vm.warp(block.timestamp + DELAY);
        bytes32 other = keccak256(abi.encodeCall(IEscrow.setPeerEscrow, (CHAIN, bytes32(uint256(0xdead)))));
        vm.expectRevert(abi.encodeWithSelector(IAdminTimelock.Timelock__NotProposed.selector, other));
        adManager.setPeerEscrow(CHAIN, bytes32(uint256(0xdead)));
        // Same arguments under another setter's selector are refused too.
        bytes32 otherFn = keccak256(abi.encodeCall(IEscrow.removeTokenRoute, (address(uint160(CHAIN)), uint256(PEER))));
        vm.expectRevert(abi.encodeWithSelector(IAdminTimelock.Timelock__NotProposed.selector, otherFn));
        adManager.removeTokenRoute(address(uint160(CHAIN)), uint256(PEER));
    }

    /// A pending proposal cannot be re-proposed (its clock stands); after it runs it can.
    function test_aPendingProposalCannotBeReproposed() public {
        (bytes memory data, bytes32 id,) = _proposePeer();
        vm.warp(block.timestamp + DELAY - 1);
        vm.prank(admin);
        vm.expectRevert(abi.encodeWithSelector(IAdminTimelock.Timelock__AlreadyProposed.selector, id));
        adManager.proposeAction(data);
    }

    /// The admin cancels; the cancelled call is then refused, and so is a second cancel.
    function test_theAdminCancels() public {
        (bytes memory data, bytes32 id,) = _proposePeer();
        vm.prank(stranger);
        vm.expectRevert(TwoStepAdmin.NotAdmin.selector);
        adManager.cancelAction(id);

        vm.expectEmit(address(adManager));
        emit IAdminTimelock.ActionCancelled(id);
        vm.prank(admin);
        adManager.cancelAction(id);
        assertEq(adManager.timelockEta(id), 0);

        vm.warp(block.timestamp + DELAY);
        (bool ok,) = address(adManager).call(data);
        assertFalse(ok, "a cancelled proposal ran");
        vm.prank(admin);
        vm.expectRevert(abi.encodeWithSelector(IAdminTimelock.Timelock__NotProposed.selector, id));
        adManager.cancelAction(id);
    }

    /// Only the admin proposes and activates.
    function test_onlyTheAdminProposesAndActivates() public {
        vm.startPrank(stranger);
        vm.expectRevert(TwoStepAdmin.NotAdmin.selector);
        adManager.proposeAction(abi.encodeCall(IEscrow.setPeerEscrow, (CHAIN, PEER)));
        vm.expectRevert(TwoStepAdmin.NotAdmin.selector);
        adManager.activateTimelock();
        vm.stopPrank();
    }

    /// D2: activation is one-way; a second one is refused, and the bypass stays closed.
    function test_activationIsOneWay() public {
        vm.expectEmit(address(adManager));
        emit IAdminTimelock.TimelockActivated();
        vm.prank(admin);
        adManager.activateTimelock();
        assertTrue(adManager.timelockActive());

        vm.prank(admin);
        vm.expectRevert(IAdminTimelock.Timelock__AlreadyActive.selector);
        adManager.activateTimelock();

        vm.prank(admin);
        vm.expectRevert(
            abi.encodeWithSelector(
                IAdminTimelock.Timelock__NotProposed.selector,
                keccak256(abi.encodeCall(IEscrow.setPeerEscrow, (CHAIN, PEER)))
            )
        );
        adManager.setPeerEscrow(CHAIN, PEER);
    }

    /// D2: the first proposal closes the bypass too.
    function test_theFirstProposalClosesTheBypass() public {
        assertFalse(adManager.timelockActive());
        vm.expectEmit(address(adManager));
        emit IAdminTimelock.TimelockActivated();
        _proposePeer();
        assertTrue(adManager.timelockActive());
        vm.prank(admin);
        vm.expectRevert();
        adManager.setRouteTiming(CHAIN, RouteTiming.Timing(25 minutes, 1 hours));
    }

    /*//////////////////////////// what stays instant ////////////////////////////*/

    /// Pause and unpause stay instant after activation; the handover waits the delay (AdminHandoverDelay.t.sol).
    function test_pauseStaysInstant() public {
        vm.startPrank(admin);
        adManager.activateTimelock();
        adManager.pause();
        assertTrue(adManager.paused());
        adManager.unpause();
        assertFalse(adManager.paused());
        vm.stopPrank();
    }

    /// D3: the brakes stay instant for the admin (and only the admin); their reverse is delayed.
    function test_theBrakesStayInstantAndTheirReverseIsDelayed() public {
        vm.startPrank(admin);
        adManager.setRootVerifier(CHAIN, makeAddrView("rootVerifier"), bytes32(0), "");
        mmr.setManager(address(adManager), true);
        dm.setEscrow(address(adManager), true);
        adManager.activateTimelock();
        mmr.activateTimelock();
        dm.activateTimelock();

        adManager.setRootVerifier(CHAIN, address(0), bytes32(0), "");
        assertEq(address(adManager.rootVerifier(CHAIN)), address(0), "unwiring the verifier is instant");
        mmr.setManager(address(adManager), false);
        assertFalse(mmr.isManager(address(adManager)), "removing an appender is instant");
        dm.setEscrow(address(adManager), false);
        assertFalse(dm.isEscrow(address(adManager)), "removing an escrow is instant");

        vm.expectRevert(
            abi.encodeWithSelector(
                IAdminTimelock.Timelock__NotProposed.selector,
                keccak256(
                    abi.encodeCall(IEscrow.setRootVerifier, (CHAIN, makeAddrView("rootVerifier"), bytes32(0), ""))
                )
            )
        );
        adManager.setRootVerifier(CHAIN, makeAddrView("rootVerifier"), bytes32(0), "");
        vm.expectRevert(
            abi.encodeWithSelector(
                IAdminTimelock.Timelock__NotProposed.selector,
                keccak256(abi.encodeCall(IMerkleManagerFull.setManager, (address(adManager), true)))
            )
        );
        mmr.setManager(address(adManager), true);
        vm.expectRevert(DisputeManager.DisputeManager__WiredAtDeploy.selector);
        dm.setEscrow(address(adManager), true);
        vm.stopPrank();

        // A brake is still the admin's alone.
        vm.startPrank(stranger);
        vm.expectRevert(TwoStepAdmin.NotAdmin.selector);
        adManager.setRootVerifier(CHAIN, address(0), bytes32(0), "");
        vm.expectRevert(TwoStepAdmin.NotAdmin.selector);
        mmr.setManager(address(adManager), false);
        vm.expectRevert(TwoStepAdmin.NotAdmin.selector);
        dm.setEscrow(address(adManager), false);
        vm.stopPrank();
    }

    /*//////////////////////////// review pass 1 ////////////////////////////*/

    function _activateAndPropose(bytes memory data) internal returns (bytes32 id, uint256 eta) {
        id = keccak256(data);
        vm.prank(admin);
        adManager.proposeAction(data);
        eta = block.timestamp + _delayOf(data);
    }

    /// D4: a ripe proposal runs for 14 days after its eta, then expires; an expired one can be proposed again.
    function test_aProposalExpires14DaysAfterItRipens() public {
        bytes memory data = abi.encodeCall(IEscrow.setPeerEscrow, (CHAIN, PEER));
        (bytes32 id, uint256 eta) = _activateAndPropose(data);
        vm.warp(eta + 14 days + 1);
        assertEq(adManager.timelockEta(id), 0, "an expired proposal reads as none");
        vm.expectRevert(abi.encodeWithSelector(IAdminTimelock.Timelock__Expired.selector, eta + 14 days));
        adManager.setPeerEscrow(CHAIN, PEER);
        vm.prank(admin);
        adManager.proposeAction(data); // allowed again: the expired one no longer blocks it
        vm.warp(block.timestamp + DELAY);
        adManager.setPeerEscrow(CHAIN, PEER);
        assertEq(adManager.peerEscrow(CHAIN), PEER);
    }

    /// D4: the last second of the window still runs.
    function test_theLastSecondOfTheWindowRuns() public {
        (, uint256 eta) = _activateAndPropose(abi.encodeCall(IEscrow.setPeerEscrow, (CHAIN, PEER)));
        vm.warp(eta + 14 days);
        adManager.setPeerEscrow(CHAIN, PEER);
    }

    /// D6: an accepted handover voids the old admin's pending proposals.
    function test_aHandoverVoidsTheOldAdminsProposals() public {
        bytes memory data = abi.encodeCall(IEscrow.setPeerEscrow, (CHAIN, PEER));
        (bytes32 id, uint256 eta) = _activateAndPropose(data);
        vm.prank(admin);
        adManager.transferAdmin(stranger);
        vm.warp(eta - 1);
        assertEq(adManager.timelockEta(id), eta, "live until the handover");
        vm.warp(eta);
        vm.prank(stranger);
        adManager.acceptAdmin();
        assertEq(adManager.timelockEta(id), 0, "the old admin's proposal is void");
        vm.warp(eta);
        vm.expectRevert(abi.encodeWithSelector(IAdminTimelock.Timelock__NotProposed.selector, id));
        adManager.setPeerEscrow(CHAIN, PEER);
        // The new admin can propose the same call afresh.
        vm.prank(stranger);
        adManager.proposeAction(data);
        vm.warp(block.timestamp + DELAY);
        adManager.setPeerEscrow(CHAIN, PEER);
    }

    /// Fix 2: pulling a brake voids every pending proposal that would undo it, whoever runs it.
    function test_aBrakeVoidsThePendingProposalThatWouldUndoIt() public {
        address v = makeAddrView("rootVerifier");
        vm.prank(admin);
        adManager.setRootVerifier(CHAIN, v, bytes32(0), ""); // setup
        bytes memory rewire = abi.encodeCall(IEscrow.setRootVerifier, (CHAIN, makeAddrView("v2"), bytes32(0), ""));
        (bytes32 id, uint256 eta) = _activateAndPropose(rewire);
        vm.prank(admin);
        adManager.setRootVerifier(CHAIN, address(0), bytes32(0), ""); // the brake
        vm.warp(eta);
        vm.expectRevert(abi.encodeWithSelector(IAdminTimelock.Timelock__CancelledByBrake.selector, id));
        adManager.setRootVerifier(CHAIN, makeAddrView("v2"), bytes32(0), "");
        // The voided entry stays until cancelled or expired; a proposal made after the brake runs.
        vm.warp(block.timestamp + 1);
        vm.startPrank(admin);
        adManager.cancelAction(id);
        adManager.proposeAction(rewire);
        vm.stopPrank();
        vm.warp(block.timestamp + TRUST_DELAY);
        adManager.setRootVerifier(CHAIN, makeAddrView("v2"), bytes32(0), "");
        assertEq(address(adManager.rootVerifier(CHAIN)), makeAddrView("v2"));
        // Another route's proposals are untouched by this route's brake.
    }

    /// A brake counts from when a proposal was made, so one pulled at any point of the 7 days voids it.
    function test_aBrakeLateInTheLongDelayVoidsTheProposal() public {
        address v = makeAddrView("v2");
        bytes memory rewire = abi.encodeCall(IEscrow.setRootVerifier, (CHAIN, v, bytes32(0), ""));
        (bytes32 id, uint256 eta) = _activateAndPropose(rewire);
        assertEq(eta, vm.getBlockTimestamp() + TRUST_DELAY);
        uint256[4] memory pulledAt = [eta - TRUST_DELAY, eta - 3 days, eta - DELAY - 1, eta - 1];
        uint256 snap = vm.snapshotState();
        for (uint256 i = 0; i < 4; i++) {
            vm.warp(pulledAt[i]);
            vm.prank(admin);
            adManager.setRootVerifier(CHAIN, address(0), bytes32(0), "");
            vm.warp(eta);
            vm.expectRevert(abi.encodeWithSelector(IAdminTimelock.Timelock__CancelledByBrake.selector, id));
            adManager.setRootVerifier(CHAIN, v, bytes32(0), "");
            vm.revertToState(snap);
        }
        // With no brake it runs.
        vm.warp(eta);
        adManager.setRootVerifier(CHAIN, v, bytes32(0), "");
        assertEq(address(adManager.rootVerifier(CHAIN)), v);
    }

    /// The same on the appender list: a removal late in the 7 days voids the pending re-add.
    function test_aLateAppenderRemovalVoidsThePendingAdd() public {
        address r = makeAddrView("registrar");
        bytes memory add = abi.encodeCall(IMerkleManagerFull.setManager, (r, true));
        vm.startPrank(admin);
        mmr.proposeAction(add);
        uint256 eta = vm.getBlockTimestamp() + TRUST_DELAY;
        vm.warp(eta - 1);
        mmr.setManager(r, false);
        vm.stopPrank();
        vm.warp(eta);
        vm.expectRevert(abi.encodeWithSelector(IAdminTimelock.Timelock__CancelledByBrake.selector, keccak256(add)));
        mmr.setManager(r, true);
    }

    /// A brake on one route leaves another route's pending proposal alone.
    function test_aBrakeOnOneRouteLeavesAnotherRoutesProposal() public {
        address v = makeAddrView("v2");
        (, uint256 eta) = _activateAndPropose(abi.encodeCall(IEscrow.setRootVerifier, (CHAIN, v, bytes32(0), "")));
        vm.warp(eta - 1);
        vm.prank(admin);
        adManager.setRootVerifier(CHAIN + 1, address(0), bytes32(0), "");
        vm.warp(eta);
        adManager.setRootVerifier(CHAIN, v, bytes32(0), "");
        assertEq(address(adManager.rootVerifier(CHAIN)), v);
    }

    /// The dispute module's wiring needs no delay: it is fixed at activation on both escrows, and an open
    /// objection keeps the module it was filed under.
    function test_theDisputeModuleWiringIsFixedAtActivation_onBothEscrows() public {
        vm.startPrank(admin);
        adManager.setDisputeManager(dm);
        portal.setDisputeManager(dm);
        adManager.activateTimelock();
        portal.activateTimelock();
        DisputeManager other = new DisputeManager(admin, IwNativeToken(address(0xbeef)));
        vm.expectRevert(IEscrow.Escrow__WiredAtDeploy.selector);
        adManager.setDisputeManager(other);
        vm.expectRevert(IEscrow.Escrow__WiredAtDeploy.selector);
        portal.setDisputeManager(other);
        // Not through a proposal either: the setter is not a timelocked one.
        bytes memory swap = abi.encodeCall(IAdManager.setDisputeManager, (other));
        adManager.proposeAction(swap);
        portal.proposeAction(swap);
        vm.warp(vm.getBlockTimestamp() + DELAY);
        vm.expectRevert(IEscrow.Escrow__WiredAtDeploy.selector);
        adManager.setDisputeManager(other);
        vm.expectRevert(IEscrow.Escrow__WiredAtDeploy.selector);
        portal.setDisputeManager(other);
        vm.stopPrank();
        assertEq(address(adManager.disputeManager()), address(dm));
        assertEq(address(portal.disputeManager()), address(dm));
    }

    /// D3 / §17: an escrow appender cannot be braked out, and is fixed once the timelock is active.
    function test_anEscrowAppenderIsNotBrakeable() public {
        vm.startPrank(admin);
        mmr.setEscrowAppender(address(adManager), true);
        mmr.activateTimelock();
        vm.expectRevert(
            abi.encodeWithSelector(IMerkleManagerFull.MerkleManager__EscrowAppender.selector, address(adManager))
        );
        mmr.setManager(address(adManager), false);
        vm.expectRevert(IMerkleManagerFull.MerkleManager__WiredAtDeploy.selector);
        mmr.setEscrowAppender(address(adManager), false);
        vm.stopPrank();
        assertTrue(mmr.isManager(address(adManager)), "the escrow keeps appending");
    }

    /// D5: the BLS key registry's position guards wait the delay.
    function test_keyRegistryGrantsWait() public {
        IBLSKeyRegistryFull reg = IBLSKeyRegistryFull(Artifacts.blsKeyRegistry(admin, "local"));
        address[] memory guards = new address[](1);
        guards[0] = address(adManager);
        vm.startPrank(admin);
        reg.activateTimelock();
        vm.expectRevert(
            abi.encodeWithSelector(
                IAdminTimelock.Timelock__NotProposed.selector,
                keccak256(abi.encodeCall(IBLSKeyRegistry.setPositionGuards, (guards)))
            )
        );
        reg.setPositionGuards(guards);
        vm.stopPrank();
    }

    /// Must-fix 3: the OrderPortal refuses an order fee share above 1% (the ad chain could never lock it).
    function test_theOrderPortalRefusesAFeeAboveOnePercent() public {
        IOrderPortal.OrderParams memory p;
        p.amount = 1;
        p.bridger = bytes32(uint256(uint160(address(this))));
        p.adRecipient = bytes32(uint256(1));
        p.orderRecipient = bytes32(uint256(2)); // 643-b1: a real recipient, so the fee is what's refused
        p.lpFeeBps = 101;
        vm.expectRevert(IOrderPortal.OrderPortal__InvalidFee.selector);
        portal.createOrder(p);
    }
}
