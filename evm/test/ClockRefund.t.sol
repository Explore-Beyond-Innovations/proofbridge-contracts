// SPDX-License-Identifier: MIT
pragma solidity ^0.8.34;

import {OrderPortalTest} from "./OrderPortal.t.sol";
import {IEscrow} from "src/interfaces/IEscrow.sol";
import {IOrderPortal} from "src/interfaces/IOrderPortal.sol";
import {RouteTiming} from "src/libraries/RouteTiming.sol";
import {TestField} from "test/utils/TestField.sol";
import {statusOf} from "test/utils/OrderStatus.sol";
import {Genesis} from "../src/libraries/Genesis.sol";

/// The order chain's own-clock refund (two-clock migration, W1): the bridger's deposit comes back at
/// `deadline + buffer` on this chain's clock, with no root, no proof and no other chain.
contract ClockRefundTest is OrderPortalTest {
    uint64 internal constant BUFFER = 1 hours;
    uint64 internal constant STAGGER = 10 minutes;

    /// Wired per test, not in `setUp`: the inherited suite expects the route unset.
    function _open() internal returns (IOrderPortal.OrderParams memory p, bytes32 orderHash) {
        vm.startPrank(admin);
        portal.setPeerEscrow(adChainId, _b32(adManager));
        portal.setTokenRoute(address(orderToken), adChainId, adToken);
        portal.setTokenRoute(NATIVE_TOKEN_ADDRESS, adChainId, adToken);
        // minWindow 1 h, buffer 30 min, no margin, the maker's unlock stops 10 min before the deadline.
        portal.setRouteTiming(adChainId, RouteTiming.Timing(1 hours, BUFFER, 25 minutes, STAGGER));
        vm.stopPrank();
        return _openOrder(80 ether, 4242);
    }

    function test_refund_paysTheBridgerAtDeadlinePlusBuffer_byAnyone() public {
        (IOrderPortal.OrderParams memory p, bytes32 orderHash) = _open();
        uint256 opensAt = p.deadline + BUFFER;
        assertEq(portal.refundOpensAt(p), opensAt);
        uint256 before = orderToken.balanceOf(bridger);

        vm.warp(opensAt);
        vm.expectEmit(true, true, true, true);
        emit IEscrow.OrderCancelled(orderHash, false);
        vm.expectEmit(true, true, true, true);
        emit IOrderPortal.OrderRefunded(orderHash, p.bridger, p.amount);
        vm.prank(other); // a stranger sends it; the money still goes to the bridger
        portal.refund(p);

        assertEq(orderToken.balanceOf(bridger), before + p.amount);
        assertEq(orderToken.balanceOf(other), 0);
        assertEq(orderToken.balanceOf(address(portal)), 0);
        assertEq(uint256(statusOf(address(portal), orderHash)), uint256(IEscrow.Status.Cancelled));
        assertEq(portal.inFlightOf(p.bridger), 0);
        assertEq(portal.refundOpensAt(p), 0);
    }

    function test_refund_isRefusedOneSecondEarly() public {
        (IOrderPortal.OrderParams memory p,) = _open();
        uint256 opensAt = p.deadline + BUFFER;
        vm.warp(opensAt - 1);
        vm.expectRevert(abi.encodeWithSelector(IEscrow.Escrow__TooEarly.selector, opensAt));
        portal.refund(p);
    }

    function test_refund_once() public {
        (IOrderPortal.OrderParams memory p, bytes32 orderHash) = _open();
        vm.warp(p.deadline + BUFFER);
        portal.refund(p);
        vm.expectRevert(
            abi.encodeWithSelector(IEscrow.Escrow__NotClaimable.selector, orderHash, IEscrow.Status.Cancelled)
        );
        portal.refund(p);
    }

    function test_refund_refusesAnOrderThatNeverOpened() public {
        IOrderPortal.OrderParams memory p = _defaultParams();
        bytes32 orderHash = portal.hashOrderPublic(p);
        vm.warp(p.deadline + BUFFER);
        vm.expectRevert(abi.encodeWithSelector(IEscrow.Escrow__NotClaimable.selector, orderHash, IEscrow.Status.None));
        portal.refund(p);
    }

    function test_refund_afterTheMakerWasPaid_isRefused() public {
        (IOrderPortal.OrderParams memory p, bytes32 orderHash) = _open();
        portal.unlock(p, TestField.fe("N"), bytes32(0), Genesis.ROOT, hex"AA", hex"");
        vm.warp(p.deadline + BUFFER);
        vm.expectRevert(abi.encodeWithSelector(IEscrow.Escrow__NotClaimable.selector, orderHash, IEscrow.Status.Filled));
        portal.refund(p);
        assertEq(orderToken.balanceOf(address(portal)), 0); // paid once, to the maker
    }

    function test_unlock_afterTheRefund_isRefused() public {
        (IOrderPortal.OrderParams memory p, bytes32 orderHash) = _open();
        vm.warp(p.deadline + BUFFER);
        portal.refund(p);
        vm.expectRevert(abi.encodeWithSelector(IEscrow.Escrow__OrderNotOpen.selector, orderHash));
        portal.unlock(p, TestField.fe("N"), bytes32(0), Genesis.ROOT, hex"AA", hex"");
    }

    /// The maker's last second is `deadline - claimStagger`; the refund's first is `deadline + buffer`.
    /// At no moment can both land.
    function testFuzz_unlockAndRefundNeverShareAMoment(uint256 at) public {
        (IOrderPortal.OrderParams memory p,) = _open();
        at = bound(at, block.timestamp, p.deadline + 2 days);
        vm.warp(at);
        uint256 snap = vm.snapshotState();

        bool unlocks;
        try portal.unlock(p, TestField.fe("N"), bytes32(0), Genesis.ROOT, hex"AA", hex"") {
            unlocks = true;
        } catch {}
        vm.revertToState(snap);
        bool refunds;
        try portal.refund(p) {
            refunds = true;
        } catch {}

        assertEq(unlocks, at <= p.deadline - STAGGER, "unlock window");
        assertEq(refunds, at >= p.deadline + BUFFER, "refund window");
        assertFalse(unlocks && refunds);
    }

    function test_refund_keepsTheBufferTheOrderOpenedUnder() public {
        (IOrderPortal.OrderParams memory p,) = _open();
        vm.prank(admin);
        portal.setRouteTiming(adChainId, RouteTiming.Timing(1 hours, 1 days, 25 minutes, STAGGER));
        // A retiming to a one-day buffer does not move this order.
        assertEq(portal.refundOpensAt(p), p.deadline + BUFFER);
        vm.warp(p.deadline + BUFFER);
        portal.refund(p);
    }

    function test_refund_worksWhilePaused_andWithNoRootVerifier() public {
        (IOrderPortal.OrderParams memory p,) = _open();
        vm.startPrank(admin);
        portal.pause();
        portal.setRootVerifier(adChainId, address(0));
        vm.stopPrank();
        vm.warp(p.deadline + BUFFER);
        portal.refund(p);
        assertEq(orderToken.balanceOf(bridger), minted);
    }

    function test_refund_native() public {
        _open();
        (IOrderPortal.OrderParams memory p,) = _openOrderWithNativeToken(3 ether, 77);
        vm.warp(p.deadline + BUFFER);
        portal.refund(p);
        assertEq(bridger.balance, 3 ether);
    }
}
