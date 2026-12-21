// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.34;

import {Vm} from "forge-std/Vm.sol";
import {IOrderPortal} from "src/interfaces/IOrderPortal.sol";

/// The order leg's two-step refund in one call, for tests whose subject is something else: request it
/// (skipped when already requested), wait out the request (forward only), then finalize. Negative tests
/// call the two doors themselves.
function refundBoth(IOrderPortal portal, IOrderPortal.OrderParams memory p) {
    Vm vm = Vm(address(uint160(uint256(keccak256("hevm cheat code")))));
    try portal.claimRefund(p) {} catch {}
    uint256 at = portal.refundOpensAt(p);
    if (block.timestamp < at) vm.warp(at);
    portal.finalizeRefund(p);
}
