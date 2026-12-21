// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.34;

import {Dispute} from "../libraries/Dispute.sol";

/**
 * @title IDisputeManager
 * @notice What an escrow needs from the dispute module, and nothing more.
 * @dev The escrow reads; the module never moves the escrow's funds. Same shape as a root
 *      verifier, where the escrow's whole dependency is one view.
 */
interface IDisputeManager {
    /**
     * @notice Where the dispute on `orderHash` stands.
     * @return outcome The standing ruling: `MutualRefund` (no), `TradeProceeds` (yes), or `None`
     *         (no ruling). Only a "no" sends the bond to the refund's beneficiary.
     * @return windowOver Whether the dispute is over (`now ≥ effectiveChallengeDeadline`).
     * @return initiator The objector.
     */
    function outcomeOf(bytes32 orderHash)
        external
        view
        returns (Dispute.Outcome outcome, bool windowOver, address initiator);

    /// @notice The objector, if any.
    function initiatorOf(bytes32 orderHash) external view returns (address);

    /// @notice When the dispute is over. No answer: `filedAt + challengePeriod`. "No": the answer.
    ///         "Yes": the answer plus the extension, or the suspension that cut it short.
    function effectiveChallengeDeadline(bytes32 orderHash) external view returns (uint256);

    /// @notice Whether a dispute is open on this order at all.
    function isDisputed(bytes32 orderHash) external view returns (bool);

    /**
     * @notice Open a dispute on an order the escrow has already hashed and checked, taking the bond.
     * @dev Escrow-only, and payable: the bond arrives with the call. It is the route's `BondConfig`
     *      for (`token`, `peerChainId`) when one is set, scaled by `amount` (the order's amount in
     *      `token` units) and pulled in `token` from `filer`; otherwise the flat floor in native
     *      (`bondFor(peerChainId)`). A route with a token bond requires it: the native floor is not
     *      accepted instead (#586). `routeBond` quotes it.
     * @param filer The objector: whoever called the escrow. The bond is taken from it.
     * @return bond The bond actually required and taken.
     */
    function openDispute(
        bytes32 orderHash,
        uint256 peerChainId,
        address filer,
        bytes32 evidence,
        address token,
        uint256 amount
    ) external payable returns (uint128 bond);

    /// @notice The extension `[from, until)` a "yes" gives the unlock: from the answer, for a fixed
    ///         length, ended early by suspending the arbiter that gave it. Zeros with no "yes".
    function extensionWindow(bytes32 orderHash) external view returns (uint256 from, uint256 until);

    /// @notice Close the dispute and send its bond to `to` (zero: back to the objector). The opening
    ///         escrow only. The one direction funds move here: out of the module, never out of the escrow.
    function settleBond(bytes32 orderHash, address to) external;
}
