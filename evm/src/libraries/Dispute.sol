// SPDX-License-Identifier: MIT
pragma solidity ^0.8.34;

/**
 * @title Dispute
 * @author Proofbridge
 * @custom:security-contact security@proofbridge.xyz
 * @notice The dispute record, its per-route parameters and the bond maths.
 * @dev A dispute is an objection to an open refund request, and nothing else. The arbiter answers one
 *      public fact (was the refund's beneficiary already paid on the other chain?) and its only power
 *      is to grant the objector a fixed extension in which the co-signed unlock is accepted again.
 *      No ruling moves funds.
 */
library Dispute {
    /*//////////////////////////////////////////////////////////////
                                 TYPES
    //////////////////////////////////////////////////////////////*/

    /// @notice The arbiter's answer. `MutualRefund` is "no": the refund goes ahead. `TradeProceeds` is
    ///         "yes": the objector gets the extension. `None`: no ruling.
    enum Outcome {
        None,
        MutualRefund,
        TradeProceeds
    }

    /// @notice Per-peer-chain dispute parameters, admin-set and validated at the write.
    /// @dev Separate from `RouteTiming` on purpose (D1): that timing tuple is read by the deploy CLI,
    ///      the relayer and the manifest, and widening it would ripple through all three.
    struct Params {
        /// @dev How long after filing the arbiter may still rule.
        uint64 challengePeriod;
        /// @dev The route's flat bond, in wrapped native. The same for every order on the route.
        uint128 bondFloor;
    }

    /// @notice A route's bond in the order's own token (`DisputeManager.bondConfig[token][peerChainId]`):
    ///         `max(minBond, amount × bondBps / 10,000)`, in the token's raw units. Unset
    ///         (`minBond == 0`) means the route posts the flat `Params.bondFloor` in wrapped native.
    struct BondConfig {
        uint128 minBond;
        uint16 bondBps;
    }

    /// @notice One dispute, keyed by order hash.
    struct Record {
        /// @dev The objector: whoever posted the bond.
        address initiator;
        /// @dev The dispute period's end: the filing's, or the moment of a "no".
        uint64 challengeDeadline;
        Outcome ruling;
        /// @dev The module's suspension count when it was ruled; see `DisputeManager._voided`.
        uint24 rulingEpoch;
        uint128 bond;
        bytes32 initiatorEvidence;
        /// @dev The bond's token: `address(0)` for wrapped native (the flat floor, or a native-token
        ///      route), else the order's ERC20 on a route with a `BondConfig`.
        address bondToken;
    }

    /*//////////////////////////////////////////////////////////////
                                CONSTANTS
    //////////////////////////////////////////////////////////////*/

    /// @notice A dispute period shorter than this leaves the arbiter no room to check the other chain.
    uint64 internal constant MIN_CHALLENGE_PERIOD = 1 hours;

    /// @notice C-36: bounds how long a dispute can delay the other party's exit.
    uint64 internal constant MAX_CHALLENGE_PERIOD = 7 days;

    /// @notice The arbiter's only power: a "completed" ruling gives the objector this long, from the dispute
    ///         period's end, to unlock with the co-signed package. After it the refund goes ahead.
    uint64 internal constant EXTENSION_PERIOD = 24 hours;

    /// @notice The ceiling on a route's `bondBps` (5% of the order).
    uint16 internal constant MAX_BOND_BPS = 500;

    /*//////////////////////////////////////////////////////////////
                                 ERRORS
    //////////////////////////////////////////////////////////////*/

    /// @notice `field`: 1 challengePeriod, 2 bondFloor. 3 is retired (the old percentage term).
    error Dispute__InvalidParams(uint8 field);
    error Dispute__NoParams(uint256 chainId);
    /// @notice A `BondConfig` with a zero `minBond` but a ratio, or a ratio above `MAX_BOND_BPS`.
    error Dispute__InvalidBondConfig();

    /*//////////////////////////////////////////////////////////////
                                  LOGIC
    //////////////////////////////////////////////////////////////*/

    /// @dev Fail-closed, the same shape as `RouteTiming.validate`: a zero `challengePeriod` is what
    ///      an unset route reads as, so it can never be a legal written value.
    function validate(Params calldata p) internal pure {
        if (p.challengePeriod < MIN_CHALLENGE_PERIOD || p.challengePeriod > MAX_CHALLENGE_PERIOD) {
            revert Dispute__InvalidParams(1);
        }
        // No ceiling on `bondFloor`: it is in the wrapped-native token's units, so no one number fits every chain.
        if (p.bondFloor == 0) revert Dispute__InvalidParams(2);
    }

    /// @dev Load or fail closed. `challengePeriod` is never zero on a validated record.
    function load(mapping(uint256 => Params) storage self, uint256 chainId) internal view returns (Params storage p) {
        p = self[chainId];
        if (p.challengePeriod == 0) revert Dispute__NoParams(chainId);
    }

    /**
     * @notice The bond a filer must post: the route's flat floor, whatever the order's size.
     * @dev A percentage of the order amount would mix the ad token's raw units with native ones, and
     *      pricing it properly needs an oracle. Routes that carry large orders get a higher floor.
     */
    function bondFor(Params memory p) internal pure returns (uint256) {
        return p.bondFloor;
    }

    /// @dev `{0, 0}` clears the route's config (back to the flat floor); otherwise the floor is
    ///      non-zero and the ratio at most `MAX_BOND_BPS`.
    function validateBond(BondConfig calldata c) internal pure {
        if (c.minBond == 0 ? c.bondBps != 0 : c.bondBps > MAX_BOND_BPS) revert Dispute__InvalidBondConfig();
    }

    /**
     * @notice The scaled bond, in the order's token: `max(minBond, amount × bondBps / 10,000)`,
     *         the ratio rounded down. The floor keeps small orders bondable; the ratio scales large ones.
     */
    function routeBond(BondConfig memory c, uint256 amount) internal pure returns (uint256 bond) {
        bond = amount * c.bondBps / 10_000;
        if (bond < c.minBond) bond = c.minBond;
    }
}
