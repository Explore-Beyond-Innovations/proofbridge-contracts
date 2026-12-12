// SPDX-License-Identifier: MIT
pragma solidity ^0.8.34;

import {IVerifier} from "./IVerifier.sol";
import {IMerkleManager} from "./IMerkleManager.sol";
import {IwNativeToken} from "../wNativeToken.sol";
import {IRootAnchor} from "./IRootAnchor.sol";
import {IDisputeManager} from "./IDisputeManager.sol";
import {RouteTiming} from "../libraries/RouteTiming.sol";

/**
 * @title IEscrow — what both escrows (AdManager, OrderPortal) share.
 * @notice One order = one 19-field EIP-712 hash on both chains; each escrow holds one leg of it,
 *         appends that leg's leaf to the chain's MMR, and settles it on a proof about the other
 *         leg. The types, events and errors here are the shared half; each escrow's own
 *         interface adds its leg.
 */
interface IEscrow {
    /*//////////////////////////////////////////////////////////////
                                 TYPES
    //////////////////////////////////////////////////////////////*/

    /**
     * @notice Order lifecycle. `None` is "never seen on this chain"; `Filled`, `Cancelled` and
     *         `Resolved` are terminal; `Claimed` is a presentation window (2.3e); `Disputed` is an
     *         open dispute on the primary leg and `Resolved` its finalized end (2.3g).
     */
    enum Status {
        None,
        Open,
        Filled,
        Claimed,
        Cancelled,
        Disputed,
        Resolved
    }

    /// @notice The order's leg on this chain, one slot: its status; when it opened (#422: a registry
    ///         kill since then is a denied payout); on the ad chain the key-registry epoch it was
    ///         locked under (#465: the denied rule reads that registry, so a later migration cannot
    ///         erase a kill; 0 on the order portal); the route-timing version every window of the leg
    ///         reads (a retiming moves no live order); and on the ad chain the order chain's anchor
    ///         delay at the lock (the denied grace reads the larger of it and the live delay; 0 on the
    ///         order portal).
    struct Order {
        Status status;
        uint64 lockedAt;
        uint32 registryEpoch;
        uint32 timingVersion;
        uint32 anchorDelay;
        /// On the AdManager, the settlement signer's co-signing slot the lock pinned (2.7 plan 12 C);
        /// unused on the OrderPortal.
        uint32 pinnedSlot;
        /// On the AdManager: the pin was moved by a re-pin (`repinOrder`). A re-pin is a maker-side
        /// lever, so the denial rule counts it for the rest of the order's life; a slot left behind
        /// can no longer erase a kill the rule would have counted. Unused on the OrderPortal.
        bool repinned;
        /// D13: the verifier version every proof for this leg goes to, set at lock, moved only by its depositor.
        uint32 verifierVersion;
    }

    /*//////////////////////////////////////////////////////////////
                                 EVENTS
    //////////////////////////////////////////////////////////////*/

    /// @notice A peer chain's escrow was set (`peer == 0` removes the chain).
    event PeerEscrowSet(uint256 indexed chainId, bytes32 indexed peer);
    /// @notice A token route was set: local token ↔ the peer chain's token id.
    event TokenRouteSet(address indexed localToken, uint256 indexed peerChainId, bytes32 indexed peerToken);
    event TokenRouteRemoved(address indexed localToken, uint256 indexed peerChainId);
    /// @notice An order settled on this chain with a valid proof (the leg is `Filled`).
    event OrderUnlocked(bytes32 indexed orderHash, bytes32 indexed recipient, bytes32 indexed nullifierHash);
    /// @notice The leg reached `Filled`; `byEvidence` is true for `presentSettled` (a proof of the
    ///         other leg), false for the co-signed `unlock`. The SETTLED leaf follows via `recordSettled`.
    event OrderSettled(bytes32 indexed orderHash, bool byEvidence);
    /// @notice The leg's SETTLED leaf was appended (`recordSettled`).
    event SettledRecorded(bytes32 indexed orderHash);
    /// @notice A presentation window opened on this leg; it may be finalized at `finalizeAt`.
    event ClaimOpened(bytes32 indexed orderHash, uint64 finalizeAt);
    /// @notice The leg reached `Cancelled`; `byEvidence` is true for the follower's `refundByCancel`
    ///         (a proof of the primary's cancel leaf), false for every clock-driven finalize.
    event OrderCancelled(bytes32 indexed orderHash, bool byEvidence);
    /// @notice Route timing version `version` was written for `chainId`; new legs read it from now on.
    event RouteTimingSet(uint256 indexed chainId, uint32 indexed version, RouteTiming.Timing timing);
    event RootAnchorSet(address indexed rootAnchor);
    /// @notice A verifier became `version` (the constructor sets version 1).
    event VerifierSet(uint32 indexed version, address indexed verifier);
    /// @notice A verifier version was switched off: proofs for legs pinned to it revert until re-pinned.
    event VerifierRevoked(uint32 indexed version);
    /// @notice The leg's depositor moved it to the current verifier version.
    event VerifierRepinned(bytes32 indexed orderHash, uint32 from, uint32 to);
    /// @notice A payout could not be pushed and was credited for `claim`.
    event PayoutCredited(address indexed recipient, address indexed token, uint256 amount);
    event PayoutClaimed(address indexed recipient, address indexed token, uint256 amount);
    /// @notice `claimTo`: `recipient` sent its own credit to `to`.
    event PayoutClaimedTo(address indexed recipient, address indexed to, address indexed token, uint256 amount);

    /*//////////////////////////////////////////////////////////////
                                 ERRORS
    //////////////////////////////////////////////////////////////*/

    /// @notice Declared here as well as in `DecimalScaling` / `OrderHash`: the escrows reach those through the
    ///         linked `ProofBridgeUtils` library (EIP-170 headroom), so the reverts arrive by DELEGATECALL
    ///         and the compiler no longer lists them in the escrow ABI on its own. Same selectors.
    error DecimalScaling__DecimalsOutOfRange(uint8 value);
    error DecimalScaling__DecimalsMismatch(uint8 expected, uint8 provided);
    error DecimalScaling__DecimalsUnavailable(address token);
    error OrderHash__AmountTooWide();
    error OrderHash__ChainIdTooWide();
    error OrderHash__DeadlineTooWide();
    error Escrow__ZeroAddress();
    error Escrow__ZeroAmount();
    error Escrow__ChainNotSupported(uint256 chainId);
    error Escrow__RouteZeroAddress();
    error Escrow__MissingRoute(bytes32 peerToken, uint256 peerChainId);
    error Escrow__PeerTokenMismatch(bytes32 expected, bytes32 provided);
    error Escrow__OrderExists(bytes32 orderHash);
    error Escrow__OrderNotOpen(bytes32 orderHash);
    /// @notice The timed door is shut. The argument names the cutoff the door checked, and its meaning
    ///         follows the door: on the AdManager's co-signed `unlock` it is the first second refused
    ///         (the presentation cutoff, strict, so it never shares a second with `finalizeCancel`);
    ///         on the OrderPortal's `unlock` it is the last second accepted (inclusive, the
    ///         follower's `deadline − claimStagger`). A display that says "expired at" is exact on the
    ///         follower and one second early on the primary.
    error Escrow__OrderExpired(uint256 deadline);
    error Escrow__NullifierUsed(bytes32 nullifierHash);
    error Escrow__InvalidProof();
    /// @notice The verifier version is unset or revoked.
    error Escrow__VerifierRevoked(uint32 version);
    /// @notice The leg is already pinned to the current verifier version.
    error Escrow__VerifierPinned(bytes32 orderHash, uint32 version);
    /// @notice Only the leg's depositor may re-pin its verifier.
    error Escrow__NotDepositor(address caller);
    error Escrow__InsufficientLiquidity();
    error Escrow__NothingToClaim();
    error Escrow__SelfCallOnly();
    /// @notice `deadline` is closer than the route's `minWindow` (2.3e D5).
    error Escrow__DeadlineTooSoon(uint256 deadline, uint256 minAllowed);
    error Escrow__DeadlineTooFar(uint256 deadline, uint256 maxAllowed);
    /// @notice The clock the caller relies on has not been reached yet.
    error Escrow__TooEarly(uint256 at);
    /// @notice The order is not in a state this path accepts (`Open`, `Claimed`, or `None`, as documented).
    error Escrow__NotClaimable(bytes32 orderHash, Status status);
    /// @notice No presentation window is open on the order.
    error Escrow__NotClaimed(bytes32 orderHash);
    error Escrow__NoRootAnchor();
    error Escrow__RootNotAnchored(uint256 chainId, bytes32 root);
    /// @notice `recordSettled`: the order is not `Filled`.
    error Escrow__NotFilled(bytes32 orderHash);
    /// @notice `recordSettled`: the order's SETTLED leaf is already in the MMR.
    error Escrow__SettledRecorded(bytes32 orderHash);
    /// @notice The order is not in a state a dispute can be filed on.
    error Escrow__NotDisputable(bytes32 orderHash, Status status);

    /// @notice Only the order's two parties may file or respond to a dispute (2.3g D11).
    error Escrow__NotAParty(address caller);
    /// @notice No dispute module is wired, so disputes are unavailable on this escrow.
    error Escrow__NoDisputeManager();
    /// @notice The dispute has not reached a terminal state yet.
    error Escrow__DisputeNotResolved(bytes32 orderHash);
    /// @notice Filing after the primary's window closed (C-10).
    error Escrow__DisputeWindowClosed(bytes32 orderHash, uint256 windowEnd);
    /// @notice Native value must equal the amount exactly (C-17).
    error Escrow__NativeAmountMismatch(uint256 sent, uint256 expected);
    /// @notice A token pull credited this escrow anything other than the amount: less (a
    ///         fee-on-transfer token) leaves it short of what it owes; more is a balance it did
    ///         not record. Refused either way, exactly `amount` or nothing.
    error Escrow__TransferShort(uint256 expected, uint256 received);
    /// @notice Plain native sends are refused; only the wrapped-native contract's unwraps land (C-17).
    error Escrow__NativeNotAccepted(address sender);

    /*//////////////////////////////////////////////////////////////
                                 ADMIN
    //////////////////////////////////////////////////////////////*/

    /// @notice Stop entries (lock and create, ad funding). Exits never pause.
    function pause() external;
    function unpause() external;
    /// @notice Set the peer escrow for a chain (the OrderPortal for an AdManager, and vice versa);
    ///         zero removes the chain.
    function setPeerEscrow(uint256 chainId, bytes32 peer) external;
    function setRootVerifier(uint256 chainId, address verifier) external;
    function setTokenRoute(address localToken, uint256 peerChainId, bytes32 peerToken) external;
    function removeTokenRoute(address localToken, uint256 peerChainId) external;
    /// @notice Write a new version of the termination clocks for a peer chain (validated; 2.3e D6).
    ///         Orders already open keep the version they opened under.
    function setRouteTiming(uint256 chainId, RouteTiming.Timing calldata timing) external;
    /// @notice Set the notary the evidence paths (`presentSettled`, `refundByCancel`) read (2.3e D7).
    function setRootAnchor(IRootAnchor anchor) external;
    /// @notice Add a verifier as the next version (timelocked). Live legs keep the version they locked under.
    function setVerifier(IVerifier verifier) external;
    /// @notice Switch a verifier version off at once (the admin's brake); voids queued `setVerifier` proposals.
    function revokeVerifier(uint32 version) external;

    /*//////////////////////////////////////////////////////////////
                                 ACTIONS
    //////////////////////////////////////////////////////////////*/

    /// @notice Pay out a credited payout. Permissionless: funds only ever go to the credited recipient.
    function claim(address recipient, address token) external;
    /// @notice Pay the caller's own credit in `token` to `to` (C-16): a credit whose recipient
    ///         cannot take native value is otherwise stuck. `to == 0` reverts `Escrow__ZeroAddress`.
    function claimTo(address token, address to) external;

    /*//////////////////////////////////////////////////////////////
                                 VIEWS
    //////////////////////////////////////////////////////////////*/

    /// @notice The current verifier version: new legs pin it.
    function verifierVersion() external view returns (uint32);
    /// @notice The verifier of a version (zero = unset or revoked).
    function verifierAt(uint32 version) external view returns (IVerifier);
    /// @notice The leg's pinned verifier version and its verifier (zero address once revoked).
    function orderVerifier(bytes32 orderHash) external view returns (uint32 version, IVerifier verifier);
    function i_merkleManager() external view returns (IMerkleManager);
    function i_wNativeToken() external view returns (IwNativeToken);
    function peerEscrow(uint256 chainId) external view returns (bytes32);
    function tokenRoute(address localToken, uint256 peerChainId) external view returns (bytes32);
    /// @notice The leg's status, the route-timing version its windows read, and on the AdManager the
    ///         key-registry epoch it was locked under (`registryAt` of it is the registry every key
    ///         check of the order reads) and the co-signing slot it pinned (2.7 plan 12 C). All 0 for
    ///         no leg; the last two 0 on the OrderPortal.
    function orders(bytes32 orderHash)
        external
        view
        returns (Status status, uint32 timingVersion, uint32 registryEpoch, uint32 pinnedSlot);
    function nullifierUsed(bytes32 nullifierHash) external view returns (bool);
    function inFlightOf(bytes32 account) external view returns (uint256);
    function claimable(address recipient, address token) external view returns (uint256);
    /// @notice The route's current timing version (0 = never set, every timed path fails closed).
    function timingVersion(uint256 chainId) external view returns (uint32);
    /// @notice One version of a route's timing; an order's own is `routeTimingAt(chain, orders(h).timingVersion)`.
    function routeTimingAt(uint256 chainId, uint32 version)
        external
        view
        returns (uint64 minWindow, uint64 buffer, uint64 margin, uint64 claimStagger);
    function rootAnchor() external view returns (IRootAnchor);
    function claims(bytes32 orderHash) external view returns (uint64 openedAt, uint64 finalizeAt);
    /// @notice Whether the order's SETTLED leaf is in the MMR.
    function settledRecorded(bytes32 orderHash) external view returns (bool);
    /// @notice BLSKeyRegistry revoke guard: true while the account has a leg open on this escrow.
    function hasOpenPositions(bytes32 account) external view returns (bool);
    function getHistoricalRoot(uint256 index) external view returns (bytes32);
    function getMerkleLeafCount() external view returns (uint256);
}
