// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.34;

import {IVerifier} from "./IVerifier.sol";
import {IMerkleManager} from "./IMerkleManager.sol";
import {IwNativeToken} from "../wNativeToken.sol";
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
     * @notice Order lifecycle. `None` is "never seen on this chain"; `Filled` and `Cancelled` are
     *         terminal; `Claimed` is an open refund request in its wait; `Disputed` is a request
     *         someone objected to.
     */
    enum Status {
        None,
        Open,
        Filled,
        Claimed,
        Cancelled,
        Disputed
    }

    /// @notice The order's leg on this chain, one slot: its status; when it opened (a key that was
    ///         good then stays good for this order); on the ad chain the key-registry epoch it was
    ///         locked under (#465: every key check of the order reads that registry; 0 on the order
    ///         portal); and the route-timing version every window of the leg reads (a retiming moves
    ///         no live order).
    struct Order {
        Status status;
        uint64 lockedAt;
        uint32 registryEpoch;
        uint32 timingVersion;
        /// On the AdManager, the settlement signer's co-signing slot the lock pinned (2.7 plan 12 C);
        /// unused on the OrderPortal.
        uint32 pinnedSlot;
        /// On the AdManager: the slot the lock pinned, once a re-pin moved `pinnedSlot`. Both settle
        /// the order: a re-pin adds a slot and never refuses a payout already signed.
        uint32 prevSlot;
        /// On the AdManager: the order was re-pinned (`repinOrder`), which it can be once.
        bool repinned;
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
    /// @notice The leg reached `Filled` by the co-signed `unlock`.
    event OrderSettled(bytes32 indexed orderHash);
    /// @notice A refund request opened on this leg; it may be finalized at `finalizeAt` if nobody objects.
    event ClaimOpened(bytes32 indexed orderHash, uint64 finalizeAt);
    /// @notice The leg reached `Cancelled` on this chain's own clock: its funds went back.
    event OrderCancelled(bytes32 indexed orderHash);

    event RouteTimingSet(uint256 indexed chainId, uint32 indexed version, RouteTiming.Timing timing);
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
    error DecimalScaling__NonExactDownscale(uint256 amount, uint8 fromDec, uint8 toDec);
    error DecimalScaling__DecimalsMismatch(uint8 expected, uint8 provided);
    error DecimalScaling__DecimalsUnavailable(address token);
    error OrderHash__AmountTooWide();
    error OrderHash__ChainIdTooWide();
    error OrderHash__DeadlineTooWide();
    error Escrow__ZeroAddress();
    /// @notice Set during setup only; fixed once the timelock is active.
    error Escrow__WiredAtDeploy();
    error Escrow__ZeroAmount();
    error Escrow__ChainNotSupported(uint256 chainId);
    error Escrow__RouteZeroAddress();
    error Escrow__MissingRoute(bytes32 peerToken, uint256 peerChainId);
    error Escrow__PeerTokenMismatch(bytes32 expected, bytes32 provided);
    error Escrow__OrderExists(bytes32 orderHash);
    error Escrow__OrderNotOpen(bytes32 orderHash);
    /// @notice The timed door is shut: `unlock` (and a re-pin) is accepted strictly before `deadline`,
    ///         and after it only inside an extension a dispute's "yes" granted.
    error Escrow__OrderExpired(uint256 deadline);
    error Escrow__NullifierUsed(bytes32 nullifierHash);
    error Escrow__InvalidProof();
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
    /// @notice No refund request is open on the order.
    error Escrow__NotClaimed(bytes32 orderHash);
    /// @notice Only an open refund request (`Claimed`) can be objected to.
    error Escrow__NotDisputable(bytes32 orderHash, Status status);

    error Escrow__NoDisputeManager();
    /// @notice The dispute is not over yet (its period, plus any extension).
    error Escrow__DisputeNotResolved(bytes32 orderHash);
    /// @notice The request's wait is over: its end belongs to the finalize alone.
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
    /// @notice Set a source chain's root verifier. Zero removes it at once and pauses the route: no new
    ///         order or lock and no payout until a verifier is back, and no refund, cancel or dispute
    ///         finalizes until one extension period after that. Putting one in waits the long delay. The one short path, 24 hours: a
    ///         paused route, with a sample the verifier accepts. The sample is `sampleRoot` (a root a
    ///         trade already paid under here) and `sampleEnvelope`, the envelope that unlock sent. A zero
    ///         `sampleRoot` means no sample; a sample that fails is refused.
    function setRootVerifier(uint256 chainId, address verifier, bytes32 sampleRoot, bytes calldata sampleEnvelope)
        external;
    function setTokenRoute(address localToken, uint256 peerChainId, bytes32 peerToken) external;
    function removeTokenRoute(address localToken, uint256 peerChainId) external;
    /// @notice Write a new version of the termination clocks for a peer chain (validated; 2.3e D6).
    ///         Orders already open keep the version they opened under.
    function setRouteTiming(uint256 chainId, RouteTiming.Timing calldata timing) external;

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

    function i_verifier() external view returns (IVerifier);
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
    /// @notice The leg's lock facts, the rest of the record `orders` leaves out: when it opened; on
    ///         the AdManager the slot now pinned, the slot the lock pinned once a re-pin moved the pin
    ///         (0 until then), and whether it was re-pinned. All 0 for no leg; the last three 0 on the
    ///         OrderPortal.
    function orderLock(bytes32 orderHash)
        external
        view
        returns (uint64 lockedAt, uint32 pinnedSlot, uint32 prevSlot, bool repinned);
    function nullifierUsed(bytes32 nullifierHash) external view returns (bool);
    function inFlightOf(bytes32 account) external view returns (uint256);
    function claimable(address recipient, address token) external view returns (uint256);
    /// @notice The route's current timing version (0 = never set, every timed path fails closed).
    function timingVersion(uint256 chainId) external view returns (uint32);
    /// @notice One version of a route's timing; an order's own is `routeTimingAt(chain, orders(h).timingVersion)`.
    function routeTimingAt(uint256 chainId, uint32 version) external view returns (uint64 minWindow, uint64 buffer);
    function claims(bytes32 orderHash) external view returns (uint64 openedAt, uint64 finalizeAt);
    /// @notice BLSKeyRegistry revoke guard: true while the account has a leg open on this escrow.
    function hasOpenPositions(bytes32 account) external view returns (bool);
    function getHistoricalRoot(uint256 index) external view returns (bytes32);
    function getMerkleLeafCount() external view returns (uint256);
}
