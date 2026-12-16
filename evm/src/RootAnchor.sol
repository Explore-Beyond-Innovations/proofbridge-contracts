// SPDX-License-Identifier: MIT
pragma solidity ^0.8.34;

import {IRootAnchor} from "./interfaces/IRootAnchor.sol";
import {AdminTimelock} from "./libraries/AdminTimelock.sol";
import {Timelock} from "./libraries/Timelock.sol";

/**
 * @title RootAnchor (Proofbridge)
 * @author Proofbridge
 * @custom:security-contact security@proofbridge.xyz
 * @notice The protocol's authenticator for proofs about facts no counterparty co-signed
 *         (cancellation-proofs §5). A signer set notarizes "the source chain's MMR root was `root`
 *         at ledger `ledgerSeq`"; the anchor becomes usable only `anchorDelay[chainId]` later, so a
 *         fraudulent anchor must survive the watchtower's inspection window before any refund can
 *         cite it — and the admin can {revokeAnchor} what the watchtower catches, during the delay
 *         or after. Consumers only ever call {isAnchored}: the writer is swapped up the ladder
 *         (admin key → listener quorum → light client) with {setSigners}, never by redeploying this
 *         module or the escrows. Settlement never touches this — co-signed roots keep their own oracle.
 * @dev Approvals accumulate per authenticated signer up to `threshold` (2.3f D1) and count only under
 *      the current signer set and the root's current generation, so rotating a compromised notary
 *      out or revoking a root discards its work. `ledgerSeq` decides nothing: the source tree only
 *      grows, so an older root is still true, and a rule on the number only let one bad value freeze a
 *      route. {isAnchored} is never pausable: it sits on the refund path, and a pause must not be
 *      able to freeze a claim (D4). The delay is read at query time, so lowering it un-delays anchored
 *      roots retroactively — an admin power, deliberately.
 */
contract RootAnchor is IRootAnchor, AdminTimelock {
    /*//////////////////////////////////////////////////////////////
                               CONSTANTS
    //////////////////////////////////////////////////////////////*/

    /// @notice Upper bound on a route's delay: keeps {isAnchored} arithmetic trivially safe and an
    ///         incident stopgap from becoming a silent brick. 7 days (#453): the escrows' evidence grace
    ///         adds it to the route buffer, and the sum must stay inside the key registry's 30-day
    ///         memory of a dead slot.
    uint64 public constant MAX_ANCHOR_DELAY = 7 days;

    /// @notice How long a pause lasts, and how long after it ends before another can start.
    uint64 public constant PAUSE_WINDOW = 3 days;

    /*//////////////////////////////////////////////////////////////
                                 TYPES
    //////////////////////////////////////////////////////////////*/

    /*//////////////////////////////////////////////////////////////
                                 STATE
    //////////////////////////////////////////////////////////////*/

    mapping(uint256 => mapping(bytes32 => Anchor)) private _anchors;

    /// @dev (setEpoch << 32 | gen) at the time `signer` approved `(chainId, root)`; counts iff it matches now.
    mapping(uint256 => mapping(bytes32 => mapping(address => uint64))) private _approvalStamp;

    /// @notice The current notary set. Every ladder rung is a {setSigners} call.
    mapping(address => bool) public isSigner;
    address[] private _signers;

    /// @notice Approvals needed before a root counts as anchored.
    uint32 public threshold;

    /// @notice Bumped on every {setSigners}; approvals from an earlier epoch do not count.
    uint32 public signerSetEpoch;

    /// @notice Seconds after `anchoredAt` before an anchor is usable, per source chain.
    mapping(uint256 => uint64) public anchorDelay;

    /// @notice The `ledgerSeq` named by the approval that completed the last anchored root, per source
    ///         chain. A search hint for off-chain readers; nothing on-chain trusts it.
    mapping(uint256 => uint64) public latestSeq;

    /// @notice When the last pause ends or ended; 0 if there never was one.
    uint64 public pausedUntil;

    /*//////////////////////////////////////////////////////////////
                                 EVENTS
    //////////////////////////////////////////////////////////////*/

    /*//////////////////////////////////////////////////////////////
                                 ERRORS
    //////////////////////////////////////////////////////////////*/

    /*//////////////////////////////////////////////////////////////
                              CONSTRUCTOR
    //////////////////////////////////////////////////////////////*/

    constructor(address admin, address[] memory signers_, uint32 threshold_) {
        if (admin == address(0)) revert RootAnchor__ZeroAddress();
        _initAdmin(admin);
        _setSigners(signers_, threshold_);
    }

    /*//////////////////////////////////////////////////////////////
                             NOTARY: ANCHOR
    //////////////////////////////////////////////////////////////*/

    /**
     * @notice Approve `root` as the source chain's MMR root at `ledgerSeq`. Reaching the threshold
     *         stamps `anchoredAt`; the anchor is usable `anchorDelay[sourceChainId]` later.
     * @dev Re-anchoring an anchored root is a no-op so a retrying publisher never reverts. A repeat
     *      approval by the same signer adds nothing but still evaluates the threshold, so a lowered
     *      threshold can complete a pending root.
     */
    function anchor(uint256 sourceChainId, bytes32 root, uint64 ledgerSeq) external {
        if (paused()) revert RootAnchor__Paused(pausedUntil);
        if (!isSigner[msg.sender]) revert RootAnchor__NotSigner();

        Anchor storage a = _anchors[sourceChainId][root];
        if (a.anchoredAt != 0) return;

        // Approvals from an earlier signer set do not carry over (A1).
        if (a.setEpoch != signerSetEpoch) {
            a.setEpoch = signerSetEpoch;
            a.approvals = 0;
        }

        a.ledgerSeq = ledgerSeq;

        uint64 stamp = _stamp(a.setEpoch, a.gen);
        if (_approvalStamp[sourceChainId][root][msg.sender] != stamp) {
            _approvalStamp[sourceChainId][root][msg.sender] = stamp;
            a.approvals += 1;
            emit AnchorApproved(sourceChainId, root, msg.sender, a.approvals);
        }

        if (a.approvals >= threshold) {
            a.anchoredAt = uint64(block.timestamp);
            latestSeq[sourceChainId] = ledgerSeq;
            emit Anchored(sourceChainId, root, ledgerSeq, a.anchoredAt);
        }
    }

    /*//////////////////////////////////////////////////////////////
                                 VIEWS
    //////////////////////////////////////////////////////////////*/

    /// @inheritdoc IRootAnchor
    /// @dev Deliberately not gated by pause (D4), and can never revert: the delay is bounded and the
    ///      age is computed by subtraction.
    function isAnchored(uint256 sourceChainId, bytes32 root) external view returns (bool) {
        Anchor storage a = _anchors[sourceChainId][root];
        if (a.anchoredAt == 0 || block.timestamp < a.anchoredAt) return false;
        return block.timestamp - a.anchoredAt >= anchorDelay[sourceChainId];
    }

    /// @inheritdoc IRootAnchor
    function anchoredAt(uint256 sourceChainId, bytes32 root) external view returns (uint64) {
        return _anchors[sourceChainId][root].anchoredAt;
    }

    /// @notice The anchor record, for the watchtower's cross-check against real history.
    function anchorOf(uint256 sourceChainId, bytes32 root) external view returns (Anchor memory) {
        return _anchors[sourceChainId][root];
    }

    /// @inheritdoc IRootAnchor
    function paused() public view returns (bool) {
        return block.timestamp < pausedUntil;
    }

    function signers() external view returns (address[] memory) {
        return _signers;
    }

    /*//////////////////////////////////////////////////////////////
                                 ADMIN
    //////////////////////////////////////////////////////////////*/

    /// @notice Replace the notary set — the ladder rung (admin key → quorum → light client). Pending
    ///         approvals from the previous set stop counting.
    /// @dev Under the 16-day delay: a new signer set is new trust in every anchored root.
    function setSigners(address[] calldata signers_, uint32 threshold_) external timelocked {
        _setSigners(signers_, threshold_);
    }

    /**
     * @notice Discard a root's record — the response to an anchor the watchtower proves absent from
     *         real history, usable during the delay or after. Its approvals never count again; a fresh
     *         anchoring needs a fresh threshold.
     */
    function revokeAnchor(uint256 sourceChainId, bytes32 root) external onlyAdmin {
        Anchor storage a = _anchors[sourceChainId][root];
        if (a.approvals == 0 && a.anchoredAt == 0) revert RootAnchor__NoSuchAnchor();
        a.gen += 1;
        a.approvals = 0;
        a.anchoredAt = 0;
        a.ledgerSeq = 0;
        emit AnchorRevoked(sourceChainId, root, a.gen);
    }

    /// @dev #586: a cut shortens the watchtower's window, so it waits the delay; a raise is a brake.
    function setAnchorDelay(uint256 sourceChainId, uint64 delay) external {
        _timelockedUnless(
            delay >= anchorDelay[sourceChainId], keccak256(abi.encode(this.setAnchorDelay.selector, sourceChainId))
        );
        if (delay > MAX_ANCHOR_DELAY) revert RootAnchor__DelayTooLong(MAX_ANCHOR_DELAY, delay);
        anchorDelay[sourceChainId] = delay;
        emit AnchorDelaySet(sourceChainId, delay);
    }

    /// @inheritdoc IRootAnchor
    /// @dev Cannot be extended or chained, so a stolen admin key cannot hold the route shut.
    function pause() external onlyAdmin {
        uint64 readyAt = pausedUntil == 0 ? 0 : pausedUntil + PAUSE_WINDOW;
        if (block.timestamp < readyAt) revert RootAnchor__PauseCooldown(readyAt);
        pausedUntil = uint64(block.timestamp) + PAUSE_WINDOW;
        emit Paused(msg.sender, pausedUntil);
    }

    /// @inheritdoc IRootAnchor
    function unpause() external onlyAdmin {
        if (!paused()) revert RootAnchor__NotPaused();
        pausedUntil = uint64(block.timestamp);
        emit Unpaused(msg.sender);
    }

    /*//////////////////////////////////////////////////////////////
                               INTERNALS
    //////////////////////////////////////////////////////////////*/

    /// @dev The signers decide which roots are believed.
    function _delayOf(bytes4 setter) internal pure override returns (uint256) {
        return setter == this.setSigners.selector ? Timelock.TRUST_DELAY : Timelock.DELAY;
    }

    function _stamp(uint32 setEpoch, uint32 gen) private pure returns (uint64) {
        return (uint64(setEpoch) << 32) | uint64(gen);
    }

    function _setSigners(address[] memory signers_, uint32 threshold_) private {
        if (threshold_ == 0 || threshold_ > signers_.length) revert RootAnchor__BadThreshold();

        for (uint256 i = 0; i < _signers.length; i++) {
            isSigner[_signers[i]] = false;
        }
        delete _signers;

        for (uint256 i = 0; i < signers_.length; i++) {
            address s = signers_[i];
            if (s == address(0)) revert RootAnchor__ZeroAddress();
            if (isSigner[s]) revert RootAnchor__DuplicateSigner(s);
            isSigner[s] = true;
            _signers.push(s);
        }
        threshold = threshold_;
        signerSetEpoch += 1;
        emit SignersSet(signers_, threshold_, signerSetEpoch);
    }
}
