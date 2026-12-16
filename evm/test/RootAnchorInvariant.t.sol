// SPDX-License-Identifier: MIT
pragma solidity ^0.8.34;

import {Test} from "forge-std/Test.sol";
import {IRootAnchor} from "src/interfaces/IRootAnchor.sol";
import {RootAnchor} from "src/RootAnchor.sol";

/// Random sequences of everyone who can touch the anchor, checked against a model that knows only the rules:
/// a root is believed once enough current signers named it and its delay passed. The handler predicts each call;
/// the first wrong prediction lands in `broken`.
contract RootAnchorInvariantTest is Test {
    RootAnchorHandler internal h;
    RootAnchor internal ra;

    function setUp() public {
        vm.warp(1_700_000_000);
        h = new RootAnchorHandler();
        ra = h.ra();
        targetContract(address(h));
    }

    /// One campaign, every check after every call: forge runs a campaign per invariant function.
    function invariant_anchorFollowsItsRules() public view {
        _everyCallDidWhatTheRulesSay();
        _onlyApprovedRootsAreAnchored();
        _approvalsAreTheCurrentSigners();
        _signersAreTheOnesSet();
        _pauseEndsOnItsOwn();
    }

    function _everyCallDidWhatTheRulesSay() internal view {
        assertEq(h.broken(), "");
    }

    /// A root is anchored exactly when the model says so, and usable only once its delay has passed.
    function _onlyApprovedRootsAreAnchored() internal view {
        for (uint256 c = 0; c < h.CHAINS(); c++) {
            assertLe(ra.anchorDelay(c), ra.MAX_ANCHOR_DELAY(), "delay over the cap");
            assertEq(ra.anchorDelay(c), h.delay(c), "delay");
            for (uint256 r = 0; r < h.ROOTS(); r++) {
                uint256 at = h.anchoredAt(c, r);
                assertEq(ra.anchoredAt(c, h.root(r)), at, "anchoredAt");
                assertEq(ra.isAnchored(c, h.root(r)), at != 0 && block.timestamp >= at + h.delay(c), "isAnchored");
            }
        }
    }

    /// Approvals from an old signer set, or from before a revoke, never count.
    function _approvalsAreTheCurrentSigners() internal view {
        for (uint256 c = 0; c < h.CHAINS(); c++) {
            for (uint256 r = 0; r < h.ROOTS(); r++) {
                if (h.anchoredAt(c, r) != 0) continue;
                IRootAnchor.Anchor memory a = ra.anchorOf(c, h.root(r));
                assertEq(a.setEpoch == ra.signerSetEpoch() ? a.approvals : 0, h.approvals(c, r), "approvals");
            }
        }
    }

    function _signersAreTheOnesSet() internal view {
        uint256 n;
        for (uint256 i = 0; i < h.SIGNERS(); i++) {
            bool on = h.mask() & (1 << i) != 0;
            assertEq(ra.isSigner(h.signer(i)), on, "isSigner");
            if (on) n++;
        }
        assertEq(ra.signers().length, n, "signer count");
        assertEq(ra.threshold(), h.threshold(), "threshold");
        assertTrue(ra.threshold() > 0 && ra.threshold() <= n, "threshold out of range");
    }

    /// A pause can't outlive its window, so a stolen admin key can't hold a route shut.
    function _pauseEndsOnItsOwn() internal view {
        assertEq(ra.paused(), block.timestamp < h.pausedUntil(), "paused");
        assertLe(ra.pausedUntil(), block.timestamp + ra.PAUSE_WINDOW(), "pause too long");
    }

    /// Every run must reach the states above, or they were checked over nothing.
    function afterInvariant() public view {
        assertGt(h.anchored(), 0, "nothing was ever anchored");
        assertGt(h.rotations(), 0, "the signers never changed");
        assertGt(h.revokes(), 0, "nothing was ever revoked");
        assertGt(h.pauses(), 0, "never paused");
        assertGt(h.cuts(), 0, "a delay was never cut");
        assertGt(h.refused(), 0, "nobody was ever refused");
    }
}

contract RootAnchorHandler is Test {
    uint256 public constant CHAINS = 2;
    uint256 public constant ROOTS = 3;
    uint256 public constant SIGNERS = 5;
    /// The longest an order can stay open, plus its buffers: 16 days. Written out, not read from the contract.
    uint256 internal constant TRUST_DELAY = 16 days;
    uint256 internal constant GRACE = 14 days;

    RootAnchor public ra;
    string public broken;

    // the model
    uint256 public mask = 1;
    uint32 public threshold = 1;
    uint256 public pausedUntil;
    mapping(uint256 => uint256) public delay;
    mapping(uint256 => mapping(uint256 => uint256)) public anchoredAt;
    /// Bit i: signer i named this root under the current set, since its last revoke.
    mapping(uint256 => mapping(uint256 => uint256)) public named;
    uint256 internal rotationMask;
    uint32 internal rotationThreshold;
    uint256 internal rotationAt;
    mapping(uint256 => uint256) internal cutTo;
    mapping(uint256 => uint256) internal cutAt;
    mapping(uint256 => uint256) internal raisedAt;

    uint256 public anchored;
    uint256 public rotations;
    uint256 public revokes;
    uint256 public pauses;
    uint256 public cuts;
    uint256 public refused;

    constructor() {
        ra = new RootAnchor(address(this), _set(1), 1);
        ra.activateTimelock();
    }

    function signer(uint256 i) public pure returns (address) {
        return address(uint160(0x1000 + i));
    }

    function root(uint256 i) public pure returns (bytes32) {
        return keccak256(abi.encode("root", i));
    }

    function approvals(uint256 c, uint256 r) public view returns (uint256) {
        return _ones(named[c][r]);
    }

    /// `seq` is anything at all: it must never change the outcome.
    function approve(uint256 who, uint256 c, uint256 r, uint64 seq) public {
        (who, c, r) = (who % SIGNERS, c % CHAINS, r % ROOTS);
        bool ok = mask & (1 << who) != 0 && block.timestamp >= pausedUntil;
        vm.prank(signer(who));
        try ra.anchor(c, root(r), seq) {
            _expect(ok, "anchor went through");
        } catch {
            _expect(!ok, "anchor refused");
            refused++;
            return;
        }
        if (anchoredAt[c][r] != 0) return;
        named[c][r] |= 1 << who;
        if (_ones(named[c][r]) >= threshold) {
            anchoredAt[c][r] = block.timestamp;
            anchored++;
        }
    }

    /// All current signers in turn, so higher thresholds are reached too.
    function approveByAll(uint256 c, uint256 r, uint64 seq) external {
        for (uint256 i = 0; i < SIGNERS; i++) {
            if (mask & (1 << i) != 0) approve(i, c, r, seq);
        }
    }

    function revoke(uint256 c, uint256 r) external {
        (c, r) = (c % CHAINS, r % ROOTS);
        try ra.revokeAnchor(c, root(r)) {
            (named[c][r], anchoredAt[c][r]) = (0, 0);
            revokes++;
        } catch {
            _expect(named[c][r] == 0 && anchoredAt[c][r] == 0, "revoke refused");
        }
    }

    function proposeRotation(uint256 newMask, uint32 newThreshold) external {
        if (rotationAt != 0) ra.cancelAction(keccak256(_rotation()));
        rotationMask = bound(newMask, 1, (1 << SIGNERS) - 1);
        rotationThreshold = uint32(bound(newThreshold, 1, _ones(rotationMask)));
        rotationAt = block.timestamp;
        ra.proposeAction(_rotation());
    }

    /// Anyone may try at any time; it lands only between 16 and 30 days after the proposal.
    function rotate() public {
        uint256 age = block.timestamp - rotationAt;
        bool ok = rotationAt != 0 && age >= TRUST_DELAY && age <= TRUST_DELAY + GRACE;
        (bool done,) = address(ra).call(_rotation());
        _expect(done == ok, "rotation timing");
        if (!done) return;
        (mask, threshold, rotationAt) = (rotationMask, rotationThreshold, 0);
        for (uint256 c = 0; c < CHAINS; c++) {
            for (uint256 r = 0; r < ROOTS; r++) {
                named[c][r] = 0; // the old set's work is gone; what it anchored stays
            }
        }
        rotations++;
    }

    function waitAndRotate(uint256 early) external {
        uint256 eta = rotationAt + TRUST_DELAY;
        if (rotationAt == 0 || block.timestamp > eta) return;
        uint256 short = bound(early, 1, 1 days);
        if (block.timestamp < eta - short) vm.warp(eta - short);
        if (block.timestamp < eta) rotate();
        vm.warp(eta);
        rotate();
    }

    function raiseDelay(uint256 c, uint64 to) external {
        c = c % CHAINS;
        to = uint64(bound(to, delay[c], 8 days));
        (bool done,) = address(ra).call(_delay(c, to));
        _expect(done == (to <= 7 days), "raising a delay");
        if (!done) return;
        // A raise also voids every cut proposed up to and including this second.
        (delay[c], cutAt[c], raisedAt[c]) = (to, 0, block.timestamp);
    }

    function proposeCut(uint256 c, uint64 to) external {
        c = c % CHAINS;
        if (delay[c] == 0) return;
        if (cutAt[c] != 0) ra.cancelAction(keccak256(_delay(c, cutTo[c])));
        (cutTo[c], cutAt[c]) = (bound(to, 0, delay[c] - 1), block.timestamp);
        (bool done,) = address(ra).call(abi.encodeCall(ra.proposeAction, (_delay(c, cutTo[c]))));
        if (!done) cutAt[c] = 0; // the same cut is still listed from before a raise voided it
    }

    function cut(uint256 c, bool wait) external {
        c = c % CHAINS;
        if (cutAt[c] == 0) return;
        if (wait && block.timestamp < cutAt[c] + 1 days) vm.warp(cutAt[c] + 1 days);
        uint256 age = block.timestamp - cutAt[c];
        (bool done,) = address(ra).call(_delay(c, cutTo[c]));
        bool ripe = age >= 1 days && age <= 1 days + GRACE;
        _expect(done == (ripe && cutAt[c] > raisedAt[c]), "cutting a delay");
        if (!done) return;
        (delay[c], cutAt[c]) = (cutTo[c], 0);
        cuts++;
    }

    function pause() external {
        bool ok = pausedUntil == 0 || block.timestamp >= pausedUntil + 3 days;
        try ra.pause() {
            _expect(ok, "pause chained");
            pausedUntil = block.timestamp + 3 days;
            pauses++;
        } catch {
            _expect(!ok, "pause refused");
        }
    }

    function unpause() external {
        bool ok = block.timestamp < pausedUntil;
        (bool done,) = address(ra).call(abi.encodeCall(ra.unpause, ()));
        _expect(done == ok, "unpause");
        if (done) pausedUntil = block.timestamp;
    }

    /// Nobody but the admin has any of the admin's powers.
    function stranger(uint256 which, address who) external {
        if (who == address(this)) return;
        bytes[5] memory calls = [
            abi.encodeCall(ra.revokeAnchor, (0, root(0))),
            abi.encodeCall(ra.pause, ()),
            abi.encodeCall(ra.unpause, ()),
            abi.encodeCall(ra.setAnchorDelay, (0, uint64(7 days))),
            abi.encodeCall(ra.proposeAction, (abi.encodeCall(ra.setSigners, (_set(1), 1))))
        ];
        vm.prank(who);
        (bool done,) = address(ra).call(calls[which % 5]);
        _expect(!done, "a stranger used an admin power");
        refused++;
    }

    function wait_(uint256 t) external {
        vm.warp(block.timestamp + bound(t, 1, 4 days));
    }

    /// To the very second a root becomes usable, or a pause ends.
    function waitToTheEdge(uint256 c, uint256 r, bool ofPause) external {
        (c, r) = (c % CHAINS, r % ROOTS);
        uint256 to = ofPause ? pausedUntil : anchoredAt[c][r] + delay[c];
        if (to > block.timestamp) vm.warp(to);
    }

    function _rotation() internal view returns (bytes memory) {
        return abi.encodeCall(ra.setSigners, (_set(rotationMask), rotationThreshold));
    }

    function _delay(uint256 c, uint256 to) internal view returns (bytes memory) {
        return abi.encodeCall(ra.setAnchorDelay, (c, uint64(to)));
    }

    function _set(uint256 m) internal pure returns (address[] memory set) {
        set = new address[](_ones(m));
        uint256 n;
        for (uint256 i = 0; i < SIGNERS; i++) {
            if (m & (1 << i) != 0) set[n++] = signer(i);
        }
    }

    function _ones(uint256 m) internal pure returns (uint256 n) {
        for (; m != 0; m >>= 1) {
            n += m & 1;
        }
    }

    function _expect(bool ok, string memory what) internal {
        if (!ok && bytes(broken).length == 0) broken = what;
    }
}
