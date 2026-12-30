// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.34;

import {Test} from "forge-std/Test.sol";
import {stdJson} from "forge-std/StdJson.sol";
import {IBLSKeyRegistry, IPositionGuard} from "src/interfaces/IBLSKeyRegistry.sol";
import {BLSKeyRegistry} from "src/BLSKeyRegistry.sol";
import {BLS} from "src/libraries/BLS.sol";
import {KeyMessages} from "src/libraries/KeyMessages.sol";
import {CoSign} from "test/utils/CoSign.sol";

/*//////////////////////////////////////////////////////////////
        The key registry, over arbitrary sequences
//////////////////////////////////////////////////////////////*/

/// Random sequences of registrations, stops, exits and approvals by two accounts with real keys and
/// signatures, checked against a model of the rules. The first wrong prediction lands in `broken`.
/// It holds:
///
///   1. a key that ever held a slot never gets one again, even after its account left;
///   2. a key signs only from its registration to its stop, and once ended it stays ended;
///   3. a key that ended still answers for an order opened in the second it ended or before, and
///      for none opened later;
///   4. a stop only ever moves earlier;
///   5. nobody acts for another account: registering, stopping, leaving and approving all need the
///      account's own signature;
///   6. nobody leaves with an order open, and an ended key keeps its slot 30 days while one is;
///   7. at most five slots, slot ids handed out once and in order, the nonce one step per action;
///   8. leaving withdraws every approval.
contract BLSKeyRegistryInvariantTest is Test {
    BLSKeyRegistryHandler internal h;
    BLSKeyRegistry internal reg;

    function setUp() public {
        vm.warp(1_700_000_000);
        h = new BLSKeyRegistryHandler();
        h.wireGuard();
        reg = h.reg();
        targetContract(address(h));
    }

    /// One campaign, every check after every call. Fewer runs than the other campaigns: each registration signs and
    /// checks a real key.
    /// forge-config: default.invariant.runs = 32
    function invariant_registryFollowsItsRules() public view {
        _everyCallDidWhatTheRulesSay();
        _liveSlotsMatch();
        _onlyUsableKeysAnswer();
        _approvalsMatch();
    }

    function _everyCallDidWhatTheRulesSay() internal view {
        assertEq(h.broken(), "");
    }

    /// At most five slots, all distinct, each with its own key, and exactly the model's.
    function _liveSlotsMatch() internal view {
        for (uint256 a = 0; a < 2; a++) {
            bytes32 acc = h.account(a);
            uint32[] memory live = reg.liveSlots(acc);
            assertLe(live.length, 5, "over five slots");
            uint256 seen;
            for (uint256 i = 0; i < live.length; i++) {
                assertEq(seen & (1 << live[i]), 0, "a slot is listed twice");
                seen |= 1 << live[i];
                bytes32 c = reg.lookup(acc, live[i]).commitment;
                assertEq(c, h.slotOf(a, live[i]).commitment, "a slot changed its key");
                assertEq(reg.slotOfKey(acc, c), live[i], "key and slot disagree");
            }
            assertEq(seen, h.liveMask(a), "live slots");
            assertEq(reg.nextSlotId(acc), h.slotCount(a), "slot ids are handed out once, in order");
            assertEq(reg.nonceOf(acc), h.nonce(a), "nonce");
        }
    }

    /// A key signs only from registration to its stop. Once ended it stays ended, whatever happens later.
    function _onlyUsableKeysAnswer() internal view {
        for (uint256 a = 0; a < 2; a++) {
            bool any;
            bytes32 acc = h.account(a);
            for (uint32 i = 0; i < h.slotCount(a); i++) {
                BLSKeyRegistryHandler.Slot memory s = h.slotOf(a, i);
                bool usable = s.live && (s.validUntil == 0 || block.timestamp < s.validUntil);
                any = any || usable;
                try reg.commitmentAt(acc, i) returns (bytes32 c) {
                    assertTrue(usable, "an ended key still answers");
                    assertEq(c, s.commitment, "commitmentAt");
                } catch {
                    assertFalse(usable, "a usable key does not answer");
                }
                // The refund rules read this date; it must stay while the slot does.
                assertEq(reg.expiredAt(acc, i), s.live ? s.endedAt : 0, "expiredAt");
                assertTrue(reg.usedCommitment(acc, s.commitment), "a used key could come back");
                _answersAsOf(acc, i, s);
            }
            assertEq(reg.hasUsableSlot(acc), any, "hasUsableSlot");
        }
    }

    /// Rule 3, to the second: asked about an order opened one second before the key ended, in that
    /// second, one second after, and now.
    function _answersAsOf(bytes32 acc, uint32 i, BLSKeyRegistryHandler.Slot memory s) internal view {
        uint64 now_ = uint64(block.timestamp);
        if (!s.live) {
            assertFalse(_asOf(acc, i, now_, s.commitment), "a key with no slot answers");
            return;
        }
        if (s.endedAt == 0) {
            assertTrue(_asOf(acc, i, now_, s.commitment), "a key never stopped does not answer");
            assertTrue(_asOf(acc, i, type(uint64).max, s.commitment), "a key never stopped has an end");
            return;
        }
        assertTrue(_asOf(acc, i, s.endedAt - 1, s.commitment), "an order opened before the key ended lost it");
        assertTrue(_asOf(acc, i, s.endedAt, s.commitment), "an order opened in the second the key ended lost it");
        assertFalse(_asOf(acc, i, s.endedAt + 1, s.commitment), "an order opened after the key ended has it");
        assertEq(_asOf(acc, i, now_, s.commitment), now_ <= s.endedAt, "commitmentAsOf now");
    }

    function _asOf(bytes32 acc, uint32 i, uint64 at, bytes32 commitment) internal view returns (bool) {
        try reg.commitmentAsOf(acc, i, at) returns (bytes32 c) {
            assertEq(c, commitment, "commitmentAsOf");
            return true;
        } catch {
            return false;
        }
    }

    function _approvalsMatch() internal view {
        for (uint256 a = 0; a < 2; a++) {
            for (uint256 m = 0; m < h.MAKERS(); m++) {
                assertEq(reg.isApprovedMaker(h.account(a), h.maker(m)), h.approved(a, m), "approval");
            }
        }
    }

    /// Every run must reach the states above, or they were checked over nothing.
    function afterInvariant() public {
        assertGt(h.registered(), 5, "too few keys registered");
        assertGt(h.stopped(), 0, "no key was ever stopped");
        assertGt(h.forged(), 0, "no forgery was tried");
        assertGt(h.reused(), 0, "no used key was tried again");
        assertGt(h.left(), 0, "nobody ever left");
        _writeStats();
    }

    /// With `INVARIANT_STATS` naming a file, append this run's counts to it: how the numbers in a
    /// campaign report are made. Off otherwise.
    function _writeStats() internal {
        string memory path = vm.envOr("INVARIANT_STATS", string(""));
        if (bytes(path).length == 0) return;
        string[] memory cmd = new string[](3);
        cmd[0] = "sh";
        cmd[1] = "-c";
        cmd[2] = string.concat("echo '", h.stats(), "' >> '", path, "'");
        vm.ffi(cmd);
    }
}

contract BLSKeyRegistryHandler is Test, IPositionGuard {
    using stdJson for string;

    struct Slot {
        bytes32 commitment;
        uint64 validUntil;
        uint64 endedAt;
        bool live;
    }

    uint256 public constant MAKERS = 2;
    uint256 internal constant R = 0x73eda753299d7d483339d80809a1d80553bda402fffe5bfeffffffff00000001;
    uint256 internal constant GRACE = 30 days;
    uint256 internal constant MAX_TTL = 7 days;
    bytes32 internal constant POP_TAG = keccak256("ProofBridge.BLSKeyRegistry.PoP.v1");

    BLSKeyRegistry public reg;
    string public broken;

    // the model, per account
    uint256[2] internal walletKey = [uint256(0xA11CE), 0xB0B];
    mapping(uint256 => Slot[]) internal slots;
    uint256[2] public nonce;
    bool[2] public busy;
    mapping(uint256 => mapping(uint256 => bool)) public approved;
    mapping(uint256 => mapping(uint256 => uint256)) internal approvalNonce;
    uint256 internal nextKey = 1;

    uint256 public registered;
    uint256 public stopped;
    uint256 public forged;
    uint256 public reused;
    uint256 public left;
    uint256 public pruned;
    // what the campaign reports, beyond the counts above
    uint256 public registerRefused;
    uint256 public stopRefused;
    uint256 public leaveRefused;
    uint256 public leaveRefusedForAnOrder;
    uint256 public cancelled;
    uint256 public approvals;
    uint256 public approvalsRefused;
    uint256 public stoppedThisSecond;
    uint256 public askedWhenFull;

    constructor() {
        reg = new BLSKeyRegistry(address(this), "testnet");
        string memory v = vm.readFile("../test-vectors/bls-encodings.json");
        require(
            keccak256(_pk(uint256(v.readBytes32(".keys.makerBls.sk"))))
                == keccak256(v.readBytes(".keys.makerBls.pk.eip2537")),
            "the handler derives keys wrongly"
        );
    }

    /// Wires this handler as the one guard. Not in the constructor: a guard must have code to be accepted.
    function wireGuard() external {
        address[] memory guards = new address[](1);
        guards[0] = address(this);
        reg.setPositionGuards(guards);
    }

    function hasOpenPositions(bytes32 acc) external view returns (bool) {
        return acc == account(0) ? busy[0] : busy[1];
    }

    function account(uint256 a) public view returns (bytes32) {
        return bytes32(uint256(uint160(vm.addr(walletKey[a]))));
    }

    function maker(uint256 m) public pure returns (bytes32) {
        return bytes32(0x2000 + m);
    }

    function slotOf(uint256 a, uint256 i) external view returns (Slot memory) {
        return slots[a][i];
    }

    function slotCount(uint256 a) external view returns (uint256) {
        return slots[a].length;
    }

    function liveMask(uint256 a) public view returns (uint256 m) {
        for (uint256 i = 0; i < slots[a].length; i++) {
            if (slots[a][i].live) m |= 1 << i;
        }
    }

    /// A fresh key, under the owner's own signature. The signature's deadline is now, a day out, or
    /// the furthest one allowed.
    function register(uint256 a, uint256 seed) external {
        a = a % 2;
        if (slots[a].length >= 200) return; // the checks keep slot ids in one word
        uint256 sk = nextKey++;
        bool room = _room(a);
        if (_liveCount(a) == 5) askedWhenFull++;
        uint256 ttl = seed % 3 == 0 ? 0 : seed % 3 == 1 ? 1 days : MAX_TTL;
        bool done = _register(a, a, sk, nonce[a], uint64(block.timestamp + ttl));
        _expect(done == (room && !reg.paused()), "registering a fresh key");
        if (!done) {
            registerRefused++;
            return;
        }
        _prune(a);
        slots[a].push(Slot(keccak256(_pk(sk)), 0, 0, true));
        nonce[a]++;
        registered++;
    }

    /// A key that already had a slot, even one long gone, or any that is refused for another reason.
    function registerBadly(uint256 a, uint256 sk, uint256 how) external {
        a = a % 2;
        uint64 now_ = uint64(block.timestamp);
        if (how % 5 == 0 && slots[a].length != 0) {
            sk = _skOf[slots[a][sk % slots[a].length].commitment];
            _expect(!_register(a, a, sk, nonce[a], now_), "a used key came back");
            reused++;
        } else if (how % 5 == 1) {
            _expect(!_register(a, 1 - a, nextKey++, nonce[a], now_), "registered by a stranger");
            forged++;
        } else if (how % 5 == 2) {
            _expect(!_register(a, a, nextKey++, nonce[a] + 1, now_), "registered on a wrong nonce");
        } else if (how % 5 == 3) {
            _expect(!_register(a, a, nextKey++, nonce[a], now_ - 1), "registered too late");
        } else {
            _expect(!_register(a, a, nextKey++, nonce[a], uint64(now_ + MAX_TTL + 1)), "a deadline too far out");
        }
        registerRefused++;
    }

    /// Works while paused and with orders open: it only ever takes authority away.
    function stop(uint256 a, uint256 i, uint64 until, bool now_, uint256 who) external {
        a = a % 2;
        if (slots[a].length == 0) return;
        until = now_ ? 1 : uint64(bound(until, block.timestamp - 5 days, block.timestamp + 10 days));
        // A key that still has its slot, three times in four.
        _stop(a, who % 16 < 4 ? i % slots[a].length : _liveFrom(a, i), until, who % 4 == 0);
    }

    /// Every key the account can still use is stopped at one second, and the clock goes to that
    /// second or the one before: the account has a usable key in the one and none in the other.
    function stopAllAt(uint256 a, uint64 until, bool secondBefore) external {
        a = a % 2;
        until = uint64(bound(until, block.timestamp + 2, block.timestamp + 10 days));
        for (uint256 i = 0; i < slots[a].length; i++) {
            Slot storage s = slots[a][i];
            if (s.live && (s.validUntil == 0 || s.validUntil > until)) _stop(a, i, until, false);
        }
        vm.warp(secondBefore ? until - 1 : until);
    }

    function _stop(uint256 a, uint256 i, uint64 until, bool byStranger) internal {
        Slot storage s = slots[a][i];
        bool ok = s.live && (s.validUntil == 0 || until < s.validUntil) && !byStranger;
        IBLSKeyRegistry.KeyLeg[] memory none;
        try reg.setValidUntil(
            account(a),
            _sign(byStranger ? 1 - a : a, KeyMessages.Kind.Retire, account(a), s.commitment, none, until, false),
            s.commitment,
            until
        ) {
            _expect(!byStranger, "a stranger stopped a key");
            _expect(ok, "a stop was moved later");
        } catch {
            _expect(!ok, "a stop was refused");
            if (byStranger) forged++;
            stopRefused++;
            return;
        }
        // The key ends at the date named, or now if that is already past; a later stop never moves it later.
        uint64 at = until > block.timestamp ? until : uint64(block.timestamp);
        if (s.endedAt == 0 || at < s.endedAt) s.endedAt = at;
        if (s.endedAt == block.timestamp) stoppedThisSecond++;
        s.validUntil = until;
        stopped++;
    }

    /// Leaving drops every key and approval, and is refused while an order is open.
    function leave(uint256 a, uint256 who) external {
        a = a % 2;
        bool byStranger = who % 4 == 0;
        bool ok = !reg.paused() && !(busy[a] && liveMask(a) != 0) && !byStranger;
        IBLSKeyRegistry.OwnerAuth memory auth =
            _sign(byStranger ? 1 - a : a, KeyMessages.Kind.Revoke, account(a), bytes32(0), _leg(nonce[a]), 0, false);
        try reg.revoke(account(a), auth, nonce[a]) {
            _expect(ok, "left when it should not");
        } catch {
            _expect(!ok, "could not leave");
            if (byStranger) forged++;
            else if (busy[a] && liveMask(a) != 0) leaveRefusedForAnOrder++;
            leaveRefused++;
            return;
        }
        for (uint256 i = 0; i < slots[a].length; i++) {
            slots[a][i].live = false;
        }
        for (uint256 m = 0; m < MAKERS; m++) {
            approved[a][m] = false;
        }
        nonce[a]++;
        left++;
    }

    function cancelPending(uint256 a) external {
        a = a % 2;
        IBLSKeyRegistry.OwnerAuth memory auth =
            _sign(a, KeyMessages.Kind.Cancel, account(a), bytes32(0), _leg(nonce[a]), 0, false);
        try reg.cancel(account(a), auth, nonce[a]) {
            _expect(!reg.paused(), "cancelled while paused");
            nonce[a]++;
            cancelled++;
        } catch {
            _expect(reg.paused(), "could not cancel");
        }
    }

    function approve(uint256 a, uint256 m, bool yes, uint256 who) external {
        (a, m) = (a % 2, m % MAKERS);
        bool byStranger = who % 4 == 0;
        uint256 n = approvalNonce[a][m];
        uint64 deadline = uint64(block.timestamp);
        IBLSKeyRegistry.OwnerAuth memory auth =
            _sign(byStranger ? 1 - a : a, KeyMessages.Kind.ApproveMaker, account(a), maker(m), _leg(n), deadline, yes);
        bool ok = !byStranger && !(yes && reg.paused());
        try reg.approveMaker(account(a), maker(m), yes, auth, n, deadline) {
            _expect(ok, "approved by a stranger or while paused");
            approved[a][m] = yes;
            approvalNonce[a][m]++;
            approvals++;
        } catch {
            _expect(!ok, "approval refused");
            if (byStranger) forged++;
            approvalsRefused++;
        }
    }

    function setBusy(uint256 a, bool b) external {
        busy[a % 2] = b;
    }

    function togglePause(uint256 seed) external {
        if (reg.paused()) reg.unpause();
        else if (seed % 4 == 0) reg.pause();
    }

    function wait_(uint256 t) external {
        vm.warp(block.timestamp + bound(t, 1, 12 days));
    }

    /// To the second around a key's end (the one before, its own, the one after), or around the end
    /// of the 30 days its slot is kept for an open order (the last second kept, the first not).
    function waitToTheEdge(uint256 a, uint256 i, uint256 which) external {
        a = a % 2;
        if (slots[a].length == 0) return;
        Slot storage s = slots[a][i % slots[a].length];
        if (s.endedAt == 0) return;
        which %= 5;
        uint256 to = which < 3 ? s.endedAt + which - 1 : s.endedAt + GRACE + which - 3;
        if (to > block.timestamp) vm.warp(to);
    }

    /*//////////////////////// the rules, restated ////////////////////////*/

    /// An ended key leaves its slot when the list is full: at once with no order open, else 30 days later.
    /// Never in the second it ended, nor in the last of the 30 days.
    function _stale(uint256 a, Slot storage s) internal view returns (bool) {
        return s.live && s.endedAt != 0 && block.timestamp > uint256(s.endedAt) + (busy[a] ? GRACE : 0);
    }

    /// The first slot from `i` on that is still held, else `i` itself.
    function _liveFrom(uint256 a, uint256 i) internal view returns (uint256) {
        uint256 n = slots[a].length;
        for (uint256 k = 0; k < n; k++) {
            if (slots[a][(i % n + k) % n].live) return (i % n + k) % n;
        }
        return i % n;
    }

    function _liveCount(uint256 a) internal view returns (uint256 n) {
        for (uint256 i = 0; i < slots[a].length; i++) {
            if (slots[a][i].live) n++;
        }
    }

    function _room(uint256 a) internal view returns (bool) {
        uint256 n;
        for (uint256 i = 0; i < slots[a].length; i++) {
            if (slots[a][i].live && !_stale(a, slots[a][i])) n++;
        }
        return n < 5;
    }

    function _prune(uint256 a) internal {
        if (_liveCount(a) < 5) return;
        for (uint256 i = 0; i < slots[a].length; i++) {
            if (!_stale(a, slots[a][i])) continue;
            slots[a][i].live = false;
            pruned++;
        }
    }

    /*//////////////////////// signing ////////////////////////*/

    mapping(bytes32 => uint256) internal _skOf;

    function _register(uint256 a, uint256 by, uint256 sk, uint256 n, uint64 deadline) internal returns (bool) {
        bytes memory pk = _pk(sk);
        bytes32 c = keccak256(pk);
        _skOf[c] = sk;
        bytes32 self = bytes32(uint256(uint160(address(reg))));
        bytes memory pop = CoSign.sign(
            BLS.hashToG2(
                bytes.concat(POP_TAG, bytes32(block.chainid), self, account(a), pk, bytes32(n)), bytes(reg.DST_POP())
            ),
            sk
        );
        IBLSKeyRegistry.OwnerAuth memory auth =
            _sign(by, KeyMessages.Kind.Register, account(a), c, _leg(n), deadline, false);
        try reg.register(account(a), auth, pk, pop, n, deadline) returns (uint32 id) {
            _expect(id == slots[a].length, "slot id");
            return true;
        } catch {
            return false;
        }
    }

    /// sk * G1, from the library's negated generator.
    function _pk(uint256 sk) internal view returns (bytes memory pk) {
        bool ok;
        (ok, pk) = address(0x0c).staticcall(bytes.concat(BLS.NEG_G1, bytes32(R - sk)));
        require(ok && pk.length == 128, "G1 MSM");
    }

    function _leg(uint256 n) internal view returns (IBLSKeyRegistry.KeyLeg[] memory legs) {
        legs = new IBLSKeyRegistry.KeyLeg[](1);
        legs[0] = IBLSKeyRegistry.KeyLeg(block.chainid, bytes32(uint256(uint160(address(reg)))), n);
    }

    function _sign(
        uint256 by,
        KeyMessages.Kind kind,
        bytes32 acc,
        bytes32 subject,
        IBLSKeyRegistry.KeyLeg[] memory legs,
        uint64 time,
        bool yes
    ) internal view returns (IBLSKeyRegistry.OwnerAuth memory) {
        (uint8 v, bytes32 r, bytes32 s) =
            vm.sign(walletKey[by], this.digest(reg.domainSeparator(), kind, acc, subject, legs, time, yes));
        return IBLSKeyRegistry.OwnerAuth(IBLSKeyRegistry.Scheme.Secp256k1, legs, abi.encodePacked(r, s, v));
    }

    /// External, so the legs arrive as calldata. Not for the fuzzer: a view never enters a campaign.
    function digest(
        bytes32 sep,
        KeyMessages.Kind kind,
        bytes32 acc,
        bytes32 subject,
        IBLSKeyRegistry.KeyLeg[] calldata legs,
        uint64 time,
        bool yes
    ) external pure returns (bytes32) {
        return KeyMessages.digest(sep, kind, acc, subject, legs, time, yes);
    }

    function _expect(bool ok, string memory what) internal {
        if (!ok && bytes(broken).length == 0) broken = what;
    }

    /// This run's counts, in one line.
    function stats() external view returns (string memory line) {
        uint256[15] memory counts = [
            registered,
            registerRefused,
            stopped,
            stopRefused,
            left,
            leaveRefused,
            cancelled,
            approvals,
            approvalsRefused,
            forged,
            reused,
            pruned,
            leaveRefusedForAnOrder,
            stoppedThisSecond,
            askedWhenFull
        ];
        for (uint256 k = 0; k < counts.length; k++) {
            line = string.concat(line, vm.toString(counts[k]), " ");
        }
    }
}
