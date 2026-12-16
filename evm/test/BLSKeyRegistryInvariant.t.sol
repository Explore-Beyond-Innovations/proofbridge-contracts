// SPDX-License-Identifier: MIT
pragma solidity ^0.8.34;

import {Test} from "forge-std/Test.sol";
import {stdJson} from "forge-std/StdJson.sol";
import {IBLSKeyRegistry, IPositionGuard} from "src/interfaces/IBLSKeyRegistry.sol";
import {BLSKeyRegistry} from "src/BLSKeyRegistry.sol";
import {BLS} from "src/libraries/BLS.sol";
import {KeyMessages} from "src/libraries/KeyMessages.sol";
import {CoSign} from "test/utils/CoSign.sol";

/// Random sequences of registrations, stops, exits and approvals by two accounts with real keys and signatures,
/// checked against a model of the rules. The first wrong prediction lands in `broken`.
contract BLSKeyRegistryInvariantTest is Test {
    BLSKeyRegistryHandler internal h;
    BLSKeyRegistry internal reg;

    function setUp() public {
        vm.warp(1_700_000_000);
        h = new BLSKeyRegistryHandler();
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
            for (uint32 i = 0; i < h.slotCount(a); i++) {
                BLSKeyRegistryHandler.Slot memory s = h.slotOf(a, i);
                bool usable = s.live && (s.validUntil == 0 || block.timestamp < s.validUntil);
                any = any || usable;
                try reg.commitmentAt(h.account(a), i) returns (bytes32 c) {
                    assertTrue(usable, "an ended key still answers");
                    assertEq(c, s.commitment, "commitmentAt");
                } catch {
                    assertFalse(usable, "a usable key does not answer");
                }
                // The refund rules read this date; it must stay while the slot does.
                assertEq(reg.expiredAt(h.account(a), i), s.live ? s.endedAt : 0, "expiredAt");
                assertTrue(reg.usedCommitment(h.account(a), s.commitment), "a used key could come back");
            }
            assertEq(reg.hasUsableSlot(h.account(a)), any, "hasUsableSlot");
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
    function afterInvariant() public view {
        assertGt(h.registered(), 5, "too few keys registered");
        assertGt(h.stopped(), 0, "no key was ever stopped");
        assertGt(h.forged(), 0, "no forgery was tried");
        assertGt(h.reused(), 0, "no used key was tried again");
        assertGt(h.left(), 0, "nobody ever left");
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

    constructor() {
        reg = new BLSKeyRegistry(address(this), "testnet");
        address[] memory guards = new address[](1);
        guards[0] = address(this);
        reg.setPositionGuards(guards);
        string memory v = vm.readFile("../test-vectors/bls-encodings.json");
        require(
            keccak256(_pk(uint256(v.readBytes32(".keys.makerBls.sk"))))
                == keccak256(v.readBytes(".keys.makerBls.pk.eip2537")),
            "the handler derives keys wrongly"
        );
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

    /// A fresh key, under the owner's own signature.
    function register(uint256 a) external {
        a = a % 2;
        if (slots[a].length >= 200) return; // the checks keep slot ids in one word
        uint256 sk = nextKey++;
        bool room = _room(a);
        bool done = _register(a, a, sk, nonce[a], uint64(block.timestamp + 1 days));
        _expect(done == (room && !reg.paused()), "registering a fresh key");
        if (!done) return;
        _prune(a);
        slots[a].push(Slot(keccak256(_pk(sk)), 0, 0, true));
        nonce[a]++;
        registered++;
    }

    /// A key that already had a slot, even one long gone, or any that is refused for another reason.
    function registerBadly(uint256 a, uint256 sk, uint256 how) external {
        a = a % 2;
        if (how % 4 == 0 && slots[a].length != 0) {
            sk = _skOf[slots[a][sk % slots[a].length].commitment];
            _expect(!_register(a, a, sk, nonce[a], uint64(block.timestamp)), "a used key came back");
            reused++;
        } else if (how % 4 == 1) {
            _expect(!_register(a, 1 - a, nextKey++, nonce[a], uint64(block.timestamp)), "registered by a stranger");
            forged++;
        } else if (how % 4 == 2) {
            _expect(!_register(a, a, nextKey++, nonce[a] + 1, uint64(block.timestamp)), "registered on a wrong nonce");
        } else {
            _expect(!_register(a, a, nextKey++, nonce[a], uint64(block.timestamp - 1)), "registered too late");
        }
    }

    /// Works while paused and with orders open: it only ever takes authority away.
    function stop(uint256 a, uint256 i, uint64 until, bool now_) external {
        a = a % 2;
        if (slots[a].length == 0) return;
        Slot storage s = slots[a][i % slots[a].length];
        until = now_ ? 1 : uint64(bound(until, block.timestamp - 5 days, block.timestamp + 10 days));
        bool ok = s.live && (s.validUntil == 0 || until < s.validUntil);
        IBLSKeyRegistry.KeyLeg[] memory none;
        try reg.setValidUntil(
            account(a),
            _sign(a, KeyMessages.Kind.Retire, account(a), s.commitment, none, until, false),
            s.commitment,
            until
        ) {
            _expect(ok, "a stop was moved later");
        } catch {
            _expect(!ok, "a stop was refused");
            return;
        }
        uint64 at = until > block.timestamp ? until : uint64(block.timestamp);
        if (s.endedAt == 0 || at < s.endedAt) s.endedAt = at;
        s.validUntil = until;
        stopped++;
    }

    /// Leaving drops every key and approval, and is refused while an order is open.
    function leave(uint256 a, bool byStranger) external {
        a = a % 2;
        bool ok = !reg.paused() && !(busy[a] && liveMask(a) != 0) && !byStranger;
        IBLSKeyRegistry.OwnerAuth memory auth =
            _sign(byStranger ? 1 - a : a, KeyMessages.Kind.Revoke, account(a), bytes32(0), _leg(nonce[a]), 0, false);
        try reg.revoke(account(a), auth, nonce[a]) {
            _expect(ok, "left when it should not");
        } catch {
            _expect(!ok, "could not leave");
            if (byStranger) forged++;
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
        } catch {
            _expect(reg.paused(), "could not cancel");
        }
    }

    function approve(uint256 a, uint256 m, bool yes, bool byStranger) external {
        (a, m) = (a % 2, m % MAKERS);
        uint256 n = approvalNonce[a][m];
        uint64 deadline = uint64(block.timestamp);
        IBLSKeyRegistry.OwnerAuth memory auth =
            _sign(byStranger ? 1 - a : a, KeyMessages.Kind.ApproveMaker, account(a), maker(m), _leg(n), deadline, yes);
        bool ok = !byStranger && !(yes && reg.paused());
        try reg.approveMaker(account(a), maker(m), yes, auth, n, deadline) {
            _expect(ok, "approved by a stranger or while paused");
            approved[a][m] = yes;
            approvalNonce[a][m]++;
        } catch {
            _expect(!ok, "approval refused");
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

    /// To the very second a key stops, or the last second its slot is kept for an open order.
    function waitToTheEdge(uint256 a, uint256 i, bool kept) external {
        a = a % 2;
        if (slots[a].length == 0) return;
        Slot storage s = slots[a][i % slots[a].length];
        uint256 to = kept ? s.endedAt + GRACE : s.endedAt;
        if (s.endedAt != 0 && to > block.timestamp) vm.warp(to);
    }

    /*//////////////////////// the rules, restated ////////////////////////*/

    /// An ended key leaves its slot when the list is full: at once with no order open, else 30 days later.
    function _stale(uint256 a, Slot storage s) internal view returns (bool) {
        return s.live && s.endedAt != 0 && block.timestamp > uint256(s.endedAt) + (busy[a] ? GRACE : 0);
    }

    function _room(uint256 a) internal view returns (bool) {
        uint256 n;
        for (uint256 i = 0; i < slots[a].length; i++) {
            if (slots[a][i].live && !_stale(a, slots[a][i])) n++;
        }
        return n < 5;
    }

    function _prune(uint256 a) internal {
        uint256 n;
        for (uint256 i = 0; i < slots[a].length; i++) {
            if (slots[a][i].live) n++;
        }
        if (n < 5) return;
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
}
