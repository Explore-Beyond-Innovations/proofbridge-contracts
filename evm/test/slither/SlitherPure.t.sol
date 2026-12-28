// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.34;

import {Test} from "forge-std/Test.sol";
import {KeyMessages} from "src/libraries/KeyMessages.sol";
import {OrderHash} from "src/libraries/OrderHash.sol";
import {IwNativeToken, wNativeToken} from "src/wNativeToken.sol";

contract KeyMessagesHarness {
    function utc(uint256 t) external pure returns (bytes memory) {
        return KeyMessages.utc(t);
    }
}

contract OrderHashHarness {
    function structHash(OrderHash.Order memory o) external pure returns (bytes32) {
        return OrderHash.structHash(o);
    }
}

/// A holder that takes ether back.
contract Holder {
    receive() external payable {}

    function deposit(wNativeToken w, uint256 amount) external {
        w.deposit{value: amount}();
    }

    function send(wNativeToken w, uint256 amount) external {
        (bool ok,) = address(w).call{value: amount}("");
        require(ok, "plain send refused");
    }

    function withdraw(wNativeToken w, uint256 amount) external {
        w.withdraw(amount);
    }
}

/// Rows H7, H8, H33 and L23 of test/slither/README.md: arithmetic and hashing with no state to attack.
contract SlitherPureTest is Test {
    KeyMessagesHarness internal dates = new KeyMessagesHarness();
    OrderHashHarness internal hasher = new OrderHashHarness();

    /*//////////////////////////////////////////////////////////////
                         H7: KeyMessages.date
    //////////////////////////////////////////////////////////////*/

    /// The Gregorian rule, stated directly: no shared arithmetic with the code under test.
    function _isLeap(uint256 y) internal pure returns (bool) {
        return (y % 4 == 0 && y % 100 != 0) || y % 400 == 0;
    }

    function _daysIn(uint256 y, uint256 m) internal pure returns (uint256) {
        if (m == 2) return _isLeap(y) ? 29 : 28;
        if (m == 4 || m == 6 || m == 9 || m == 11) return 30;
        return 31;
    }

    /// Leap years strictly before year `y`, counted from year 1.
    function _leapsBefore(uint256 y) internal pure returns (uint256) {
        uint256 p = y - 1;
        return p / 4 - p / 100 + p / 400;
    }

    /// Unix seconds for a calendar date and time, by counting days. The reference.
    function _toUnix(uint256 y, uint256 mo, uint256 d, uint256 h, uint256 mi, uint256 s)
        internal
        pure
        returns (uint256)
    {
        uint256 day = (y - 1970) * 365 + _leapsBefore(y) - _leapsBefore(1970);
        for (uint256 m = 1; m < mo; ++m) {
            day += _daysIn(y, m);
        }
        day += d - 1;
        return day * 86400 + h * 3600 + mi * 60 + s;
    }

    function _num(bytes memory b, uint256 from, uint256 len) internal pure returns (uint256 v) {
        for (uint256 i = from; i < from + len; ++i) {
            require(uint8(b[i]) >= 48 && uint8(b[i]) <= 57, "not a digit");
            v = v * 10 + (uint8(b[i]) - 48);
        }
    }

    /// Parse "YYYY-MM-DD HH:MM:SS UTC", check every field is a real calendar value, and return its Unix time.
    function _parse(bytes memory b) internal pure returns (uint256) {
        assertEq(b.length, 23, "the text is 23 characters through year 9999");
        assertEq(string(_slice(b, 19, 4)), " UTC");
        require(b[4] == "-" && b[7] == "-" && b[10] == " " && b[13] == ":" && b[16] == ":", "separators");
        uint256 y = _num(b, 0, 4);
        uint256 mo = _num(b, 5, 2);
        uint256 d = _num(b, 8, 2);
        uint256 h = _num(b, 11, 2);
        uint256 mi = _num(b, 14, 2);
        uint256 s = _num(b, 17, 2);
        assertTrue(y >= 1970 && mo >= 1 && mo <= 12, "year or month out of range");
        assertTrue(d >= 1 && d <= _daysIn(y, mo), "no such day in that month");
        assertTrue(h < 24 && mi < 60 && s < 60, "no such time");
        return _toUnix(y, mo, d, h, mi, s);
    }

    function _slice(bytes memory b, uint256 from, uint256 len) internal pure returns (bytes memory out) {
        out = new bytes(len);
        for (uint256 i = 0; i < len; ++i) {
            out[i] = b[from + i];
        }
    }

    /// H7: every second from 1970 through 9999 prints a real date that counts back to the same second.
    function testFuzz_H7_dateMatchesAnIndependentCalendar(uint256 t) public view {
        t = bound(t, 0, 253402300799);
        assertEq(_parse(dates.utc(t)), t, "the printed date is not the input second");
    }

    /// H7: the day boundaries around every 29 February and 1 March from 1972 to 2400.
    function test_H7_everyLeapDayBoundary() public view {
        for (uint256 y = 1972; y <= 2400; y += 4) {
            uint256 mar1 = _toUnix(y, 3, 1, 0, 0, 0);
            assertEq(_parse(dates.utc(mar1)), mar1);
            assertEq(_parse(dates.utc(mar1 - 1)), mar1 - 1);
            bytes memory dayBefore = _slice(dates.utc(mar1 - 1), 5, 5);
            assertEq(string(dayBefore), _isLeap(y) ? "02-29" : "02-28", vm.toString(y));
        }
    }

    /// H7: known answers, taken from GNU date for the same Unix seconds.
    function test_H7_knownAnswers() public view {
        assertEq(string(dates.utc(0)), "1970-01-01 00:00:00 UTC");
        assertEq(string(dates.utc(11017)), "1970-01-01 03:03:37 UTC");
        assertEq(string(dates.utc(86399)), "1970-01-01 23:59:59 UTC");
        assertEq(string(dates.utc(68169600)), "1972-02-29 00:00:00 UTC");
        assertEq(string(dates.utc(951782400)), "2000-02-29 00:00:00 UTC");
        assertEq(string(dates.utc(951868800)), "2000-03-01 00:00:00 UTC");
        assertEq(string(dates.utc(1709164800)), "2024-02-29 00:00:00 UTC");
        assertEq(string(dates.utc(4107456000)), "2100-02-28 00:00:00 UTC");
        assertEq(string(dates.utc(4107542400)), "2100-03-01 00:00:00 UTC");
        assertEq(string(dates.utc(253402300799)), "9999-12-31 23:59:59 UTC");
    }

    /*//////////////////////////////////////////////////////////////
                      H8: OrderHash.structHash
    //////////////////////////////////////////////////////////////*/

    /// H8: the buffer built with twenty ignored `set` returns hashes exactly as `abi.encode` of the same fields.
    function testFuzz_H8_structHashIsTheAbiEncodingOfEveryField(OrderHash.Order memory o) public view {
        bytes memory head = abi.encode(
            OrderHash.ORDER_TYPEHASH,
            o.orderChainToken,
            o.adChainToken,
            o.amount,
            o.bridger,
            o.orderChainId,
            o.orderPortal,
            o.orderRecipient,
            o.adChainId,
            o.adManager
        );
        bytes memory tail = abi.encode(
            keccak256(bytes(o.adId)),
            o.adCreator,
            o.adRecipient,
            o.salt,
            uint256(o.orderDecimals),
            uint256(o.adDecimals),
            o.deadline,
            o.adSettlementSigner,
            uint256(o.lpFeeBps),
            uint256(o.protocolFeeBps)
        );
        assertEq(hasher.structHash(o), keccak256(bytes.concat(head, tail)));
    }

    /// H8: changing any one field changes the hash, so no `set` was lost.
    function testFuzz_H8_everyFieldReachesTheHash(OrderHash.Order memory o, uint8 field) public view {
        bytes32 base = hasher.structHash(o);
        field = uint8(bound(field, 1, 19));
        if (field == 1) o.orderChainToken = ~o.orderChainToken;
        if (field == 2) o.adChainToken = ~o.adChainToken;
        if (field == 3) o.amount = ~o.amount;
        if (field == 4) o.bridger = ~o.bridger;
        if (field == 5) o.orderChainId = ~o.orderChainId;
        if (field == 6) o.orderPortal = ~o.orderPortal;
        if (field == 7) o.orderRecipient = ~o.orderRecipient;
        if (field == 8) o.adChainId = ~o.adChainId;
        if (field == 9) o.adManager = ~o.adManager;
        if (field == 10) o.adId = string.concat(o.adId, "x");
        if (field == 11) o.adCreator = ~o.adCreator;
        if (field == 12) o.adRecipient = ~o.adRecipient;
        if (field == 13) o.salt = ~o.salt;
        if (field == 14) o.orderDecimals = ~o.orderDecimals;
        if (field == 15) o.adDecimals = ~o.adDecimals;
        if (field == 16) o.deadline = ~o.deadline;
        if (field == 17) o.adSettlementSigner = ~o.adSettlementSigner;
        if (field == 18) o.lpFeeBps = ~o.lpFeeBps;
        if (field == 19) o.protocolFeeBps = ~o.protocolFeeBps;
        assertTrue(hasher.structHash(o) != base, string.concat("field did not reach the hash: ", vm.toString(field)));
    }

    /*//////////////////////////////////////////////////////////////
                     H33 / L23: wNativeToken
    //////////////////////////////////////////////////////////////*/

    /// H33: ether paid in by `deposit()` or by a plain send comes out in full, to whoever holds the tokens.
    function testFuzz_H33_everyDepositCanBeWithdrawnInFull(uint96 a, uint96 b, uint256 cut) public {
        wNativeToken w = new wNativeToken("Wrapped Native Token", "WNATIVE", 18);
        Holder alice = new Holder();
        Holder bob = new Holder();
        vm.deal(address(alice), a);
        vm.deal(address(bob), b);

        alice.deposit(w, a);
        bob.send(w, b); // a plain transfer wraps too
        assertEq(address(w).balance, uint256(a) + b, "the contract holds what was paid in");
        assertEq(w.totalSupply(), uint256(a) + b, "and owes exactly that");
        assertEq(address(alice).balance + address(bob).balance, 0);

        // In two parts for alice, all at once for bob.
        cut = bound(cut, 0, a);
        alice.withdraw(w, cut);
        bob.withdraw(w, b);
        alice.withdraw(w, a - cut);

        assertEq(address(alice).balance, a, "alice has all her ether back");
        assertEq(address(bob).balance, b, "bob has all his ether back");
        assertEq(address(w).balance, 0, "nothing is left locked");
        assertEq(w.totalSupply(), 0);
    }

    /// H33: nobody withdraws more than they hold, and a holder who was sent tokens can unwrap them.
    function test_H33_withdrawIsBoundedByTheCallersTokens() public {
        wNativeToken w = new wNativeToken("Wrapped Native Token", "WNATIVE", 18);
        Holder alice = new Holder();
        Holder bob = new Holder();
        vm.deal(address(alice), 3 ether);
        alice.deposit(w, 3 ether);

        vm.expectRevert();
        bob.withdraw(w, 1); // holds nothing
        vm.expectRevert();
        alice.withdraw(w, 3 ether + 1);

        vm.prank(address(alice));
        w.transfer(address(bob), 1 ether);
        bob.withdraw(w, 1 ether);
        alice.withdraw(w, 2 ether);
        assertEq(address(bob).balance, 1 ether);
        assertEq(address(alice).balance, 2 ether);
        assertEq(address(w).balance, 0);
    }

    /// L23: `deposit` and `withdraw` are implemented, reached through the interface Slither says is unimplemented.
    function test_L23_theInterfaceFunctionsAreImplemented() public {
        IwNativeToken w = IwNativeToken(address(new wNativeToken("Wrapped Native Token", "WNATIVE", 18)));
        vm.deal(address(this), 1 ether);
        w.deposit{value: 1 ether}();
        assertEq(address(w).balance, 1 ether);
        w.withdraw(1 ether);
        assertEq(address(w).balance, 0);
        assertEq(address(this).balance, 1 ether);
    }

    receive() external payable {}
}
