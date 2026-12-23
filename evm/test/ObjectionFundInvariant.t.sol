// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.34;

import {Test} from "forge-std/Test.sol";
import {ObjectionFund} from "src/ObjectionFund.sol";
import {DisputeManager} from "src/DisputeManager.sol";
import {IAdManager} from "src/interfaces/IAdManager.sol";
import {IOrderPortal} from "src/interfaces/IOrderPortal.sol";
import {BlockingERC20} from "./RouteBond.t.sol";
import {ObjectionFundWorld, StubAdEscrow, StubOrderEscrow} from "./ObjectionFund.t.sol";

/// Everyone who can touch the fund, acting in any order: the operator objects (with the right bond or
/// a wrong one), disputes end either way, anyone funds, the admin withdraws, moves the caps, pauses
/// and swaps the operator, time passes, and an outsider tries every door.
contract ObjectionFundHandler is Test {
    uint128 internal constant BOND = 1 ether;
    uint128 internal constant TOKEN_BOND = 50e6;

    ObjectionFund internal fund;
    DisputeManager internal dm;
    StubAdEscrow internal ad;
    StubOrderEscrow internal portal;
    BlockingERC20 internal token;
    address internal admin;
    address internal operator;
    address internal requester = makeAddr("requester");
    address internal treasury = makeAddr("treasury");

    struct Open {
        uint256 salt;
        address token;
        uint256 bond;
        bool adLeg;
    }

    Open[] internal open;
    uint256 internal nextSalt = 1;

    // What the fund should hold, by token: everything sent in, less what is out.
    mapping(address token => uint256) public funded;
    mapping(address token => uint256) public withdrawn;
    mapping(address token => uint256) public inFlight;
    mapping(address token => uint256) public lost;
    mapping(address token => mapping(uint256 day => uint256)) public postedOn;

    /// A bond went out past a cap, or an outsider got through a door.
    string public broken;
    uint256 public objections;
    uint256 public returned;
    uint256 public lostCount;
    uint256 public daysSeen;
    uint256 internal lastDay;

    constructor(
        ObjectionFund fund_,
        DisputeManager dm_,
        StubAdEscrow ad_,
        StubOrderEscrow portal_,
        BlockingERC20 token_,
        address admin_,
        address operator_
    ) {
        fund = fund_;
        dm = dm_;
        ad = ad_;
        portal = portal_;
        token = token_;
        admin = admin_;
        operator = operator_;
        funded[address(0)] = address(fund).balance;
        funded[address(token)] = token.balanceOf(address(fund));
        lastDay = block.timestamp / 1 days;
    }

    function _token(bool tokenBond) internal view returns (address) {
        return tokenBond ? address(token) : address(0);
    }

    /// The operator objects. One time in four it states a bond that is not the route's.
    function object(bool adLeg, bool tokenBond, uint128 wrongBond, uint8 mode) external {
        address t = _token(tokenBond);
        uint256 real = tokenBond ? TOKEN_BOND : BOND;
        uint256 stated = mode % 4 == 0 ? wrongBond : real;
        (uint128 perObjection, uint128 perDay) = fund.caps(t);
        uint256 day = block.timestamp / 1 days;
        uint256 salt = nextSalt++;
        bytes32 tok = bytes32(uint256(uint160(t)));

        vm.prank(fund.operator());
        bool ok;
        if (adLeg) {
            IAdManager.OrderParams memory p;
            (p.salt, p.adChainToken, p.amount) = (salt, tok, 100e6);
            try fund.objectAd(p, bytes32(salt), t, stated) {
                ok = true;
            } catch {}
        } else {
            IOrderPortal.OrderParams memory p;
            (p.salt, p.orderChainToken, p.amount) = (salt, tok, 100e6);
            try fund.objectOrder(p, bytes32(salt), t, stated) {
                ok = true;
            } catch {}
        }
        if (!ok) return;

        ++objections;
        postedOn[t][day] += stated;
        inFlight[t] += stated;
        open.push(Open(salt, t, stated, adLeg));
        if (stated != real) broken = "a bond other than the route's was posted";
        if (stated > perObjection) broken = "a bond over the per-objection cap was posted";
        if (postedOn[t][day] > perDay) broken = "the day's bonds went over the daily cap";
        if (fund.paused()) broken = "an objection went through while paused";
    }

    /// A dispute ends: the bond goes back to the fund, or (a no) to the requester.
    function settle(uint256 pick, bool isLost) external {
        if (open.length == 0) return;
        pick = _bound(pick, 0, open.length - 1);
        Open memory o = open[pick];
        open[pick] = open[open.length - 1];
        open.pop();
        if (o.adLeg) ad.settle(o.salt, isLost ? requester : address(0));
        else portal.settle(o.salt, isLost ? requester : address(0));
        inFlight[o.token] -= o.bond;
        if (isLost) {
            lost[o.token] += o.bond;
            ++lostCount;
        } else {
            ++returned;
        }
    }

    function fundIt(bool tokenBond, uint256 amount) external {
        address t = _token(tokenBond);
        if (tokenBond) {
            amount = _bound(amount, 1, 200e6);
            token.mint(address(fund), amount);
        } else {
            amount = _bound(amount, 1, 4 ether);
            vm.deal(address(this), amount);
            (bool ok,) = address(fund).call{value: amount}("");
            require(ok);
        }
        funded[t] += amount;
    }

    function withdraw(bool tokenBond, uint256 amount) external {
        address t = _token(tokenBond);
        uint256 has = fund.balance(t);
        if (has == 0) return;
        amount = _bound(amount, 1, has);
        vm.prank(admin);
        fund.withdraw(t, treasury, amount);
        withdrawn[t] += amount;
    }

    function setCaps(bool tokenBond, uint8 perObjection, uint8 perDay) external {
        uint128 unit = tokenBond ? TOKEN_BOND : BOND;
        vm.prank(admin);
        fund.setCaps(_token(tokenBond), unit * (perObjection % 3), unit * (perDay % 6));
    }

    function togglePause() external {
        vm.prank(admin);
        if (fund.paused()) fund.unpause();
        else fund.pause();
    }

    function swapOperator(bool second) external {
        vm.prank(admin);
        fund.setOperator(second ? makeAddr("second operator") : operator);
    }

    function pass(uint256 dt) external {
        vm.warp(block.timestamp + _bound(dt, 1, 20 hours));
        uint256 day = block.timestamp / 1 days;
        if (day != lastDay) {
            lastDay = day;
            ++daysSeen;
        }
    }

    /// Someone who is neither the admin nor the operator tries every door. The operator is tried on the
    /// admin's doors too.
    function outsider(address who, uint8 door, bool asOperator) external {
        if (who == admin || who == fund.operator() || who == address(0)) return;
        if (asOperator) who = fund.operator();
        IAdManager.OrderParams memory p;
        p.salt = nextSalt++;
        vm.startPrank(who);
        bool ok;
        door = door % 7;
        if (door == 0 && !asOperator) {
            try fund.objectAd(p, bytes32(0), address(0), BOND) {
                ok = true;
            } catch {}
        } else if (door == 1) {
            try fund.withdraw(address(0), who, 1) {
                ok = true;
            } catch {}
        } else if (door == 2) {
            try fund.setCaps(address(0), type(uint128).max, type(uint128).max) {
                ok = true;
            } catch {}
        } else if (door == 3) {
            try fund.setOperator(who) {
                ok = true;
            } catch {}
        } else if (door == 4) {
            try fund.pause() {
                ok = true;
            } catch {}
        } else if (door == 5) {
            try fund.unpause() {
                ok = true;
            } catch {}
        } else if (door == 6) {
            try fund.withdraw(address(token), who, 1) {
                ok = true;
            } catch {}
        }
        vm.stopPrank();
        if (ok) broken = "an outsider or the operator got through an admin door";
    }
}

contract ObjectionFundInvariantTest is ObjectionFundWorld {
    ObjectionFundHandler internal handler;

    function setUp() public {
        _world();
        handler = new ObjectionFundHandler(fund, dm, ad, portal, token, admin, operator);
        targetContract(address(handler));
    }

    /// 1. No bond ever went out past a cap, while paused, or in an amount the route did not ask for,
    ///    and no outsider got through. The fund's own day total is the sum of what was posted today.
    /// 2. Per token, the fund holds exactly: funded - withdrawn by the admin - bonds in flight - bonds
    ///    lost. So the balance only ever falls by a bond or an admin withdrawal.
    /// 3. The module holds every bond in flight, and the fund leaves no allowance behind.
    function invariant_capsHold_andOnlyBondsAndTheAdminMoveMoneyOut() public view {
        assertEq(handler.broken(), "");
        address[2] memory tokens = [address(0), address(token)];
        uint256 day = block.timestamp / 1 days;
        for (uint256 i; i < tokens.length; ++i) {
            address t = tokens[i];
            assertEq(fund.spentToday(t), handler.postedOn(t, day), "the day's total");
            assertEq(
                fund.balance(t) + handler.withdrawn(t) + handler.inFlight(t) + handler.lost(t),
                handler.funded(t),
                "every unit is in the fund, in flight, lost to a no, or withdrawn by the admin"
            );
        }
        assertGe(wNative.balanceOf(address(dm)), handler.inFlight(address(0)));
        assertGe(token.balanceOf(address(dm)), handler.inFlight(address(token)));
        assertEq(token.allowance(address(fund), address(dm)), 0);
        assertEq(dm.claimable(address(fund)), 0);
    }

    /// A campaign that never objected, never lost a bond or never crossed midnight proved nothing.
    /// These hold at the pinned campaign size (foundry.toml); a much shorter one can end before any
    /// dispute does and fails here. The timelock stays off in this suite: the unit tests cover the waits.
    function afterInvariant() public view {
        assertGt(handler.objections(), 0, "no objection went through");
        assertGt(handler.returned() + handler.lostCount(), 0, "no dispute ended");
        assertGt(handler.daysSeen(), 0, "no day boundary was crossed");
    }
}
