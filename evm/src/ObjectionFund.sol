// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.34;

import {IERC20} from "@openzeppelin/contracts/token/ERC20/IERC20.sol";
import {SafeERC20} from "@openzeppelin/contracts/token/ERC20/utils/SafeERC20.sol";
import {Pausable} from "@openzeppelin/contracts/utils/Pausable.sol";
import {ReentrancyGuardTransient} from "@openzeppelin/contracts/utils/ReentrancyGuardTransient.sol";
import {IAdManager} from "./interfaces/IAdManager.sol";
import {IOrderPortal} from "./interfaces/IOrderPortal.sol";
import {AdminTimelock} from "./libraries/AdminTimelock.sol";

/// @dev The one call the fund makes on a dispute module itself, for {ObjectionFund.claimCredit}.
interface IBondCredit {
    function claimTokenTo(address token, address to) external;
}

/**
 * @title ObjectionFund (Proofbridge)
 * @author Proofbridge
 * @custom:security-contact security@proofbridge.xyz
 * @notice Holds the money used to object to a refund request for a party who is offline. Its only job
 *         is to call `dispute` on this chain's two escrows. The fund is the objector, so each bond
 *         leaves the fund and comes back to it.
 * @dev Three parties. The operator (the relayer's key) can only tell the fund to object. The admin can
 *      pause, unpause, name or remove the operator and lower caps at once; raising a cap, withdrawing
 *      and claiming a credit wait the timelock. Anyone may fund it with a plain transfer.
 *
 *      The admin is expected to be the multisig. Naming an operator and unpausing are instant, so a
 *      stolen admin key can spend up to the caps at once. And nothing waits until the timelock is
 *      activated: activate it before funding.
 *
 *      A stolen operator key cannot withdraw. It can object wrongly, and each wrong objection loses
 *      its bond to the refund's requester. The caps bound that: per objection, and per UTC day per
 *      bond token. Around midnight UTC two days' caps can be posted back to back. That worst case is
 *      per bond token and per chain.
 *
 *      The daily cap counts every bond posted, also the ones that come back. So tiny self-trades can
 *      use up a day for gas only, and the fund then cannot object until midnight UTC. Operations size
 *      the cap for a bad day and keep a second objector.
 */
contract ObjectionFund is AdminTimelock, Pausable, ReentrancyGuardTransient {
    using SafeERC20 for IERC20;

    /// @notice A bond token's limits, in its own units. Unset (zero) means the token cannot be used.
    struct Caps {
        uint128 perObjection;
        uint128 perDay;
    }

    /// @dev The total posted in `day` (`timestamp / 1 days`); a new day starts from zero.
    struct Spent {
        uint64 day;
        uint128 amount;
    }

    /*//////////////////////////////////////////////////////////////
                                 STATE
    //////////////////////////////////////////////////////////////*/

    /// @notice The only two contracts the fund ever calls `dispute` on. Fixed at creation.
    IAdManager public immutable i_adManager;
    IOrderPortal public immutable i_orderPortal;

    /// @notice The one account that may tell the fund to object. Zero: nobody.
    address public operator;

    /// @notice Caps per bond token (`address(0)` = native).
    mapping(address token => Caps) public caps;

    mapping(address token => Spent) private _spent;

    /*//////////////////////////////////////////////////////////////
                             EVENTS / ERRORS
    //////////////////////////////////////////////////////////////*/

    event OperatorSet(address indexed operator);
    event CapsSet(address indexed token, uint128 perObjection, uint128 perDay);
    /// @notice An objection went through. It does not name the order: pair it with the dispute
    ///         module's `DisputeFiled(orderHash, initiator = this fund)` in the same transaction.
    event Objected(address indexed escrow, address indexed bondToken, uint256 bond, bytes32 evidence);
    event Withdrawn(address indexed token, address indexed to, uint256 amount);

    error ObjectionFund__ZeroAddress();
    /// @notice The same escrow was given for both slots at creation.
    error ObjectionFund__SameEscrow();
    error ObjectionFund__NotOperator();
    error ObjectionFund__ZeroBond();
    error ObjectionFund__OverObjectionCap(uint256 bond, uint256 cap);
    error ObjectionFund__OverDailyCap(uint256 spent, uint256 bond, uint256 cap);
    /// @notice The escrow took a different amount than the operator stated.
    error ObjectionFund__BondMismatch(uint256 stated, uint256 taken);
    error ObjectionFund__WithdrawFailed();

    constructor(address admin, address operator_, IAdManager adManager_, IOrderPortal orderPortal_) {
        if (admin == address(0) || address(adManager_) == address(0) || address(orderPortal_) == address(0)) {
            revert ObjectionFund__ZeroAddress();
        }
        if (address(adManager_) == address(orderPortal_)) revert ObjectionFund__SameEscrow();
        _initAdmin(admin);
        i_adManager = adManager_;
        i_orderPortal = orderPortal_;
        operator = operator_;
        emit OperatorSet(operator_);
    }

    /*//////////////////////////////////////////////////////////////
                                OPERATOR
    //////////////////////////////////////////////////////////////*/

    /// @notice Object to a cancel request on the ad escrow, posting `bond` of `bondToken` (zero = native).
    /// @param bond The exact bond the route asks for (`DisputeManager.routeBond`); any other amount reverts.
    function objectAd(IAdManager.OrderParams calldata params, bytes32 evidence, address bondToken, uint256 bond)
        external
        nonReentrant
    {
        address module = address(i_adManager.disputeManager());
        uint256 before = _post(module, bondToken, bond);
        i_adManager.dispute{value: bondToken == address(0) ? bond : 0}(params, evidence);
        _posted(address(i_adManager), module, bondToken, bond, before, evidence);
    }

    /// @notice Object to a refund request on the order portal. As {objectAd}.
    function objectOrder(IOrderPortal.OrderParams calldata params, bytes32 evidence, address bondToken, uint256 bond)
        external
        nonReentrant
    {
        address module = address(i_orderPortal.disputeManager());
        uint256 before = _post(module, bondToken, bond);
        i_orderPortal.dispute{value: bondToken == address(0) ? bond : 0}(params, evidence);
        _posted(address(i_orderPortal), module, bondToken, bond, before, evidence);
    }

    /*//////////////////////////////////////////////////////////////
                                 ADMIN
    //////////////////////////////////////////////////////////////*/

    /// @notice Stops objections only. Withdrawals, funding and returning bonds are not affected.
    function pause() external onlyAdmin {
        _pause();
    }

    function unpause() external onlyAdmin {
        _unpause();
    }

    /// @notice Replace or remove (zero) the operator, at once.
    function setOperator(address operator_) external onlyAdmin {
        operator = operator_;
        emit OperatorSet(operator_);
    }

    /// @notice Set a bond token's caps. Lowering (neither number higher) is a brake: instant, and it
    ///         voids a waiting raise for that token. Anything else waits the timelock.
    function setCaps(address token, uint128 perObjection, uint128 perDay) external {
        Caps memory c = caps[token];
        _timelockedUnless(
            perObjection <= c.perObjection && perDay <= c.perDay, keccak256(abi.encode(this.setCaps.selector, token))
        );
        caps[token] = Caps(perObjection, perDay);
        emit CapsSet(token, perObjection, perDay);
    }

    /// @notice Take `amount` of `token` (zero = native) out to `to`. The only way the fund's balance leaves for good.
    function withdraw(address token, address to, uint256 amount) external timelocked nonReentrant {
        if (to == address(0)) revert ObjectionFund__ZeroAddress();
        emit Withdrawn(token, to, amount);
        if (token == address(0)) {
            (bool ok,) = to.call{value: amount}("");
            if (!ok) revert ObjectionFund__WithdrawFailed();
        } else {
            IERC20(token).safeTransfer(to, amount);
        }
    }

    /// @notice Send a token bond that `module` holds as the fund's credit to `to`. For a token that
    ///         refuses the fund for good; otherwise anyone can deliver a credit to the fund itself.
    /// @dev Token bonds only: a native return cannot be refused, since the fund takes any native send.
    function claimCredit(address module, address token, address to) external timelocked nonReentrant {
        if (to == address(0)) revert ObjectionFund__ZeroAddress();
        IBondCredit(module).claimTokenTo(token, to);
    }

    /*//////////////////////////////////////////////////////////////
                                 VIEWS
    //////////////////////////////////////////////////////////////*/

    /// @notice What the fund holds of `token` (zero = native).
    function balance(address token) public view returns (uint256) {
        return token == address(0) ? address(this).balance : IERC20(token).balanceOf(address(this));
    }

    /// @notice Bonds posted in `token` so far this UTC day.
    function spentToday(address token) public view returns (uint256) {
        Spent memory s = _spent[token];
        // A stored day is never ahead of the clock, so an older one is a past day.
        return s.day < _today() ? 0 : s.amount;
    }

    /*//////////////////////////////////////////////////////////////
                                INTERNAL
    //////////////////////////////////////////////////////////////*/

    function _today() private view returns (uint64) {
        return uint64(block.timestamp / 1 days);
    }

    /// @dev The gates, then the day's total, then (token bond) an approval of exactly `bond` to the
    ///      escrow's dispute module. Returns the balance to compare against afterwards.
    function _post(address module, address bondToken, uint256 bond) private returns (uint256 before) {
        if (msg.sender != operator) revert ObjectionFund__NotOperator();
        _requireNotPaused();
        if (bond == 0) revert ObjectionFund__ZeroBond();
        Caps memory c = caps[bondToken];
        if (bond > c.perObjection) revert ObjectionFund__OverObjectionCap(bond, c.perObjection);
        uint256 spent = spentToday(bondToken);
        if (spent + bond > c.perDay) revert ObjectionFund__OverDailyCap(spent, bond, c.perDay);
        // Fits: `spent + bond` is at most `perDay`, a uint128.
        // forge-lint: disable-next-line(unsafe-typecast)
        _spent[bondToken] = Spent(_today(), uint128(spent + bond));

        before = balance(bondToken);
        if (bondToken != address(0)) IERC20(bondToken).forceApprove(module, bond);
    }

    /// @dev No allowance outlives the call, and the fund paid exactly what the operator stated.
    function _posted(address escrow, address module, address bondToken, uint256 bond, uint256 before, bytes32 evidence)
        private
    {
        if (bondToken != address(0)) IERC20(bondToken).forceApprove(module, 0);
        uint256 taken = before - balance(bondToken);
        if (taken != bond) revert ObjectionFund__BondMismatch(bond, taken);
        emit Objected(escrow, bondToken, bond, evidence);
    }

    /// @dev Funding, and native bonds coming back from the dispute module.
    receive() external payable {}
}
