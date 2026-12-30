// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.34;

import {ReentrancyGuardTransient} from "@openzeppelin/contracts/utils/ReentrancyGuardTransient.sol";
import {IERC20} from "@openzeppelin/contracts/token/ERC20/IERC20.sol";
import {SafeERC20} from "@openzeppelin/contracts/token/ERC20/utils/SafeERC20.sol";
import {AddressCast} from "../libraries/AddressCast.sol";

/// @dev The policy-module calls the account makes itself; the owner reaches the setters through `execute`.
interface IAgentPolicyDirect {
    function onInstall(bytes calldata data) external;
    function authorizeDirect(bytes32 agentId, bytes calldata callData) external;
    function isTypeInstalled(address account, uint256 moduleTypeId) external view returns (bool);
}

/**
 * @title ProofBridgeCustodyAccount
 * @author Proofbridge
 * @custom:security-contact security@proofbridge.xyz
 * @notice A maker's agent account on EVM (plans 45, 46; sandbox plan 03): owned by the maker's wallet and named
 *         as the operator of the maker's wallet ads, it is an authorization gateway that holds no funds. The owner
 *         acts with ordinary transactions (the v1 guard rail is retired to `archives/`). An agent acts
 *         through `executeAsAgent`, which `ProofBridgeAgentPolicy` checks and counts before the call runs — the
 *         same rules the module applies to a 7702 account's UserOps, without an EntryPoint or a bundler.
 * @dev An EIP-1167 clone made by `CustodyAccountFactory`; the implementation itself is never initialised. No upgrade
 *      path: a new version is a new account the owner moves to.
 */
contract ProofBridgeCustodyAccount is ReentrancyGuardTransient {
    using SafeERC20 for IERC20;
    using AddressCast for address;

    struct Call {
        address target;
        uint256 value;
        bytes data;
    }

    /// @notice ERC-7579 `execute(bytes32,bytes)`: the request shape the module's walk and `preflight` read.
    bytes4 internal constant EXECUTE_SELECTOR = 0xe9ae5c53;
    uint256 internal constant MODULE_TYPE_VALIDATOR = 1;
    uint256 internal constant MODULE_TYPE_HOOK = 4;

    IAgentPolicyDirect public immutable module;
    address public immutable factory;

    address public owner;
    address public pendingOwner;

    event Executed(address indexed target, uint256 value, bytes4 selector);
    event AgentExecuted(bytes32 indexed agentId, address indexed target, bytes4 selector);
    event OwnershipTransferStarted(address indexed previousOwner, address indexed newOwner);
    event OwnershipTransferred(address indexed previousOwner, address indexed newOwner);
    event Swept(address indexed token, address indexed to, uint256 amount);

    error CustodyAccount__NotOwner();
    error CustodyAccount__NotFactory();
    error CustodyAccount__AlreadyInitialized();
    error CustodyAccount__ZeroOwner();
    error CustodyAccount__ZeroAddress();
    error CustodyAccount__NotPendingOwner();

    modifier onlyOwner() {
        if (msg.sender != owner) revert CustodyAccount__NotOwner();
        _;
    }

    constructor(IAgentPolicyDirect module_, address factory_) {
        module = module_;
        factory = factory_;
        // The implementation: an owner nobody holds, so it can never be initialised or used.
        owner = address(0xdead);
    }

    /// @notice Set the owner and mount the policy module as validator (with `targets` pinned) and as hook.
    function initialize(address owner_, address[] calldata targets) external {
        if (msg.sender != factory) revert CustodyAccount__NotFactory();
        if (owner != address(0)) revert CustodyAccount__AlreadyInitialized();
        if (owner_ == address(0)) revert CustodyAccount__ZeroOwner();
        owner = owner_;
        emit OwnershipTransferred(address(0), owner_);
        module.onInstall(abi.encodePacked(bytes32(MODULE_TYPE_VALIDATOR), abi.encode(targets)));
        module.onInstall(abi.encode(MODULE_TYPE_HOOK));
    }

    /*//////////////////////////////////////////////////////////////
                                 THE OWNER
    //////////////////////////////////////////////////////////////*/

    /// @notice Any call, as the account: the module's setters, or anything addressed to the account itself.
    function execute(address target, uint256 value, bytes calldata data)
        external
        payable
        onlyOwner
        nonReentrant
        returns (bytes memory)
    {
        return _call(target, value, data);
    }

    /// @notice Several calls in one transaction. All or nothing.
    function executeBatch(Call[] calldata calls) external payable onlyOwner nonReentrant {
        for (uint256 i = 0; i < calls.length; ++i) {
            _call(calls[i].target, calls[i].value, calls[i].data);
        }
    }

    /// @notice The way out for funds at rest in the account (a refunded dispute bond, a claimed credit). `token` is
    ///         the native sentinel for native value.
    function sweep(address token, address to, uint256 amount) external onlyOwner nonReentrant {
        if (to == address(0)) revert CustodyAccount__ZeroAddress();
        if (token.isNative()) {
            (bool ok, bytes memory ret) = to.call{value: amount}("");
            if (!ok) _bubble(ret);
        } else {
            IERC20(token).safeTransfer(to, amount);
        }
        emit Swept(token, to, amount);
    }

    /*//////////////////////////////////////////////////////////////
                                 THE AGENT
    //////////////////////////////////////////////////////////////*/

    /**
     * @notice An agent's call. The agent is the caller; the module refuses anything its policy does not allow
     *         (a target not pinned, a value, any action but a lock, over a limit, another ad, expired or revoked)
     *         and debits the buckets for what it allows.
     */
    function executeAsAgent(address target, bytes calldata data) external nonReentrant returns (bytes memory ret) {
        bytes32 agentId = bytes32(uint256(uint160(msg.sender)));
        module.authorizeDirect(
            agentId, abi.encodeWithSelector(EXECUTE_SELECTOR, bytes32(0), abi.encodePacked(target, uint256(0), data))
        );
        bool ok;
        (ok, ret) = target.call(data);
        if (!ok) _bubble(ret);
        emit AgentExecuted(agentId, target, bytes4(data));
    }

    /// @notice ERC-7579's question, answered for the one module this account mounts from the module's own record:
    ///         the policy module reads it to confirm its hook half is in place.
    function isModuleInstalled(uint256 moduleTypeId, address module_, bytes calldata) external view returns (bool) {
        if (module_ != address(module)) return false;
        if (moduleTypeId != MODULE_TYPE_VALIDATOR && moduleTypeId != MODULE_TYPE_HOOK) return false;
        return module.isTypeInstalled(address(this), moduleTypeId);
    }

    /*//////////////////////////////////////////////////////////////
                                 OWNERSHIP
    //////////////////////////////////////////////////////////////*/

    /// @notice Two steps; `newOwner` zero stands a pending transfer down.
    function transferOwnership(address newOwner) external onlyOwner {
        pendingOwner = newOwner;
        emit OwnershipTransferStarted(owner, newOwner);
    }

    function acceptOwnership() external {
        if (msg.sender != pendingOwner) revert CustodyAccount__NotPendingOwner();
        emit OwnershipTransferred(owner, msg.sender);
        owner = msg.sender;
        pendingOwner = address(0);
    }

    receive() external payable {}

    /*//////////////////////////////////////////////////////////////
                                 INTERNALS
    //////////////////////////////////////////////////////////////*/

    function _call(address target, uint256 value, bytes calldata data) internal returns (bytes memory ret) {
        bool ok;
        (ok, ret) = target.call{value: value}(data);
        if (!ok) _bubble(ret);
        emit Executed(target, value, data.length >= 4 ? bytes4(data) : bytes4(0));
    }

    function _bubble(bytes memory ret) private pure {
        assembly ("memory-safe") {
            revert(add(ret, 32), mload(ret))
        }
    }
}
