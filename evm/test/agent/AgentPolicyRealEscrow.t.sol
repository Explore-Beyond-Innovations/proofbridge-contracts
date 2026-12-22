// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.34;

import {adIdOf, adSalt} from "../utils/AdIds.sol";
import {ModuleKitHelpers, UserOpData} from "modulekit/ModuleKit.sol";
import {ERC20Mock} from "@openzeppelin/contracts/mocks/token/ERC20Mock.sol";
import {Poseidon2Yul_BLS12_381 as Poseidon2Yul} from "@solidity-mmr/Poseidon2YulBls12381.sol";

import {IAdManager} from "src/interfaces/IAdManager.sol";
import {IEscrow} from "src/interfaces/IEscrow.sol";
import {IVerifier} from "src/interfaces/IVerifier.sol";
import {IMerkleManager} from "src/interfaces/IMerkleManager.sol";
import {IwNativeToken, wNativeToken} from "src/wNativeToken.sol";
import {RouteTiming} from "src/libraries/RouteTiming.sol";
import {OrderHash} from "src/libraries/OrderHash.sol";
import {AgentPolicyCodec} from "src/agent/AgentPolicyCodec.sol";
import {MockVerifier} from "../mocks/MockVerifier.sol";
import {MockKeyRegistry} from "../mocks/MockKeyRegistry.sol";
import {MockRootVerifier} from "../mocks/MockRootVerifier.sol";
import {AgentPolicyBase} from "./AgentPolicyBase.t.sol";
import {statusOf} from "test/utils/OrderStatus.sol";

/// C-26: the agent module against the real `AdManager`, not the stand-in. The account is the ad's
/// maker, the agent's UserOp passes the module and then every check the escrow makes of a lock.
/// Runs on every mount CI covers (ACCOUNT_TYPE = DEFAULT / SAFE / KERNEL / NEXUS).
interface IManaged {
    function setManager(address manager, bool enabled) external;
}

contract AgentPolicyRealEscrowTest is AgentPolicyBase {
    using ModuleKitHelpers for *;

    uint256 internal constant ORDER_CHAIN_ID = 11155111;
    string internal REAL_AD;
    uint256 internal constant AD_FUNDS = 10_000_000;

    IAdManager internal adManager; // the escrows build via-IR and this suite cannot, so it deploys the artifact
    IMerkleManager internal merkleManager;
    ERC20Mock internal adToken;
    address internal admin = makeAddr("escrow-admin");
    address internal orderPortal = makeAddr("order-portal");
    address internal orderToken = makeAddr("order-token");
    address internal adRecipient = makeAddr("ad-recipient");

    function setUp() public override {
        super.setUp();

        merkleManager = IMerkleManager(
            vm.deployCode("MerkleManager.sol:MerkleManager", abi.encode(admin, address(new Poseidon2Yul())))
        );
        adManager = IAdManager(
            vm.deployCode(
                "AdManager.sol:AdManager",
                abi.encode(
                    admin,
                    IVerifier(address(new MockVerifier(true))),
                    IMerkleManager(address(merkleManager)),
                    IwNativeToken(address(new wNativeToken("Wrapped Native Token", "WNATIVE", 18)))
                )
            )
        );
        MockKeyRegistry keys = new MockKeyRegistry();
        keys.set(settlementSigner, true);

        vm.startPrank(admin);
        IManaged(address(merkleManager)).setManager(address(adManager), true);
        adManager.setKeyRegistry(keys);
        adManager.setRootVerifier(ORDER_CHAIN_ID, address(new MockRootVerifier(true)), bytes32(0), "");
        adManager.setRouteTiming(ORDER_CHAIN_ID, RouteTiming.Timing(25 minutes, 1 hours));
        adManager.setPeerEscrow(ORDER_CHAIN_ID, _b32(orderPortal));
        adToken = new ERC20Mock();
        adManager.setTokenRoute(address(adToken), ORDER_CHAIN_ID, _b32(orderToken));
        vm.stopPrank();

        // The account opens its own ad, through its owner's validator.
        adToken.mint(instance.account, AD_FUNDS);
        instance.exec(address(adToken), 0, abi.encodeCall(adToken.approve, (address(adManager), AD_FUNDS)));
        instance.exec(
            address(adManager),
            0,
            abi.encodeCall(
                adManager.createAd,
                (adSalt("real-ad"), address(adToken), AD_FUNDS, ORDER_CHAIN_ID, _b32(adRecipient), settlementSigner)
            )
        );

        REAL_AD = adIdOf(instance.account, "real-ad");

        // Point the agent at the real escrow and the real tokens.
        address[] memory targets = new address[](1);
        targets[0] = address(adManager);
        _asAccount(abi.encodeCall(module.setTargets, (targets, true)));
        _asAccount(abi.encodeCall(module.setAccountLimit, (_b32(address(adToken)), ACCOUNT_CAPACITY, ACCOUNT_REFILL)));
        // No ceiling for the order token: it is only checked for membership, never spent from here.
        _asAccount(abi.encodeCall(module.setAgentPolicy, (agentId, _realPolicy())));
    }

    /// The agent locks for an order on the maker's real ad: the lock lands, the liquidity moves, the
    /// order leaf is appended, and the module debits the agent.
    function test_c26_anAgentLockPassesTheRealAdManager() public {
        IAdManager.OrderParams memory p = _realOrder(100_000, 1);
        _realOp(abi.encodeCall(IAdManager.lockForOrder, (p, uint32(0)))).execUserOps();

        assertEq(
            uint8(statusOf(address(adManager), _hashOf(p))),
            uint8(IEscrow.Status.Open),
            "the order is open on the escrow"
        );
        assertEq(adManager.availableLiquidity(REAL_AD), AD_FUNDS - 100_000, "the ad's liquidity is locked");
        assertEq(merkleManager.getWidth(), 2, "the lock appended its leaf after the genesis entry");
        assertEq(
            module.agentBucket(instance.account, agentId, _b32(address(adToken))).level,
            CAPACITY - 100_000,
            "the agent was debited for it"
        );
    }

    /// The same real escrow, a call the policy does not allow: the agent tries to withdraw the
    /// maker's liquidity. It never reaches the escrow.
    function test_c26_theAgentCannotWithdrawFromTheRealAd() public {
        bytes memory withdraw = abi.encodeCall(IAdManager.withdrawFromAd, (REAL_AD, AD_FUNDS, makeAddr("agent-pocket")));
        UserOpData memory op = _realOp(withdraw);
        instance.expect4337Revert();
        op.execUserOps();
        assertEq(adManager.availableLiquidity(REAL_AD), AD_FUNDS, "the ad is untouched");
        assertEq(adToken.balanceOf(makeAddr("agent-pocket")), 0);
    }

    /// Over the per-order cap on the real escrow: refused by the module, the escrow never sees it.
    function test_c26_overTheCapIsRefusedBeforeTheRealAdManager() public {
        UserOpData memory op =
            _realOp(abi.encodeCall(IAdManager.lockForOrder, (_realOrder(MAX_PER_ORDER + 1, 2), uint32(0))));
        instance.expect4337Revert();
        op.execUserOps();
        assertEq(adManager.availableLiquidity(REAL_AD), AD_FUNDS);
        assertEq(merkleManager.getWidth(), 1, "no leaf: the genesis entry alone");
    }

    /*//////////////////////////////////////////////////////////////
                                HELPERS
    //////////////////////////////////////////////////////////////*/

    function _b32(address a) internal pure returns (bytes32) {
        return bytes32(uint256(uint160(a)));
    }

    function _realOp(bytes memory callData) internal returns (UserOpData memory op) {
        op = instance.getExecOps(address(adManager), 0, callData, address(module));
        op.userOp.signature = _sign(op.userOpHash, agentKey);
    }

    function _realOrder(uint256 amount, uint256 salt) internal view returns (IAdManager.OrderParams memory p) {
        p = IAdManager.OrderParams({
            orderChainToken: _b32(orderToken),
            adChainToken: _b32(address(adToken)),
            amount: amount,
            bridger: bytes32(uint256(0xb1)),
            orderChainId: ORDER_CHAIN_ID,
            srcOrderPortal: _b32(orderPortal),
            orderRecipient: bytes32(uint256(0xb2)),
            adId: REAL_AD,
            adCreator: _b32(instance.account),
            adRecipient: _b32(adRecipient),
            salt: salt,
            orderDecimals: 18,
            adDecimals: 18,
            deadline: block.timestamp + 1 days,
            adSettlementSigner: settlementSigner,
            lpFeeBps: 0,
            protocolFeeBps: 0
        });
    }

    /// The order hash the escrow computes: this chain, this AdManager.
    function _hashOf(IAdManager.OrderParams memory p) internal view returns (bytes32) {
        return OrderHash.digest(
            OrderHash.Order({
                orderChainToken: p.orderChainToken,
                adChainToken: p.adChainToken,
                amount: p.amount,
                bridger: p.bridger,
                orderChainId: p.orderChainId,
                orderPortal: p.srcOrderPortal,
                orderRecipient: p.orderRecipient,
                adChainId: block.chainid,
                adManager: _b32(address(adManager)),
                adId: p.adId,
                adCreator: p.adCreator,
                adRecipient: p.adRecipient,
                salt: p.salt,
                orderDecimals: p.orderDecimals,
                adDecimals: p.adDecimals,
                deadline: p.deadline,
                adSettlementSigner: p.adSettlementSigner,
                lpFeeBps: p.lpFeeBps,
                protocolFeeBps: p.protocolFeeBps
            })
        );
    }

    /// The canonical policy: one lock action, the real ad token with its limits, the real order token.
    function _realPolicy() internal view returns (bytes memory out) {
        out = bytes.concat(
            AgentPolicyCodec.DOMAIN,
            bytes1(AgentPolicyCodec.ACTION_LOCK_FOR_ORDER),
            bytes1(uint8(1)),
            _b32(address(adToken)),
            bytes32(MAX_PER_ORDER),
            bytes32(CAPACITY),
            bytes32(REFILL),
            bytes1(uint8(1)),
            _b32(orderToken)
        );
        out = bytes.concat(out, bytes1(uint8(0)), bytes1(uint8(0)), bytes8(uint64(0)), settlementSigner);
    }
}
