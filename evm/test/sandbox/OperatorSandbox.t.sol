// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.34;

import {adIdOf, adSalt} from "../utils/AdIds.sol";
import {Artifacts, IMerkleManagerFull} from "test/utils/Artifacts.sol";
import {Test, console2} from "forge-std/Test.sol";
import {ERC20Mock} from "@openzeppelin/contracts/mocks/token/ERC20Mock.sol";

import {IAdManager} from "src/interfaces/IAdManager.sol";
import {IVerifier} from "src/interfaces/IVerifier.sol";
import {IMerkleManager} from "src/interfaces/IMerkleManager.sol";
import {IwNativeToken, wNativeToken} from "src/wNativeToken.sol";
import {AdManager} from "src/AdManager.sol";
import {RouteTiming} from "src/libraries/RouteTiming.sol";
import {AgentPolicyCodec} from "src/agent/AgentPolicyCodec.sol";
import {ProofBridgeAgentPolicy} from "src/agent/ProofBridgeAgentPolicy.sol";
import {IAgentPolicyDirect, ProofBridgeCustodyAccount} from "src/agent/ProofBridgeCustodyAccount.sol";
import {CustodyAccountFactory} from "src/agent/CustodyAccountFactory.sol";
import {MockVerifier} from "../mocks/MockVerifier.sol";
import {MockKeyRegistry} from "../mocks/MockKeyRegistry.sol";
import {MockRootVerifier} from "../mocks/MockRootVerifier.sol";

/// SANDBOX: a maker with a wallet ad gets a pod: deploy the account, setAdOperator on the one ad, set the policy. The
/// wallet ad and its funds stay where they are.
contract OperatorSandboxTest is Test {
    uint256 internal constant ORDER_CHAIN_ID = 11155111;
    string internal WALLET_AD;
    uint256 internal constant AD_FUNDS = 10_000_000;
    uint256 internal constant MAX_PER_ORDER = 1_000_000;
    uint256 internal constant CAPACITY = 5_000_000;
    uint256 internal constant REFILL = 10;

    ProofBridgeAgentPolicy internal module;
    CustodyAccountFactory internal factory;
    AdManager internal adManager;
    MockKeyRegistry internal keys;
    ERC20Mock internal adToken;

    address internal admin = makeAddr("escrow-admin");
    address internal orderPortal = makeAddr("order-portal");
    address internal orderToken = makeAddr("order-token");
    address internal adRecipient = makeAddr("ad-recipient");
    address internal owner = makeAddr("maker-wallet");
    address internal pod = makeAddr("pod");
    bytes32 internal signer;
    uint64 internal validUntil;

    function setUp() public {
        module = new ProofBridgeAgentPolicy();
        factory = new CustodyAccountFactory(IAgentPolicyDirect(address(module)));
        IMerkleManagerFull mm = Artifacts.merkleManager(admin, Artifacts.poseidon2());
        adManager = new AdManager(
            admin,
            IVerifier(address(new MockVerifier(true))),
            IMerkleManager(address(mm)),
            IwNativeToken(address(new wNativeToken("Wrapped Native Token", "WNATIVE", 18)))
        );
        keys = new MockKeyRegistry();
        vm.startPrank(admin);
        mm.setManager(address(adManager), true);
        adManager.setKeyRegistry(keys);
        adManager.setRootVerifier(ORDER_CHAIN_ID, address(new MockRootVerifier(true)), bytes32(0), "");
        adManager.setRouteTiming(ORDER_CHAIN_ID, RouteTiming.Timing(25 minutes, 1 hours));
        adManager.setPeerEscrow(ORDER_CHAIN_ID, _b32(orderPortal));
        adToken = new ERC20Mock();
        adManager.setTokenRoute(address(adToken), ORDER_CHAIN_ID, _b32(orderToken));
        vm.stopPrank();

        signer = _b32(owner); // the maker's own wallet key settles (plan 44 D1)
        keys.set(signer, true);
        validUntil = uint64(block.timestamp) + 30 days;

        // The starting point: a plain wallet ad, funded from the wallet.
        adToken.mint(owner, AD_FUNDS);
        vm.startPrank(owner);
        adToken.approve(address(adManager), AD_FUNDS);
        WALLET_AD = adManager.createAd(
            adSalt("wallet-ad"), address(adToken), AD_FUNDS, ORDER_CHAIN_ID, _b32(adRecipient), signer
        );
        vm.stopPrank();
    }

    // ---------------------------------------------------------------- setup

    function _setupOperator() internal returns (ProofBridgeCustodyAccount account) {
        account = _deploy();
        _tx(owner, address(adManager), abi.encodeCall(adManager.setAdOperator, (WALLET_AD, address(account))));
        _setPolicy(account, WALLET_AD);
    }

    function _deploy() internal returns (ProofBridgeCustodyAccount account) {
        address[] memory t = new address[](1);
        t[0] = address(adManager);
        bytes memory ret = _tx(owner, address(factory), abi.encodeCall(factory.deploy, (0, t)));
        account = ProofBridgeCustodyAccount(payable(abi.decode(ret, (address))));
    }

    function _setPolicy(ProofBridgeCustodyAccount account, string memory adId) internal {
        ProofBridgeCustodyAccount.Call[] memory c = new ProofBridgeCustodyAccount.Call[](2);
        c[0] = ProofBridgeCustodyAccount.Call(
            address(module), 0, abi.encodeCall(module.setAccountLimit, (_b32(address(adToken)), CAPACITY, REFILL))
        );
        c[1] = ProofBridgeCustodyAccount.Call(
            address(module), 0, abi.encodeCall(module.setAgentPolicy, (_b32(pod), _policy(adId)))
        );
        _tx(owner, address(account), abi.encodeCall(account.executeBatch, (c)));
    }

    // ---------------------------------------------------------------- what the operator path must still do

    function test_podLocksTheWalletAd_andFundsNeverMoved() public {
        uint256 escrowBefore = adToken.balanceOf(address(adManager));
        ProofBridgeCustodyAccount account = _setupOperator();
        assertEq(adToken.balanceOf(address(adManager)), escrowBefore, "setup moved no funds");

        vm.prank(pod);
        account.executeAsAgent(address(adManager), _lock(_order(WALLET_AD, 100_000, 1)));
        assertEq(adManager.availableLiquidity(WALLET_AD), AD_FUNDS - 100_000, "the pod locked the wallet ad");
        assertEq(module.agentBucket(address(account), _b32(pod), _b32(address(adToken))).level, CAPACITY - 100_000);
        vm.prank(pod);
        uint256 lockGas = gasleft();
        account.executeAsAgent(address(adManager), _lock(_order(WALLET_AD, 100_000, 2)));
        console2.log("pod lock gas (warm, operator path):", lockGas - gasleft());
    }

    function test_policyStillCapsThePod() public {
        ProofBridgeCustodyAccount account = _setupOperator();
        // One unit over the per-order cap: the policy's own refusal, naming the cap.
        bytes memory overCap = _lock(_order(WALLET_AD, MAX_PER_ORDER + 1, 3));
        vm.prank(pod);
        vm.expectRevert(_refusal(ProofBridgeAgentPolicy.Refusal.OverPerOrderCap));
        account.executeAsAgent(address(adManager), overCap);
        // A withdrawal is not an action the pod has at all.
        vm.prank(pod);
        vm.expectRevert(_refusal(ProofBridgeAgentPolicy.Refusal.ActionNotAllowed));
        account.executeAsAgent(
            address(adManager), abi.encodeCall(IAdManager.withdrawFromAd, (WALLET_AD, AD_FUNDS, pod))
        );
        assertEq(adManager.availableLiquidity(WALLET_AD), AD_FUNDS, "nothing moved");
    }

    function _refusal(ProofBridgeAgentPolicy.Refusal reason) private pure returns (bytes memory) {
        return abi.encodeWithSelector(ProofBridgeAgentPolicy.AgentPolicy__RefusedAtExecution.selector, 0, reason);
    }

    function test_operatorPayoutsGoToTheMakerOnly() public {
        ProofBridgeCustodyAccount account = _setupOperator();
        address elsewhere = makeAddr("elsewhere");
        vm.prank(owner); // the owner drives its account, which is the operator
        account.execute(address(adManager), 0, abi.encodeCall(adManager.withdrawFromAd, (WALLET_AD, 1_000, elsewhere)));
        assertEq(adToken.balanceOf(elsewhere), 0, "not to the address named");
        assertEq(adToken.balanceOf(owner), 1_000, "to the maker's wallet");
    }

    /// F3: an operator's close pays the remainder to the maker, whatever `to` it names.
    function test_operatorClosePaysTheMakerOnly() public {
        ProofBridgeCustodyAccount account = _setupOperator();
        address elsewhere = makeAddr("elsewhere");
        uint256 before = adToken.balanceOf(owner);
        vm.prank(owner);
        account.execute(address(adManager), 0, abi.encodeCall(adManager.closeAd, (WALLET_AD, elsewhere)));
        assertEq(adToken.balanceOf(elsewhere), 0, "not to the address named");
        assertEq(adToken.balanceOf(owner) - before, AD_FUNDS, "the remainder to the maker's wallet");
    }

    /// CR-4: an operator naming no recipient still pays the maker; the maker naming none is refused.
    function test_operatorZeroRecipientPaysTheMaker() public {
        ProofBridgeCustodyAccount account = _setupOperator();
        uint256 before = adToken.balanceOf(owner);
        vm.prank(owner);
        account.execute(address(adManager), 0, abi.encodeCall(adManager.withdrawFromAd, (WALLET_AD, 1_000, address(0))));
        assertEq(adToken.balanceOf(owner) - before, 1_000, "withdraw to the maker");
        vm.prank(owner);
        account.execute(address(adManager), 0, abi.encodeCall(adManager.closeAd, (WALLET_AD, address(0))));
        assertEq(adToken.balanceOf(owner) - before, AD_FUNDS, "close to the maker");
    }

    function test_makerZeroRecipientIsRefused() public {
        vm.startPrank(owner);
        vm.expectRevert(IAdManager.AdManager__RecipientZero.selector);
        adManager.withdrawFromAd(WALLET_AD, 1_000, address(0));
        vm.expectRevert(IAdManager.AdManager__RecipientZero.selector);
        adManager.closeAd(WALLET_AD, address(0));
        vm.stopPrank();
    }

    /// F1: an operator's fund, withdraw and close are logged under the ad's maker, as on Soroban.
    function test_operatorActionsLogTheMaker() public {
        ProofBridgeCustodyAccount account = _setupOperator();
        adToken.mint(address(account), 500);
        vm.prank(owner);
        account.execute(address(adToken), 0, abi.encodeCall(adToken.approve, (address(adManager), 500)));

        vm.expectEmit(true, true, false, true, address(adManager));
        emit IAdManager.AdFunded(WALLET_AD, owner, 500, AD_FUNDS + 500, WALLET_AD);
        vm.prank(owner);
        account.execute(address(adManager), 0, abi.encodeCall(adManager.fundAd, (WALLET_AD, 500)));

        vm.expectEmit(true, true, false, true, address(adManager));
        emit IAdManager.AdWithdrawn(WALLET_AD, owner, 1_000, AD_FUNDS - 500, WALLET_AD);
        vm.prank(owner);
        account.execute(address(adManager), 0, abi.encodeCall(adManager.withdrawFromAd, (WALLET_AD, 1_000, owner)));

        vm.expectEmit(true, true, false, true, address(adManager));
        emit IAdManager.AdClosed(WALLET_AD, owner, WALLET_AD);
        vm.prank(owner);
        account.execute(address(adManager), 0, abi.encodeCall(adManager.closeAd, (WALLET_AD, owner)));
    }

    /// F2: naming and clearing an operator are logged.
    function test_setAdOperatorIsLogged() public {
        address op = makeAddr("operator");
        vm.expectEmit(true, false, false, true, address(adManager));
        emit IAdManager.AdOperatorSet(WALLET_AD, op, WALLET_AD);
        vm.prank(owner);
        adManager.setAdOperator(WALLET_AD, op);

        vm.expectEmit(true, false, false, true, address(adManager));
        emit IAdManager.AdOperatorSet(WALLET_AD, address(0), WALLET_AD);
        vm.prank(owner);
        adManager.setAdOperator(WALLET_AD, address(0));
    }

    function test_operatorCannotChangeTheSigner() public {
        ProofBridgeCustodyAccount account = _setupOperator();
        keys.set(_b32(pod), true);
        keys.approve(_b32(pod), _b32(owner), true); // a valid key: only the maker check can stop it
        vm.prank(owner);
        vm.expectRevert(IAdManager.AdManager__NotMaker.selector);
        account.execute(address(adManager), 0, abi.encodeCall(adManager.setSettlementSigner, (WALLET_AD, _b32(pod))));
    }

    function test_clearingTheOperatorStopsThePod() public {
        ProofBridgeCustodyAccount account = _setupOperator();
        vm.prank(owner);
        adManager.setAdOperator(WALLET_AD, address(0));
        vm.prank(pod);
        vm.expectRevert(IAdManager.AdManager__NotMaker.selector);
        account.executeAsAgent(address(adManager), _lock(_order(WALLET_AD, 100_000, 4)));
    }

    /// Only the ad's maker names its operator; nobody else can name themselves.
    function test_onlyTheMakerNamesTheAdsOperator() public {
        address stranger = makeAddr("stranger");
        vm.prank(stranger);
        vm.expectRevert(IAdManager.AdManager__NotMaker.selector);
        adManager.setAdOperator(WALLET_AD, stranger);
        vm.prank(stranger);
        vm.expectRevert(IAdManager.AdManager__NotMaker.selector);
        adManager.withdrawFromAd(WALLET_AD, 1, stranger);
    }

    /// The operator is scoped to the ad record: the same wallet's other ad is out of its reach.
    function test_operatorReachesOnlyItsOwnAd() public {
        string memory handRun = adIdOf(owner, "hand-run-ad");
        adToken.mint(owner, AD_FUNDS);
        vm.startPrank(owner);
        adToken.approve(address(adManager), AD_FUNDS);
        adManager.createAd(adSalt("hand-run-ad"), address(adToken), AD_FUNDS, ORDER_CHAIN_ID, _b32(adRecipient), signer);
        vm.stopPrank();
        ProofBridgeCustodyAccount account = _setupOperator();
        // the policy now names the other ad, so only the AdManager's per-ad check stands between the pod and it
        _setPolicy(account, handRun);
        vm.prank(pod);
        vm.expectRevert(IAdManager.AdManager__NotMaker.selector);
        account.executeAsAgent(address(adManager), _lock(_order(handRun, 100_000, 7)));
        vm.prank(address(account));
        vm.expectRevert(IAdManager.AdManager__NotMaker.selector);
        adManager.withdrawFromAd(handRun, 1, owner);
        // its own ad still works, under a policy naming it
        _setPolicy(account, WALLET_AD);
        vm.prank(pod);
        account.executeAsAgent(address(adManager), _lock(_order(WALLET_AD, 100_000, 8)));
    }

    // ---------------------------------------------------------------- helpers

    function _tx(address from, address to, bytes memory data) internal returns (bytes memory ret) {
        vm.prank(from);
        bool ok;
        (ok, ret) = to.call(data);
        require(ok, "setup call failed");
    }

    function _order(string memory adId, uint256 amount, uint256 salt)
        internal
        view
        returns (IAdManager.OrderParams memory)
    {
        return IAdManager.OrderParams({
            orderChainToken: _b32(orderToken),
            adChainToken: _b32(address(adToken)),
            amount: amount,
            bridger: bytes32(uint256(0xb1)),
            orderChainId: ORDER_CHAIN_ID,
            srcOrderPortal: _b32(orderPortal),
            orderRecipient: bytes32(uint256(0xb2)),
            adId: adId,
            adCreator: _b32(owner), // the wallet stays the ad's maker
            adRecipient: _b32(adRecipient),
            salt: salt,
            orderDecimals: 18,
            adDecimals: 18,
            deadline: block.timestamp + 1 days,
            adSettlementSigner: signer,
            lpFeeBps: 0,
            protocolFeeBps: 0
        });
    }

    function _lock(IAdManager.OrderParams memory p) internal pure returns (bytes memory) {
        return abi.encodeCall(IAdManager.lockForOrder, (p, uint32(0)));
    }

    function _policy(string memory adId) internal view returns (bytes memory) {
        bytes memory ad = bytes(adId);
        bytes memory tokens = bytes.concat(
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
        return bytes.concat(
            tokens, bytes1(uint8(1)), bytes1(uint8(1)), bytes2(uint16(ad.length)), ad, bytes8(validUntil), signer
        );
    }

    function _b32(address a) internal pure returns (bytes32) {
        return bytes32(uint256(uint160(a)));
    }
}
