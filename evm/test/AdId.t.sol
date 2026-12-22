// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.34;

import {Vm} from "forge-std/Vm.sol";
import {AdManagerTest} from "./Admanager.t.sol";
import {IAdManager} from "src/interfaces/IAdManager.sol";
import {IEscrow} from "src/interfaces/IEscrow.sol";
import {AdId} from "src/libraries/AdId.sol";
import {adIdOf, adSalt} from "./utils/AdIds.sol";

/// The ad id comes from the maker and a salt, every ad event shows it, and the chain id keeps its
/// full value in the packed record.
contract AdIdTest is AdManagerTest {
    function _fund(address who) private {
        adToken.mint(who, initAmt);
        vm.prank(who);
        adToken.approve(address(adManager), type(uint256).max);
        keyRegistry.set(_b32(who), true);
    }

    function _route() private {
        vm.startPrank(admin);
        adManager.setPeerEscrow(orderChainId, _b32(orderPortal));
        adManager.setTokenRoute(address(adToken), orderChainId, _b32(orderToken));
        vm.stopPrank();
    }

    function _create(address who, bytes32 salt) private returns (string memory) {
        vm.prank(who);
        return adManager.createAd(salt, address(adToken), initAmt, orderChainId, _b32(adRecipient), _b32(who));
    }

    /// Copying a pending `createAd` used to take the maker's id and make theirs revert.
    function test_copyingThePendingSaltTakesNothing() public {
        _route();
        _fund(maker);
        _fund(nonMaker);
        bytes32 salt = adSalt("pending");
        string memory copied = _create(nonMaker, salt);
        string memory own = _create(maker, salt);
        assertNotEq(copied, own);
        assertEq(own, adIdOf(maker, "pending"), "known before the transaction lands");
        (address owner,,,,,,,,,) = adManager.ads(own);
        assertEq(owner, maker);
    }

    /// The salt stays spent after the ad closes, so a closed ad's id never names a second ad.
    function test_aSpentSaltIsRefusedAlsoAfterClosing() public {
        _route();
        _fund(maker);
        string memory id = _create(maker, adSalt("once"));
        vm.prank(maker);
        adManager.closeAd(id, maker);
        vm.prank(maker);
        vm.expectRevert(IAdManager.AdManager__UsedAdId.selector);
        adManager.createAd(adSalt("once"), address(adToken), initAmt, orderChainId, _b32(adRecipient), _b32(maker));
    }

    /// The same answers as the Stellar test, on the shared vectors.
    function test_idsMatchTheSharedVectors() public view {
        string memory json = vm.readFile("../test-vectors/ad-ids.json");
        uint256 n = vm.parseJsonUint(json, ".count");
        assertGt(n, 3);
        for (uint256 i = 0; i < n; i++) {
            string memory at = string.concat(".vectors[", vm.toString(i), "]");
            bytes32 who = vm.parseJsonBytes32(json, string.concat(at, ".maker"));
            if (uint256(who) >> 160 != 0) continue; // a Stellar maker
            assertEq(
                AdId.derive(address(uint160(uint256(who))), vm.parseJsonBytes32(json, string.concat(at, ".salt"))),
                vm.parseJsonString(json, string.concat(at, ".adId"))
            );
        }
    }

    /// Every ad event ends with the readable id, and its first topic is the id's hash.
    function test_everyAdEventShowsTheId() public {
        _route();
        _fund(maker);
        _fund(maker);
        vm.recordLogs();
        string memory id = _create(maker, adSalt("events"));
        vm.startPrank(maker);
        adManager.fundAd(id, 1 ether);
        adManager.withdrawFromAd(id, 1 ether, maker);
        adManager.setSettlementSigner(id, _b32(maker));
        adManager.setAdOperator(id, other);
        adManager.closeAd(id, maker);
        vm.stopPrank();
        Vm.Log[] memory logs = vm.getRecordedLogs();
        uint256 seen;
        for (uint256 i = 0; i < logs.length; i++) {
            if (logs[i].emitter != address(adManager) || logs[i].topics.length < 2) continue;
            if (logs[i].topics[1] != keccak256(bytes(id))) continue;
            assertTrue(_endsWith(logs[i].data, id), "the id is readable");
            seen++;
        }
        assertEq(seen, 6, "created, funded, withdrawn, signer, operator, closed");
    }

    /// A string is the last ABI tail: its length word, then its bytes padded to a word.
    function _endsWith(bytes memory data, string memory id) private pure returns (bool) {
        bytes memory tail = abi.encode(id);
        uint256 n = tail.length - 32; // drop the offset word
        if (data.length < n) return false;
        for (uint256 i = 0; i < n; i++) {
            if (data[data.length - n + i] != tail[32 + i]) return false;
        }
        return true;
    }

    /// The record keeps 96 bits of chain id: the largest that fits is exact, one more is refused.
    function test_aChainIdAbove96BitsIsRefused() public {
        uint256 largest = type(uint96).max;
        vm.startPrank(admin);
        adManager.setPeerEscrow(largest, _b32(orderPortal));
        adManager.setTokenRoute(address(adToken), largest, _b32(orderToken));
        adManager.setPeerEscrow(largest + 1, _b32(orderPortal));
        adManager.setTokenRoute(address(adToken), largest + 1, _b32(orderToken));
        vm.stopPrank();
        _fund(maker);
        vm.prank(maker);
        vm.expectRevert(abi.encodeWithSelector(IEscrow.Escrow__ChainNotSupported.selector, largest + 1));
        adManager.createAd(adSalt("big"), address(adToken), initAmt, largest + 1, _b32(adRecipient), _b32(maker));
        vm.prank(maker);
        string memory id =
            adManager.createAd(adSalt("big"), address(adToken), initAmt, largest, _b32(adRecipient), _b32(maker));
        (,,, uint96 stored,,,,,,) = adManager.ads(id);
        assertEq(stored, largest);
    }
}
