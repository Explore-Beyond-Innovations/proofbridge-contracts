// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.34;

import {TwoLegWorld} from "test/utils/TwoLegWorld.sol";

/// The EVM half of the JOINT-outcome sweep. Both legs of one logical trade live in one world: the
/// AdManager (the maker's lock) and the OrderPortal (the bridger's deposit), each with its own refund
/// request, objection and extension. Every scenario asserts one normalized joint terminal record
/// from the shared fixture, and conservation rides every scenario as the epilogue.
///
/// No step reads the other chain. A leg ends by a co-signed unlock (before the deadline or inside a
/// granted extension) or by its own clock, and no termination appends a leaf.
contract JointOutcomesTest is TwoLegWorld {
    string internal constant FIXTURE_SHA256 = "6bb530e404b1f71375c42a68c044ec47dd1ab08ad1953dc57a2fb6b3701e3156";

    function _fixture() internal view override returns (string memory) {
        return vm.readFile("../test-vectors/joint-outcomes-two-clock.json");
    }

    /// The fixture is shared with the Soroban driver: a silent edit must fail here.
    function test_fixturePinMatchesTheFileRead() public view {
        assertEq(
            vm.toString(sha256(bytes(_fixture()))),
            string.concat("0x", FIXTURE_SHA256),
            "joint-outcomes-two-clock.json changed without repinning FIXTURE_SHA256"
        );
    }

    function test_jointOutcomeSweep() public {
        string memory v = _fixture();
        uint256 n = vm.parseJsonUint(v, ".counts.scenarios");
        assertGt(n, 0);
        for (uint256 i = 0; i < n; i++) {
            World memory w = _begin(v, i, 0xC0FFEE);
            _runSteps(v, w);
            string memory e = string.concat(w.at, ".expect.");
            _assertLeg(
                w,
                AD,
                vm.parseJsonString(v, string.concat(e, "adStatus")),
                vm.parseJsonBool(v, string.concat(e, "adUnlockNullifierConsumed")),
                vm.parseJsonString(v, string.concat(e, "adFundsTo")),
                " (ad leg)"
            );
            _assertLeg(
                w,
                ORDER,
                vm.parseJsonString(v, string.concat(e, "orderStatus")),
                vm.parseJsonBool(v, string.concat(e, "orderUnlockNullifierConsumed")),
                vm.parseJsonString(v, string.concat(e, "orderFundsTo")),
                " (order leg)"
            );
            _assertBonds(
                w,
                vm.parseJsonString(v, string.concat(e, "adBond")),
                vm.parseJsonString(v, string.concat(e, "orderBond"))
            );
        }
    }
}
