// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.34;

import {TwoLegWorld} from "test/utils/TwoLegWorld.sol";

/// The EVM half of the dispute differential harness. Interprets the shared scenario fixture (the SAME
/// steps the Soroban driver interprets) and asserts this implementation's normalized terminal record
/// equals the fixture's: every ending of an objection, on each escrow. Two hand-written
/// implementations, one expected record; a divergence fails one suite by name instead of surfacing as
/// a cross-chain incident. The leg a scenario does not name is opened and left alone.
contract DisputeDifferentialTest is TwoLegWorld {
    string internal constant FIXTURE_SHA256 = "bb829a79ff9050f23e6ac6dcc23b1c39e37b1da78ed8ea6c4cef84acc81afdfa";

    function _fixture() internal view override returns (string memory) {
        return vm.readFile("../test-vectors/dispute-scenarios.json");
    }

    function test_fixturePinMatchesTheFileRead() public view {
        assertEq(
            vm.toString(sha256(bytes(_fixture()))),
            string.concat("0x", FIXTURE_SHA256),
            "dispute-scenarios.json changed without repinning FIXTURE_SHA256"
        );
    }

    function test_t24_differentialScenarios() public {
        string memory v = _fixture();
        uint256 n = vm.parseJsonUint(v, ".counts.scenarios");
        assertGt(n, 0);
        for (uint256 i = 0; i < n; i++) {
            World memory w = _begin(v, i, 0xD15C0);
            _runSteps(v, w);
            string memory e = string.concat(w.at, ".expect.");
            uint256 leg = _leg(v, w.at, w.at);
            assertFalse(vm.parseJsonBool(v, string.concat(e, "disputed")), "every row ends its dispute");
            _assertLeg(
                w,
                leg,
                vm.parseJsonString(v, string.concat(e, "status")),
                vm.parseJsonBool(v, string.concat(e, "nullifierConsumed")),
                vm.parseJsonString(v, string.concat(e, "fundsTo")),
                ""
            );
            _assertLeg(w, 1 - leg, "Open", false, "escrow", " (the other leg)");
            string memory bond = vm.parseJsonString(v, string.concat(e, "bond"));
            _assertBonds(w, leg == AD ? bond : "none", leg == ORDER ? bond : "none");
        }
    }
}
