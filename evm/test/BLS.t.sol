// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.34;

import {Test} from "forge-std/Test.sol";
import {stdJson} from "forge-std/StdJson.sol";
import {BLS} from "../src/libraries/BLS.sol";

contract BLSTest is Test {
    using stdJson for string;

    string constant DST_SIG = "BLS_SIG_BLS12381G2_XMD:SHA-256_SSWU_RO_POP_";

    string vectors;

    function setUp() public {
        vectors = vm.readFile("../test-vectors/bls-encodings.json");
    }

    function test_hashToG2_matchesVector() public view {
        bytes memory preimage = vectors.readBytes(".settlement.preimage");
        bytes memory expected = vectors.readBytes(".settlement.msgG2.eip2537");
        assertEq(BLS.hashToG2(preimage, bytes(DST_SIG)), expected);
    }

    function test_singleSignatureVerifies() public view {
        bytes memory msgG2 = vectors.readBytes(".settlement.msgG2.eip2537");
        assertTrue(
            BLS.verifySingle(
                vectors.readBytes(".keys.makerBls.pk.eip2537"), msgG2, vectors.readBytes(".settlement.sigMaker.eip2537")
            )
        );
    }

    function test_aggregateVerifies() public view {
        assertTrue(
            BLS.verifyAggregate(
                vectors.readBytes(".keys.makerBls.pk.eip2537"),
                vectors.readBytes(".keys.bridgerBls.pk.eip2537"),
                vectors.readBytes(".settlement.msgG2.eip2537"),
                vectors.readBytes(".settlement.aggSig.eip2537")
            )
        );
    }

    function test_tamperedMessageFails() public view {
        bytes memory preimage = vectors.readBytes(".settlement.preimage");
        preimage[191] ^= 0x01;
        assertFalse(
            BLS.verifyAggregate(
                vectors.readBytes(".keys.makerBls.pk.eip2537"),
                vectors.readBytes(".keys.bridgerBls.pk.eip2537"),
                BLS.hashToG2(preimage, bytes(DST_SIG)),
                vectors.readBytes(".settlement.aggSig.eip2537")
            )
        );
    }

    function test_singleSigIsNotTheAggregate() public view {
        assertFalse(
            BLS.verifyAggregate(
                vectors.readBytes(".keys.makerBls.pk.eip2537"),
                vectors.readBytes(".keys.bridgerBls.pk.eip2537"),
                vectors.readBytes(".settlement.msgG2.eip2537"),
                vectors.readBytes(".settlement.sigMaker.eip2537")
            )
        );
    }

    /// Two keys that cancel out sum to the identity, which matches an empty signature over any message.
    function test_keysThatCancelOutAreRefused() public view {
        bytes memory pk = vectors.readBytes(".keys.makerBls.pk.eip2537");
        bytes memory msgG2 = vectors.readBytes(".settlement.msgG2.eip2537");
        assertFalse(BLS.verifyAggregate(pk, _negate(pk), msgG2, new bytes(256)));
    }

    /// The same key on both sides is a doubling, not an identity: it verifies against its own signatures.
    function test_theSameKeyTwiceStillVerifies() public view {
        bytes memory pk = vectors.readBytes(".keys.makerBls.pk.eip2537");
        bytes memory sig = vectors.readBytes(".settlement.sigMaker.eip2537");
        (bool ok, bytes memory twice) = BLS.G2_ADD.staticcall(bytes.concat(sig, sig));
        assertTrue(ok);
        assertTrue(BLS.verifyAggregate(pk, pk, vectors.readBytes(".settlement.msgG2.eip2537"), twice));
    }

    function test_aKeyOffTheCurveReverts() public {
        bytes memory pk = vectors.readBytes(".keys.makerBls.pk.eip2537");
        bytes memory bad = bytes.concat(pk);
        bad[127] ^= 0x01;
        vm.expectRevert(BLS.BlsPrecompileFailed.selector);
        this.aggregate(pk, bad);
    }

    function aggregate(bytes memory pkA, bytes memory pkB) external view returns (bool) {
        return BLS.verifyAggregate(pkA, pkB, vectors.readBytes(".settlement.msgG2.eip2537"), new bytes(256));
    }

    function test_expandRefusesWhatItCannotEncode() public {
        assertEq(this.expand(new bytes(255), 8160).length, 8160, "the largest of both");
        vm.expectRevert(BLS.ExpandTooLong.selector);
        this.expand(new bytes(256), 256);
        vm.expectRevert(BLS.ExpandTooLong.selector);
        this.expand(new bytes(43), 8161);
    }

    function expand(bytes memory dst, uint16 len) external pure returns (bytes memory) {
        return BLS.expandMsgXmd("m", dst, len);
    }

    /// (x, p - y) for an EIP-2537 G1 point.
    function _negate(bytes memory pk) private pure returns (bytes memory out) {
        out = bytes.concat(pk);
        bytes memory p = BLS.FP_MODULUS;
        uint256 borrow;
        for (uint256 i = 48; i > 0; i--) {
            uint256 sub = uint8(pk[79 + i]) + borrow;
            uint256 from = uint8(p[i - 1]);
            borrow = from < sub ? 1 : 0;
            out[79 + i] = bytes1(uint8(from + 256 * borrow - sub));
        }
    }
}
