// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.34;

import {BearerPackageTest} from "./BearerPackage.t.sol";
import {Artifacts, IBLSKeyRegistryFull} from "test/utils/Artifacts.sol";
import {CoSign} from "test/utils/CoSign.sol";
import {IBLSKeyRegistry} from "src/interfaces/IBLSKeyRegistry.sol";
import {BLS} from "src/libraries/BLS.sol";
import {KeyMessages} from "src/libraries/KeyMessages.sol";

/// Step 7: a contract wallet owns a settlement key. The registry asks the wallet
/// `isValidSignature(digest, sig)` (ERC-1271) over the same EIP-712 digest an EOA owner signs.
contract Erc1271OwnerTest is BearerPackageTest {
    bytes4 internal constant MAGIC = 0x1626ba7e;
    uint256 internal constant SK_W0 = 0x7777;
    uint256 internal constant SK_W1 = 0x8888;

    uint256 internal ownerKey;
    Minimal1271Wallet internal wallet;
    bytes32 internal acct;
    uint256 internal homeChain; // kept in storage: `block.chainid` is re-read after a chain switch

    function setUp() public virtual override {
        super.setUp();
        ownerKey = uint256(keccak256("wallet owner"));
        wallet = new Minimal1271Wallet(vm.addr(ownerKey));
        acct = _b32(address(wallet));
        homeChain = block.chainid;
    }

    /*//////////////////////////// helpers ////////////////////////////*/

    function _digest(bytes32 structHash) internal view returns (bytes32) {
        return keccak256(abi.encodePacked(hex"1901", registry.domainSeparator(), structHash));
    }

    function _legsFor(IBLSKeyRegistryFull reg, uint256 nonce)
        internal
        view
        returns (IBLSKeyRegistry.KeyLeg[] memory legs)
    {
        legs = new IBLSKeyRegistry.KeyLeg[](1);
        legs[0] = IBLSKeyRegistry.KeyLeg(block.chainid, _b32(address(reg)), nonce);
    }

    function _legsHashFor(IBLSKeyRegistryFull reg, uint256 nonce) internal view returns (bytes32) {
        return keccak256(
            abi.encodePacked(
                keccak256(abi.encode(KeyMessages.KEY_LEG_TYPEHASH, block.chainid, _b32(address(reg)), nonce))
            )
        );
    }

    /// The owner key's plain signature over the digest: what `Minimal1271Wallet` checks.
    function _sig(uint256 key, bytes32 structHash) internal view returns (bytes memory) {
        (uint8 v, bytes32 r, bytes32 s) = vm.sign(key, _digest(structHash));
        return abi.encodePacked(r, s, v);
    }

    function _auth1271(bytes memory sig, IBLSKeyRegistry.KeyLeg[] memory legs)
        internal
        pure
        returns (IBLSKeyRegistry.OwnerAuth memory a)
    {
        a.scheme = IBLSKeyRegistry.Scheme.Erc1271;
        a.legs = legs;
        a.sig = sig;
    }

    function _registerHash(bytes32 account, IBLSKeyRegistryFull reg, uint256 sk, uint256 nonce, uint64 deadline)
        internal
        view
        returns (bytes32)
    {
        return keccak256(
            abi.encode(KeyMessages.REGISTER_KEY_TYPEHASH, account, _commitment(sk), _legsHashFor(reg, nonce), deadline)
        );
    }

    function _popFor(bytes32 account, IBLSKeyRegistryFull reg, uint256 sk, uint256 nonce)
        internal
        view
        returns (bytes memory)
    {
        bytes memory popMsg =
            bytes.concat(POP_TAG, bytes32(block.chainid), _b32(address(reg)), account, _pk(sk), bytes32(nonce));
        return CoSign.sign(BLS.hashToG2(popMsg, bytes(DST_POP)), sk);
    }

    /// A register call for `account` on `reg`, carrying `sig` under the ERC-1271 scheme.
    function _registerWith(bytes32 account, IBLSKeyRegistryFull reg, uint256 sk, uint256 nonce, bytes memory sig)
        internal
        returns (uint32)
    {
        return _registerCall(account, reg, sk, nonce, sig, false);
    }

    /// The same call, expected to be refused as not the owner's.
    function _registerRefused(bytes32 account, IBLSKeyRegistryFull reg, uint256 sk, uint256 nonce, bytes memory sig)
        internal
    {
        _registerCall(account, reg, sk, nonce, sig, true);
    }

    function _registerCall(
        bytes32 account,
        IBLSKeyRegistryFull reg,
        uint256 sk,
        uint256 nonce,
        bytes memory sig,
        bool refused
    ) private returns (uint32 slot) {
        uint64 deadline = uint64(vm.getBlockTimestamp() + 1 hours);
        IBLSKeyRegistry.OwnerAuth memory auth = _auth1271(sig, _legsFor(reg, nonce));
        bytes memory pk = _pk(sk);
        bytes memory pop = _popFor(account, reg, sk, nonce);
        if (refused) {
            vm.expectRevert(IBLSKeyRegistry.OwnerMismatch.selector);
            reg.register(account, auth, pk, pop, nonce, deadline);
        } else {
            slot = reg.register(account, auth, pk, pop, nonce, deadline);
        }
    }

    /// The honest path: the wallet's owner signs the RegisterKey message for this registry and nonce.
    function _registerWallet(uint256 sk, uint256 nonce) internal returns (uint32) {
        uint64 deadline = uint64(vm.getBlockTimestamp() + 1 hours);
        return
            _registerWith(acct, registry, sk, nonce, _sig(ownerKey, _registerHash(acct, registry, sk, nonce, deadline)));
    }

    function _refused() internal {
        vm.expectRevert(IBLSKeyRegistry.OwnerMismatch.selector);
    }

    /*//////////////////////////// everything an owner can do ////////////////////////////*/

    function test_aContractWalletRegistersAKey() public {
        uint32 slot = _registerWallet(SK_W0, 0);
        assertEq(registry.commitmentAt(acct, slot), _commitment(SK_W0));
        assertTrue(registry.hasUsableSlot(acct));
        assertEq(registry.nonceOf(acct), 1);
    }

    /// Register, shorten, kill, consent to a maker and withdraw it, approve a re-pin, cancel a pending
    /// registration, and leave: every door an owner signature opens, opened by the wallet.
    function test_aContractWalletDoesEverythingAnOwnerCan() public {
        _registerWallet(SK_W0, 0);
        _registerWallet(SK_W1, 1);
        IBLSKeyRegistry.KeyLeg[] memory none = new IBLSKeyRegistry.KeyLeg[](0);

        // Retire: shorten the first key, then kill it.
        uint64 later = uint64(vm.getBlockTimestamp() + 10 days);
        bytes32 h = keccak256(abi.encode(KeyMessages.RETIRE_KEY_TYPEHASH, acct, _commitment(SK_W0), later));
        registry.setValidUntil(acct, _auth1271(_sig(ownerKey, h), none), _commitment(SK_W0), later);
        assertEq(registry.lookup(acct, 0).validUntil, later);
        h = keccak256(abi.encode(KeyMessages.RETIRE_KEY_TYPEHASH, acct, _commitment(SK_W0), uint64(1)));
        registry.setValidUntil(acct, _auth1271(_sig(ownerKey, h), none), _commitment(SK_W0), 1);
        assertEq(registry.lookup(acct, 0).validUntil, 1, "killed");

        // Signer consent: allow a maker, then withdraw it.
        bytes32 m = _b32(maker);
        uint64 deadline = uint64(vm.getBlockTimestamp() + 1 hours);
        h = keccak256(
            abi.encode(KeyMessages.APPROVE_MAKER_TYPEHASH, acct, m, true, _legsHashFor(registry, 0), deadline)
        );
        registry.approveMaker(acct, m, true, _auth1271(_sig(ownerKey, h), _legsFor(registry, 0)), 0, deadline);
        assertTrue(registry.isApprovedMaker(acct, m));
        h = keccak256(
            abi.encode(KeyMessages.APPROVE_MAKER_TYPEHASH, acct, m, false, _legsHashFor(registry, 1), deadline)
        );
        registry.approveMaker(acct, m, false, _auth1271(_sig(ownerKey, h), _legsFor(registry, 1)), 1, deadline);
        assertFalse(registry.isApprovedMaker(acct, m));

        // Re-pin consent for an order.
        bytes32 order = keccak256("an order");
        h = keccak256(
            abi.encode(KeyMessages.REPIN_ORDER_TYPEHASH, acct, order, uint32(0), uint32(1), _legsHashFor(registry, 0))
        );
        registry.approveRepin(acct, order, 0, 1, _auth1271(_sig(ownerKey, h), _legsFor(registry, 0)), 0);
        (uint32 from, uint32 to, uint64 n) = registry.repinApproval(acct, order);
        assertEq(from, 0);
        assertEq(to, 1);
        assertEq(n, 1);

        // Cancel a pending registration: the nonce moves, the keys stay.
        h = keccak256(abi.encode(KeyMessages.CANCEL_PENDING_TYPEHASH, acct, _legsHashFor(registry, 2)));
        registry.cancel(acct, _auth1271(_sig(ownerKey, h), _legsFor(registry, 2)), 2);
        assertEq(registry.nonceOf(acct), 3);
        assertTrue(registry.hasUsableSlot(acct));

        // Leave: every key gone. (Leaving with live keys asks the position guards, so one is wired.)
        address[] memory guards = new address[](1);
        guards[0] = address(adManager);
        vm.prank(admin);
        registry.setPositionGuards(guards);
        h = keccak256(abi.encode(KeyMessages.REVOKE_KEYS_TYPEHASH, acct, _legsHashFor(registry, 3)));
        registry.revoke(acct, _auth1271(_sig(ownerKey, h), _legsFor(registry, 3)), 3);
        assertFalse(registry.hasUsableSlot(acct));
        assertEq(registry.nonceOf(acct), 4);
    }

    /// A wallet that wraps the hash in its own domain and wants two of three owners (the Safe shape).
    function test_aSafeStyleWallet_twoOfThree_registersAndRetires() public {
        uint256[3] memory keys = [uint256(0xA11), uint256(0xB22), uint256(0xC33)];
        SafeStyleWallet safe = new SafeStyleWallet([vm.addr(keys[0]), vm.addr(keys[1]), vm.addr(keys[2])]);
        bytes32 a = _b32(address(safe));
        uint64 deadline = uint64(vm.getBlockTimestamp() + 1 hours);
        bytes32 d = _digest(_registerHash(a, registry, SK_W0, 0, deadline));

        // One owner is not enough.
        _registerRefused(a, registry, SK_W0, 0, _safeSigs(safe, d, keys, 1));
        _registerWith(a, registry, SK_W0, 0, _safeSigs(safe, d, keys, 2));
        assertTrue(registry.hasUsableSlot(a));

        bytes32 h = keccak256(abi.encode(KeyMessages.RETIRE_KEY_TYPEHASH, a, _commitment(SK_W0), uint64(1)));
        registry.setValidUntil(
            a, _auth1271(_safeSigs(safe, _digest(h), keys, 2), new IBLSKeyRegistry.KeyLeg[](0)), _commitment(SK_W0), 1
        );
        assertFalse(registry.hasUsableSlot(a));
    }

    function _safeSigs(SafeStyleWallet safe, bytes32 digest, uint256[3] memory keys, uint256 n)
        internal
        view
        returns (bytes memory sigs)
    {
        bytes32 wrapped = safe.messageHash(digest);
        for (uint256 i = 0; i < n; i++) {
            (uint8 v, bytes32 r, bytes32 s) = vm.sign(keys[i], wrapped);
            sigs = bytes.concat(sigs, abi.encodePacked(r, s, v));
        }
    }

    /*//////////////////////////// what is refused ////////////////////////////*/

    /// Someone else's signature, a signature over another message, and an empty one.
    function test_refused_aSignatureTheWalletDoesNotAccept() public {
        uint64 deadline = uint64(vm.getBlockTimestamp() + 1 hours);
        bytes32 h = _registerHash(acct, registry, SK_W0, 0, deadline);
        _registerRefused(acct, registry, SK_W0, 0, _sig(uint256(keccak256("a stranger")), h));
        _registerRefused(acct, registry, SK_W0, 0, _sig(ownerKey, _registerHash(acct, registry, SK_W1, 0, deadline)));
        _registerRefused(acct, registry, SK_W0, 0, hex"");
        assertEq(registry.nonceOf(acct), 0);
    }

    /// The wallet's owner key cannot act as the wallet under the EOA scheme, and an EOA's signature is
    /// not accepted under the contract scheme.
    function test_refused_theWrongSchemeForTheAccount() public {
        uint64 deadline = uint64(vm.getBlockTimestamp() + 1 hours);
        IBLSKeyRegistry.OwnerAuth memory a =
            _auth1271(_sig(ownerKey, _registerHash(acct, registry, SK_W0, 0, deadline)), _legsFor(registry, 0));
        a.scheme = IBLSKeyRegistry.Scheme.Secp256k1;
        bytes memory pk0 = _pk(SK_W0);
        bytes memory pop0 = _popFor(acct, registry, SK_W0, 0);
        _refused();
        registry.register(acct, a, pk0, pop0, 0, deadline);

        // An account with no code: a plain wallet's own valid signature, sent as a contract's.
        bytes32 eoa = _b32(vm.addr(ownerKey));
        _registerRefused(eoa, registry, SK_W0, 0, _sig(ownerKey, _registerHash(eoa, registry, SK_W0, 0, deadline)));
    }

    /// The account must be an address: 12 zero bytes first. Nothing is called for any other value.
    function test_refused_anAccountThatIsNotAnAddress() public {
        bytes32 high = bytes32(uint256(uint160(address(wallet))) | (1 << 160));
        uint64 deadline = uint64(vm.getBlockTimestamp() + 1 hours);
        vm.expectCall(address(wallet), bytes(""), 0);
        _registerRefused(high, registry, SK_W0, 0, _sig(ownerKey, _registerHash(high, registry, SK_W0, 0, deadline)));
    }

    /// The wallet must have code when it is asked: one whose code is gone no longer owns its keys.
    function test_refused_aWalletWithNoCodeAtCallTime() public {
        _registerWallet(SK_W0, 0);
        vm.etch(address(wallet), hex"");
        uint64 deadline = uint64(vm.getBlockTimestamp() + 1 hours);
        _registerRefused(acct, registry, SK_W1, 1, _sig(ownerKey, _registerHash(acct, registry, SK_W1, 1, deadline)));
    }

    /// Every answer that is not the magic value in a full word.
    function test_refused_everyAnswerButTheMagicValue() public {
        uint64 deadline = uint64(vm.getBlockTimestamp() + 1 hours);
        for (uint256 mode = 0; mode < 8; mode++) {
            AnswerWallet w = new AnswerWallet(mode);
            bytes32 a = _b32(address(w));
            bytes memory sig = _sig(ownerKey, _registerHash(a, registry, SK_W0, 0, deadline));
            if (mode == 0) {
                _registerWith(a, registry, SK_W0, 0, sig); // the control: the magic value, exactly
                assertEq(registry.nonceOf(a), 1);
            } else {
                _registerRefused(a, registry, SK_W0, 0, sig);
                assertEq(registry.nonceOf(a), 0, "nothing was registered");
            }
        }
    }

    /// A precompile is not a wallet: the identity precompile echoes the call and is refused.
    function test_refused_aPrecompileAsTheAccount() public {
        bytes32 a = bytes32(uint256(4));
        uint64 deadline = uint64(vm.getBlockTimestamp() + 1 hours);
        _registerRefused(a, registry, SK_W0, 0, _sig(ownerKey, _registerHash(a, registry, SK_W0, 0, deadline)));
    }

    /*//////////////////////////// replay ////////////////////////////*/

    /// A register signature names one registry, one chain, one nonce and a deadline; it works there, once.
    function test_replay_registerIsBoundToRegistryChainNonceAndDeadline() public {
        IBLSKeyRegistryFull other = IBLSKeyRegistryFull(Artifacts.blsKeyRegistry(admin, "local"));
        uint64 deadline = uint64(vm.getBlockTimestamp() + 1 hours);
        bytes memory sig = _sig(ownerKey, _registerHash(acct, registry, SK_W0, 0, deadline));
        bytes memory pk = _pk(SK_W0);

        // Another registry, same chain, same wallet: the leg does not name it.
        bytes memory popOther = _popFor(acct, other, SK_W0, 0);
        vm.expectRevert(IBLSKeyRegistry.LegMismatch.selector);
        other.register(acct, _auth1271(sig, _legsFor(registry, 0)), pk, popOther, 0, deadline);
        // Re-pointing the leg at the other registry changes the digest the wallet is asked about.
        _refused();
        other.register(acct, _auth1271(sig, _legsFor(other, 0)), pk, popOther, 0, deadline);

        // Another chain, same registry address, same wallet.
        bytes memory pop = _popFor(acct, registry, SK_W0, 0);
        IBLSKeyRegistry.KeyLeg[] memory legs = _legsFor(registry, 0);
        vm.chainId(homeChain + 1);
        vm.expectRevert(IBLSKeyRegistry.LegMismatch.selector);
        registry.register(acct, _auth1271(sig, legs), pk, pop, 0, deadline);
        vm.chainId(homeChain);

        // Past its deadline.
        uint256 snap = vm.snapshotState();
        vm.warp(deadline + 1);
        vm.expectRevert(IBLSKeyRegistry.DeadlineExpired.selector);
        registry.register(acct, _auth1271(sig, legs), pk, pop, 0, deadline);
        vm.revertToState(snap);

        // Here, in time: once.
        registry.register(acct, _auth1271(sig, legs), pk, pop, 0, deadline);
        vm.expectRevert(IBLSKeyRegistry.BadNonce.selector);
        registry.register(acct, _auth1271(sig, legs), pk, pop, 0, deadline);
        vm.expectRevert(IBLSKeyRegistry.LegMismatch.selector);
        registry.register(acct, _auth1271(sig, legs), pk, pop, 1, deadline);
    }

    /// One wallet's signature is not another wallet's: the digest names the account, and each wallet is
    /// asked about its own.
    function test_replay_anotherWalletsSignatureIsNotAccepted() public {
        Minimal1271Wallet second = new Minimal1271Wallet(vm.addr(uint256(keccak256("second owner"))));
        bytes32 a2 = _b32(address(second));
        uint64 deadline = uint64(vm.getBlockTimestamp() + 1 hours);
        // The first wallet's signature, for the second wallet's account.
        _registerRefused(a2, registry, SK_W0, 0, _sig(ownerKey, _registerHash(a2, registry, SK_W0, 0, deadline)));
        // Same owner key on both wallets: a signature naming wallet one does nothing for wallet two.
        Minimal1271Wallet twin = new Minimal1271Wallet(vm.addr(ownerKey));
        bytes32 a3 = _b32(address(twin));
        _registerRefused(a3, registry, SK_W0, 0, _sig(ownerKey, _registerHash(acct, registry, SK_W0, 0, deadline)));
    }

    /// AS DESIGNED, for every owner scheme: a RetireKey names the key and no chain or registry, so one
    /// signed stop ends that key on every registry that holds it. It only ever shortens.
    function test_replay_aRetireNamesNoRegistry_itStopsTheKeyOnEveryRegistry() public {
        IBLSKeyRegistryFull other = IBLSKeyRegistryFull(Artifacts.blsKeyRegistry(admin, "local"));
        _registerWallet(SK_W0, 0);
        uint64 deadline = uint64(vm.getBlockTimestamp() + 1 hours);
        _registerWith(acct, other, SK_W0, 0, _sig(ownerKey, _registerHash(acct, other, SK_W0, 0, deadline)));

        bytes memory stop =
            _sig(ownerKey, keccak256(abi.encode(KeyMessages.RETIRE_KEY_TYPEHASH, acct, _commitment(SK_W0), uint64(1))));
        IBLSKeyRegistry.KeyLeg[] memory none = new IBLSKeyRegistry.KeyLeg[](0);
        registry.setValidUntil(acct, _auth1271(stop, none), _commitment(SK_W0), 1);
        other.setValidUntil(acct, _auth1271(stop, none), _commitment(SK_W0), 1);
        assertFalse(registry.hasUsableSlot(acct));
        assertFalse(other.hasUsableSlot(acct));
        // Filing it again changes nothing: a stop only moves earlier.
        bytes32 commitment = _commitment(SK_W0);
        vm.expectRevert(IBLSKeyRegistry.BadValidUntil.selector);
        registry.setValidUntil(acct, _auth1271(stop, none), commitment, 1);
    }

    /*//////////////////////////// hostile wallets ////////////////////////////*/

    /// A wallet that burns all the gas it is given, one that returns a megabyte, and one that tries to
    /// re-enter the registry: each call fails or passes on its own, the registry's state is untouched
    /// by the failures, and another account registers straight after.
    function test_hostile_walletsCannotCorruptTheRegistryOrBlockOthers() public {
        uint64 deadline = uint64(vm.getBlockTimestamp() + 1 hours);

        GasBurnerWallet burner = new GasBurnerWallet();
        bytes32 a = _b32(address(burner));
        bytes memory sig = _sig(ownerKey, _registerHash(a, registry, SK_W0, 0, deadline));
        bytes memory pk = _pk(SK_W0);
        bytes memory pop = _popFor(a, registry, SK_W0, 0);
        IBLSKeyRegistry.KeyLeg[] memory legs = _legsFor(registry, 0);
        // The wallet eats 63/64 of the call's gas; what is left is enough to refuse cleanly.
        vm.expectRevert(IBLSKeyRegistry.OwnerMismatch.selector);
        registry.register{gas: 3_000_000}(a, _auth1271(sig, legs), pk, pop, 0, deadline);
        assertEq(registry.nonceOf(a), 0);

        // A megabyte of return data that starts with the magic value: only the first word is read.
        HugeAnswerWallet huge = new HugeAnswerWallet(true);
        a = _b32(address(huge));
        uint256 g = gasleft();
        _registerWith(a, registry, SK_W0, 0, hex"");
        uint256 withHuge = g - gasleft();
        assertEq(registry.nonceOf(a), 1);
        // And a megabyte that does not: refused.
        HugeAnswerWallet junk = new HugeAnswerWallet(false);
        _registerRefused(_b32(address(junk)), registry, SK_W0, 0, hex"");

        // Re-entering: the wallet is asked read-only, so its attempt to register from inside fails.
        ReenteringWallet re = new ReenteringWallet(address(registry));
        a = _b32(address(re));
        _registerWith(a, registry, SK_W1, 0, hex"");
        assertEq(registry.nonceOf(a), 1, "exactly one registration: the inner write was refused");

        // Everyone else is untouched.
        g = gasleft();
        _registerWallet(SK_W1, 0);
        uint256 honest = g - gasleft();
        assertTrue(registry.hasUsableSlot(acct));
        // The megabyte costs its sender the wallet's own memory, not a copy into the registry.
        assertLt(withHuge, honest + 2_500_000, "the huge answer was not copied");
    }

    /// No gas cap on the wallet call: a wallet that needs two million gas to answer is still the owner.
    function test_noGasCap_aWalletThatNeedsMillionsOfGasIsStillAsked() public {
        HeavyWallet heavy = new HeavyWallet();
        bytes32 a = _b32(address(heavy));
        uint256 g = gasleft();
        _registerWith(a, registry, SK_W0, 0, hex"");
        assertGt(g - gasleft(), 2_000_000, "the wallet really spent it");
        assertEq(registry.nonceOf(a), 1);
    }

    /*//////////////////////////// EOA, then code (EIP-7702) ////////////////////////////*/

    /// An EOA that later delegates to wallet code keeps its key: the EOA scheme still works for it, and
    /// the contract scheme works too if its code answers. Both are the same person.
    function test_7702_anEoaWithDelegatedCode_bothSchemesAreItsOwn() public {
        uint256 key = uint256(keccak256("7702 owner"));
        address eoa = vm.addr(key);
        bytes32 a = _b32(eoa);
        uint64 deadline = uint64(vm.getBlockTimestamp() + 1 hours);

        // Before any code: the EOA scheme registers; the contract scheme is refused (no code).
        _registerRefused(a, registry, SK_W0, 0, _sig(key, _registerHash(a, registry, SK_W0, 0, deadline)));
        IBLSKeyRegistry.OwnerAuth memory auth =
            _auth1271(_sig(key, _registerHash(a, registry, SK_W0, 0, deadline)), _legsFor(registry, 0));
        auth.scheme = IBLSKeyRegistry.Scheme.Secp256k1;
        registry.register(a, auth, _pk(SK_W0), _popFor(a, registry, SK_W0, 0), 0, deadline);

        // The account delegates to code that accepts its own key's signature.
        vm.signAndAttachDelegation(address(new SelfKeyWallet()), key);
        _registerWith(a, registry, SK_W1, 1, _sig(key, _registerHash(a, registry, SK_W1, 1, deadline)));
        assertEq(registry.nonceOf(a), 2);

        // And its plain signature still works under the EOA scheme.
        bytes32 h = keccak256(abi.encode(KeyMessages.RETIRE_KEY_TYPEHASH, a, _commitment(SK_W0), uint64(1)));
        auth = _auth1271(_sig(key, h), new IBLSKeyRegistry.KeyLeg[](0));
        auth.scheme = IBLSKeyRegistry.Scheme.Secp256k1;
        registry.setValidUntil(a, auth, _commitment(SK_W0), 1);
        assertEq(registry.lookup(a, 0).validUntil, 1);
    }

    /*//////////////////////////// gas ////////////////////////////*/

    function test_gas_registerByContractWalletAgainstByEoa() public {
        uint256 g = gasleft();
        _register(uint256(keccak256("an eoa")), SK_W0);
        uint256 eoa = g - gasleft();
        g = gasleft();
        _registerWallet(SK_W1, 0);
        uint256 contractWallet = g - gasleft();
        emit log_named_uint("register, EOA owner (test helper included)", eoa);
        emit log_named_uint("register, ERC-1271 owner (test helper included)", contractWallet);
        assertLt(contractWallet, eoa + 20_000, "the wallet call costs a few thousand gas, not more");
    }
}

/// A minimal real ERC-1271 wallet: one owner key; the magic value for that key's signature over the hash.
contract Minimal1271Wallet {
    address public immutable owner;

    constructor(address owner_) {
        owner = owner_;
    }

    function isValidSignature(bytes32 hash, bytes calldata sig) external view returns (bytes4) {
        if (sig.length != 65) return 0xffffffff;
        address signer = ecrecover(hash, uint8(sig[64]), bytes32(sig[0:32]), bytes32(sig[32:64]));
        return signer != address(0) && signer == owner ? bytes4(0x1626ba7e) : bytes4(0xffffffff);
    }
}

/// The Safe shape: the hash is wrapped in the wallet's own domain (chain and address), and two of the
/// three owners must have signed it, in ascending owner order.
contract SafeStyleWallet {
    bytes32 private constant DOMAIN_TYPEHASH = keccak256("EIP712Domain(uint256 chainId,address verifyingContract)");
    bytes32 private constant MSG_TYPEHASH = keccak256("SafeMessage(bytes message)");
    mapping(address => bool) public isOwner;

    constructor(address[3] memory owners) {
        for (uint256 i = 0; i < 3; i++) {
            isOwner[owners[i]] = true;
        }
    }

    function messageHash(bytes32 hash) public view returns (bytes32) {
        bytes32 domain = keccak256(abi.encode(DOMAIN_TYPEHASH, block.chainid, address(this)));
        return keccak256(
            abi.encodePacked(hex"1901", domain, keccak256(abi.encode(MSG_TYPEHASH, keccak256(abi.encode(hash)))))
        );
    }

    function isValidSignature(bytes32 hash, bytes calldata sigs) external view returns (bytes4) {
        if (sigs.length != 130) return 0xffffffff;
        bytes32 h = messageHash(hash);
        address a = ecrecover(h, uint8(sigs[64]), bytes32(sigs[0:32]), bytes32(sigs[32:64]));
        address b = ecrecover(h, uint8(sigs[129]), bytes32(sigs[65:97]), bytes32(sigs[97:129]));
        return a != b && isOwner[a] && isOwner[b] ? bytes4(0x1626ba7e) : bytes4(0xffffffff);
    }
}

/// Answers by `mode`: 0 the magic value; 1 revert; 2 four bytes only; 3 the magic value right-aligned;
/// 4 another value; 5 nothing; 6 `true`; 7 a revert whose data is the magic value.
contract AnswerWallet {
    uint256 private immutable MODE;

    constructor(uint256 mode) {
        MODE = mode;
    }

    fallback() external {
        uint256 mode = MODE;
        assembly {
            switch mode
            case 0 {
                mstore(0, shl(224, 0x1626ba7e))
                return(0, 32)
            }
            case 1 { revert(0, 0) }
            case 2 {
                mstore(0, shl(224, 0x1626ba7e))
                return(0, 4)
            }
            case 3 {
                mstore(0, 0x1626ba7e)
                return(0, 32)
            }
            case 4 {
                mstore(0, shl(224, 0x1626ba7f))
                return(0, 32)
            }
            case 5 { return(0, 0) }
            case 7 {
                mstore(0, shl(224, 0x1626ba7e))
                revert(0, 32)
            }
            default {
                mstore(0, 1)
                return(0, 32)
            }
        }
    }
}

/// Burns every unit of gas it is given.
contract GasBurnerWallet {
    fallback() external {
        while (true) {}
    }
}

/// Says yes, after about two million gas of hashing.
contract HeavyWallet {
    function isValidSignature(bytes32 hash, bytes calldata) external view returns (bytes4) {
        uint256 start = gasleft();
        while (start - gasleft() < 2_000_000) {
            hash = keccak256(abi.encode(hash));
        }
        return 0x1626ba7e;
    }
}

/// Returns a megabyte: the magic value first (`good`), or zeros.
contract HugeAnswerWallet {
    bool private immutable GOOD;

    constructor(bool good) {
        GOOD = good;
    }

    fallback() external {
        bool good = GOOD;
        assembly {
            if good { mstore(0, shl(224, 0x1626ba7e)) }
            return(0, 0x100000)
        }
    }
}

/// Asked with an empty signature, it tries to cancel its own pending registration from inside the
/// call (a write it would itself approve), and says yes only if that write was refused.
contract ReenteringWallet {
    address private immutable REGISTRY;

    constructor(address registry) {
        REGISTRY = registry;
    }

    function isValidSignature(bytes32, bytes calldata sig) external returns (bytes4) {
        if (sig.length != 0) return 0x1626ba7e; // the inner question, about the cancel
        IBLSKeyRegistry.OwnerAuth memory a;
        a.scheme = IBLSKeyRegistry.Scheme.Erc1271;
        a.legs = new IBLSKeyRegistry.KeyLeg[](1);
        a.legs[0] = IBLSKeyRegistry.KeyLeg(block.chainid, bytes32(uint256(uint160(REGISTRY))), 0);
        a.sig = hex"01";
        bytes32 self = bytes32(uint256(uint160(address(this))));
        (bool wrote,) = REGISTRY.call(abi.encodeCall(IBLSKeyRegistry.cancel, (self, a, 0)));
        return wrote ? bytes4(0xffffffff) : bytes4(0x1626ba7e);
    }
}

/// EIP-7702 delegate: the account's own key signs for it.
contract SelfKeyWallet {
    function isValidSignature(bytes32 hash, bytes calldata sig) external view returns (bytes4) {
        if (sig.length != 65) return 0xffffffff;
        address signer = ecrecover(hash, uint8(sig[64]), bytes32(sig[0:32]), bytes32(sig[32:64]));
        return signer == address(this) ? bytes4(0x1626ba7e) : bytes4(0xffffffff);
    }
}
