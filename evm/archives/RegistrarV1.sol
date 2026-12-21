// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.34;
// RETIRED (v1): kept for reference, not built. Proof-carried key registration read the notary; keys are now
// registered directly on each chain. See internal-docs/t3/research/notary-retirement-plan.md.

import {EIP712} from "@openzeppelin/contracts/utils/cryptography/EIP712.sol";
import {SignatureChecker} from "@openzeppelin/contracts/utils/cryptography/SignatureChecker.sol";
import {IMerkleManager} from "./interfaces/IMerkleManager.sol";
import {IRegistrar} from "./interfaces/IRegistrar.sol";
import {AddressCast} from "./libraries/AddressCast.sol";
import {LeafDomain} from "./libraries/LeafDomain.sol";
import {RegistrationSubject} from "./libraries/RegistrationSubject.sol";

/**
 * @title Registrar (Proofbridge)
 * @author Proofbridge
 * @custom:security-contact security@proofbridge.xyz
 * @notice The home-chain half of proof-carried registration (2.1b, contracts/proof-carried-registration).
 *         A keyless account (a Safe, a 4337 wallet) cannot sign a registration for the other chain,
 *         so it approves one *here*, under its own authorization, and the registrar appends a
 *         `REGISTERED` leaf to the home MMR. The foreign registry then accepts the key on an
 *         inclusion proof of that leaf against an anchored home-chain root. Nothing consumes the
 *         leaves until the registry's flag is turned on (T3).
 * @dev Authorization is the account's own: a direct call (`msg.sender` is the account, so its auth
 *      logic already ran) or a signature over the EIP-712 `RegistrationLeaf` — EIP-1271 for a
 *      contract account, ecrecover for an EOA. The leaf is the message the account consents to, so it
 *      names the destination like every registry digest does (`RegistrationSubject`): one leaf, one
 *      registry. `epoch` is caller-chosen but strictly increasing per account, so a relayed signature
 *      lands once, the direct path cannot append duplicates, and an account's leaves are totally ordered
 *      for the registration-leaf monitor.
 */
contract Registrar is IRegistrar, EIP712 {
    using AddressCast for address;
    using AddressCast for bytes32;

    /*//////////////////////////////////////////////////////////////
                               CONSTANTS
    //////////////////////////////////////////////////////////////*/

    bytes32 public constant REGISTRATION_LEAF_TYPEHASH = keccak256(
        "RegistrationLeaf(bytes32 account32,bytes32 blsCommitment,uint64 epoch,uint256 dstChainId,bytes32 dstRegistryId)"
    );

    /*//////////////////////////////////////////////////////////////
                                 STATE
    //////////////////////////////////////////////////////////////*/

    /// @notice The home chain's MMR; the registrar is one of its managers (`setManager`).
    IMerkleManager public immutable i_merkleManager;

    /// @notice The lowest epoch the account's next leaf may carry; each leaf raises it past its own.
    mapping(bytes32 => uint64) public nextEpoch;

    /*//////////////////////////////////////////////////////////////
                                 EVENTS
    //////////////////////////////////////////////////////////////*/

    /*//////////////////////////////////////////////////////////////
                                 ERRORS
    //////////////////////////////////////////////////////////////*/

    /*//////////////////////////////////////////////////////////////
                              CONSTRUCTOR
    //////////////////////////////////////////////////////////////*/

    constructor(IMerkleManager merkleManager) EIP712("ProofBridge Registrar", "1") {
        if (address(merkleManager) == address(0)) revert Registrar__ZeroAddress();
        i_merkleManager = merkleManager;
    }

    /*//////////////////////////////////////////////////////////////
                                REGISTER
    //////////////////////////////////////////////////////////////*/

    /**
     * @notice Append the registration leaf for `account32` after the account's own authorization.
     * @param epoch Caller-chosen, at least {nextEpoch}; the leaf raises it to `epoch + 1`.
     * @param dstChainId The chain of the registry this leaf registers on.
     * @param dstRegistryId That registry's 32-byte id (its address, left-padded, on EVM).
     * @param sig Empty for a direct call by the account; otherwise an EIP-712 signature over
     *        {leafDigest} — EIP-1271 for a contract account, ecrecover for an EOA.
     * @return subject The leaf's subject, {subjectOf}.
     */
    function registerLeaf(
        bytes32 account32,
        bytes32 blsCommitment,
        uint64 epoch,
        uint256 dstChainId,
        bytes32 dstRegistryId,
        bytes calldata sig
    ) external returns (bytes32 subject) {
        uint64 next = nextEpoch[account32];
        if (epoch < next) revert Registrar__StaleEpoch(next, epoch);

        if (sig.length == 0) {
            if (msg.sender.toBytes32() != account32) revert Registrar__NotAccount();
        } else {
            address account = account32.toAddressChecked();
            bytes32 digest = leafDigest(account32, blsCommitment, epoch, dstChainId, dstRegistryId);
            if (!SignatureChecker.isValidSignatureNow(account, digest, sig)) revert Registrar__BadAuth();
        }
        nextEpoch[account32] = epoch + 1;

        subject = RegistrationSubject.subject(dstChainId, dstRegistryId, account32, blsCommitment, epoch);
        i_merkleManager.appendOrderHash(subject, LeafDomain.REGISTERED);
        emit RegistrationLeaf(account32, blsCommitment, epoch, dstChainId, dstRegistryId, subject);
    }

    /*//////////////////////////////////////////////////////////////
                                 VIEWS
    //////////////////////////////////////////////////////////////*/

    /// @notice The leaf subject both chains derive; see `RegistrationSubject`.
    function subjectOf(
        bytes32 account32,
        bytes32 blsCommitment,
        uint64 epoch,
        uint256 dstChainId,
        bytes32 dstRegistryId
    ) external pure returns (bytes32) {
        return RegistrationSubject.subject(dstChainId, dstRegistryId, account32, blsCommitment, epoch);
    }

    /// @notice The EIP-712 digest a relayed registration signs.
    function leafDigest(
        bytes32 account32,
        bytes32 blsCommitment,
        uint64 epoch,
        uint256 dstChainId,
        bytes32 dstRegistryId
    ) public view returns (bytes32) {
        return _hashTypedDataV4(
            keccak256(
                abi.encode(REGISTRATION_LEAF_TYPEHASH, account32, blsCommitment, epoch, dstChainId, dstRegistryId)
            )
        );
    }
}
