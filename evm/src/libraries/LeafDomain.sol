// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.34;

/**
 * @title LeafDomain
 * @notice What an MMR leaf records: `leaf = poseidon2(orderHash % r, domain)`, and the deposit
 *         circuit's last public input. ORDER/AD are the two deposits, named for the side the leaf is
 *         unlocked on. Always a contract constant, never calldata. Mirrors `Side` in proofbridge-mmr.
 *         Domains 2 to 5 were the event leaves (cancel, settled, registered, forfeit) of the one-clock
 *         design; nothing appends or reads them now, and the numbers are not reused.
 */
library LeafDomain {
    uint256 internal constant ORDER = 0;
    uint256 internal constant AD = 1;
}
