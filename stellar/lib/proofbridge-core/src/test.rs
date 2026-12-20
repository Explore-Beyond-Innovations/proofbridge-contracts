#![cfg(test)]

extern crate std;

// =============================================================================
// EIP-712 Tests
// =============================================================================

mod eip712_tests {
    use crate::eip712::{
        domain_separator_proofbridge, keccak256, DOMAIN_TYPEHASH_MIN, NAME_HASH, ORDER_TYPEHASH,
        VERSION_HASH,
    };

    #[test]
    fn test_keccak256_empty() {
        let hash = keccak256(&[]);
        assert_eq!(
            hex::encode(hash),
            "c5d2460186f7233c927e7db2dcc703c0e500b653ca82273b7bfad8045d85a470"
        );
    }

    #[test]
    fn test_keccak256_hello() {
        let hash = keccak256(b"hello");
        assert_eq!(
            hex::encode(hash),
            "1c8aff950685c2ed4bc3174f3472287b56d9517b9c948127319a09a7a36deac8"
        );
    }

    #[test]
    fn test_domain_typehash() {
        let computed = keccak256(b"EIP712Domain(string name,string version)");
        assert_eq!(computed, DOMAIN_TYPEHASH_MIN);
    }

    #[test]
    fn test_version_hash() {
        let computed = keccak256(b"1");
        assert_eq!(computed, VERSION_HASH);
    }

    #[test]
    fn test_name_hash() {
        let computed = keccak256(b"Proofbridge");
        assert_eq!(computed, NAME_HASH);
    }

    #[test]
    fn test_order_typehash() {
        let type_string = "Order(bytes32 orderChainToken,bytes32 adChainToken,uint256 amount,bytes32 bridger,uint256 orderChainId,bytes32 orderPortal,bytes32 orderRecipient,uint256 adChainId,bytes32 adManager,string adId,bytes32 adCreator,bytes32 adRecipient,uint256 salt,uint8 orderDecimals,uint8 adDecimals,uint256 deadline,bytes32 adSettlementSigner,uint16 lpFeeBps,uint16 protocolFeeBps)";
        let computed = keccak256(type_string.as_bytes());
        assert_eq!(computed, ORDER_TYPEHASH);
    }

    #[test]
    fn test_domain_separator() {
        let domain_sep = domain_separator_proofbridge();
        assert_eq!(domain_sep.len(), 32);
    }
}

// =============================================================================
// Auth Tests
// =============================================================================

mod auth_tests {
    use crate::auth;
    use soroban_sdk::{BytesN, Env};

    #[test]
    fn test_is_zero_bytes32() {
        let env = Env::default();
        let zero = BytesN::from_array(&env, &[0u8; 32]);
        assert!(auth::is_zero_bytes32(&zero));

        let non_zero = BytesN::from_array(&env, &[1u8; 32]);
        assert!(!auth::is_zero_bytes32(&non_zero));

        let mut almost_zero = [0u8; 32];
        almost_zero[31] = 1;
        let almost = BytesN::from_array(&env, &almost_zero);
        assert!(!auth::is_zero_bytes32(&almost));
    }
}

// =============================================================================
// Route timing (2.3e D6)
// =============================================================================

mod timing_tests {
    use crate::timing::{validate, MIN_BUFFER};
    use crate::types::RouteTiming;

    fn t(min_window: u64, buffer: u64, margin: u64, claim_stagger: u64) -> RouteTiming {
        RouteTiming {
            min_window,
            buffer,
            margin,
            claim_stagger,
        }
    }

    #[test]
    fn validation_matrix() {
        assert_eq!(validate(&t(0, MIN_BUFFER - 1, 0, 0)), Err(1));
        assert_eq!(validate(&t(3_600, 3_600, 3_600, 0)), Err(2));
        assert_eq!(validate(&t(1_800, 3_600, 0, 1_800)), Err(4));
        assert_eq!(validate(&t(60, 3_600, 120, 0)), Err(5));
        // The D6 defaults, the smallest legal set, and the stagger switched off with a zero window.
        assert_eq!(validate(&t(3_600, 7_200, 120, 1_800)), Ok(()));
        assert_eq!(validate(&t(0, MIN_BUFFER, 0, 0)), Ok(()));
    }

    /// The margin is at most half the buffer (rounded down), so the bridger keeps half the window.
    #[test]
    fn margin_capped_at_half_the_buffer() {
        assert_eq!(validate(&t(3_600, 3_600, 1_801, 0)), Err(2));
        assert_eq!(validate(&t(3_600, 3_600, 1_800, 0)), Ok(()));
        assert_eq!(validate(&t(3_600, 3_601, 1_801, 0)), Err(2));
    }

    /// Field 3 is retired: no tuple fails with it.
    #[test]
    fn no_field_three() {
        for (mw, b, m, cs) in [
            (0, 7_200, 0, 0),
            (3_600, MIN_BUFFER, 0, 0),
            (0, MIN_BUFFER, 0, 0),
        ] {
            assert_ne!(validate(&t(mw, b, m, cs)), Err(3));
        }
    }
}

// =============================================================================
// Token amounts: u128 to the i128 a token moves
// =============================================================================

mod token_amount_tests {
    use crate::escrow_ops::Fault;
    use crate::token::{to_i128, try_transfer_to_recipient_bytes32};
    use soroban_sdk::{contract, contractimpl, testutils::Address as _, Address, BytesN, Env};

    const MAX: u128 = i128::MAX as u128;

    #[test]
    fn the_limit_is_i128_max_exactly() {
        assert_eq!(to_i128(0), Ok(0));
        assert_eq!(to_i128(MAX), Ok(i128::MAX));
        assert_eq!(to_i128(MAX + 1), Err(Fault::DecimalOverflow));
        assert_eq!(to_i128(u128::MAX), Err(Fault::DecimalOverflow));
    }

    /// Accepts every transfer, whatever the sign.
    #[contract]
    struct YesToken;

    #[contractimpl]
    impl YesToken {
        pub fn transfer(_env: Env, _from: Address, _to: Address, _amount: i128) {}
    }

    #[contract]
    struct Escrow;

    /// `false` turns a trade payout into a claimable credit, so it never blocks a settlement.
    #[test]
    fn a_payout_that_does_not_fit_is_not_sent() {
        let env = Env::default();
        let token = env.register(YesToken, ());
        let token = crate::eip712::address_to_bytes32(&env, &token);
        let w_native = Address::generate(&env);
        let recipient = BytesN::from_array(&env, &[0x11; 32]);
        env.as_contract(&env.register(Escrow, ()), || {
            let pay = |a| try_transfer_to_recipient_bytes32(&env, &token, &w_native, &recipient, a);
            assert!(pay(MAX));
            assert!(!pay(MAX + 1));
            assert!(!pay(u128::MAX));
        });
    }
}

mod bad_input_tests {
    use crate::eip712::{abi_encode_string, keccak256, strkey_payload};
    use soroban_sdk::{Env, String};

    /// Zero means "not set" to several checks, so an address that can't be read must not become it.
    #[test]
    fn an_unreadable_address_is_none_not_zero() {
        let account = stellar_strkey::ed25519::PublicKey([7; 32]).to_string();
        let contract = stellar_strkey::Contract([9; 32]).to_string();
        assert_eq!(strkey_payload(account.as_str()), Some([7; 32]));
        assert_eq!(strkey_payload(contract.as_str()), Some([9; 32]));
        for bad in ["", "G", "C", "BAAA", "GAAAAAAA"] {
            assert_eq!(strkey_payload(bad), None, "{bad}");
        }
    }

    /// A string past the stack buffer used to panic; it hashes like any other.
    #[test]
    fn a_long_string_hashes() {
        let env = Env::default();
        for len in [0usize, 1, 64, 1024, 1025, 5000] {
            let bytes = &[b'a'; 5000][..len];
            let s = String::from_bytes(&env, bytes);
            assert_eq!(abi_encode_string(&s), keccak256(bytes), "{len}");
        }
    }
}

mod ttl_tests {
    use crate::ttl::*;
    use soroban_sdk::testutils::{
        storage::{Instance as _, Persistent as _},
        Ledger as _,
    };
    use soroban_sdk::{contract, Env};

    #[contract]
    struct Holder;

    const DAY: u32 = 17_280;

    /// Mainnet's clocks: a fresh row lives 120 days and nothing lives past 180.
    fn mainnet() -> Env {
        let env = Env::default();
        env.ledger().with_mut(|l| {
            l.min_persistent_entry_ttl = 120 * DAY;
            l.max_entry_ttl = 180 * DAY;
        });
        env
    }

    #[test]
    fn a_setting_reaches_180_days_on_its_first_write_and_an_order_row_keeps_its_120() {
        let env = mainnet();
        env.as_contract(&env.register(Holder, ()), || {
            let rows = env.storage().persistent();
            rows.set(&1u32, &true);
            extend_setting(&env, &1u32);
            assert_eq!(rows.get_ttl(&1u32) / DAY, 179);
            rows.set(&2u32, &true);
            extend_persistent(&env, &2u32);
            assert_eq!(rows.get_ttl(&2u32) / DAY, 119);
            assert_eq!(
                read_setting::<_, bool>(&env, &3u32),
                None,
                "absent is not a trap"
            );
        });
    }

    /// Called once a week, a contract stays awake. It used to be extended only on its last day, so a
    /// call on any other day did nothing.
    #[test]
    fn a_contract_called_every_week_stays_awake() {
        let env = mainnet();
        let id = env.register(Holder, ());
        let left = || env.as_contract(&id, || env.storage().instance().get_ttl()) / DAY;
        let wait = |days: u32| env.ledger().with_mut(|l| l.sequence_number += days * DAY);
        wait(95); // 25 left
        for _ in 0..8 {
            env.as_contract(&id, || extend_instance(&env));
            assert!(left() >= 29, "{} days left after a call", left());
            wait(7);
        }
    }

    /// The caller pays the rent: one call extends a week at most, and the same day's next does not.
    #[test]
    fn one_call_pays_for_a_week_at_most() {
        let env = mainnet();
        let id = env.register(Holder, ());
        let ttl = || env.as_contract(&id, || env.storage().instance().get_ttl());
        env.ledger().with_mut(|l| l.sequence_number += 119 * DAY);
        let before = ttl();
        assert!(before < DAY);
        env.as_contract(&id, || extend_instance(&env));
        assert_eq!(ttl() - before, INSTANCE_MAX_EXTENSION);

        for _ in 0..5 {
            env.as_contract(&id, || extend_instance(&env));
        }
        let full = ttl();
        assert!(full > INSTANCE_LIFETIME_THRESHOLD && full <= INSTANCE_BUMP_AMOUNT);
        env.ledger().with_mut(|l| l.sequence_number += DAY - 2);
        env.as_contract(&id, || extend_instance(&env));
        assert_eq!(ttl(), full - (DAY - 2), "not yet a day old");
    }
}
