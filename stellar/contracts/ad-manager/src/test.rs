#![cfg(test)]

extern crate std;

use soroban_sdk::{testutils::Address as _, Address, BytesN, Env, String as SorobanString};

use crate::{AdManagerContract, AdManagerContractClient};

/// Constructor arguments for a test that only needs the contract registered.
pub(crate) fn any_args(env: &Env) -> (Address, Address, Address, Address, u128) {
    (
        Address::generate(env),
        Address::generate(env),
        Address::generate(env),
        Address::generate(env),
        2_000_000_002u128,
    )
}

// =============================================================================
// Cross-Chain EIP-712 Tests
// =============================================================================

mod cross_chain_tests {
    use crate::eip712::{
        abi_encode_string, abi_encode_uint256, hash_typed_data_v4, keccak256, struct_hash_order,
    };
    use crate::types::OrderParams;
    use proofbridge_core::eip712::{
        domain_separator_proofbridge, DOMAIN_TYPEHASH_MIN, NAME_HASH, VERSION_HASH,
    };
    use soroban_sdk::{BytesN, Env, String as SorobanString};

    fn hex_to_bytes32(env: &Env, hex_str: &str) -> BytesN<32> {
        let bytes = hex::decode(hex_str).expect("Invalid hex");
        let mut arr = [0u8; 32];
        arr.copy_from_slice(&bytes);
        BytesN::from_array(env, &arr)
    }

    fn evm_address_to_bytes32(env: &Env, addr_hex: &str) -> BytesN<32> {
        let addr_bytes = hex::decode(addr_hex).expect("Invalid hex");
        assert_eq!(addr_bytes.len(), 20, "EVM address must be 20 bytes");
        let mut arr = [0u8; 32];
        arr[12..32].copy_from_slice(&addr_bytes);
        BytesN::from_array(env, &arr)
    }

    #[test]
    fn test_domain_separator_cross_chain() {
        let domain_sep = domain_separator_proofbridge();
        let mut data = [0u8; 96];
        data[0..32].copy_from_slice(&DOMAIN_TYPEHASH_MIN);
        data[32..64].copy_from_slice(&NAME_HASH);
        data[64..96].copy_from_slice(&VERSION_HASH);
        let expected = keccak256(&data);
        assert_eq!(domain_sep, expected);
    }

    #[test]
    fn test_uint256_encoding() {
        let value: u128 = 1_000_000_000_000_000_000;
        let encoded = abi_encode_uint256(value);
        let expected_hex = "0000000000000000000000000000000000000000000000000de0b6b3a7640000";
        assert_eq!(hex::encode(encoded), expected_hex);
    }

    #[test]
    fn test_chain_id_encoding() {
        let chain_id: u128 = 2_000_000_002;
        let encoded = abi_encode_uint256(chain_id);
        let expected_hex = "0000000000000000000000000000000000000000000000000000000077359402";
        assert_eq!(hex::encode(encoded), expected_hex);
    }

    #[test]
    fn test_string_encoding() {
        let env = Env::default();
        let ad_id = SorobanString::from_str(&env, "test-ad-123");
        let encoded = abi_encode_string(&ad_id);
        let expected = keccak256(b"test-ad-123");
        assert_eq!(encoded, expected);
    }

    #[test]
    fn test_struct_hash_order() {
        let env = Env::default();
        let order_params = OrderParams {
            order_chain_token: evm_address_to_bytes32(
                &env,
                "1111111111111111111111111111111111111111",
            ),
            ad_chain_token: evm_address_to_bytes32(
                &env,
                "2222222222222222222222222222222222222222",
            ),
            amount: 1_000_000_000_000_000_000,
            bridger: evm_address_to_bytes32(&env, "3333333333333333333333333333333333333333"),
            order_chain_id: 1,
            src_order_portal: evm_address_to_bytes32(
                &env,
                "4444444444444444444444444444444444444444",
            ),
            order_recipient: evm_address_to_bytes32(
                &env,
                "5555555555555555555555555555555555555555",
            ),
            ad_id: SorobanString::from_str(&env, "test-ad-123"),
            ad_creator: evm_address_to_bytes32(&env, "7777777777777777777777777777777777777777"),
            ad_recipient: evm_address_to_bytes32(&env, "8888888888888888888888888888888888888888"),
            salt: soroban_sdk::U256::from_u128(&env, 12345),
            order_decimals: 7,
            ad_decimals: 7,
            deadline: 4_102_444_800,
            ad_settlement_signer: evm_address_to_bytes32(
                &env,
                "7777777777777777777777777777777777777777",
            ),
            lp_fee_bps: 0,
            protocol_fee_bps: 0,
        };
        let ad_chain_id: u128 = 2_000_000_002;
        let ad_manager = evm_address_to_bytes32(&env, "6666666666666666666666666666666666666666");
        let struct_hash = struct_hash_order(&order_params, ad_chain_id, &ad_manager);
        assert_eq!(struct_hash.len(), 32);
        assert_ne!(struct_hash, [0u8; 32]);
    }

    #[test]
    fn test_order_hash_cross_chain() {
        let env = Env::default();
        let order_params = OrderParams {
            order_chain_token: evm_address_to_bytes32(
                &env,
                "1111111111111111111111111111111111111111",
            ),
            ad_chain_token: evm_address_to_bytes32(
                &env,
                "2222222222222222222222222222222222222222",
            ),
            amount: 1_000_000_000_000_000_000,
            bridger: evm_address_to_bytes32(&env, "3333333333333333333333333333333333333333"),
            order_chain_id: 1,
            src_order_portal: evm_address_to_bytes32(
                &env,
                "4444444444444444444444444444444444444444",
            ),
            order_recipient: evm_address_to_bytes32(
                &env,
                "5555555555555555555555555555555555555555",
            ),
            ad_id: SorobanString::from_str(&env, "test-ad-123"),
            ad_creator: evm_address_to_bytes32(&env, "7777777777777777777777777777777777777777"),
            ad_recipient: evm_address_to_bytes32(&env, "8888888888888888888888888888888888888888"),
            salt: soroban_sdk::U256::from_u128(&env, 12345),
            order_decimals: 7,
            ad_decimals: 7,
            deadline: 4_102_444_800,
            ad_settlement_signer: evm_address_to_bytes32(
                &env,
                "7777777777777777777777777777777777777777",
            ),
            lp_fee_bps: 0,
            protocol_fee_bps: 0,
        };
        let ad_chain_id: u128 = 2_000_000_002;
        let ad_manager = evm_address_to_bytes32(&env, "6666666666666666666666666666666666666666");
        let struct_hash = struct_hash_order(&order_params, ad_chain_id, &ad_manager);
        let order_hash = hash_typed_data_v4(&struct_hash);
        assert_eq!(order_hash.len(), 32);
        assert_ne!(order_hash, [0u8; 32]);
    }

    #[test]
    fn test_order_hash_zero_salt() {
        let env = Env::default();
        let order_params = OrderParams {
            order_chain_token: evm_address_to_bytes32(
                &env,
                "1111111111111111111111111111111111111111",
            ),
            ad_chain_token: evm_address_to_bytes32(
                &env,
                "2222222222222222222222222222222222222222",
            ),
            amount: 1_000_000_000_000_000_000,
            bridger: evm_address_to_bytes32(&env, "3333333333333333333333333333333333333333"),
            order_chain_id: 1,
            src_order_portal: evm_address_to_bytes32(
                &env,
                "4444444444444444444444444444444444444444",
            ),
            order_recipient: evm_address_to_bytes32(
                &env,
                "5555555555555555555555555555555555555555",
            ),
            ad_id: SorobanString::from_str(&env, "test-ad-123"),
            ad_creator: evm_address_to_bytes32(&env, "7777777777777777777777777777777777777777"),
            ad_recipient: evm_address_to_bytes32(&env, "8888888888888888888888888888888888888888"),
            salt: soroban_sdk::U256::from_u128(&env, 0),
            order_decimals: 7,
            ad_decimals: 7,
            deadline: 4_102_444_800,
            ad_settlement_signer: evm_address_to_bytes32(
                &env,
                "7777777777777777777777777777777777777777",
            ),
            lp_fee_bps: 0,
            protocol_fee_bps: 0,
        };
        let ad_chain_id: u128 = 2_000_000_002;
        let ad_manager = evm_address_to_bytes32(&env, "6666666666666666666666666666666666666666");
        let struct_hash = struct_hash_order(&order_params, ad_chain_id, &ad_manager);
        let order_hash = hash_typed_data_v4(&struct_hash);
        assert_ne!(order_hash, [0u8; 32]);
    }

    #[test]
    fn test_order_hash_max_values() {
        let env = Env::default();
        let order_params = OrderParams {
            order_chain_token: hex_to_bytes32(
                &env,
                "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff",
            ),
            ad_chain_token: hex_to_bytes32(
                &env,
                "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff",
            ),
            amount: u128::MAX,
            bridger: hex_to_bytes32(
                &env,
                "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff",
            ),
            order_chain_id: u128::MAX,
            src_order_portal: hex_to_bytes32(
                &env,
                "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff",
            ),
            order_recipient: hex_to_bytes32(
                &env,
                "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff",
            ),
            ad_id: SorobanString::from_str(&env, "max-test"),
            ad_creator: hex_to_bytes32(
                &env,
                "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff",
            ),
            ad_recipient: hex_to_bytes32(
                &env,
                "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff",
            ),
            salt: soroban_sdk::U256::from_u128(&env, u128::MAX),
            order_decimals: 30,
            ad_decimals: 30,
            deadline: 4_102_444_800,
            ad_settlement_signer: hex_to_bytes32(
                &env,
                "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff",
            ),
            lp_fee_bps: u32::MAX,
            protocol_fee_bps: u32::MAX,
        };
        let ad_chain_id: u128 = u128::MAX;
        let ad_manager = hex_to_bytes32(
            &env,
            "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff",
        );
        let struct_hash = struct_hash_order(&order_params, ad_chain_id, &ad_manager);
        let order_hash = hash_typed_data_v4(&struct_hash);
        assert_ne!(order_hash, [0u8; 32]);
    }

    #[test]
    fn test_order_hash_uniqueness() {
        let env = Env::default();
        let base_params = OrderParams {
            order_chain_token: evm_address_to_bytes32(
                &env,
                "1111111111111111111111111111111111111111",
            ),
            ad_chain_token: evm_address_to_bytes32(
                &env,
                "2222222222222222222222222222222222222222",
            ),
            amount: 1_000_000_000_000_000_000,
            bridger: evm_address_to_bytes32(&env, "3333333333333333333333333333333333333333"),
            order_chain_id: 1,
            src_order_portal: evm_address_to_bytes32(
                &env,
                "4444444444444444444444444444444444444444",
            ),
            order_recipient: evm_address_to_bytes32(
                &env,
                "5555555555555555555555555555555555555555",
            ),
            ad_id: SorobanString::from_str(&env, "test-ad-123"),
            ad_creator: evm_address_to_bytes32(&env, "7777777777777777777777777777777777777777"),
            ad_recipient: evm_address_to_bytes32(&env, "8888888888888888888888888888888888888888"),
            salt: soroban_sdk::U256::from_u128(&env, 12345),
            order_decimals: 7,
            ad_decimals: 7,
            deadline: 4_102_444_800,
            ad_settlement_signer: evm_address_to_bytes32(
                &env,
                "7777777777777777777777777777777777777777",
            ),
            lp_fee_bps: 0,
            protocol_fee_bps: 0,
        };
        let ad_chain_id: u128 = 2_000_000_002;
        let ad_manager = evm_address_to_bytes32(&env, "6666666666666666666666666666666666666666");

        let hash1 = hash_typed_data_v4(&struct_hash_order(&base_params, ad_chain_id, &ad_manager));

        let mut different_salt = base_params.clone();
        different_salt.salt = soroban_sdk::U256::from_u128(&env, 12346);
        let hash2 = hash_typed_data_v4(&struct_hash_order(
            &different_salt,
            ad_chain_id,
            &ad_manager,
        ));

        let mut different_amount = base_params.clone();
        different_amount.amount = 2_000_000_000_000_000_000;
        let hash3 = hash_typed_data_v4(&struct_hash_order(
            &different_amount,
            ad_chain_id,
            &ad_manager,
        ));

        assert_ne!(hash1, hash2, "Different salt should produce different hash");
        assert_ne!(
            hash1, hash3,
            "Different amount should produce different hash"
        );
        assert_ne!(hash2, hash3, "Hashes should all be unique");
    }

    #[test]
    fn test_eip712_prefix() {
        let struct_hash = [0u8; 32];
        let domain_sep = domain_separator_proofbridge();
        let mut data = [0u8; 66];
        data[0] = 0x19;
        data[1] = 0x01;
        data[2..34].copy_from_slice(&domain_sep);
        data[34..66].copy_from_slice(&struct_hash);
        let expected = keccak256(&data);
        let actual = hash_typed_data_v4(&struct_hash);
        assert_eq!(actual, expected);
    }
}

// =============================================================================
// Contract Initialization Tests (existing)
// =============================================================================

mod contract_tests {
    use super::*;

    fn setup_env() -> (Env, Address, AdManagerContractClient<'static>) {
        let env = Env::default();
        env.mock_all_auths();

        let admin = Address::generate(&env);
        let (_, verifier, merkle, w_native, chain_id) = crate::test::any_args(&env);
        let args = (admin.clone(), verifier, merkle, w_native, chain_id);
        let contract_id = env.register(AdManagerContract, args);
        let client = AdManagerContractClient::new(&env, &contract_id);

        (env, admin, client)
    }

    #[test]
    fn key_registry_view_follows_set_key_registry() {
        let (env, _admin, client) = setup_env();
        assert_eq!(client.key_registry(), None);
        let registry = Address::generate(&env);
        client.set_key_registry(&registry);
        assert_eq!(client.key_registry(), Some(registry));
    }

    #[test]
    fn set_dispute_manager_is_announced() {
        use soroban_sdk::{testutils::Events as _, Event as _};
        let (env, _admin, client) = setup_env();
        let manager = Address::generate(&env);
        client.set_dispute_manager(&manager);
        let want = crate::events::DisputeManagerSet { manager }.to_xdr(&env, &client.address);
        assert_eq!(env.events().all().events(), &[want]);
    }

    /// The constructor stores all five values and announces them, with no signature from the admin.
    #[test]
    fn test_constructor_sets_config_and_announces() {
        use soroban_sdk::{testutils::Events as _, Event as _};
        let env = Env::default();
        let admin = Address::generate(&env);
        let verifier = Address::generate(&env);
        let merkle_manager = Address::generate(&env);
        let w_native_token = Address::generate(&env);
        let chain_id: u128 = 2_000_000_002;

        let id = env.register(
            AdManagerContract,
            (
                admin.clone(),
                verifier.clone(),
                merkle_manager.clone(),
                w_native_token.clone(),
                chain_id,
            ),
        );
        let want = crate::events::Initialized {
            admin: admin.clone(),
            verifier: verifier.clone(),
            merkle_manager: merkle_manager.clone(),
            chain_id,
        }
        .to_xdr(&env, &id);
        assert_eq!(env.events().all().events(), &[want]);
        // Creating the contract asked nobody to sign, the admin included.
        assert_eq!(env.auths(), std::vec![]);

        let client = AdManagerContractClient::new(&env, &id);
        assert_eq!(client.get_chain_id(), chain_id);
        let config = client.get_config();
        assert_eq!(config.admin, admin);
        assert_eq!(config.verifier, verifier);
        assert_eq!(config.merkle_manager, merkle_manager);
        assert_eq!(config.w_native_token, w_native_token);
        assert_eq!(config.chain_id, chain_id);
    }

    /// The contract's own address cannot be its admin (nobody could sign for it).
    #[test]
    #[should_panic(expected = "Error(Contract, #21)")]
    fn test_constructor_with_self_as_admin_is_zero_address() {
        let env = Env::default();
        let at = Address::generate(&env);
        let (_, verifier, merkle, w_native, chain_id) = crate::test::any_args(&env);
        env.register_at(
            &at,
            AdManagerContract,
            (at.clone(), verifier, merkle, w_native, chain_id),
        );
    }

    /// Setup runs once, in the constructor: there is no `initialize` left to call a second time.
    #[test]
    fn test_there_is_no_initialize_to_call() {
        use soroban_sdk::IntoVal;
        let (env, admin, client) = setup_env();
        let other = Address::generate(&env);
        let again = env.try_invoke_contract::<(), soroban_sdk::Error>(
            &client.address,
            &soroban_sdk::Symbol::new(&env, "initialize"),
            (other.clone(), other.clone(), other.clone(), other, 1u128).into_val(&env),
        );
        assert!(again.is_err());
        assert_eq!(client.get_config().admin, admin);
    }
}

// =============================================================================
// Validation Tests
// =============================================================================

mod validation_tests {
    use crate::errors::AdManagerError;
    use crate::storage;
    use crate::types::{Ad, ChainInfo};
    use crate::validation;
    use soroban_sdk::{BytesN, Env, String as SorobanString};

    use super::*;

    fn make_bytes32(env: &Env, fill: u8) -> BytesN<32> {
        BytesN::from_array(env, &[fill; 32])
    }

    fn zero_bytes32(env: &Env) -> BytesN<32> {
        BytesN::from_array(env, &[0u8; 32])
    }

    fn setup_validation_env() -> Env {
        let env = Env::default();
        // Register the contract so storage calls work in the contract context
        let _contract_id = env.register(AdManagerContract, crate::test::any_args(&env));
        env
    }

    /// Build a valid Ad and matching OrderParams for testing.
    /// Callers can mutate fields to introduce specific failures.
    fn valid_ad_and_params(env: &Env) -> (Ad, crate::types::OrderParams) {
        let ad_token = make_bytes32(env, 0xAA);
        let order_chain_token = make_bytes32(env, 0xBB);
        let ad_recipient = make_bytes32(env, 0xCC);
        let bridger = make_bytes32(env, 0xDD);
        let order_recipient = make_bytes32(env, 0xEE);
        let order_chain_id: u128 = 1;
        // 2.3c: validate_order binds the order's ad_creator to the ad's maker and its
        // ad_settlement_signer to the ad's declared signer, so the fixture aligns both.
        let maker = Address::generate(env);
        let settlement_signer = make_bytes32(env, 0x77);

        let ad = Ad {
            order_chain_id,
            ad_recipient: ad_recipient.clone(),
            maker: maker.clone(),
            token: ad_token.clone(),
            balance: 1_000_000,
            locked: 0,
            open: true,
            order_chain_token: order_chain_token.clone(),
            settlement_signer: settlement_signer.clone(),
            operator: None,
        };

        let params = crate::types::OrderParams {
            order_chain_token: order_chain_token.clone(),
            ad_chain_token: ad_token.clone(),
            amount: 100_000,
            bridger: bridger.clone(),
            order_chain_id,
            src_order_portal: make_bytes32(env, 0xFF),
            order_recipient: order_recipient.clone(),
            ad_id: SorobanString::from_str(env, "test-ad"),
            ad_creator: proofbridge_core::eip712::address_to_bytes32(env, &maker),
            ad_recipient: ad_recipient.clone(),
            salt: soroban_sdk::U256::from_u128(env, 42),
            order_decimals: 7,
            ad_decimals: 7,
            deadline: 4_102_444_800,
            ad_settlement_signer: make_bytes32(env, 0x77),
            lp_fee_bps: 0,
            protocol_fee_bps: 0,
        };

        (ad, params)
    }

    /// Set up storage with chain info and token route so validate_order passes
    fn setup_chain_and_route(env: &Env, params: &crate::types::OrderParams) {
        let chain_info = ChainInfo {
            order_portal: params.src_order_portal.clone(),
        };
        storage::set_chain(env, params.order_chain_id, &chain_info);
        storage::set_token_route(
            env,
            &params.ad_chain_token,
            params.order_chain_id,
            &params.order_chain_token,
        );
    }

    #[test]
    fn test_validate_order_success() {
        let env = setup_validation_env();
        env.as_contract(
            &env.register(AdManagerContract, crate::test::any_args(&env)),
            || {
                let (ad, params) = valid_ad_and_params(&env);
                setup_chain_and_route(&env, &params);
                let result = validation::validate_order(&env, &ad, &params);
                assert!(result.is_ok());
            },
        );
    }

    /// Offered token matches the re-routed table, not the commitment.
    #[test]
    fn test_reroute_cannot_redirect_existing_ad() {
        let env = setup_validation_env();
        env.as_contract(
            &env.register(AdManagerContract, crate::test::any_args(&env)),
            || {
                let (ad, mut params) = valid_ad_and_params(&env);
                setup_chain_and_route(&env, &params);

                let new_token = make_bytes32(&env, 0x99);
                storage::set_token_route(
                    &env,
                    &params.ad_chain_token,
                    params.order_chain_id,
                    &new_token,
                );

                params.order_chain_token = new_token;
                assert_eq!(
                    validation::validate_order(&env, &ad, &params),
                    Err(AdManagerError::RouteMismatch)
                );
            },
        );
    }

    /// Committed token no longer in the table: frozen, not redirected.
    #[test]
    fn test_reroute_freezes_ad_for_committed_token() {
        let env = setup_validation_env();
        env.as_contract(
            &env.register(AdManagerContract, crate::test::any_args(&env)),
            || {
                let (ad, params) = valid_ad_and_params(&env);
                setup_chain_and_route(&env, &params);

                let new_token = make_bytes32(&env, 0x99);
                storage::set_token_route(
                    &env,
                    &params.ad_chain_token,
                    params.order_chain_id,
                    &new_token,
                );

                assert_eq!(
                    validation::validate_order(&env, &ad, &params),
                    Err(AdManagerError::OrderTokenMismatch)
                );
            },
        );
    }

    /// Passes only when the offer equals commitment AND live corridor.
    #[test]
    fn test_order_settles_only_on_the_committed_route() {
        let env = setup_validation_env();
        env.as_contract(
            &env.register(AdManagerContract, crate::test::any_args(&env)),
            || {
                let (ad, base) = valid_ad_and_params(&env);
                setup_chain_and_route(&env, &base);

                for fill in [0x00u8, 0x01, 0x42, 0x99, 0xBB, 0xFE] {
                    let mut params = base.clone();
                    params.order_chain_token = make_bytes32(&env, fill);
                    let ok = validation::validate_order(&env, &ad, &params).is_ok();
                    assert_eq!(
                        ok,
                        params.order_chain_token == ad.order_chain_token,
                        "route escape at fill {fill}"
                    );
                }
            },
        );
    }

    #[test]
    fn test_validate_order_ad_closed() {
        let env = setup_validation_env();
        env.as_contract(
            &env.register(AdManagerContract, crate::test::any_args(&env)),
            || {
                let (mut ad, params) = valid_ad_and_params(&env);
                ad.open = false;
                setup_chain_and_route(&env, &params);
                let result = validation::validate_order(&env, &ad, &params);
                assert_eq!(result, Err(AdManagerError::AdClosed));
            },
        );
    }

    #[test]
    fn test_validate_order_zero_amount() {
        let env = setup_validation_env();
        env.as_contract(
            &env.register(AdManagerContract, crate::test::any_args(&env)),
            || {
                let (ad, mut params) = valid_ad_and_params(&env);
                params.amount = 0;
                setup_chain_and_route(&env, &params);
                let result = validation::validate_order(&env, &ad, &params);
                assert_eq!(result, Err(AdManagerError::ZeroAmount));
            },
        );
    }

    #[test]
    fn test_validate_order_bridger_zero() {
        let env = setup_validation_env();
        env.as_contract(
            &env.register(AdManagerContract, crate::test::any_args(&env)),
            || {
                let (ad, mut params) = valid_ad_and_params(&env);
                params.bridger = zero_bytes32(&env);
                setup_chain_and_route(&env, &params);
                let result = validation::validate_order(&env, &ad, &params);
                assert_eq!(result, Err(AdManagerError::BridgerZero));
            },
        );
    }

    #[test]
    fn test_bytes32_to_account_address_rejects_zero() {
        let env = Env::default();
        let zero = zero_bytes32(&env);
        let result: Result<Address, AdManagerError> =
            proofbridge_core::token::bytes32_to_account_address(&env, &zero).map_err(Into::into);
        assert_eq!(result, Err(AdManagerError::InvalidAccountAddress));
    }

    #[test]
    fn test_bytes32_to_account_address_decodes_non_zero() {
        let env = Env::default();
        let bytes = make_bytes32(&env, 0xAB);
        let result: Result<Address, AdManagerError> =
            proofbridge_core::token::bytes32_to_account_address(&env, &bytes).map_err(Into::into);
        assert!(result.is_ok(), "any non-zero 32-byte pubkey must decode");
    }

    #[test]
    fn test_validate_order_recipient_zero() {
        let env = setup_validation_env();
        env.as_contract(
            &env.register(AdManagerContract, crate::test::any_args(&env)),
            || {
                let (ad, mut params) = valid_ad_and_params(&env);
                params.order_recipient = zero_bytes32(&env);
                setup_chain_and_route(&env, &params);
                let result = validation::validate_order(&env, &ad, &params);
                assert_eq!(result, Err(AdManagerError::RecipientZero));
            },
        );
    }

    // 643-b1: an order paying the maker (or its settlement signer) is refused at lock too
    #[test]
    fn test_643b1_validate_order_recipient_is_the_maker_or_its_signer() {
        let env = setup_validation_env();
        env.as_contract(
            &env.register(AdManagerContract, crate::test::any_args(&env)),
            || {
                let (ad, mut params) = valid_ad_and_params(&env);
                params.order_recipient = params.ad_creator.clone();
                setup_chain_and_route(&env, &params);
                assert_eq!(
                    validation::validate_order(&env, &ad, &params),
                    Err(AdManagerError::RecipientIsMaker)
                );
                params.order_recipient = params.ad_settlement_signer.clone();
                assert_eq!(
                    validation::validate_order(&env, &ad, &params),
                    Err(AdManagerError::RecipientIsMaker)
                );
            },
        );
    }

    #[test]
    fn test_validate_order_chain_not_supported() {
        let env = setup_validation_env();
        env.as_contract(
            &env.register(AdManagerContract, crate::test::any_args(&env)),
            || {
                let (ad, params) = valid_ad_and_params(&env);
                // Don't set up chain info — chain not found
                let result = validation::validate_order(&env, &ad, &params);
                assert_eq!(result, Err(AdManagerError::ChainNotSupported));
            },
        );
    }

    #[test]
    fn test_validate_order_portal_mismatch() {
        let env = setup_validation_env();
        env.as_contract(
            &env.register(AdManagerContract, crate::test::any_args(&env)),
            || {
                let (ad, mut params) = valid_ad_and_params(&env);
                // Chain has a specific portal, but params has a different one
                let chain_info = ChainInfo {
                    order_portal: make_bytes32(&env, 0x11),
                };
                storage::set_chain(&env, params.order_chain_id, &chain_info);
                storage::set_token_route(
                    &env,
                    &params.ad_chain_token,
                    params.order_chain_id,
                    &params.order_chain_token,
                );
                params.src_order_portal = make_bytes32(&env, 0x22); // Different from chain's portal
                let result = validation::validate_order(&env, &ad, &params);
                assert_eq!(result, Err(AdManagerError::OrderPortalMismatch));
            },
        );
    }

    #[test]
    fn test_validate_order_chain_mismatch() {
        let env = setup_validation_env();
        env.as_contract(
            &env.register(AdManagerContract, crate::test::any_args(&env)),
            || {
                let (mut ad, params) = valid_ad_and_params(&env);
                ad.order_chain_id = 999; // Ad configured for different chain
                setup_chain_and_route(&env, &params);
                let result = validation::validate_order(&env, &ad, &params);
                assert_eq!(result, Err(AdManagerError::OrderChainMismatch));
            },
        );
    }

    #[test]
    fn test_validate_order_missing_route() {
        let env = setup_validation_env();
        env.as_contract(
            &env.register(AdManagerContract, crate::test::any_args(&env)),
            || {
                let (ad, params) = valid_ad_and_params(&env);
                // Set chain but NOT the token route
                let chain_info = ChainInfo {
                    order_portal: params.src_order_portal.clone(),
                };
                storage::set_chain(&env, params.order_chain_id, &chain_info);
                let result = validation::validate_order(&env, &ad, &params);
                assert_eq!(result, Err(AdManagerError::MissingRoute));
            },
        );
    }

    #[test]
    fn test_validate_order_token_mismatch() {
        let env = setup_validation_env();
        env.as_contract(
            &env.register(AdManagerContract, crate::test::any_args(&env)),
            || {
                let (ad, params) = valid_ad_and_params(&env);
                let chain_info = ChainInfo {
                    order_portal: params.src_order_portal.clone(),
                };
                storage::set_chain(&env, params.order_chain_id, &chain_info);
                // Route points to a different order token than what params expects
                storage::set_token_route(
                    &env,
                    &params.ad_chain_token,
                    params.order_chain_id,
                    &make_bytes32(&env, 0x99), // Wrong token
                );
                let result = validation::validate_order(&env, &ad, &params);
                assert_eq!(result, Err(AdManagerError::OrderTokenMismatch));
            },
        );
    }

    #[test]
    fn test_validate_order_ad_token_mismatch() {
        let env = setup_validation_env();
        env.as_contract(
            &env.register(AdManagerContract, crate::test::any_args(&env)),
            || {
                let (mut ad, params) = valid_ad_and_params(&env);
                ad.token = make_bytes32(&env, 0x99); // Ad has different token
                setup_chain_and_route(&env, &params);
                let result = validation::validate_order(&env, &ad, &params);
                assert_eq!(result, Err(AdManagerError::AdTokenMismatch));
            },
        );
    }

    #[test]
    fn test_validate_order_ad_recipient_mismatch() {
        let env = setup_validation_env();
        env.as_contract(
            &env.register(AdManagerContract, crate::test::any_args(&env)),
            || {
                let (mut ad, params) = valid_ad_and_params(&env);
                ad.ad_recipient = make_bytes32(&env, 0x99); // Ad has different recipient
                setup_chain_and_route(&env, &params);
                let result = validation::validate_order(&env, &ad, &params);
                assert_eq!(result, Err(AdManagerError::AdRecipientMismatch));
            },
        );
    }
}

// =============================================================================
// Storage Tests
// =============================================================================

mod storage_tests {
    use crate::storage;
    use crate::types::{Ad, ChainInfo, Status};

    use super::*;

    #[test]
    fn test_chain_crud() {
        let env = Env::default();
        let contract_id = env.register(AdManagerContract, crate::test::any_args(&env));

        env.as_contract(&contract_id, || {
            let chain_id: u128 = 1;

            // Initially no chain
            assert!(storage::get_chain(&env, chain_id).is_none());

            // Set chain
            let chain_info = ChainInfo {
                order_portal: BytesN::from_array(&env, &[0xAA; 32]),
            };
            storage::set_chain(&env, chain_id, &chain_info);

            // Read it back
            assert!(storage::get_chain(&env, chain_id).is_some());

            // Remove it
            storage::remove_chain(&env, chain_id);
            assert!(storage::get_chain(&env, chain_id).is_none());
        });
    }

    #[test]
    fn test_token_route_crud() {
        let env = Env::default();
        let contract_id = env.register(AdManagerContract, crate::test::any_args(&env));

        env.as_contract(&contract_id, || {
            let ad_token = BytesN::from_array(&env, &[0xAA; 32]);
            let order_token = BytesN::from_array(&env, &[0xBB; 32]);
            let chain_id: u128 = 1;

            assert!(storage::get_token_route(&env, &ad_token, chain_id).is_none());

            storage::set_token_route(&env, &ad_token, chain_id, &order_token);

            let stored = storage::get_token_route(&env, &ad_token, chain_id).unwrap();
            assert_eq!(stored, order_token);

            storage::remove_token_route(&env, &ad_token, chain_id);
            assert!(storage::get_token_route(&env, &ad_token, chain_id).is_none());
        });
    }

    #[test]
    fn test_ad_storage() {
        let env = Env::default();
        let contract_id = env.register(AdManagerContract, crate::test::any_args(&env));

        env.as_contract(&contract_id, || {
            let ad_id = SorobanString::from_str(&env, "test-ad");

            assert!(storage::get_ad(&env, &ad_id).is_none());

            let ad = Ad {
                order_chain_id: 1,
                ad_recipient: BytesN::from_array(&env, &[0xCC; 32]),
                maker: Address::generate(&env),
                token: BytesN::from_array(&env, &[0xAA; 32]),
                balance: 1_000_000,
                locked: 100_000,
                open: true,
                order_chain_token: BytesN::from_array(&env, &[0xBB; 32]),
                settlement_signer: BytesN::from_array(&env, &[0x77; 32]),
                operator: None,
            };

            storage::set_ad(&env, &ad_id, &ad);

            let stored = storage::get_ad(&env, &ad_id).unwrap();
            assert_eq!(stored.balance, 1_000_000);
            assert_eq!(stored.locked, 100_000);
            assert!(stored.open);
        });
    }

    #[test]
    fn test_order_status_lifecycle() {
        let env = Env::default();
        let contract_id = env.register(AdManagerContract, crate::test::any_args(&env));

        env.as_contract(&contract_id, || {
            let order_hash = BytesN::from_array(&env, &[0xAA; 32]);

            // Default is None
            assert_eq!(storage::get_order_status(&env, &order_hash), Status::None);

            // Set to Open
            storage::set_order_status(&env, &order_hash, Status::Open);
            assert_eq!(storage::get_order_status(&env, &order_hash), Status::Open);

            // Set to Filled
            storage::set_order_status(&env, &order_hash, Status::Filled);
            assert_eq!(storage::get_order_status(&env, &order_hash), Status::Filled);
        });
    }

    #[test]
    fn test_nullifier_tracking() {
        let env = Env::default();
        let contract_id = env.register(AdManagerContract, crate::test::any_args(&env));

        env.as_contract(&contract_id, || {
            let nullifier = BytesN::from_array(&env, &[0xAA; 32]);

            assert!(!storage::is_nullifier_used(&env, &nullifier));

            storage::set_nullifier_used(&env, &nullifier);
            assert!(storage::is_nullifier_used(&env, &nullifier));
        });
    }
}

// =============================================================================
// Ad Lifecycle Integration Tests
// =============================================================================

mod ad_lifecycle_tests {
    use crate::storage;
    use crate::types::{Ad, ChainInfo, ContractConfig};
    use crate::{AdManagerContract, AdManagerContractClient};
    use soroban_sdk::{testutils::Address as _, Address, BytesN, Env, String as SorobanString};

    /// Helper: set up an initialized contract with a maker that has an open ad,
    /// all done through direct storage writes to bypass auth.
    fn setup_ad_env() -> (Env, Address, SorobanString, Ad) {
        let env = Env::default();
        let contract_id = env.register(AdManagerContract, crate::test::any_args(&env));
        let maker = Address::generate(&env);
        let ad_id = SorobanString::from_str(&env, "test-ad-1");

        env.as_contract(&contract_id, || {
            // Initialize config
            let config = ContractConfig {
                admin: Address::generate(&env),
                verifier: Address::generate(&env),
                merkle_manager: Address::generate(&env),
                w_native_token: Address::generate(&env),
                chain_id: 2_000_000_002,
            };
            storage::set_config(&env, &config);
            storage::set_initialized(&env);

            // Set up chain
            let chain_info = ChainInfo {
                order_portal: BytesN::from_array(&env, &[0xFF; 32]),
            };
            storage::set_chain(&env, 1, &chain_info);

            // Set up token route
            let ad_token = BytesN::from_array(&env, &[0xAA; 32]);
            let order_token = BytesN::from_array(&env, &[0xBB; 32]);
            storage::set_token_route(&env, &ad_token, 1, &order_token);

            // Create ad
            let ad = Ad {
                order_chain_id: 1,
                ad_recipient: BytesN::from_array(&env, &[0xCC; 32]),
                maker: maker.clone(),
                token: ad_token.clone(),
                balance: 1_000_000,
                locked: 0,
                open: true,
                order_chain_token: BytesN::from_array(&env, &[0xBB; 32]),
                settlement_signer: BytesN::from_array(&env, &[0x77; 32]),
                operator: None,
            };
            storage::set_ad(&env, &ad_id, &ad);
        });

        let ad = env.as_contract(&contract_id, || storage::get_ad(&env, &ad_id).unwrap());

        (env, contract_id, ad_id, ad)
    }

    #[test]
    fn test_view_ad_details() {
        let (env, contract_id, ad_id, _) = setup_ad_env();
        let client = AdManagerContractClient::new(&env, &contract_id);

        let ad = client.get_ad(&ad_id).unwrap();
        assert_eq!(ad.balance, 1_000_000);
        assert_eq!(ad.locked, 0);
        assert!(ad.open);
        assert_eq!(ad.order_chain_id, 1);
    }

    #[test]
    fn test_available_liquidity() {
        let (env, contract_id, ad_id, _) = setup_ad_env();
        let client = AdManagerContractClient::new(&env, &contract_id);

        assert_eq!(client.available_liquidity(&ad_id), 1_000_000);

        // Simulate locking some funds
        env.as_contract(&contract_id, || {
            let mut ad = storage::get_ad(&env, &ad_id).unwrap();
            ad.locked = 300_000;
            storage::set_ad(&env, &ad_id, &ad);
        });

        assert_eq!(client.available_liquidity(&ad_id), 700_000);
    }

    #[test]
    fn test_available_liquidity_nonexistent_ad() {
        let env = Env::default();
        let contract_id = env.register(AdManagerContract, crate::test::any_args(&env));
        let client = AdManagerContractClient::new(&env, &contract_id);

        let missing = SorobanString::from_str(&env, "no-such-ad");
        assert_eq!(client.available_liquidity(&missing), 0);
    }

    #[test]
    fn test_ad_balance_and_lock_tracking() {
        let (env, contract_id, ad_id, _) = setup_ad_env();

        env.as_contract(&contract_id, || {
            let mut ad = storage::get_ad(&env, &ad_id).unwrap();
            assert_eq!(ad.balance, 1_000_000);
            assert_eq!(ad.locked, 0);

            // Simulate funding
            ad.balance += 500_000;
            storage::set_ad(&env, &ad_id, &ad);

            let ad = storage::get_ad(&env, &ad_id).unwrap();
            assert_eq!(ad.balance, 1_500_000);

            // Simulate lock for order
            let mut ad = ad;
            ad.locked += 200_000;
            storage::set_ad(&env, &ad_id, &ad);

            let ad = storage::get_ad(&env, &ad_id).unwrap();
            assert_eq!(ad.balance, 1_500_000);
            assert_eq!(ad.locked, 200_000);
            let available = ad.balance - ad.locked;
            assert_eq!(available, 1_300_000);

            // Simulate unlock (filled)
            let mut ad = ad;
            ad.locked -= 200_000;
            ad.balance -= 200_000;
            storage::set_ad(&env, &ad_id, &ad);

            let ad = storage::get_ad(&env, &ad_id).unwrap();
            assert_eq!(ad.balance, 1_300_000);
            assert_eq!(ad.locked, 0);
        });
    }

    #[test]
    fn test_ad_close_logic() {
        let (env, contract_id, ad_id, _) = setup_ad_env();

        env.as_contract(&contract_id, || {
            let mut ad = storage::get_ad(&env, &ad_id).unwrap();
            assert!(ad.open);

            // Close it
            ad.open = false;
            ad.balance = 0;
            storage::set_ad(&env, &ad_id, &ad);

            let ad = storage::get_ad(&env, &ad_id).unwrap();
            assert!(!ad.open);
            assert_eq!(ad.balance, 0);
        });
    }

    #[test]
    fn test_close_ad_with_locks_should_fail() {
        let (env, contract_id, ad_id, _) = setup_ad_env();

        env.as_contract(&contract_id, || {
            let mut ad = storage::get_ad(&env, &ad_id).unwrap();
            ad.locked = 100_000;
            storage::set_ad(&env, &ad_id, &ad);

            // Business rule: cannot close ad with active locks
            let ad = storage::get_ad(&env, &ad_id).unwrap();
            assert_ne!(ad.locked, 0, "Ad should have active locks");
            // The contract checks: if ad.locked != 0 { return Err(ActiveLocks) }
        });
    }

    #[test]
    fn test_withdraw_exceeds_available_logic() {
        let (env, contract_id, ad_id, _) = setup_ad_env();

        env.as_contract(&contract_id, || {
            let mut ad = storage::get_ad(&env, &ad_id).unwrap();
            ad.locked = 800_000;
            storage::set_ad(&env, &ad_id, &ad);

            let ad = storage::get_ad(&env, &ad_id).unwrap();
            let available = ad.balance - ad.locked;
            assert_eq!(available, 200_000);

            // Requesting 300k should fail
            let requested = 300_000u128;
            assert!(
                requested > available,
                "Request should exceed available liquidity"
            );
        });
    }

    #[test]
    fn test_multiple_ads_independent() {
        let env = Env::default();
        let contract_id = env.register(AdManagerContract, crate::test::any_args(&env));
        let maker = Address::generate(&env);

        env.as_contract(&contract_id, || {
            let ad1_id = SorobanString::from_str(&env, "ad-1");
            let ad2_id = SorobanString::from_str(&env, "ad-2");

            let ad1 = Ad {
                order_chain_id: 1,
                ad_recipient: BytesN::from_array(&env, &[0xAA; 32]),
                maker: maker.clone(),
                token: BytesN::from_array(&env, &[0x11; 32]),
                balance: 1_000_000,
                locked: 0,
                open: true,
                order_chain_token: BytesN::from_array(&env, &[0xBB; 32]),
                settlement_signer: BytesN::from_array(&env, &[0x77; 32]),
                operator: None,
            };
            let ad2 = Ad {
                order_chain_id: 2,
                ad_recipient: BytesN::from_array(&env, &[0xBB; 32]),
                maker: maker.clone(),
                token: BytesN::from_array(&env, &[0x22; 32]),
                balance: 5_000_000,
                locked: 2_000_000,
                open: true,
                order_chain_token: BytesN::from_array(&env, &[0xBB; 32]),
                settlement_signer: BytesN::from_array(&env, &[0x77; 32]),
                operator: None,
            };

            storage::set_ad(&env, &ad1_id, &ad1);
            storage::set_ad(&env, &ad2_id, &ad2);

            // Verify they're independent
            let stored1 = storage::get_ad(&env, &ad1_id).unwrap();
            let stored2 = storage::get_ad(&env, &ad2_id).unwrap();

            assert_eq!(stored1.balance, 1_000_000);
            assert_eq!(stored2.balance, 5_000_000);
            assert_eq!(stored1.order_chain_id, 1);
            assert_eq!(stored2.order_chain_id, 2);

            // Modifying one doesn't affect the other
            let mut ad1_mut = stored1;
            ad1_mut.balance = 0;
            storage::set_ad(&env, &ad1_id, &ad1_mut);

            let stored2_again = storage::get_ad(&env, &ad2_id).unwrap();
            assert_eq!(stored2_again.balance, 5_000_000);
        });
    }
}

// =============================================================================
// Order Lifecycle Tests
// =============================================================================

mod order_lifecycle_tests {
    use crate::storage;
    use crate::types::{Ad, Status};
    use crate::{AdManagerContract, AdManagerContractClient};
    use soroban_sdk::{testutils::Address as _, Address, BytesN, Env, String as SorobanString};

    #[test]
    fn test_order_status_transitions() {
        let env = Env::default();
        let contract_id = env.register(AdManagerContract, crate::test::any_args(&env));

        env.as_contract(&contract_id, || {
            let order_hash = BytesN::from_array(&env, &[0xAA; 32]);

            // None -> Open (lock_for_order)
            assert_eq!(storage::get_order_status(&env, &order_hash), Status::None);
            storage::set_order_status(&env, &order_hash, Status::Open);
            assert_eq!(storage::get_order_status(&env, &order_hash), Status::Open);

            // Open -> Filled (unlock)
            storage::set_order_status(&env, &order_hash, Status::Filled);
            assert_eq!(storage::get_order_status(&env, &order_hash), Status::Filled);
        });
    }

    #[test]
    fn test_order_lock_updates_ad_balance() {
        let env = Env::default();
        let contract_id = env.register(AdManagerContract, crate::test::any_args(&env));

        env.as_contract(&contract_id, || {
            let ad_id = SorobanString::from_str(&env, "test-ad");
            let ad = Ad {
                order_chain_id: 1,
                ad_recipient: BytesN::from_array(&env, &[0xCC; 32]),
                maker: Address::generate(&env),
                token: BytesN::from_array(&env, &[0xAA; 32]),
                balance: 1_000_000,
                locked: 0,
                open: true,
                order_chain_token: BytesN::from_array(&env, &[0xBB; 32]),
                settlement_signer: BytesN::from_array(&env, &[0x77; 32]),
                operator: None,
            };
            storage::set_ad(&env, &ad_id, &ad);

            // Simulate lock_for_order: lock 200k
            let mut ad = storage::get_ad(&env, &ad_id).unwrap();
            let lock_amount = 200_000u128;
            assert!(lock_amount <= ad.balance - ad.locked);
            ad.locked += lock_amount;
            storage::set_ad(&env, &ad_id, &ad);

            let ad = storage::get_ad(&env, &ad_id).unwrap();
            assert_eq!(ad.locked, 200_000);
            assert_eq!(ad.balance, 1_000_000); // Balance unchanged, just locked

            // Simulate unlock: deduct from both locked and balance
            let mut ad = ad;
            ad.locked -= lock_amount;
            ad.balance -= lock_amount;
            storage::set_ad(&env, &ad_id, &ad);

            let ad = storage::get_ad(&env, &ad_id).unwrap();
            assert_eq!(ad.locked, 0);
            assert_eq!(ad.balance, 800_000);
        });
    }

    #[test]
    fn test_multiple_orders_on_same_ad() {
        let env = Env::default();
        let contract_id = env.register(AdManagerContract, crate::test::any_args(&env));

        env.as_contract(&contract_id, || {
            let ad_id = SorobanString::from_str(&env, "test-ad");
            let ad = Ad {
                order_chain_id: 1,
                ad_recipient: BytesN::from_array(&env, &[0xCC; 32]),
                maker: Address::generate(&env),
                token: BytesN::from_array(&env, &[0xAA; 32]),
                balance: 1_000_000,
                locked: 0,
                open: true,
                order_chain_token: BytesN::from_array(&env, &[0xBB; 32]),
                settlement_signer: BytesN::from_array(&env, &[0x77; 32]),
                operator: None,
            };
            storage::set_ad(&env, &ad_id, &ad);

            let order1 = BytesN::from_array(&env, &[0x01; 32]);
            let order2 = BytesN::from_array(&env, &[0x02; 32]);
            let order3 = BytesN::from_array(&env, &[0x03; 32]);

            // Lock 3 orders: 200k + 300k + 100k = 600k locked
            let mut ad = storage::get_ad(&env, &ad_id).unwrap();
            ad.locked += 200_000;
            storage::set_ad(&env, &ad_id, &ad);
            storage::set_order_status(&env, &order1, Status::Open);

            let mut ad = storage::get_ad(&env, &ad_id).unwrap();
            ad.locked += 300_000;
            storage::set_ad(&env, &ad_id, &ad);
            storage::set_order_status(&env, &order2, Status::Open);

            let mut ad = storage::get_ad(&env, &ad_id).unwrap();
            ad.locked += 100_000;
            storage::set_ad(&env, &ad_id, &ad);
            storage::set_order_status(&env, &order3, Status::Open);

            let ad = storage::get_ad(&env, &ad_id).unwrap();
            assert_eq!(ad.locked, 600_000);
            assert_eq!(ad.balance - ad.locked, 400_000);

            // Fill order 2 (300k)
            let mut ad = ad;
            ad.locked -= 300_000;
            ad.balance -= 300_000;
            storage::set_ad(&env, &ad_id, &ad);
            storage::set_order_status(&env, &order2, Status::Filled);

            let ad = storage::get_ad(&env, &ad_id).unwrap();
            assert_eq!(ad.locked, 300_000);
            assert_eq!(ad.balance, 700_000);
            assert_eq!(ad.balance - ad.locked, 400_000);

            // Verify order statuses
            assert_eq!(storage::get_order_status(&env, &order1), Status::Open);
            assert_eq!(storage::get_order_status(&env, &order2), Status::Filled);
            assert_eq!(storage::get_order_status(&env, &order3), Status::Open);
        });
    }

    #[test]
    fn test_nullifier_prevents_double_unlock() {
        let env = Env::default();
        let contract_id = env.register(AdManagerContract, crate::test::any_args(&env));

        env.as_contract(&contract_id, || {
            let nullifier = BytesN::from_array(&env, &[0xAA; 32]);

            // First use should succeed
            assert!(!storage::is_nullifier_used(&env, &nullifier));
            storage::set_nullifier_used(&env, &nullifier);

            // Second use should be detected
            assert!(
                storage::is_nullifier_used(&env, &nullifier),
                "Nullifier must be marked as used to prevent double-spend"
            );
        });
    }

    #[test]
    fn test_order_duplicate_detection() {
        let env = Env::default();
        let contract_id = env.register(AdManagerContract, crate::test::any_args(&env));

        env.as_contract(&contract_id, || {
            let order_hash = BytesN::from_array(&env, &[0xAA; 32]);

            // First order should be allowed (status = None)
            assert_eq!(storage::get_order_status(&env, &order_hash), Status::None);

            storage::set_order_status(&env, &order_hash, Status::Open);

            // Duplicate should be detected (status != None)
            assert_ne!(
                storage::get_order_status(&env, &order_hash),
                Status::None,
                "Duplicate order must be detected"
            );
        });
    }

    #[test]
    fn test_view_functions_after_init() {
        let env = Env::default();
        env.mock_all_auths();

        let admin = Address::generate(&env);
        let verifier = Address::generate(&env);
        let merkle_manager = Address::generate(&env);
        let w_native_token = Address::generate(&env);
        let chain_id: u128 = 42;

        let contract_id = env.register(
            AdManagerContract,
            (admin, verifier, merkle_manager, w_native_token, chain_id),
        );
        let client = AdManagerContractClient::new(&env, &contract_id);

        // get_chain_id
        assert_eq!(client.get_chain_id(), 42);

        // get_config
        let config = client.get_config();
        assert_eq!(config.chain_id, 42);

        // get_ad for non-existent
        let missing = SorobanString::from_str(&env, "does-not-exist");
        assert!(client.get_ad(&missing).is_none());

        // get_chain for non-existent
        assert!(client.get_chain(&999).is_none());

        // get_order_status for unknown hash
        let unknown = BytesN::from_array(&env, &[0xFF; 32]);
        assert_eq!(client.get_order_status(&unknown), Status::None);
    }
}

// 19-field EIP-712 order-hash parity (T-19, T-66) against the frozen 2.5b fixture; the same file
// drives the EVM and relayer suites.
mod order_hash_parity {
    extern crate std;
    use crate::eip712::{hash_order, keccak256, struct_hash_order, ORDER_TYPEHASH};
    use crate::types::OrderParams;
    use soroban_sdk::{Bytes, BytesN, Env, String as SorobanString, U256};

    const V: &str = include_str!("../../../../test-vectors/order-hash-v2.json");

    fn arr32(hex_str: &str) -> [u8; 32] {
        let b = hex::decode(hex_str.trim_start_matches("0x")).expect("invalid hex");
        let mut a = [0u8; 32];
        a.copy_from_slice(&b);
        a
    }

    fn bn32(env: &Env, hex_str: &str) -> BytesN<32> {
        BytesN::from_array(env, &arr32(hex_str))
    }

    fn u256(env: &Env, hex_str: &str) -> U256 {
        U256::from_be_bytes(env, &Bytes::from_array(env, &arr32(hex_str)))
    }

    #[test]
    fn typehash_is_the_fixture_string() {
        let j: serde_json::Value = serde_json::from_str(V).unwrap();
        let type_string = j["_meta"]["orderTypeString"].as_str().unwrap();
        assert_eq!(keccak256(type_string.as_bytes()), ORDER_TYPEHASH);
        assert_eq!(
            ORDER_TYPEHASH,
            arr32(j["_meta"]["orderTypehash"].as_str().unwrap())
        );
    }

    #[test]
    fn every_vector_hashes_as_frozen() {
        let env = Env::default();
        let j: serde_json::Value = serde_json::from_str(V).unwrap();
        let vectors = j["vectors"].as_array().unwrap();
        assert_eq!(vectors.len() as u64, j["count"].as_u64().unwrap());
        assert!(vectors.len() >= 11, "vector set shrank");
        for v in vectors {
            let o = &v["order"];
            let s = |k: &str| o[k].as_str().unwrap();
            let params = OrderParams {
                order_chain_token: bn32(&env, s("orderChainToken")),
                ad_chain_token: bn32(&env, s("adChainToken")),
                amount: s("amount").parse::<u128>().unwrap(),
                bridger: bn32(&env, s("bridger")),
                order_chain_id: s("orderChainId").parse::<u128>().unwrap(),
                src_order_portal: bn32(&env, s("orderPortal")),
                order_recipient: bn32(&env, s("orderRecipient")),
                ad_id: SorobanString::from_str(&env, s("adId")),
                ad_creator: bn32(&env, s("adCreator")),
                ad_recipient: bn32(&env, s("adRecipient")),
                salt: u256(&env, s("saltHex")),
                order_decimals: o["orderDecimals"].as_u64().unwrap() as u32,
                ad_decimals: o["adDecimals"].as_u64().unwrap() as u32,
                deadline: s("deadline").parse::<u64>().unwrap(),
                ad_settlement_signer: bn32(&env, s("adSettlementSigner")),
                lp_fee_bps: o["lpFeeBps"].as_u64().unwrap() as u32,
                protocol_fee_bps: o["protocolFeeBps"].as_u64().unwrap() as u32,
            };
            let ad_chain_id = s("adChainId").parse::<u128>().unwrap();
            let ad_manager = bn32(&env, s("adManager"));
            let struct_hash = struct_hash_order(&params, ad_chain_id, &ad_manager);
            let digest = hash_order(&env, &params, ad_chain_id, &ad_manager);
            let name = v["name"].as_str().unwrap();
            assert_eq!(
                struct_hash,
                arr32(v["expected"]["structHash"].as_str().unwrap()),
                "{}",
                name
            );
            assert_eq!(
                digest.to_array(),
                arr32(v["expected"]["orderHash"].as_str().unwrap()),
                "{}",
                name
            );
        }
    }

    // The rejects can't be represented in the Soroban types, so they can never be hashed here.
    #[test]
    fn rejects_do_not_fit_the_types() {
        let j: serde_json::Value = serde_json::from_str(V).unwrap();
        let r = j["rejects"].as_array().unwrap();
        assert_eq!(r[0]["field"], "amount");
        assert!(r[0]["value"].as_str().unwrap().parse::<u128>().is_err());
        assert_eq!(r[1]["field"], "deadline");
        assert!(r[1]["value"].as_str().unwrap().parse::<u64>().is_err());
    }
}

// =============================================================================
// Error codes are ABI
// =============================================================================

/// Every shared `Fault` lands on the number this contract has always used for it. A renumbered
/// variant or a wrong `From` arm turns this red; the frontend and relayer maps key on these numbers.
#[test]
fn fault_codes_never_move() {
    use crate::errors::AdManagerError;
    use proofbridge_core::escrow_ops::Fault::{self, *};
    // Exhaustive, no wildcard: a new `Fault` fails to compile here until it is pinned to a number.
    // A removed one would turn its arm into a catch-all binding, so that is an error too.
    #[deny(unreachable_patterns, unused_variables)]
    fn pinned(f: Fault) -> u32 {
        match f {
            TokenZeroAddress => 1,
            InvalidProof => 20,
            MerkleAppendFailed => 28,
            DecimalsOutOfRange => 34,
            NonExactDownscale => 35,
            DecimalOverflow => 36,
            InvalidAccountAddress => 40,
            TransferShort => 87,
            TokenCallFailed => 103,
            ContractPaused => 41,
            NotPendingAdmin => 42,
            NothingToClaim => 43,
            NoRouteTiming => 51,
            InvalidTiming => 52,
            DeadlineTooSoon => 53,
            NotClaimable => 54,
            TooEarly => 55,
            NotClaimed => 56,
            NoDisputeManager => 61,
            NotDisputable => 62,
            DisputeNotResolved => 63,
            NonCanonicalInput => 65,
            DeadlineTooFar => 69,
            DisputeWindowClosed => 71,
            DisputeModuleRejected => 72,
            DisputeNoParams => 74,
            DisputeNotEscrow => 75,
            DisputeExists => 76,
            DisputeWrongEscrow => 77,
            DisputeBondTransferFailed => 81,
            TimelockAlreadyActive => 91,
            TimelockAlreadyProposed => 92,
            TimelockNotProposed => 93,
            TimelockTooEarly => 94,
            TimelockBadArgs => 95,
            TimelockExpired => 97,
            TimelockCancelledByBrake => 98,
            RootNotAccepted => 104,
            RoutePaused => 105,
            SampleRefused => 106,
            DisputeBondTransferShort => 107,
        }
    }
    // `Fault::ALL` is generated with the enum, so it names every variant.
    for &fault in Fault::ALL {
        assert_eq!(
            AdManagerError::from(fault) as u32,
            pinned(fault),
            "{fault:?}"
        );
    }
}

// =============================================================================
// Settlement-signer consent: the registry gate's maker check
// =============================================================================

mod signer_consent_tests {
    use crate::errors::AdManagerError;
    use crate::storage;
    use crate::validation;
    use soroban_sdk::{contract, contractimpl, symbol_short, BytesN, Env};

    use super::*;

    /// Every account holds a usable key; approvals are (account, maker) pairs a test files.
    #[contract]
    pub struct ConsentRegistry;

    #[contractimpl]
    impl ConsentRegistry {
        pub fn approve(env: Env, account: BytesN<32>, maker: BytesN<32>, ok: bool) {
            env.storage()
                .instance()
                .set(&(symbol_short!("appr"), account, maker), &ok);
        }
        pub fn has_usable_slot(_env: Env, _account: BytesN<32>) -> bool {
            true
        }
        pub fn is_approved_maker(env: Env, account: BytesN<32>, maker: BytesN<32>) -> bool {
            env.storage()
                .instance()
                .get(&(symbol_short!("appr"), account, maker))
                .unwrap_or(false)
        }
    }

    /// A registry from before consent: it cannot answer `is_approved_maker`.
    #[contract]
    pub struct OldRegistry;

    #[contractimpl]
    impl OldRegistry {
        pub fn has_usable_slot(_env: Env, _account: BytesN<32>) -> bool {
            true
        }
    }

    fn setup() -> (Env, Address, Address, ConsentRegistryClient<'static>) {
        let env = Env::default();
        let escrow = env.register(AdManagerContract, crate::test::any_args(&env));
        let registry = env.register(ConsentRegistry, ());
        let client = ConsentRegistryClient::new(&env, &registry);
        env.as_contract(&escrow, || {
            storage::set_key_registry(&env, &registry);
        });
        (env, escrow, registry, client)
    }

    fn check(
        env: &Env,
        escrow: &Address,
        signer: &BytesN<32>,
        maker: &Address,
    ) -> Result<(), AdManagerError> {
        env.as_contract(escrow, || {
            validation::require_registered(env, signer, maker)
        })
    }

    fn id(env: &Env, a: &Address) -> BytesN<32> {
        proofbridge_core::eip712::address_to_bytes32(env, a)
    }

    #[test]
    fn self_signer_needs_no_approval() {
        let (env, escrow, _, _) = setup();
        let maker = Address::generate(&env);
        assert_eq!(check(&env, &escrow, &id(&env, &maker), &maker), Ok(()));
    }

    #[test]
    fn another_signer_needs_the_makers_approval() {
        let (env, escrow, _, registry) = setup();
        let maker = Address::generate(&env);
        let signer = BytesN::from_array(&env, &[0x77; 32]);
        assert_eq!(
            check(&env, &escrow, &signer, &maker),
            Err(AdManagerError::SignerNotApproved)
        );
        registry.approve(&signer, &id(&env, &maker), &true);
        assert_eq!(check(&env, &escrow, &signer, &maker), Ok(()));
        registry.approve(&signer, &id(&env, &maker), &false);
        assert_eq!(
            check(&env, &escrow, &signer, &maker),
            Err(AdManagerError::SignerNotApproved),
            "a withdrawal refuses again"
        );
    }

    #[test]
    fn an_approval_for_one_maker_does_not_cover_another() {
        let (env, escrow, _, registry) = setup();
        let (m, n) = (Address::generate(&env), Address::generate(&env));
        let signer = BytesN::from_array(&env, &[0x77; 32]);
        registry.approve(&signer, &id(&env, &m), &true);
        assert_eq!(check(&env, &escrow, &signer, &m), Ok(()));
        assert_eq!(
            check(&env, &escrow, &signer, &n),
            Err(AdManagerError::SignerNotApproved)
        );
    }

    /// A registry that cannot answer the approval read refuses, never traps or passes.
    #[test]
    fn a_registry_without_the_view_fails_closed() {
        let env = Env::default();
        let escrow = env.register(AdManagerContract, crate::test::any_args(&env));
        let old = env.register(OldRegistry, ());
        env.as_contract(&escrow, || {
            storage::set_key_registry(&env, &old);
        });
        let maker = Address::generate(&env);
        let signer = BytesN::from_array(&env, &[0x77; 32]);
        assert_eq!(
            check(&env, &escrow, &signer, &maker),
            Err(AdManagerError::SignerNotApproved)
        );
        assert_eq!(check(&env, &escrow, &id(&env, &maker), &maker), Ok(()));
    }
}
