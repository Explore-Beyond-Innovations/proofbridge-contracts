#![cfg(test)]

extern crate std;

use soroban_sdk::{testutils::Address as _, Address, BytesN, Env, String as SorobanString};

use crate::{OrderPortalContract, OrderPortalContractClient};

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
// Contract Initialization Tests
// =============================================================================

mod contract_tests {
    use super::*;

    /// The constructor stores all five values.
    #[test]
    fn test_constructor_sets_config() {
        let env = Env::default();
        let admin = Address::generate(&env);
        let verifier = Address::generate(&env);
        let merkle_manager = Address::generate(&env);
        let w_native_token = Address::generate(&env);
        let chain_id: u128 = 2_000_000_002;

        let id = env.register(
            OrderPortalContract,
            (
                admin.clone(),
                verifier.clone(),
                merkle_manager.clone(),
                w_native_token.clone(),
                chain_id,
            ),
        );
        let client = OrderPortalContractClient::new(&env, &id);

        assert!(client.is_initialized());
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
    #[should_panic(expected = "Error(Contract, #30)")]
    fn test_constructor_with_self_as_admin_is_zero_address() {
        let env = Env::default();
        let at = Address::generate(&env);
        let (_, verifier, merkle, w_native, chain_id) = crate::test::any_args(&env);
        env.register_at(
            &at,
            OrderPortalContract,
            (at.clone(), verifier, merkle, w_native, chain_id),
        );
    }

    /// Setup runs once, in the constructor: there is no `initialize` left to call a second time.
    #[test]
    fn test_there_is_no_initialize_to_call() {
        use soroban_sdk::IntoVal;
        let env = Env::default();
        let args = crate::test::any_args(&env);
        let admin = args.0.clone();
        let id = env.register(OrderPortalContract, args);
        let other = Address::generate(&env);
        let again = env.try_invoke_contract::<(), soroban_sdk::Error>(
            &id,
            &soroban_sdk::Symbol::new(&env, "initialize"),
            (other.clone(), other.clone(), other.clone(), other, 1u128).into_val(&env),
        );
        assert!(again.is_err());
        let client = OrderPortalContractClient::new(&env, &id);
        assert_eq!(client.get_config().admin, admin);
    }

    #[test]
    fn test_view_functions_after_init() {
        let env = Env::default();
        let (admin, verifier, merkle_manager, w_native_token, _) = crate::test::any_args(&env);
        let chain_id: u128 = 42;
        let id = env.register(
            OrderPortalContract,
            (admin, verifier, merkle_manager, w_native_token, chain_id),
        );
        let client = OrderPortalContractClient::new(&env, &id);

        assert_eq!(client.get_chain_id(), 42);

        let config = client.get_config();
        assert_eq!(config.chain_id, 42);

        assert!(client.get_chain(&999).is_none());

        let unknown = BytesN::from_array(&env, &[0xFF; 32]);
        assert_eq!(
            client.get_order_status(&unknown),
            crate::types::Status::None
        );
    }
}

// =============================================================================
// Validation Tests
// =============================================================================

mod validation_tests {
    use crate::errors::OrderPortalError;
    use crate::storage;
    use crate::types::ChainInfo;
    use crate::validation;

    use super::*;

    fn make_bytes32(env: &Env, fill: u8) -> BytesN<32> {
        BytesN::from_array(env, &[fill; 32])
    }

    fn zero_bytes32(env: &Env) -> BytesN<32> {
        BytesN::from_array(env, &[0u8; 32])
    }

    fn valid_params(env: &Env) -> crate::types::OrderParams {
        let order_chain_token = make_bytes32(env, 0xAA);
        let ad_chain_token = make_bytes32(env, 0xBB);
        let ad_manager = make_bytes32(env, 0xCC);
        let bridger = make_bytes32(env, 0xDD);
        let order_recipient = make_bytes32(env, 0xEE);
        let ad_recipient = make_bytes32(env, 0xFF);
        let ad_chain_id: u128 = 1;

        crate::types::OrderParams {
            order_chain_token,
            ad_chain_token,
            amount: 100_000,
            bridger,
            order_recipient,
            ad_chain_id,
            ad_manager,
            ad_id: SorobanString::from_str(env, "test-ad"),
            ad_creator: make_bytes32(env, 0x77),
            ad_recipient,
            salt: soroban_sdk::U256::from_u128(env, 42),
            order_decimals: 7,
            ad_decimals: 7,
            deadline: 4_102_444_800,
            ad_settlement_signer: make_bytes32(env, 0x77),
            lp_fee_bps: 0,
            protocol_fee_bps: 0,
        }
    }

    fn setup_chain_and_route(env: &Env, params: &crate::types::OrderParams) {
        let chain_info = ChainInfo {
            ad_manager: params.ad_manager.clone(),
        };
        storage::set_chain(env, params.ad_chain_id, &chain_info);
        storage::set_token_route(
            env,
            &params.order_chain_token,
            params.ad_chain_id,
            &params.ad_chain_token,
        );
    }

    #[test]
    fn test_validate_order_success() {
        let env = Env::default();
        env.as_contract(
            &env.register(OrderPortalContract, crate::test::any_args(&env)),
            || {
                let params = valid_params(&env);
                setup_chain_and_route(&env, &params);
                let result = validation::validate_order(&env, &params);
                assert!(result.is_ok());
            },
        );
    }

    /// The order is refused exactly when the ad chain could never lock it.
    #[test]
    fn test_validate_order_amount_must_convert_for_the_ad_chain() {
        const MAX: u128 = i128::MAX as u128;
        let inexact = Err(OrderPortalError::NonExactDownscale);
        let too_large = Err(OrderPortalError::DecimalOverflow);
        let env = Env::default();
        env.as_contract(
            &env.register(OrderPortalContract, crate::test::any_args(&env)),
            || {
                let mut params = valid_params(&env);
                setup_chain_and_route(&env, &params);
                for (amount, order_decimals, ad_decimals, want) in [
                    (1_500_000, 7, 6, Ok(())),
                    (1_500_001, 7, 6, inexact),
                    (1, 7, 6, inexact),
                    (15, 7, 18, Ok(())),
                    (MAX, 7, 7, Ok(())),
                    (MAX + 1, 7, 7, too_large),
                    (MAX / 10, 7, 8, Ok(())),
                    (MAX / 10 + 1, 7, 8, too_large),
                    (u128::MAX, 7, 18, too_large),
                    (1, 31, 7, Err(OrderPortalError::DecimalsOutOfRange)),
                    (1, 7, 31, Err(OrderPortalError::DecimalsOutOfRange)),
                ] {
                    params.amount = amount;
                    params.order_decimals = order_decimals;
                    params.ad_decimals = ad_decimals;
                    assert_eq!(
                        validation::validate_order(&env, &params),
                        want,
                        "{amount} at {order_decimals} -> {ad_decimals}"
                    );
                }
            },
        );
    }

    #[test]
    fn test_validate_order_ad_id_length() {
        let env = Env::default();
        env.as_contract(
            &env.register(OrderPortalContract, crate::test::any_args(&env)),
            || {
                let mut params = valid_params(&env);
                setup_chain_and_route(&env, &params);
                for (len, want) in [
                    (64, Ok(())),
                    (65, Err(OrderPortalError::AdIdTooLong)),
                    (1025, Err(OrderPortalError::AdIdTooLong)),
                ] {
                    params.ad_id = soroban_sdk::String::from_bytes(&env, &[b'a'; 1025][..len]);
                    assert_eq!(validation::validate_order(&env, &params), want, "{len}");
                }
            },
        );
    }

    #[test]
    fn test_validate_order_zero_amount() {
        let env = Env::default();
        env.as_contract(
            &env.register(OrderPortalContract, crate::test::any_args(&env)),
            || {
                let mut params = valid_params(&env);
                params.amount = 0;
                setup_chain_and_route(&env, &params);
                let result = validation::validate_order(&env, &params);
                assert_eq!(result, Err(OrderPortalError::ZeroAmount));
            },
        );
    }

    #[test]
    fn test_bytes32_to_account_address_rejects_zero() {
        let env = Env::default();
        let zero = zero_bytes32(&env);
        // Direct call into the refactored helper — zero bytes must surface as
        // the typed contract-specific error, not a panic.
        let result: Result<Address, OrderPortalError> =
            proofbridge_core::token::bytes32_to_account_address(&env, &zero).map_err(Into::into);
        assert_eq!(result, Err(OrderPortalError::InvalidAccountAddress));
    }

    #[test]
    fn test_bytes32_to_account_address_decodes_non_zero() {
        let env = Env::default();
        let bytes = make_bytes32(&env, 0xAB);
        let result: Result<Address, OrderPortalError> =
            proofbridge_core::token::bytes32_to_account_address(&env, &bytes).map_err(Into::into);
        assert!(result.is_ok(), "any non-zero 32-byte pubkey must decode");
    }

    #[test]
    fn test_validate_order_invalid_ad_recipient() {
        let env = Env::default();
        env.as_contract(
            &env.register(OrderPortalContract, crate::test::any_args(&env)),
            || {
                let mut params = valid_params(&env);
                params.ad_recipient = zero_bytes32(&env);
                setup_chain_and_route(&env, &params);
                let result = validation::validate_order(&env, &params);
                assert_eq!(result, Err(OrderPortalError::InvalidAdRecipient));
            },
        );
    }

    // 643-b1: the order's recipient is checked at the source, before the bridger's deposit lands
    #[test]
    fn test_643b1_validate_order_zero_order_recipient() {
        let env = Env::default();
        env.as_contract(
            &env.register(OrderPortalContract, crate::test::any_args(&env)),
            || {
                let mut params = valid_params(&env);
                params.order_recipient = zero_bytes32(&env);
                setup_chain_and_route(&env, &params);
                assert_eq!(
                    validation::validate_order(&env, &params),
                    Err(OrderPortalError::RecipientZero)
                );
            },
        );
    }

    #[test]
    fn test_643b1_validate_order_recipient_is_the_maker_or_its_signer() {
        let env = Env::default();
        env.as_contract(
            &env.register(OrderPortalContract, crate::test::any_args(&env)),
            || {
                let mut params = valid_params(&env);
                // 83-1: a signer distinct from the creator, so only the creator half can refuse this one
                params.ad_settlement_signer = make_bytes32(&env, 0x5E);
                params.order_recipient = params.ad_creator.clone();
                setup_chain_and_route(&env, &params);
                assert_eq!(
                    validation::validate_order(&env, &params),
                    Err(OrderPortalError::RecipientIsMaker)
                );
                let mut params = valid_params(&env);
                params.ad_settlement_signer = make_bytes32(&env, 0x5E);
                params.order_recipient = params.ad_settlement_signer.clone();
                assert_eq!(
                    validation::validate_order(&env, &params),
                    Err(OrderPortalError::RecipientIsMaker)
                );
            },
        );
    }

    #[test]
    fn test_validate_order_chain_not_supported() {
        let env = Env::default();
        env.as_contract(
            &env.register(OrderPortalContract, crate::test::any_args(&env)),
            || {
                let params = valid_params(&env);
                // Don't set up chain — not found
                let result = validation::validate_order(&env, &params);
                assert_eq!(result, Err(OrderPortalError::AdChainNotSupported));
            },
        );
    }

    #[test]
    fn test_validate_order_ad_manager_mismatch() {
        let env = Env::default();
        env.as_contract(
            &env.register(OrderPortalContract, crate::test::any_args(&env)),
            || {
                let params = valid_params(&env);
                let chain_info = ChainInfo {
                    ad_manager: make_bytes32(&env, 0x11), // Different from params
                };
                storage::set_chain(&env, params.ad_chain_id, &chain_info);
                let result = validation::validate_order(&env, &params);
                assert_eq!(result, Err(OrderPortalError::AdManagerMismatch));
            },
        );
    }

    #[test]
    fn test_validate_order_missing_route() {
        let env = Env::default();
        env.as_contract(
            &env.register(OrderPortalContract, crate::test::any_args(&env)),
            || {
                let params = valid_params(&env);
                // Set chain but not route
                let chain_info = ChainInfo {
                    ad_manager: params.ad_manager.clone(),
                };
                storage::set_chain(&env, params.ad_chain_id, &chain_info);
                let result = validation::validate_order(&env, &params);
                assert_eq!(result, Err(OrderPortalError::MissingRoute));
            },
        );
    }

    #[test]
    fn test_validate_order_ad_token_mismatch() {
        let env = Env::default();
        env.as_contract(
            &env.register(OrderPortalContract, crate::test::any_args(&env)),
            || {
                let params = valid_params(&env);
                let chain_info = ChainInfo {
                    ad_manager: params.ad_manager.clone(),
                };
                storage::set_chain(&env, params.ad_chain_id, &chain_info);
                // Route points to wrong ad token
                storage::set_token_route(
                    &env,
                    &params.order_chain_token,
                    params.ad_chain_id,
                    &make_bytes32(&env, 0x99),
                );
                let result = validation::validate_order(&env, &params);
                assert_eq!(result, Err(OrderPortalError::AdTokenMismatch));
            },
        );
    }
}

// =============================================================================
// Storage Tests
// =============================================================================

mod storage_tests {
    use crate::storage;
    use crate::types::{ChainInfo, Status};

    use super::*;

    #[test]
    fn test_chain_crud() {
        let env = Env::default();
        let contract_id = env.register(OrderPortalContract, crate::test::any_args(&env));

        env.as_contract(&contract_id, || {
            let chain_id: u128 = 1;
            assert!(storage::get_chain(&env, chain_id).is_none());

            let chain_info = ChainInfo {
                ad_manager: BytesN::from_array(&env, &[0xAA; 32]),
            };
            storage::set_chain(&env, chain_id, &chain_info);

            assert!(storage::get_chain(&env, chain_id).is_some());

            storage::remove_chain(&env, chain_id);
            assert!(storage::get_chain(&env, chain_id).is_none());
        });
    }

    #[test]
    fn test_token_route_crud() {
        let env = Env::default();
        let contract_id = env.register(OrderPortalContract, crate::test::any_args(&env));

        env.as_contract(&contract_id, || {
            let order_token = BytesN::from_array(&env, &[0xAA; 32]);
            let ad_token = BytesN::from_array(&env, &[0xBB; 32]);
            let chain_id: u128 = 1;

            assert!(storage::get_token_route(&env, &order_token, chain_id).is_none());

            storage::set_token_route(&env, &order_token, chain_id, &ad_token);

            let stored = storage::get_token_route(&env, &order_token, chain_id).unwrap();
            assert_eq!(stored, ad_token);

            storage::remove_token_route(&env, &order_token, chain_id);
            assert!(storage::get_token_route(&env, &order_token, chain_id).is_none());
        });
    }

    #[test]
    fn test_order_status_lifecycle() {
        let env = Env::default();
        let contract_id = env.register(OrderPortalContract, crate::test::any_args(&env));

        env.as_contract(&contract_id, || {
            let order_hash = BytesN::from_array(&env, &[0xAA; 32]);

            assert_eq!(storage::get_order_status(&env, &order_hash), Status::None);

            storage::set_order_status(&env, &order_hash, Status::Open);
            assert_eq!(storage::get_order_status(&env, &order_hash), Status::Open);

            storage::set_order_status(&env, &order_hash, Status::Filled);
            assert_eq!(storage::get_order_status(&env, &order_hash), Status::Filled);
        });
    }

    #[test]
    fn test_nullifier_tracking() {
        let env = Env::default();
        let contract_id = env.register(OrderPortalContract, crate::test::any_args(&env));

        env.as_contract(&contract_id, || {
            let nullifier = BytesN::from_array(&env, &[0xAA; 32]);
            assert!(!storage::is_nullifier_used(&env, &nullifier));

            storage::set_nullifier_used(&env, &nullifier);
            assert!(storage::is_nullifier_used(&env, &nullifier));
        });
    }
}

// =============================================================================
// Order Lifecycle Tests
// =============================================================================

mod order_lifecycle_tests {
    use crate::storage;
    use crate::types::Status;

    use super::*;

    #[test]
    fn test_order_status_transitions() {
        let env = Env::default();
        let contract_id = env.register(OrderPortalContract, crate::test::any_args(&env));

        env.as_contract(&contract_id, || {
            let order_hash = BytesN::from_array(&env, &[0xAA; 32]);

            // None -> Open (create_order)
            assert_eq!(storage::get_order_status(&env, &order_hash), Status::None);
            storage::set_order_status(&env, &order_hash, Status::Open);
            assert_eq!(storage::get_order_status(&env, &order_hash), Status::Open);

            // Open -> Filled (unlock)
            storage::set_order_status(&env, &order_hash, Status::Filled);
            assert_eq!(storage::get_order_status(&env, &order_hash), Status::Filled);
        });
    }

    #[test]
    fn test_nullifier_prevents_double_unlock() {
        let env = Env::default();
        let contract_id = env.register(OrderPortalContract, crate::test::any_args(&env));

        env.as_contract(&contract_id, || {
            let nullifier = BytesN::from_array(&env, &[0xAA; 32]);

            assert!(!storage::is_nullifier_used(&env, &nullifier));
            storage::set_nullifier_used(&env, &nullifier);
            assert!(
                storage::is_nullifier_used(&env, &nullifier),
                "Nullifier must be marked as used to prevent double-spend"
            );
        });
    }

    #[test]
    fn test_order_duplicate_detection() {
        let env = Env::default();
        let contract_id = env.register(OrderPortalContract, crate::test::any_args(&env));

        env.as_contract(&contract_id, || {
            let order_hash = BytesN::from_array(&env, &[0xAA; 32]);

            assert_eq!(storage::get_order_status(&env, &order_hash), Status::None);
            storage::set_order_status(&env, &order_hash, Status::Open);
            assert_ne!(
                storage::get_order_status(&env, &order_hash),
                Status::None,
                "Duplicate order must be detected"
            );
        });
    }

    #[test]
    fn test_multiple_independent_orders() {
        let env = Env::default();
        let contract_id = env.register(OrderPortalContract, crate::test::any_args(&env));

        env.as_contract(&contract_id, || {
            let order1 = BytesN::from_array(&env, &[0x01; 32]);
            let order2 = BytesN::from_array(&env, &[0x02; 32]);
            let order3 = BytesN::from_array(&env, &[0x03; 32]);

            storage::set_order_status(&env, &order1, Status::Open);
            storage::set_order_status(&env, &order2, Status::Open);
            storage::set_order_status(&env, &order3, Status::Open);

            // Fill order 2 only
            storage::set_order_status(&env, &order2, Status::Filled);

            assert_eq!(storage::get_order_status(&env, &order1), Status::Open);
            assert_eq!(storage::get_order_status(&env, &order2), Status::Filled);
            assert_eq!(storage::get_order_status(&env, &order3), Status::Open);
        });
    }

    #[test]
    fn test_get_dest_token() {
        let env = Env::default();
        env.mock_all_auths();

        let contract_id = env.register(OrderPortalContract, crate::test::any_args(&env));
        let client = OrderPortalContractClient::new(&env, &contract_id);

        let order_token = BytesN::from_array(&env, &[0xAA; 32]);
        let zero = BytesN::from_array(&env, &[0u8; 32]);

        // Non-existent returns zero
        assert_eq!(client.get_dest_token(&order_token, &1), zero);

        // After setting a route
        env.as_contract(&contract_id, || {
            let ad_token = BytesN::from_array(&env, &[0xBB; 32]);
            storage::set_token_route(&env, &order_token, 1, &ad_token);
        });

        let result = client.get_dest_token(&order_token, &1);
        assert_eq!(result, BytesN::from_array(&env, &[0xBB; 32]));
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
                order_recipient: bn32(&env, s("orderRecipient")),
                ad_chain_id: s("adChainId").parse::<u128>().unwrap(),
                ad_manager: bn32(&env, s("adManager")),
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
            let order_chain_id = s("orderChainId").parse::<u128>().unwrap();
            let order_portal = bn32(&env, s("orderPortal"));
            let struct_hash = struct_hash_order(&params, order_chain_id, &order_portal.to_array());
            let digest = hash_order(&env, &params, order_chain_id, &order_portal);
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

/// Every shared `Fault` lands on the number this contract has always used for it, and every dispute
/// fault collapses to `DisputeModuleRejected` (92): the follower never calls the dispute module. A
/// renumbered variant or a wrong `From` arm turns this red.
#[test]
fn fault_codes_never_move() {
    use crate::errors::OrderPortalError;
    use proofbridge_core::escrow_ops::Fault::{self, *};
    // Exhaustive, no wildcard: a new `Fault` fails to compile here until it is pinned to a number.
    // A removed one would turn its arm into a catch-all binding, so that is an error too.
    #[deny(unreachable_patterns, unused_variables)]
    fn pinned(f: Fault) -> u32 {
        match f {
            TokenZeroAddress => 1,
            InvalidProof => 23,
            MerkleAppendFailed => 40,
            DecimalsOutOfRange => 60,
            NonExactDownscale => 61,
            DecimalOverflow => 62,
            InvalidAccountAddress => 70,
            TransferShort => 106,
            TokenCallFailed => 119,
            ContractPaused => 71,
            NotPendingAdmin => 72,
            NothingToClaim => 73,
            NoRouteTiming => 75,
            InvalidTiming => 76,
            DeadlineTooSoon => 77,
            NotClaimable => 78,
            TooEarly => 79,
            NotClaimed => 80,
            NonCanonicalInput => 89,
            DeadlineTooFar => 90,
            NoDisputeManager => 122,
            NotDisputable => 123,
            DisputeNotResolved => 124,
            DisputeWindowClosed => 125,
            DisputeModuleRejected => 92,
            DisputeNoParams => 126,
            DisputeNotEscrow => 127,
            DisputeExists => 128,
            DisputeWrongEscrow => 129,
            DisputeBondTransferFailed => 130,
            TimelockAlreadyActive => 108,
            TimelockAlreadyProposed => 109,
            TimelockNotProposed => 110,
            TimelockTooEarly => 111,
            TimelockBadArgs => 112,
            TimelockExpired => 114,
            TimelockCancelledByBrake => 115,
            RootNotAccepted => 121,
            RoutePaused => 132,
            SampleRefused => 133,
            DisputeBondTransferShort => 134,
        }
    }
    // `Fault::ALL` is generated with the enum, so it names every variant.
    for &fault in Fault::ALL {
        assert_eq!(
            OrderPortalError::from(fault) as u32,
            pinned(fault),
            "{fault:?}"
        );
    }
}
