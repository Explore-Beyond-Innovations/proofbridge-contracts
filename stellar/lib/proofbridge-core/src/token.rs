//! Token handling shared between AdManager and OrderPortal contracts

use soroban_sdk::{token, Address, BytesN, Env, String as SorobanString};
use stellar_strkey::Contract;

use crate::escrow_ops::Fault;

// =============================================================================
// Constants
// =============================================================================

/// Native token placeholder address (all 0xEE bytes)
/// Equivalent to EVM's 0xEeeeEeeeEeEeeEeEeEeeEEEeeeeEeeeeeeeEEeE
pub const NATIVE_TOKEN_ADDRESS: [u8; 32] = [
    0xEE, 0xEE, 0xEE, 0xEE, 0xEE, 0xEE, 0xEE, 0xEE, 0xEE, 0xEE, 0xEE, 0xEE, 0xEE, 0xEE, 0xEE, 0xEE,
    0xEE, 0xEE, 0xEE, 0xEE, 0xEE, 0xEE, 0xEE, 0xEE, 0xEE, 0xEE, 0xEE, 0xEE, 0xEE, 0xEE, 0xEE, 0xEE,
];

// =============================================================================
// Native Token Check
// =============================================================================

/// Check if the given token address represents the native token (XLM)
pub fn is_native_token(token_addr: &BytesN<32>) -> bool {
    token_addr.to_array() == NATIVE_TOKEN_ADDRESS
}

// =============================================================================
// BytesN<32> to Address Conversion
// =============================================================================

/// Convert BytesN<32> token address to Soroban Address
///
/// Returns None for the native token marker (use w_native_token instead).
pub fn bytes32_to_token_address(env: &Env, bytes: &BytesN<32>) -> Option<Address> {
    if is_native_token(bytes) {
        return None;
    }

    let contract_id = bytes.to_array();
    let strkey = Contract(contract_id).to_string();

    let strkey_bytes = strkey.as_bytes();
    let soroban_str = SorobanString::from_str(env, core::str::from_utf8(strkey_bytes).unwrap());
    Some(Address::from_string(&soroban_str))
}

/// Re-encode a BytesN<32> Ed25519 pubkey as a Soroban `G...` account `Address`.
///
/// Rejects the all-zero 32-byte pubkey with `Fault::InvalidAccountAddress`.
/// Any other 32-byte value is deterministically strkey-encoded and wrapped as
/// an `Address`; this does NOT verify the key corresponds to a funded or
/// existing Stellar account, and it only produces account (`G...`) addresses —
/// Soroban contract (`C...`) addresses are not supported here.
pub fn bytes32_to_account_address(env: &Env, bytes: &BytesN<32>) -> Result<Address, Fault> {
    use stellar_strkey::ed25519::PublicKey;

    if bytes.to_array().iter().all(|&b| b == 0) {
        return Err(Fault::InvalidAccountAddress);
    }

    let strkey = PublicKey(bytes.to_array()).to_string();
    let soroban_str = SorobanString::from_str(env, strkey.as_str());
    Ok(Address::from_string(&soroban_str))
}

// =============================================================================
// Token Operations
// =============================================================================

/// A u128 amount as the i128 SEP-41 moves. `as` would turn a huge amount negative, and the standard
/// does not say a token must refuse that.
pub fn to_i128(amount: u128) -> Result<i128, Fault> {
    i128::try_from(amount).map_err(|_| Fault::DecimalOverflow)
}

/// A token's answer, or `TokenCallFailed`. Called plainly, a token's error leaves this contract under
/// the token's own number, which reads as one of ours (a Stellar asset's 10, "balance too low", is
/// another error here).
fn answered<T, C, E>(answer: Result<Result<T, C>, E>) -> Result<T, Fault> {
    match answer {
        Ok(Ok(v)) => Ok(v),
        _ => Err(Fault::TokenCallFailed),
    }
}

/// Transfer tokens using BytesN<32> token address
///
/// For native tokens, uses the wrapped native token contract.
pub fn transfer_tokens(
    env: &Env,
    token_bytes: &BytesN<32>,
    w_native_addr: &Address,
    from: &Address,
    to: &Address,
    amount: u128,
) -> Result<(), Fault> {
    let amount_i128 = to_i128(amount)?;

    if is_native_token(token_bytes) {
        let token_client = token::Client::new(env, w_native_addr);
        answered(token_client.try_transfer(from, to, &amount_i128))?;
    } else {
        if let Some(token_addr) = bytes32_to_token_address(env, token_bytes) {
            let token_client = token::Client::new(env, &token_addr);
            answered(token_client.try_transfer(from, to, &amount_i128))?;
        } else {
            return Err(Fault::TokenZeroAddress);
        }
    }

    Ok(())
}

/// Transfer tokens from user to contract using BytesN<32> token address. Every non-native pull
/// checks this escrow's balance rose by exactly `amount` (`TransferShort` otherwise): the escrow
/// does not know a token's kind, a fee-on-transfer token would leave it short (the shortfall later
/// paid from other users' funds), and an over-credit is a balance nothing accounts for. Only the
/// transfer itself is checked; a token that rebases later is kept out by route admission. Native
/// (wrapped XLM) is exact already.
pub fn transfer_from_user_bytes32(
    env: &Env,
    token_bytes: &BytesN<32>,
    w_native_addr: &Address,
    from: &Address,
    amount: u128,
) -> Result<(), Fault> {
    let contract_addr = env.current_contract_address();
    if is_native_token(token_bytes) {
        return transfer_tokens(
            env,
            token_bytes,
            w_native_addr,
            from,
            &contract_addr,
            amount,
        );
    }
    let token_addr = bytes32_to_token_address(env, token_bytes).ok_or(Fault::TokenZeroAddress)?;
    let client = token::Client::new(env, &token_addr);
    let amount_i128 = to_i128(amount)?;
    let before = answered(client.try_balance(&contract_addr))?;
    answered(client.try_transfer(from, &contract_addr, &amount_i128))?;
    if answered(client.try_balance(&contract_addr))? - before != amount_i128 {
        return Err(Fault::TransferShort);
    }
    Ok(())
}

/// Transfer tokens from contract to user using BytesN<32> token address
pub fn transfer_to_user_bytes32(
    env: &Env,
    token_bytes: &BytesN<32>,
    w_native_addr: &Address,
    to: &Address,
    amount: u128,
) -> Result<(), Fault> {
    let contract_addr = env.current_contract_address();
    transfer_tokens(env, token_bytes, w_native_addr, &contract_addr, to, amount)
}

/// Query the `decimals()` view of a token referenced by BytesN<32>.
pub fn token_decimals_bytes32(
    env: &Env,
    token_bytes: &BytesN<32>,
    w_native_addr: &Address,
) -> Result<u32, Fault> {
    if is_native_token(token_bytes) {
        let token_client = token::Client::new(env, w_native_addr);
        return answered(token_client.try_decimals());
    }

    let token_addr = bytes32_to_token_address(env, token_bytes).ok_or(Fault::TokenZeroAddress)?;
    let token_client = token::Client::new(env, &token_addr);
    answered(token_client.try_decimals())
}

/// Transfer tokens from contract to recipient using BytesN<32> addresses
pub fn transfer_to_recipient_bytes32(
    env: &Env,
    token_bytes: &BytesN<32>,
    w_native_addr: &Address,
    recipient_bytes: &BytesN<32>,
    amount: u128,
) -> Result<(), Fault> {
    let contract_addr = env.current_contract_address();
    let recipient = bytes32_to_account_address(env, recipient_bytes)?;
    transfer_tokens(
        env,
        token_bytes,
        w_native_addr,
        &contract_addr,
        &recipient,
        amount,
    )
}

/// Best-effort variant: returns false instead of panicking when the token
/// transfer fails, so payout failures can degrade to a claimable credit.
pub fn try_transfer_to_recipient_bytes32(
    env: &Env,
    token_bytes: &BytesN<32>,
    w_native_addr: &Address,
    recipient_bytes: &BytesN<32>,
    amount: u128,
) -> bool {
    use stellar_strkey::ed25519::PublicKey;

    if recipient_bytes.to_array().iter().all(|&b| b == 0) {
        return false;
    }
    let strkey = PublicKey(recipient_bytes.to_array()).to_string();
    let recipient = Address::from_string(&SorobanString::from_str(env, strkey.as_str()));

    let token_addr = if is_native_token(token_bytes) {
        w_native_addr.clone()
    } else {
        match bytes32_to_token_address(env, token_bytes) {
            Some(a) => a,
            None => return false,
        }
    };
    let Ok(amount_i128) = to_i128(amount) else {
        return false;
    };
    let client = token::Client::new(env, &token_addr);
    client
        .try_transfer(&env.current_contract_address(), &recipient, &amount_i128)
        .is_ok()
}
