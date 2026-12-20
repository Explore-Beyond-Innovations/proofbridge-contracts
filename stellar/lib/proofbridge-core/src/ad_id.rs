//! An ad's id, worked out from its maker and a salt, so copying a pending `create_ad` yields a
//! different id. `AdId.sol` is the same function; `test-vectors/ad-ids.json` holds both to one answer.

use soroban_sdk::{Bytes, BytesN, Env, String};

/// The first 16 bytes of `keccak256(maker ‖ salt)` as a version-8 UUID (RFC 9562), lowercase.
pub fn derive(env: &Env, maker: &BytesN<32>, salt: &BytesN<32>) -> String {
    let mut preimage = [0u8; 64];
    preimage[..32].copy_from_slice(&maker.to_array());
    preimage[32..].copy_from_slice(&salt.to_array());
    let mut h = env
        .crypto()
        .keccak256(&Bytes::from_array(env, &preimage))
        .to_array();
    h[6] = (h[6] & 0x0f) | 0x80;
    h[8] = (h[8] & 0x3f) | 0x80;

    const DIGITS: &[u8; 16] = b"0123456789abcdef";
    let mut out = [b'-'; 36];
    let mut at = 0;
    for (i, b) in h.iter().take(16).enumerate() {
        if matches!(i, 4 | 6 | 8 | 10) {
            at += 1;
        }
        out[at] = DIGITS[(b >> 4) as usize];
        out[at + 1] = DIGITS[(b & 0x0f) as usize];
        at += 2;
    }
    String::from_bytes(env, &out)
}

#[cfg(test)]
mod test {
    extern crate std;

    use super::*;

    const VECTORS: &str = include_str!("../../../../test-vectors/ad-ids.json");

    fn b32(env: &Env, v: &serde_json::Value) -> BytesN<32> {
        let hex = v.as_str().unwrap().trim_start_matches("0x");
        let mut out = [0u8; 32];
        for (i, b) in out.iter_mut().enumerate() {
            *b = u8::from_str_radix(&hex[2 * i..2 * i + 2], 16).unwrap();
        }
        BytesN::from_array(env, &out)
    }

    /// The same answers as `AdId.sol`, on the shared vectors.
    #[test]
    fn ids_match_the_shared_vectors() {
        let env = Env::default();
        let json: serde_json::Value = serde_json::from_str(VECTORS).unwrap();
        let rows = json["vectors"].as_array().unwrap();
        assert!(rows.len() > 3);
        for row in rows {
            let id = derive(&env, &b32(&env, &row["maker"]), &b32(&env, &row["salt"]));
            let want = String::from_str(&env, row["adId"].as_str().unwrap());
            assert_eq!(id, want, "{row}");
        }
    }
}
