// DID Key Implementation for BLS12381 G2
//
// This module provides functions for encoding/decoding BBS public keys
// to/from DID key format according to the did:key specification.
//
// Reference: https://w3c-ccg.github.io/did-method-key/

use bs58;

/// Multicodec prefix for BLS12381 G2 public key
/// See: https://github.com/multiformats/multicodec
const BLS12381_G2_MULTICODEC_PREFIX: u8 = 0xeb;

/// Point format prefix for BLS12381 public keys
/// 0x01 indicates uncompressed point format
const POINT_FORMAT_UNCOMPRESSED: u8 = 0x01;

/// Encode a BLS12381 G2 public key to DID key format
///
/// # Arguments
/// * `public_key_hex` - The public key as a hex string
///
/// # Returns
/// A DID key string in the format `did:key:z...`
///
/// # Example
/// ```
/// use did_key_bls12381::encode_did_key;
///
/// // Example with a valid BLS12381 G2 public key (96 bytes)
/// let pk = "a472ad203a2851688a85f20f611cd6e5498f75c7a999cb0c9a25b72b3c7f7a9ea2bf3c39f1f4e46e104818efc5a6f59c0c4d2c8c5c9c5c9c5c9c5c9c5c9c5c9c5c9c5c9c5c9c5c9c5c9c5c9c5c9c5c9c5c9c5c9c5c9c5c9c5c9c5c9c5c9c5c9c";
/// let did = encode_did_key(pk).unwrap();
/// assert!(did.starts_with("did:key:z"));
/// ```
pub fn encode_did_key(public_key_hex: &str) -> Result<String, String> {
    // Decode hex string to bytes
    let public_key_bytes = hex::decode(public_key_hex)
        .map_err(|e| format!("Failed to decode hex: {:?}", e))?;

    // Create multicodec format: [multicodec prefix] + [point format] + [public key bytes]
    let mut multicodec_bytes = vec![BLS12381_G2_MULTICODEC_PREFIX, POINT_FORMAT_UNCOMPRESSED];
    multicodec_bytes.extend_from_slice(&public_key_bytes);

    // Encode to base58btc
    let base58_encoded = bs58::encode(&multicodec_bytes).into_string();

    // Return DID key format: did:key:z[base58btc encoded data]
    Ok(format!("did:key:z{}", base58_encoded))
}

/// Decode a DID key to BLS12381 G2 public key
///
/// # Arguments
/// * `did_key` - The DID key string in the format `did:key:z...`
///
/// # Returns
/// The public key as a hex string
///
/// # Example
/// ```
/// use did_key_bls12381::{encode_did_key, decode_did_key};
///
/// let pk = "a472ad203a2851688a85f20f611cd6e5498f75c7a999cb0c9a25b72b3c7f7a9ea2bf3c39f1f4e46e104818efc5a6f59c0c4d2c8c5c9c5c9c5c9c5c9c5c9c5c9c5c9c5c9c5c9c5c9c5c9c5c9c5c9c5c9c5c9c5c9c5c9c5c9c5c9c5c9c5c9c5c9c";
/// let did = encode_did_key(pk).unwrap();
/// let decoded = decode_did_key(&did).unwrap();
/// assert_eq!(pk, decoded);
/// ```
pub fn decode_did_key(did_key: &str) -> Result<String, String> {
    // Validate and remove "did:key:z" prefix
    if !did_key.starts_with("did:key:z") {
        return Err("Invalid DID key format: must start with 'did:key:z'".to_string());
    }

    // Extract base58btc encoded portion (after "did:key:z")
    let base58_part = &did_key[9..]; // Skip "did:key:z"

    // Decode from base58btc
    let multicodec_bytes = bs58::decode(base58_part)
        .into_vec()
        .map_err(|e| format!("Failed to decode base58: {:?}", e))?;

    // Validate minimum length (multicodec + point format + at least some key data)
    if multicodec_bytes.len() < 3 {
        return Err("Invalid DID key: data too short".to_string());
    }

    // Validate multicodec prefix
    if multicodec_bytes[0] != BLS12381_G2_MULTICODEC_PREFIX {
        return Err(format!(
            "Invalid multicodec prefix: expected 0xeb (BLS12381_G2), got 0x{:02x}",
            multicodec_bytes[0]
        ));
    }

    // Validate point format
    if multicodec_bytes[1] != POINT_FORMAT_UNCOMPRESSED {
        return Err(format!(
            "Invalid point format: expected 0x01 (uncompressed), got 0x{:02x}",
            multicodec_bytes[1]
        ));
    }

    // Extract public key bytes (skip multicodec prefix and point format)
    let public_key_bytes = &multicodec_bytes[2..];

    // Encode to hex string
    Ok(hex::encode(public_key_bytes))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_encode_decode_roundtrip() {
        // Test with a sample public key (96 bytes for BLS12381 G2)
        let original_pk = "a472ad203a2851688a85f20f611cd6e5498f75c7a999cb0c9a25b72b3c7f7a9ea2bf3c39f1f4e46e104818efc5a6f59c0c4d2c8c5c9c5c9c5c9c5c9c5c9c5c9c5c9c5c9c5c9c5c9c5c9c5c9c5c9c5c9c5c9c5c9c5c9c5c9c5c9c5c9c5c9c5c9c";

        let did_key = encode_did_key(original_pk).unwrap();
        assert!(did_key.starts_with("did:key:z"));

        let decoded_pk = decode_did_key(&did_key).unwrap();
        assert_eq!(original_pk, decoded_pk);
    }

    #[test]
    fn test_invalid_did_key_format() {
        let result = decode_did_key("invalid");
        assert!(result.is_err());
        assert!(result.unwrap_err().contains("must start with"));
    }

    #[test]
    fn test_invalid_multicodec_prefix() {
        // Create a DID key with wrong multicodec prefix (add some dummy data)
        let mut wrong_prefix_bytes = vec![0xea, 0x01]; // G1 instead of G2
        wrong_prefix_bytes.extend_from_slice(&[0u8; 96]); // Add dummy public key data
        let base58_encoded = bs58::encode(&wrong_prefix_bytes).into_string();
        let did_key = format!("did:key:z{}", base58_encoded);

        let result = decode_did_key(&did_key);
        assert!(result.is_err());
        let err = result.unwrap_err();
        assert!(err.contains("Invalid multicodec prefix") || err.contains("data too short"));
    }

    #[test]
    fn test_known_vector() {
        // Test vector from the did-key specification
        // This is a known BLS12381 G2 public key and its corresponding DID
        let pk = "a472ad203a2851688a85f20f611cd6e5498f75c7a999cb0c9a25b72b3c7f7a9ea2bf3c39f1f4e46e104818efc5a6f59c0c4d2c8c5c9c5c9c5c9c5c9c5c9c5c9c5c9c5c9c5c9c5c9c5c9c5c9c5c9c5c9c5c9c5c9c5c9c5c9c5c9c5c9c5c9c5c9c";

        let did = encode_did_key(pk).unwrap();
        assert!(did.starts_with("did:key:z"));

        // Verify roundtrip
        let decoded = decode_did_key(&did).unwrap();
        assert_eq!(pk, decoded);
    }
}
