// Test vectors validation
//
// These tests validate encoding/decoding against known test vectors.
// For key generation tests, see bbs_integration.rs which uses @packages/bbs/src/keys.rs

use did_key_bls12381::{decode_did_key, encode_did_key};
use serde::{Deserialize, Serialize};

#[derive(Debug, Serialize, Deserialize)]
struct TestVector {
    description: String,
    input: Input,
    output: Output,
}

#[derive(Debug, Serialize, Deserialize)]
struct Input {
    seed: String,
    #[serde(rename = "keyMaterial")]
    key_material: String,
}

#[derive(Debug, Serialize, Deserialize)]
struct Output {
    #[serde(rename = "secretKey")]
    secret_key: Key,
    #[serde(rename = "publicKey")]
    public_key: Key,
    #[serde(rename = "didKey")]
    did_key: String,
}

#[derive(Debug, Serialize, Deserialize)]
struct Key {
    hex: String,
    base64url: String,
}

fn load_test_vectors() -> Vec<TestVector> {
    let json = include_str!("../fixtures/test-vectors.json");
    serde_json::from_str(json).expect("Failed to parse test vectors")
}

#[test]
fn test_public_key_to_did_key_encoding() {
    let vectors = load_test_vectors();

    for vector in vectors {
        println!("\nTesting: {}", vector.description);
        println!("Input seed: {}", vector.input.seed);

        let public_key_hex = &vector.output.public_key.hex;
        let expected_did_key = &vector.output.did_key;

        // Encode public key to DID key
        let encoded_did_key = encode_did_key(public_key_hex)
            .expect("Failed to encode public key to DID key");

        println!("Public key (hex): {}", public_key_hex);
        println!("Expected DID key: {}", expected_did_key);
        println!("Encoded DID key:  {}", encoded_did_key);

        assert_eq!(
            expected_did_key, &encoded_did_key,
            "DID key encoding mismatch for: {}",
            vector.description
        );

        println!("✓ Encoding test passed");
    }
}

#[test]
fn test_did_key_to_public_key_decoding() {
    let vectors = load_test_vectors();

    for vector in vectors {
        println!("\nTesting: {}", vector.description);

        let did_key = &vector.output.did_key;
        let expected_public_key_hex = &vector.output.public_key.hex;

        // Decode DID key to public key
        let decoded_public_key = decode_did_key(did_key)
            .expect("Failed to decode DID key to public key");

        println!("DID key: {}", did_key);
        println!("Expected public key (hex): {}", expected_public_key_hex);
        println!("Decoded public key (hex):  {}", decoded_public_key);

        assert_eq!(
            expected_public_key_hex, &decoded_public_key,
            "Public key decoding mismatch for: {}",
            vector.description
        );

        println!("✓ Decoding test passed");
    }
}

#[test]
fn test_roundtrip_encoding_decoding() {
    let vectors = load_test_vectors();

    for vector in vectors {
        println!("\nTesting roundtrip: {}", vector.description);

        let original_public_key = &vector.output.public_key.hex;
        let original_did_key = &vector.output.did_key;

        // Encode public key to DID key
        let encoded_did_key = encode_did_key(original_public_key)
            .expect("Failed to encode");

        // Decode back to public key
        let decoded_public_key = decode_did_key(&encoded_did_key)
            .expect("Failed to decode");

        println!("Original public key: {}", original_public_key);
        println!("Encoded DID key:     {}", encoded_did_key);
        println!("Decoded public key:  {}", decoded_public_key);

        // Verify roundtrip
        assert_eq!(
            original_public_key, &decoded_public_key,
            "Roundtrip failed: public key mismatch"
        );

        assert_eq!(
            original_did_key, &encoded_did_key,
            "Roundtrip failed: DID key mismatch"
        );

        println!("✓ Roundtrip test passed");
    }
}

#[test]
fn test_all_vector_fields() {
    let vectors = load_test_vectors();

    for vector in vectors {
        println!("\nVerifying all fields for: {}", vector.description);

        // Verify seed/key material exists
        assert!(!vector.input.seed.is_empty(), "Seed should not be empty");
        assert!(!vector.input.key_material.is_empty(), "Key material should not be empty");

        // Verify secret key
        assert_eq!(
            vector.output.secret_key.hex.len(),
            64,
            "Secret key hex should be 32 bytes (64 chars)"
        );

        // Verify public key
        assert_eq!(
            vector.output.public_key.hex.len(),
            192,
            "Public key hex should be 96 bytes (192 chars) for BLS12381 G2"
        );

        // Verify DID key format
        assert!(
            vector.output.did_key.starts_with("did:key:z"),
            "DID key should start with 'did:key:z'"
        );

        println!("✓ All fields valid");
    }
}
