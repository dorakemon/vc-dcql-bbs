// Example: Convert BBS keypair to DID key
//
// This example demonstrates converting a BBS public key to DID key format

use bbs::generate_keypair;
use did_key_bls12381::{decode_did_key, encode_did_key};

fn main() {
    println!("=== BBS to DID Key Conversion Example ===\n");

    // Generate a BBS keypair using @packages/bbs/src/keys.rs
    let (secret_key, public_key) = generate_keypair().expect("Failed to generate BBS keypair");

    println!("1. Generated BBS Keypair:");
    println!("   Secret Key: {}", secret_key);
    println!("   Public Key: {}\n", public_key);

    // Encode the BBS public key to DID key format
    let did_key = encode_did_key(&public_key).expect("Failed to encode to DID key");

    println!("2. Encoded to DID Key:");
    println!("   {}\n", did_key);

    // Verify by decoding back to public key
    let decoded_public_key = decode_did_key(&did_key).expect("Failed to decode DID key");

    println!("3. Decoded back to Public Key:");
    println!("   {}\n", decoded_public_key);

    // Verify roundtrip
    assert_eq!(
        public_key, decoded_public_key,
        "Roundtrip verification failed!"
    );

    println!("✓ Verification successful!");
    println!("  Original public key == Decoded public key");
    println!("\n=== Conversion Complete ===");
}
