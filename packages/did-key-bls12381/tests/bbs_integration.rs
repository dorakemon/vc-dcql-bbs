// Minimal integration test with BBS package
//
// All key generation MUST use @packages/bbs/src/keys.rs::generate_keypair

use bbs::generate_keypair;
use did_key_bls12381::{decode_did_key, encode_did_key};

#[test]
fn test_bbs_keypair_to_did_key() {
    // Generate keypair using BBS package
    let (_, public_key) = generate_keypair().unwrap();

    // Encode to DID key
    let did_key = encode_did_key(&public_key).unwrap();
    assert!(did_key.starts_with("did:key:z"));

    // Decode back to public key
    let decoded = decode_did_key(&did_key).unwrap();
    assert_eq!(public_key, decoded);
}
