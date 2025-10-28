use bbs::{create_proof, generate_keypair, sign, verify, verify_proof};
use serde_json::Value;
use std::fs;

#[test]
fn test_keypair_generation() {
    let result = generate_keypair();
    assert!(result.is_ok(), "Keypair generation should succeed");

    let (sk, pk) = result.unwrap();
    assert!(!sk.is_empty(), "Secret key should not be empty");
    assert!(!pk.is_empty(), "Public key should not be empty");
    assert!(sk.len() > 0, "Secret key should have content");
    assert!(pk.len() > 0, "Public key should have content");
}

#[test]
fn test_sign_and_verify_from_fixtures() {
    // Load messages from fixtures
    let messages_json = fs::read_to_string("fixtures/messages.json")
        .expect("Failed to read messages fixture");
    let messages_data: Value = serde_json::from_str(&messages_json)
        .expect("Failed to parse messages JSON");

    let messages: Vec<String> = messages_data["messages"]
        .as_array()
        .expect("messages should be an array")
        .iter()
        .map(|m| m.as_str().expect("message should be string").to_string())
        .collect();

    let header = messages_data["header"]
        .as_str()
        .expect("header should be string");

    // Generate keypair
    let (sk, pk) = generate_keypair().expect("Keypair generation failed");

    // Sign messages
    let signature = sign(&messages, &sk, &pk, Some(header))
        .expect("Signing should succeed");
    assert!(!signature.is_empty(), "Signature should not be empty");

    // Verify signature
    let verify_result = verify(&signature, &messages, &pk, Some(header));
    assert!(verify_result.is_ok(), "Signature verification should succeed");
}

#[test]
fn test_sign_verify_without_header() {
    let (sk, pk) = generate_keypair().expect("Keypair generation failed");

    let messages = vec![
        "Alice".to_string(),
        "30".to_string(),
    ];

    // Sign without header
    let signature = sign(&messages, &sk, &pk, None)
        .expect("Signing should succeed");

    // Verify without header
    let verify_result = verify(&signature, &messages, &pk, None);
    assert!(verify_result.is_ok(), "Signature verification should succeed");
}

#[test]
fn test_invalid_signature_verification() {
    let (sk, pk) = generate_keypair().expect("Keypair generation failed");

    let messages = vec!["Alice".to_string()];

    let signature = sign(&messages, &sk, &pk, None)
        .expect("Signing should succeed");

    // Try to verify with different messages
    let wrong_messages = vec!["Bob".to_string()];

    let verify_result = verify(&signature, &wrong_messages, &pk, None);
    assert!(verify_result.is_err(), "Verification with wrong messages should fail");
}

#[test]
fn test_create_and_verify_proof() {
    // Load test data from fixtures
    let proof_json = fs::read_to_string("fixtures/proof_test.json")
        .expect("Failed to read proof fixture");
    let proof_data: Value = serde_json::from_str(&proof_json)
        .expect("Failed to parse proof JSON");

    let messages: Vec<String> = proof_data["messages"]
        .as_array()
        .expect("messages should be an array")
        .iter()
        .map(|m| m.as_str().expect("message should be string").to_string())
        .collect();

    let disclosed_indexes: Vec<usize> = proof_data["disclosed_indexes"]
        .as_array()
        .expect("disclosed_indexes should be an array")
        .iter()
        .map(|i| i.as_u64().expect("index should be number") as usize)
        .collect();

    let disclosed_messages: Vec<String> = proof_data["disclosed_messages"]
        .as_array()
        .expect("disclosed_messages should be an array")
        .iter()
        .map(|m| m.as_str().expect("message should be string").to_string())
        .collect();

    let header = proof_data["header"].as_str().expect("header should be string");
    let nonce = proof_data["nonce"].as_str().expect("nonce should be string");

    // Generate keypair and sign
    let (sk, pk) = generate_keypair().expect("Keypair generation failed");
    let signature = sign(&messages, &sk, &pk, Some(header))
        .expect("Signing should succeed");

    // Create proof
    let proof = create_proof(
        &signature,
        &messages,
        &pk,
        &disclosed_indexes,
        Some(header),
        Some(nonce),
    )
    .expect("Proof generation should succeed");
    assert!(!proof.is_empty(), "Proof should not be empty");

    // Verify proof
    let verify_result = verify_proof(
        &proof,
        &disclosed_messages,
        &disclosed_indexes,
        &pk,
        Some(header),
        Some(nonce),
    );
    assert!(verify_result.is_ok(), "Proof verification should succeed");
}

#[test]
fn test_proof_selective_disclosure() {
    let (sk, pk) = generate_keypair().expect("Keypair generation failed");

    // Create 5 messages
    let messages = vec![
        "Alice".to_string(),
        "30".to_string(),
        "New York".to_string(),
        "Engineer".to_string(),
        "alice@example.com".to_string(),
    ];

    let signature = sign(&messages, &sk, &pk, None)
        .expect("Signing should succeed");

    // Disclose only messages at index 1 and 3
    let disclosed_indexes = vec![1, 3];
    let disclosed_messages = vec![messages[1].clone(), messages[3].clone()];

    let proof = create_proof(
        &signature,
        &messages,
        &pk,
        &disclosed_indexes,
        None,
        None,
    )
    .expect("Proof generation should succeed");

    // Verify proof with only disclosed messages
    let verify_result = verify_proof(
        &proof,
        &disclosed_messages,
        &disclosed_indexes,
        &pk,
        None,
        None,
    );
    assert!(verify_result.is_ok(), "Proof verification should succeed");
}

#[test]
fn test_proof_with_invalid_disclosed_messages() {
    let (sk, pk) = generate_keypair().expect("Keypair generation failed");

    let messages = vec![
        "Alice".to_string(),
        "30".to_string(),
        "New York".to_string(),
    ];

    let signature = sign(&messages, &sk, &pk, None)
        .expect("Signing should succeed");

    let disclosed_indexes = vec![0, 2];
    let proof = create_proof(
        &signature,
        &messages,
        &pk,
        &disclosed_indexes,
        None,
        None,
    )
    .expect("Proof generation should succeed");

    // Try to verify with wrong disclosed messages
    let wrong_disclosed_messages = vec![
        "Bob".to_string(),
        "Los Angeles".to_string(),
    ];

    let verify_result = verify_proof(
        &proof,
        &wrong_disclosed_messages,
        &disclosed_indexes,
        &pk,
        None,
        None,
    );
    assert!(verify_result.is_err(), "Verification with wrong messages should fail");
}
