use vc::{sign_credential, verify_credential};
use bbs::generate_keypair;

#[test]
fn test_sign_unsigned_document_sample() {
    let (sk, pk) = generate_keypair().unwrap();

    // Read the unsigned document from samples
    let unsigned_vc = include_str!("../../../samples/unsigned-document.json");

    // Sign the credential
    let signed_vc = sign_credential(unsigned_vc, &sk, &pk).unwrap();

    // Parse to verify structure
    let vc: serde_json::Value = serde_json::from_str(&signed_vc).unwrap();

    // Verify it has a proof
    assert!(vc.get("proof").is_some());

    // Verify the proof structure
    let proof = vc["proof"].as_object().unwrap();
    assert_eq!(proof["type"].as_str().unwrap(), "DataIntegrityProof");
    assert_eq!(proof["cryptosuite"].as_str().unwrap(), "bbs-2025-dorakemon");
    assert_eq!(proof["proofPurpose"].as_str().unwrap(), "assertionMethod");
    assert!(proof["verificationMethod"].as_str().unwrap().starts_with("did:key:z"));
    assert!(proof["proofValue"].as_str().unwrap().starts_with("z"));
    assert!(proof.get("created").is_some());

    // Verify the signature
    let verify_result = verify_credential(&signed_vc, &pk);
    assert!(verify_result.is_ok(), "Verification failed: {:?}", verify_result.err());

    // Print the signed credential for inspection
    println!("Signed Verifiable Credential:");
    println!("{}", signed_vc);
}

#[test]
fn test_verify_fails_with_modified_credential() {
    let (sk, pk) = generate_keypair().unwrap();

    let unsigned_vc = include_str!("../../../samples/unsigned-document.json");
    let signed_vc = sign_credential(unsigned_vc, &sk, &pk).unwrap();

    // Modify the credential
    let mut vc: serde_json::Value = serde_json::from_str(&signed_vc).unwrap();
    vc["credentialSubject"]["name"] = serde_json::Value::String("Modified Name".to_string());
    let modified_vc = serde_json::to_string(&vc).unwrap();

    // Verification should fail
    let verify_result = verify_credential(&modified_vc, &pk);
    assert!(verify_result.is_err());
}

#[test]
fn test_complex_credential_with_nested_objects() {
    let (sk, pk) = generate_keypair().unwrap();

    let unsigned_vc = r#"{
        "@context": [
            "https://www.w3.org/2018/credentials/v1",
            "https://www.w3.org/ns/data-integrity/v1",
            "https://schema.org/"
        ],
        "id": "http://example.org/credentials/complex/1",
        "type": "VerifiableCredential",
        "issuer": "did:example:issuer1",
        "issuanceDate": "2023-01-01T00:00:00Z",
        "expirationDate": "2026-01-01T00:00:00Z",
        "credentialSubject": {
            "id": "did:example:subject1",
            "type": "Person",
            "name": "Alice Smith",
            "email": "alice@example.com",
            "address": {
                "type": "PostalAddress",
                "streetAddress": "123 Main St",
                "addressLocality": "Anytown",
                "postalCode": "12345"
            },
            "skills": ["Rust", "JavaScript", "Python"]
        }
    }"#;

    let signed_vc = sign_credential(unsigned_vc, &sk, &pk).unwrap();
    let verify_result = verify_credential(&signed_vc, &pk);
    assert!(verify_result.is_ok(), "Verification failed: {:?}", verify_result.err());
}
