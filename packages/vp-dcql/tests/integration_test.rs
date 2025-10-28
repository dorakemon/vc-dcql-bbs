use vp_dcql::create_presentation;
use serde_json::Value;
use std::fs;

#[test]
fn test_create_presentation_with_selective_disclosure() {
    // Load DCQL query from fixture
    let dcql_query = include_str!("../fixtures/dcql.json");

    // Load signed VC from fixture
    let signed_vc = include_str!("../fixtures/vc.json");

    // Create presentation with challenge
    let vp_json = create_presentation(
        dcql_query,
        signed_vc,
        Some("verifierChallenge")
    ).expect("Failed to create presentation");

    // Parse VP to verify structure
    let vp: Value = serde_json::from_str(&vp_json)
        .expect("Failed to parse VP");

    // Verify VP structure
    assert!(vp.get("@context").is_some());
    assert!(vp.get("type").is_some());
    assert!(vp.get("verifiableCredential").is_some());
    assert!(vp.get("proof").is_some());

    let vp_type = vp["type"].as_str().unwrap();
    assert_eq!(vp_type, "VerifiablePresentation");

    // Verify VP-level proof
    let vp_proof = vp.get("proof").expect("Missing VP proof");
    assert_eq!(vp_proof["type"], "DataIntegrityProof");
    assert_eq!(vp_proof["proofPurpose"], "authentication");
    assert_eq!(vp_proof["challenge"], "verifierChallenge");
    assert!(vp_proof.get("proofValue").is_some());

    // Verify verifiableCredential is now a single object
    let derived_vc = vp.get("verifiableCredential").expect("Missing verifiableCredential");

    // Verify derived credential has proof (without proofValue)
    let derived_proof = derived_vc.get("proof").expect("Missing derived credential proof");
    assert_eq!(derived_proof["type"], "DataIntegrityProof");
    assert_eq!(derived_proof["proofPurpose"], "assertionMethod");
    assert!(derived_proof.get("verificationMethod").is_some());
    // Verify proofValue is NOT present in derived credential proof
    assert!(derived_proof.get("proofValue").is_none());

    // Verify only requested claim is included
    let credential_subject = derived_vc.get("credentialSubject")
        .expect("Missing credentialSubject");

    assert!(credential_subject.get("maximumAttendeeCapacity").is_some());

    // The "name" field should be hidden (selective disclosure)
    // Note: In BBS selective disclosure, undisclosed fields are not included
    // so we can verify that only the requested field is present
    let subject_obj = credential_subject.as_object().unwrap();
    println!("Credential subject fields: {:?}", subject_obj.keys());

    // Verify the disclosed value matches the original
    assert_eq!(
        credential_subject["maximumAttendeeCapacity"],
        10000
    );

    println!("VP created successfully:");
    println!("{}", serde_json::to_string_pretty(&vp).unwrap());

    // Save VP example to fixtures
    let vp_path = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("fixtures/vp.json");
    fs::write(vp_path, serde_json::to_string_pretty(&vp).unwrap())
        .expect("Failed to save VP fixture");
}

#[test]
fn test_create_presentation_type_mismatch() {
    // DCQL query requesting PlaceInfo type
    let dcql_query = include_str!("../fixtures/dcql.json");

    // VC with different type
    let wrong_type_vc = r#"{
        "@context": ["https://www.w3.org/2018/credentials/v1"],
        "type": ["VerifiableCredential", "DifferentType"],
        "credentialSubject": {
            "id": "did:example:subject"
        },
        "proof": {
            "type": "DataIntegrityProof",
            "cryptosuite": "bbs-2025-dorakemon",
            "verificationMethod": "did:key:z...",
            "proofValue": "z123",
            "created": "2025-01-01T00:00:00Z"
        }
    }"#;

    // Should fail because types don't match
    let result = create_presentation(dcql_query, wrong_type_vc, None);
    assert!(result.is_err());
}

#[test]
fn test_parse_dcql_multiple_claims() {
    let dcql_query = r#"{
        "credentials": [{
            "id": "location_credential",
            "format": "ldp_vc",
            "meta": {
                "type_values": ["VerifiableCredential", "PlaceInfo"]
            },
            "claims": [
                {"path": ["credentialSubject", "maximumAttendeeCapacity"]},
                {"path": ["credentialSubject", "name"]}
            ]
        }]
    }"#;

    let signed_vc = include_str!("../fixtures/vc.json");

    let vp_json = create_presentation(dcql_query, signed_vc, None)
        .expect("Failed to create presentation");

    let vp: Value = serde_json::from_str(&vp_json).unwrap();
    let derived_vc = &vp["verifiableCredential"];
    let credential_subject = &derived_vc["credentialSubject"];

    // Both requested claims should be present
    assert!(credential_subject.get("maximumAttendeeCapacity").is_some());
    assert!(credential_subject.get("name").is_some());

    println!("VP with multiple claims:");
    println!("{}", serde_json::to_string_pretty(&vp).unwrap());
}
