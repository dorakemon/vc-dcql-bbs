//! Proof creation and selective disclosure logic

use crate::dcql::{ClaimQuery, CredentialQuery};
use crate::error::Error;
use crate::utils::{get_value_by_path, set_value_by_path};
use crate::vp::DerivedCredentialProof;
use serde_json::Value;
use std::collections::HashMap;

/// Create a derived credential with selective disclosure
/// Returns (derived_credential, proof_value)
pub fn create_derived_credential(
    vc: &Value,
    query: &CredentialQuery,
    nonce: Option<&str>,
) -> Result<(Value, String), Error> {
    // Extract proof from VC
    let proof = vc.get("proof")
        .ok_or_else(|| Error::MissingField("proof".to_string()))?;

    let proof_value = proof.get("proofValue")
        .and_then(|p| p.as_str())
        .ok_or_else(|| Error::MissingField("proofValue".to_string()))?;

    // Remove 'z' prefix (multibase encoding)
    let signature = proof_value.strip_prefix('z')
        .ok_or_else(|| Error::InvalidFormat("proofValue must start with 'z'".to_string()))?;

    let verification_method = proof.get("verificationMethod")
        .and_then(|v| v.as_str())
        .ok_or_else(|| Error::MissingField("verificationMethod".to_string()))?;

    // Extract public key from verification method (did:key)
    let public_key = did_key_bls12381::decode_did_key(verification_method)
        .map_err(Error::ProofError)?;

    // Create a copy of VC without proof
    let mut vc_without_proof = vc.clone();
    if let Value::Object(ref mut map) = vc_without_proof {
        map.remove("proof");
    }

    // Extract @context for header
    let context = vc_without_proof.get("@context")
        .ok_or_else(|| Error::MissingField("@context".to_string()))?;
    let context_str = serde_json::to_string(context)?;

    // Flatten the credential to get messages
    let flattened = json_path_flatten::flatten_value(&vc_without_proof);

    // Sort paths to ensure consistent ordering
    let mut paths: Vec<_> = flattened.keys().cloned().collect();
    paths.sort();

    // Create messages (same format as signing)
    let messages: Vec<String> = paths
        .iter()
        .map(|path| {
            let value = &flattened[path];
            let value_str = serde_json::to_string(value).unwrap_or_else(|_| "null".to_string());
            format!("{}:{}", path, value_str)
        })
        .collect();

    // Determine which indexes to disclose based on claims paths
    let disclosed_indexes = if let Some(claims) = &query.claims {
        get_disclosed_indexes(&paths, &flattened, claims, &vc_without_proof)?
    } else {
        // If no claims specified, disclose all
        (0..messages.len()).collect()
    };

    // Create derived proof
    let derived_proof_hex = bbs::create_proof(
        signature,
        &messages,
        &public_key,
        &disclosed_indexes,
        Some(&context_str),
        nonce,
    )
    .map_err(Error::ProofError)?;

    // Create derived credential with only disclosed claims
    let mut derived_vc = create_credential_with_disclosed_claims(
        &vc_without_proof,
        &paths,
        &disclosed_indexes,
    )?;

    // Extract created timestamp from original proof if available
    let created = proof.get("created")
        .and_then(|c| c.as_str())
        .unwrap_or_else(|| "2025-01-01T00:00:00Z")
        .to_string();

    // Add derived credential proof (without proofValue)
    let derived_credential_proof = DerivedCredentialProof {
        proof_type: "DataIntegrityProof".to_string(),
        created,
        cryptosuite: "bbs-2025-dorakemon".to_string(),
        proof_purpose: "assertionMethod".to_string(),
        verification_method: verification_method.to_string(),
    };

    derived_vc["proof"] = serde_json::to_value(derived_credential_proof)?;

    // Return both the derived credential and the proof value for VP-level proof
    Ok((derived_vc, format!("z{}", derived_proof_hex)))
}

/// Get indexes of messages to disclose based on claim paths
fn get_disclosed_indexes(
    all_paths: &[String],
    _flattened: &HashMap<String, Value>,
    claims: &[ClaimQuery],
    _vc: &Value,
) -> Result<Vec<usize>, Error> {
    let mut disclosed_indexes = Vec::new();

    // Convert claims to JSON Pointer paths
    let claim_paths: Vec<String> = claims
        .iter()
        .map(|claim| format!("/{}", claim.path.join("/")))
        .collect();

    // Add requested claims
    for (i, path) in all_paths.iter().enumerate() {
        for claim_path in &claim_paths {
            // Match exact path or any nested path under the claim path
            if path == claim_path || path.starts_with(&format!("{}/", claim_path)) {
                if !disclosed_indexes.contains(&i) {
                    disclosed_indexes.push(i);
                }
                break;
            }
        }
    }

    disclosed_indexes.sort();
    Ok(disclosed_indexes)
}

/// Create a credential structure with only disclosed claims
fn create_credential_with_disclosed_claims(
    vc: &Value,
    all_paths: &[String],
    disclosed_indexes: &[usize],
) -> Result<Value, Error> {
    // Start with an empty object
    let mut result = serde_json::json!({});

    // Collect disclosed paths
    let disclosed_paths: Vec<&String> = disclosed_indexes
        .iter()
        .map(|&i| &all_paths[i])
        .collect();

    // Reconstruct JSON structure from disclosed paths
    for path in disclosed_paths {
        if !path.starts_with('/') {
            continue;
        }

        // Parse JSON Pointer path
        let parts: Vec<&str> = path.trim_start_matches('/').split('/').collect();
        if parts.is_empty() {
            continue;
        }

        // Get the value from original VC using JSON Pointer
        if let Some(value) = get_value_by_path(vc, &parts) {
            // Set the value in result using the same path
            set_value_by_path(&mut result, &parts, value.clone());
        }
    }

    Ok(result)
}
