//! # vp-dcql - Verifiable Presentation from DCQL Query
//!
//! This library provides functionality for generating Verifiable Presentations
//! from DCQL (Digital Credentials Query Language) queries with BBS selective disclosure.
//!
//! ## Features
//!
//! - Parse DCQL queries
//! - Match credentials against DCQL queries
//! - Selective disclosure based on claims path
//! - Generate VP with BBS derived proofs
//!
//! ## Example
//!
//! ```rust,no_run
//! use vp_dcql::create_presentation;
//!
//! let dcql_query = r#"{
//!   "credentials": [{
//!     "id": "location_credential",
//!     "format": "ldp_vc",
//!     "meta": {
//!       "type_values": ["VerifiableCredential", "PlaceInfo"]
//!     },
//!     "claims": [{
//!       "path": ["credentialSubject", "maximumAttendeeCapacity"]
//!     }]
//!   }]
//! }"#;
//!
//! // signed_vcs should be an array of BBS signed credentials
//! let signed_vcs = r#"[{...}, {...}]"#; // Array of signed VCs
//!
//! let vp = create_presentation(
//!     dcql_query,
//!     signed_vcs,
//!     Some("verifierChallenge")
//! ).unwrap();
//! ```

mod dcql;
mod error;
mod proof;
mod utils;
mod vp;

#[cfg(feature = "ffi")]
pub mod ffi;

// Re-export public types
pub use dcql::{ClaimQuery, CredentialQuery, DcqlQuery, MetaQuery};
pub use error::Error;
pub use vp::{DerivedCredentialProof, VerifiablePresentation, VpProof};

use dcql::matches_credential;
use proof::create_derived_credential;
use serde_json::Value;
use vp::VpProof as VpProofStruct;

/// Create a Verifiable Presentation from a DCQL query and signed VCs
///
/// # Arguments
///
/// * `dcql_query` - DCQL query as JSON string
/// * `signed_credentials` - Array of signed VCs as JSON string
/// * `challenge` - Optional challenge for the presentation
///
/// # Returns
///
/// Verifiable Presentation as JSON string
///
/// # Example
///
/// ```rust,no_run
/// use vp_dcql::create_presentation;
///
/// let dcql = r#"{
///   "credentials": [{
///     "id": "location_credential",
///     "format": "ldp_vc",
///     "meta": {"type_values": ["VerifiableCredential", "PlaceInfo"]},
///     "claims": [{"path": ["credentialSubject", "maximumAttendeeCapacity"]}]
///   }]
/// }"#;
///
/// let vcs = r#"[{...}, {...}]"#; // Array of signed VCs
/// let vp = create_presentation(dcql, vcs, Some("verifierChallenge")).unwrap();
/// ```
pub fn create_presentation(
    dcql_query: &str,
    signed_credentials: &str,
    challenge: Option<&str>,
) -> Result<String, Error> {
    // Parse DCQL query
    let query: DcqlQuery = serde_json::from_str(dcql_query)?;

    // Parse signed credentials
    let vcs: Vec<Value> = serde_json::from_str(signed_credentials)?;

    if vcs.is_empty() {
        return Err(Error::NoMatchingCredential(
            "No credentials provided".to_string()
        ));
    }

    // Process each credential query and find matching VCs
    let mut derived_vcs = Vec::new();
    let mut all_proof_values = Vec::new();
    let mut contexts = Vec::new();

    for credential_query in &query.credentials {
        // Find matching VC for this query
        let mut found_match = false;
        for vc in &vcs {
            if matches_credential(vc, credential_query)? {
                // Create derived credential with selective disclosure
                let (derived_vc, derived_proof_value) =
                    create_derived_credential(vc, credential_query, challenge)?;

                // Extract context from original VC
                if let Some(ctx) = vc.get("@context").and_then(|c| c.as_array()) {
                    for c in ctx {
                        if let Some(s) = c.as_str() {
                            if !contexts.contains(&s.to_string()) {
                                contexts.push(s.to_string());
                            }
                        }
                    }
                }

                derived_vcs.push(derived_vc);
                all_proof_values.push(derived_proof_value);
                found_match = true;
                break; // Use the first matching VC for this query
            }
        }

        if !found_match {
            return Err(Error::NoMatchingCredential(
                format!("No credential matches query with id: {}", credential_query.id)
            ));
        }
    }

    // Ensure we have at least the base context
    if contexts.is_empty() {
        contexts.push("https://www.w3.org/2018/credentials/v1".to_string());
    }

    // Combine all proof values for VP-level proof
    let combined_proof_value = all_proof_values.join("");

    // Create VP-level proof
    let vp_proof = VpProofStruct {
        proof_type: "DataIntegrityProof".to_string(),
        created: chrono::Utc::now().format("%Y-%m-%dT%H:%M:%S%.3fZ").to_string(),
        challenge: challenge.map(|s| s.to_string()),
        cryptosuite: "bbs-2025-dorakemon".to_string(),
        proof_purpose: "authentication".to_string(),
        proof_value: combined_proof_value,
    };

    // Create verifiableCredential value (single object if one credential, array if multiple)
    let verifiable_credential = if derived_vcs.len() == 1 {
        derived_vcs.into_iter().next().unwrap()
    } else {
        Value::Array(derived_vcs)
    };

    // Create VP
    let vp = VerifiablePresentation {
        context: contexts,
        vp_type: "VerifiablePresentation".to_string(),
        proof: Some(vp_proof),
        verifiable_credential,
    };

    serde_json::to_string_pretty(&vp).map_err(Error::from)
}
