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
//! // signed_vc should be a valid BBS signed credential
//! let signed_vc = "..."; // Signed VC JSON
//!
//! let vp = create_presentation(
//!     dcql_query,
//!     signed_vc,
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

/// Create a Verifiable Presentation from a DCQL query and signed VC
///
/// # Arguments
///
/// * `dcql_query` - DCQL query as JSON string
/// * `signed_credential` - Signed VC as JSON string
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
/// let vc = "..."; // Signed VC JSON
/// let vp = create_presentation(dcql, vc, Some("verifierChallenge")).unwrap();
/// ```
pub fn create_presentation(
    dcql_query: &str,
    signed_credential: &str,
    challenge: Option<&str>,
) -> Result<String, Error> {
    // Parse DCQL query
    let query: DcqlQuery = serde_json::from_str(dcql_query)?;

    // Parse signed credential
    let vc: Value = serde_json::from_str(signed_credential)?;

    // Find matching credential query
    let credential_query = query.credentials.first()
        .ok_or_else(|| Error::QueryError("No credential queries found".to_string()))?;

    // Check if credential matches the query
    if !matches_credential(&vc, credential_query)? {
        return Err(Error::NoMatchingCredential(
            "Credential does not match DCQL query".to_string()
        ));
    }

    // Create derived credential with selective disclosure
    let (derived_vc, derived_proof_value) = create_derived_credential(&vc, credential_query, challenge)?;

    // Create VP-level proof
    let vp_proof = VpProofStruct {
        proof_type: "DataIntegrityProof".to_string(),
        created: chrono::Utc::now().format("%Y-%m-%dT%H:%M:%S%.3fZ").to_string(),
        challenge: challenge.map(|s| s.to_string()),
        cryptosuite: "bbs-2025-dorakemon".to_string(),
        proof_purpose: "authentication".to_string(),
        proof_value: derived_proof_value,
    };

    // Extract context from original VC
    let vc_context = vc.get("@context")
        .and_then(|c| c.as_array())
        .map(|arr| arr.iter().filter_map(|v| v.as_str().map(String::from)).collect())
        .unwrap_or_else(|| vec!["https://www.w3.org/2018/credentials/v1".to_string()]);

    // Create VP
    let vp = VerifiablePresentation {
        context: vc_context,
        vp_type: "VerifiablePresentation".to_string(),
        proof: Some(vp_proof),
        verifiable_credential: derived_vc,
    };

    serde_json::to_string_pretty(&vp).map_err(Error::from)
}
