//! # vc - Verifiable Credentials with BBS Signatures
//!
//! This library provides functionality for creating and verifying Verifiable Credentials
//! using BBS+ signatures with Data Integrity Proofs.
//!
//! ## Features
//!
//! - Sign Verifiable Credentials using BBS+ signatures
//! - Verify BBS+ signed Verifiable Credentials
//! - Support for did:key format for public keys
//! - JSON Path flattening for message preparation
//!
//! ## Example
//!
//! ```rust
//! use vc::{sign_credential, verify_credential};
//! use bbs::generate_keypair;
//!
//! let (sk, pk) = generate_keypair().unwrap();
//!
//! let unsigned_vc = r#"{
//!   "@context": ["https://www.w3.org/2018/credentials/v1"],
//!   "type": "VerifiableCredential",
//!   "issuer": "did:example:issuer1",
//!   "credentialSubject": {
//!     "id": "did:example:subject1",
//!     "name": "Alice"
//!   }
//! }"#;
//!
//! let signed_vc = sign_credential(unsigned_vc, &sk, &pk).unwrap();
//! verify_credential(&signed_vc, &pk).unwrap();
//! ```

use serde::{Deserialize, Serialize};
use serde_json::Value;

/// Error type for VC operations
#[derive(Debug)]
pub enum Error {
    /// JSON parsing error
    ParseError(serde_json::Error),
    /// BBS signature error
    SignatureError(String),
    /// DID key error
    DidKeyError(String),
    /// Flatten error
    FlattenError(String),
    /// Missing field
    MissingField(String),
    /// Invalid format
    InvalidFormat(String),
}

impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Error::ParseError(e) => write!(f, "JSON parse error: {}", e),
            Error::SignatureError(s) => write!(f, "Signature error: {}", s),
            Error::DidKeyError(s) => write!(f, "DID key error: {}", s),
            Error::FlattenError(s) => write!(f, "Flatten error: {}", s),
            Error::MissingField(s) => write!(f, "Missing field: {}", s),
            Error::InvalidFormat(s) => write!(f, "Invalid format: {}", s),
        }
    }
}

impl std::error::Error for Error {}

impl From<serde_json::Error> for Error {
    fn from(err: serde_json::Error) -> Self {
        Error::ParseError(err)
    }
}

/// Data Integrity Proof structure for BBS signatures
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DataIntegrityProof {
    #[serde(rename = "type")]
    pub proof_type: String,
    #[serde(rename = "cryptosuite")]
    pub cryptosuite: String,
    #[serde(rename = "verificationMethod")]
    pub verification_method: String,
    #[serde(rename = "proofPurpose")]
    pub proof_purpose: String,
    #[serde(rename = "proofValue")]
    pub proof_value: String,
    #[serde(rename = "created")]
    pub created: String,
}

/// Sign a Verifiable Credential with BBS+ signature
///
/// # Arguments
///
/// * `unsigned_credential` - The unsigned VC as a JSON string
/// * `secret_key` - BBS secret key as hex string
/// * `public_key` - BBS public key as hex string
///
/// # Returns
///
/// The signed VC as a JSON string with a Data Integrity Proof
///
/// # Example
///
/// ```rust
/// use vc::sign_credential;
/// use bbs::generate_keypair;
///
/// let (sk, pk) = generate_keypair().unwrap();
/// let unsigned_vc = r#"{
///   "@context": ["https://www.w3.org/2018/credentials/v1"],
///   "type": "VerifiableCredential",
///   "issuer": "did:example:issuer1",
///   "credentialSubject": {"id": "did:example:subject1"}
/// }"#;
///
/// let signed_vc = sign_credential(unsigned_vc, &sk, &pk).unwrap();
/// ```
pub fn sign_credential(
    unsigned_credential: &str,
    secret_key: &str,
    public_key: &str,
) -> Result<String, Error> {
    // Parse the unsigned credential
    let mut vc: Value = serde_json::from_str(unsigned_credential)?;

    // Extract @context for the header
    let context = vc.get("@context")
        .ok_or_else(|| Error::MissingField("@context".to_string()))?;
    let context_str = serde_json::to_string(context)?;

    // Flatten the credential to prepare messages for signing
    let flattened = json_path_flatten::flatten_value(&vc);

    // Extract messages from flattened structure
    // Sort by path to ensure consistent ordering
    let mut paths: Vec<_> = flattened.keys().collect();
    paths.sort();

    let messages: Vec<String> = paths
        .iter()
        .map(|path| {
            let value = &flattened[*path];
            // Serialize the value to a canonical string representation
            let value_str = serde_json::to_string(value).unwrap_or_else(|_| "null".to_string());
            // Include both key (path) and value in the message
            format!("{}:{}", path, value_str)
        })
        .collect();

    // Sign the messages with BBS, using @context as header
    let signature = bbs::sign(&messages, secret_key, public_key, Some(&context_str))
        .map_err(Error::SignatureError)?;

    // Create did:key from public key
    let did_key = did_key_bls12381::encode_did_key(public_key)
        .map_err(Error::DidKeyError)?;

    // Create Data Integrity Proof
    let proof = DataIntegrityProof {
        proof_type: "DataIntegrityProof".to_string(),
        cryptosuite: "bbs-2025-dorakemon".to_string(),
        verification_method: did_key,
        proof_purpose: "assertionMethod".to_string(),
        proof_value: format!("z{}", signature), // Multibase encoding (z = base58btc)
        created: chrono::Utc::now().format("%Y-%m-%dT%H:%M:%SZ").to_string(),
    };

    // Add proof to the credential
    vc["proof"] = serde_json::to_value(proof)?;

    // Serialize the signed credential
    serde_json::to_string_pretty(&vc).map_err(Error::from)
}

/// Verify a BBS+ signed Verifiable Credential
///
/// # Arguments
///
/// * `signed_credential` - The signed VC as a JSON string
/// * `public_key` - BBS public key as hex string (for verification)
///
/// # Returns
///
/// Ok(()) if the signature is valid, Err otherwise
///
/// # Example
///
/// ```rust
/// use vc::{sign_credential, verify_credential};
/// use bbs::generate_keypair;
///
/// let (sk, pk) = generate_keypair().unwrap();
/// let unsigned_vc = r#"{
///   "@context": ["https://www.w3.org/2018/credentials/v1"],
///   "type": "VerifiableCredential",
///   "issuer": "did:example:issuer1",
///   "credentialSubject": {"id": "did:example:subject1"}
/// }"#;
///
/// let signed_vc = sign_credential(unsigned_vc, &sk, &pk).unwrap();
/// verify_credential(&signed_vc, &pk).unwrap();
/// ```
pub fn verify_credential(
    signed_credential: &str,
    public_key: &str,
) -> Result<(), Error> {
    // Parse the signed credential
    let vc: Value = serde_json::from_str(signed_credential)?;

    // Extract proof
    let proof = vc.get("proof")
        .ok_or_else(|| Error::MissingField("proof".to_string()))?;
    let proof: DataIntegrityProof = serde_json::from_value(proof.clone())?;

    // Extract signature from proofValue (remove 'z' prefix for multibase)
    let signature = proof.proof_value.strip_prefix('z')
        .ok_or_else(|| Error::InvalidFormat("proofValue must start with 'z'".to_string()))?;

    // Verify the verification method matches the public key
    let expected_did = did_key_bls12381::encode_did_key(public_key)
        .map_err(Error::DidKeyError)?;
    if proof.verification_method != expected_did {
        return Err(Error::InvalidFormat(
            "Verification method does not match public key".to_string()
        ));
    }

    // Create a copy of the credential without the proof for verification
    let mut vc_without_proof = vc.clone();
    if let Value::Object(ref mut map) = vc_without_proof {
        map.remove("proof");
    }

    // Extract @context for the header
    let context = vc_without_proof.get("@context")
        .ok_or_else(|| Error::MissingField("@context".to_string()))?;
    let context_str = serde_json::to_string(context)?;

    // Flatten the credential (without proof)
    let flattened = json_path_flatten::flatten_value(&vc_without_proof);

    // Extract messages in the same order as signing
    let mut paths: Vec<_> = flattened.keys().collect();
    paths.sort();

    let messages: Vec<String> = paths
        .iter()
        .map(|path| {
            let value = &flattened[*path];
            let value_str = serde_json::to_string(value).unwrap_or_else(|_| "null".to_string());
            // Include both key (path) and value in the message (same format as signing)
            format!("{}:{}", path, value_str)
        })
        .collect();

    // Verify the BBS signature
    bbs::verify(signature, &messages, public_key, Some(&context_str))
        .map_err(Error::SignatureError)
}

#[cfg(test)]
mod tests {
    use super::*;
    use bbs::generate_keypair;

    #[test]
    fn test_sign_and_verify_simple_credential() {
        let (sk, pk) = generate_keypair().unwrap();

        let unsigned_vc = r#"{
            "@context": ["https://www.w3.org/2018/credentials/v1"],
            "type": "VerifiableCredential",
            "issuer": "did:example:issuer1",
            "credentialSubject": {
                "id": "did:example:subject1",
                "name": "Alice"
            }
        }"#;

        let signed_vc = sign_credential(unsigned_vc, &sk, &pk).unwrap();

        // Verify the signed credential
        let verify_result = verify_credential(&signed_vc, &pk);
        assert!(verify_result.is_ok(), "Verification failed: {:?}", verify_result.err());
    }

    #[test]
    fn test_verify_with_wrong_key_fails() {
        let (sk, pk) = generate_keypair().unwrap();
        let (_, wrong_pk) = generate_keypair().unwrap();

        let unsigned_vc = r#"{
            "@context": ["https://www.w3.org/2018/credentials/v1"],
            "type": "VerifiableCredential",
            "issuer": "did:example:issuer1",
            "credentialSubject": {"id": "did:example:subject1"}
        }"#;

        let signed_vc = sign_credential(unsigned_vc, &sk, &pk).unwrap();

        // Try to verify with wrong key
        let verify_result = verify_credential(&signed_vc, &wrong_pk);
        assert!(verify_result.is_err());
    }

    #[test]
    fn test_signed_credential_has_proof() {
        let (sk, pk) = generate_keypair().unwrap();

        let unsigned_vc = r#"{
            "@context": ["https://www.w3.org/2018/credentials/v1"],
            "type": "VerifiableCredential",
            "issuer": "did:example:issuer1",
            "credentialSubject": {"id": "did:example:subject1"}
        }"#;

        let signed_vc = sign_credential(unsigned_vc, &sk, &pk).unwrap();
        let vc: Value = serde_json::from_str(&signed_vc).unwrap();

        assert!(vc.get("proof").is_some());

        let proof: DataIntegrityProof = serde_json::from_value(vc["proof"].clone()).unwrap();
        assert_eq!(proof.proof_type, "DataIntegrityProof");
        assert_eq!(proof.cryptosuite, "bbs-2025-dorakemon");
        assert!(proof.verification_method.starts_with("did:key:z"));
        assert!(proof.proof_value.starts_with("z"));
    }
}
