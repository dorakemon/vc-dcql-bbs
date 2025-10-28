//! Verifiable Presentation types

use serde::{Deserialize, Serialize};
use serde_json::Value;

/// Verifiable Presentation structure
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VerifiablePresentation {
    #[serde(rename = "@context")]
    pub context: Vec<String>,
    #[serde(rename = "type")]
    pub vp_type: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub proof: Option<VpProof>,
    #[serde(rename = "verifiableCredential")]
    pub verifiable_credential: Value,
}

/// VP-level proof structure
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VpProof {
    #[serde(rename = "type")]
    pub proof_type: String,
    #[serde(rename = "created")]
    pub created: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub challenge: Option<String>,
    #[serde(rename = "cryptosuite")]
    pub cryptosuite: String,
    #[serde(rename = "proofPurpose")]
    pub proof_purpose: String,
    #[serde(rename = "proofValue")]
    pub proof_value: String,
}

/// Data Integrity Proof structure for derived credential (without proofValue)
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DerivedCredentialProof {
    #[serde(rename = "type")]
    pub proof_type: String,
    #[serde(rename = "created")]
    pub created: String,
    #[serde(rename = "cryptosuite")]
    pub cryptosuite: String,
    #[serde(rename = "proofPurpose")]
    pub proof_purpose: String,
    #[serde(rename = "verificationMethod")]
    pub verification_method: String,
}
