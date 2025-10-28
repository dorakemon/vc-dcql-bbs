//! DCQL (Digital Credentials Query Language) types and matching logic

use crate::error::Error;
use serde::{Deserialize, Serialize};
use serde_json::Value;

/// DCQL Query structure
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DcqlQuery {
    pub credentials: Vec<CredentialQuery>,
}

/// Credential Query structure
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CredentialQuery {
    pub id: String,
    pub format: String,
    pub meta: MetaQuery,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub claims: Option<Vec<ClaimQuery>>,
}

/// Meta Query structure
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MetaQuery {
    pub type_values: Vec<String>,
}

/// Claim Query structure
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ClaimQuery {
    pub path: Vec<String>,
}

/// Check if a credential matches the DCQL query
pub fn matches_credential(vc: &Value, query: &CredentialQuery) -> Result<bool, Error> {
    // Check format (only ldp_vc is supported)
    if query.format != "ldp_vc" {
        return Ok(false);
    }

    // Check type values
    let vc_types = vc.get("type")
        .and_then(|t| t.as_array())
        .ok_or_else(|| Error::MissingField("type".to_string()))?;

    let vc_type_strings: Vec<String> = vc_types
        .iter()
        .filter_map(|t| t.as_str().map(|s| s.to_string()))
        .collect();

    // Check if all required types are present in the VC
    for required_type in &query.meta.type_values {
        if !vc_type_strings.contains(required_type) {
            return Ok(false);
        }
    }

    Ok(true)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_parse_dcql_query() {
        let dcql = r#"{
            "credentials": [{
                "id": "location_credential",
                "format": "ldp_vc",
                "meta": {
                    "type_values": ["VerifiableCredential", "PlaceInfo"]
                },
                "claims": [{
                    "path": ["credentialSubject", "maximumAttendeeCapacity"]
                }]
            }]
        }"#;

        let query: DcqlQuery = serde_json::from_str(dcql).unwrap();
        assert_eq!(query.credentials.len(), 1);
        assert_eq!(query.credentials[0].format, "ldp_vc");
        assert_eq!(query.credentials[0].meta.type_values.len(), 2);
    }

    #[test]
    fn test_matches_credential() {
        let vc: Value = serde_json::from_str(r#"{
            "type": ["VerifiableCredential", "PlaceInfo"],
            "credentialSubject": {}
        }"#).unwrap();

        let query = CredentialQuery {
            id: "test".to_string(),
            format: "ldp_vc".to_string(),
            meta: MetaQuery {
                type_values: vec!["VerifiableCredential".to_string(), "PlaceInfo".to_string()],
            },
            claims: None,
        };

        assert!(matches_credential(&vc, &query).unwrap());
    }

    #[test]
    fn test_matches_credential_wrong_type() {
        let vc: Value = serde_json::from_str(r#"{
            "type": ["VerifiableCredential", "DifferentType"],
            "credentialSubject": {}
        }"#).unwrap();

        let query = CredentialQuery {
            id: "test".to_string(),
            format: "ldp_vc".to_string(),
            meta: MetaQuery {
                type_values: vec!["VerifiableCredential".to_string(), "PlaceInfo".to_string()],
            },
            claims: None,
        };

        assert!(!matches_credential(&vc, &query).unwrap());
    }
}
