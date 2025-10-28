// BBS Selective Disclosure Proof operations
//
// This module provides functions for:
// - Creating selective disclosure proofs
// - Verifying selective disclosure proofs

use zkryptium::{
    bbsplus::keys::BBSplusPublicKey,
    schemes::{
        algorithms::{BBSplus, BbsBls12381Sha256},
        generics::PoKSignature,
    },
};

pub type DefaultCiphersuite = BbsBls12381Sha256;

/// Generate a selective disclosure proof
///
/// # Arguments
/// * `signature` - Signature as hex string
/// * `messages` - Array of all messages (as plaintext strings)
/// * `public_key` - Public key as hex string
/// * `disclosed_indexes` - Indexes of messages to disclose
/// * `header` - Optional header as plaintext string
/// * `nonce` - Optional nonce as plaintext string
///
/// # Returns
/// Proof as hex string
///
/// # Example
/// ```
/// use bbs::{generate_keypair, sign, create_proof};
/// let (sk, pk) = generate_keypair().unwrap();
/// let messages = vec![
///     "Alice".to_string(),
///     "30".to_string()
/// ];
/// let signature = sign(&messages, &sk, &pk, None).unwrap();
/// let proof = create_proof(&signature, &messages, &pk, &[0], None, None).unwrap();
/// ```
pub fn create_proof(
    signature: &str,
    messages: &[String],
    public_key: &str,
    disclosed_indexes: &[usize],
    header: Option<&str>,
    nonce: Option<&str>,
) -> Result<String, String> {
    // Decode inputs
    let sig_bytes = hex::decode(signature).map_err(|e| format!("Invalid signature hex: {}", e))?;
    let pk_bytes = hex::decode(public_key).map_err(|e| format!("Invalid public key hex: {}", e))?;

    // Convert plaintext messages to bytes
    let msg_bytes: Vec<Vec<u8>> = messages
        .iter()
        .map(|m| m.as_bytes().to_vec())
        .collect();

    let header_bytes = header.map(|h| h.as_bytes().to_vec());
    let nonce_bytes = nonce.map(|n| n.as_bytes().to_vec());

    // Reconstruct public key
    let pk = BBSplusPublicKey::from_bytes(&pk_bytes)
        .map_err(|e| format!("Failed to parse public key: {:?}", e))?;

    // Generate proof
    let proof = PoKSignature::<BBSplus<<DefaultCiphersuite as zkryptium::schemes::algorithms::Scheme>::Ciphersuite>>::proof_gen(
        &pk,
        &sig_bytes,
        header_bytes.as_deref(),
        nonce_bytes.as_deref(),
        Some(&msg_bytes),
        Some(disclosed_indexes),
    )
    .map_err(|e| format!("Failed to generate proof: {:?}", e))?;

    Ok(hex::encode(proof.to_bytes()))
}

/// Verify a selective disclosure proof
///
/// # Arguments
/// * `proof` - Proof as hex string
/// * `disclosed_messages` - Array of disclosed messages (as plaintext strings)
/// * `disclosed_indexes` - Indexes of disclosed messages
/// * `public_key` - Public key as hex string
/// * `header` - Optional header as plaintext string
/// * `nonce` - Optional nonce as plaintext string
///
/// # Returns
/// Ok(()) if proof is valid, Err otherwise
///
/// # Example
/// ```
/// use bbs::{generate_keypair, sign, create_proof, verify_proof};
/// let (sk, pk) = generate_keypair().unwrap();
/// let messages = vec![
///     "Alice".to_string(),
///     "30".to_string()
/// ];
/// let signature = sign(&messages, &sk, &pk, None).unwrap();
/// let proof = create_proof(&signature, &messages, &pk, &[0], None, None).unwrap();
/// let disclosed = vec!["Alice".to_string()];
/// verify_proof(&proof, &disclosed, &[0], &pk, None, None).unwrap();
/// ```
pub fn verify_proof(
    proof: &str,
    disclosed_messages: &[String],
    disclosed_indexes: &[usize],
    public_key: &str,
    header: Option<&str>,
    nonce: Option<&str>,
) -> Result<(), String> {
    // Decode inputs
    let proof_bytes = hex::decode(proof).map_err(|e| format!("Invalid proof hex: {}", e))?;
    let pk_bytes = hex::decode(public_key).map_err(|e| format!("Invalid public key hex: {}", e))?;

    // Convert plaintext messages to bytes
    let msg_bytes: Vec<Vec<u8>> = disclosed_messages
        .iter()
        .map(|m| m.as_bytes().to_vec())
        .collect();

    let header_bytes = header.map(|h| h.as_bytes().to_vec());
    let nonce_bytes = nonce.map(|n| n.as_bytes().to_vec());

    // Reconstruct public key and proof
    let pk = BBSplusPublicKey::from_bytes(&pk_bytes)
        .map_err(|e| format!("Failed to parse public key: {:?}", e))?;

    // Try to parse proof - the size varies depending on the number of undisclosed messages
    let pok = PoKSignature::<BBSplus<<DefaultCiphersuite as zkryptium::schemes::algorithms::Scheme>::Ciphersuite>>::from_bytes(&proof_bytes)
        .map_err(|e| format!("Failed to parse proof: {:?}", e))?;

    // Verify proof
    pok.proof_verify(
        &pk,
        Some(&msg_bytes),
        Some(disclosed_indexes),
        header_bytes.as_deref(),
        nonce_bytes.as_deref(),
    )
    .map_err(|e| format!("Proof verification failed: {:?}", e))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::keys::generate_keypair;
    use crate::signature::sign;

    #[test]
    fn test_create_and_verify_proof() {
        let (sk, pk) = generate_keypair().unwrap();
        let messages = vec![
            "Alice".to_string(),
            "30".to_string(),
            "New York".to_string(),
        ];

        let signature = sign(&messages, &sk, &pk, None).unwrap();

        // Disclose only index 0 and 2
        let disclosed_indexes = vec![0, 2];
        let proof = create_proof(&signature, &messages, &pk, &disclosed_indexes, None, None).unwrap();
        assert!(!proof.is_empty());

        // Verify with disclosed messages
        let disclosed_messages = vec![messages[0].clone(), messages[2].clone()];
        let verify_result = verify_proof(&proof, &disclosed_messages, &disclosed_indexes, &pk, None, None);
        assert!(verify_result.is_ok());
    }

    #[test]
    fn test_proof_selective_disclosure() {
        let (sk, pk) = generate_keypair().unwrap();

        // Create 5 messages
        let messages = vec![
            "Alice".to_string(),
            "30".to_string(),
            "New York".to_string(),
            "Engineer".to_string(),
            "alice@example.com".to_string(),
        ];

        let signature = sign(&messages, &sk, &pk, None).unwrap();

        // Disclose only messages at index 1 and 3
        let disclosed_indexes = vec![1, 3];
        let disclosed_messages = vec![messages[1].clone(), messages[3].clone()];

        let proof = create_proof(&signature, &messages, &pk, &disclosed_indexes, None, None).unwrap();

        // Verify proof with only disclosed messages
        let verify_result = verify_proof(&proof, &disclosed_messages, &disclosed_indexes, &pk, None, None);
        assert!(verify_result.is_ok());
    }

    #[test]
    fn test_proof_with_invalid_disclosed_messages() {
        let (sk, pk) = generate_keypair().unwrap();

        let messages = vec![
            "Alice".to_string(),
            "30".to_string(),
            "New York".to_string(),
        ];

        let signature = sign(&messages, &sk, &pk, None).unwrap();

        let disclosed_indexes = vec![0, 2];
        let proof = create_proof(&signature, &messages, &pk, &disclosed_indexes, None, None).unwrap();

        // Try to verify with wrong disclosed messages
        let wrong_disclosed_messages = vec![
            "Bob".to_string(),
            "Los Angeles".to_string(),
        ];

        let verify_result = verify_proof(&proof, &wrong_disclosed_messages, &disclosed_indexes, &pk, None, None);
        assert!(verify_result.is_err());
    }
}
