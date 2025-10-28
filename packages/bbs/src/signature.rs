// BBS Signature operations
//
// This module provides functions for:
// - Signing messages with BBS
// - Verifying BBS signatures

use zkryptium::{
    bbsplus::keys::{BBSplusPublicKey, BBSplusSecretKey},
    schemes::{
        algorithms::{BBSplus, BbsBls12381Sha256},
        generics::Signature,
    },
};

pub type DefaultCiphersuite = BbsBls12381Sha256;

/// Sign messages using BBS signature scheme
///
/// # Arguments
/// * `messages` - Array of messages to sign (as plaintext strings)
/// * `secret_key` - Secret key as hex string
/// * `public_key` - Public key as hex string
/// * `header` - Optional header as plaintext string
///
/// # Returns
/// BBS signature as hex string
///
/// # Example
/// ```
/// use bbs::{generate_keypair, sign};
/// let (sk, pk) = generate_keypair().unwrap();
/// let messages = vec!["Alice".to_string()];
/// let signature = sign(&messages, &sk, &pk, None).unwrap();
/// ```
pub fn sign(
    messages: &[String],
    secret_key: &str,
    public_key: &str,
    header: Option<&str>,
) -> Result<String, String> {
    // Decode inputs
    let sk_bytes = hex::decode(secret_key).map_err(|e| format!("Invalid secret key hex: {}", e))?;
    let pk_bytes = hex::decode(public_key).map_err(|e| format!("Invalid public key hex: {}", e))?;

    // Convert plaintext messages to bytes
    let msg_bytes: Vec<Vec<u8>> = messages
        .iter()
        .map(|m| m.as_bytes().to_vec())
        .collect();

    let header_bytes = header.map(|h| h.as_bytes().to_vec());

    // Reconstruct keys
    let sk = BBSplusSecretKey::from_bytes(&sk_bytes)
        .map_err(|e| format!("Failed to parse secret key: {:?}", e))?;
    let pk = BBSplusPublicKey::from_bytes(&pk_bytes)
        .map_err(|e| format!("Failed to parse public key: {:?}", e))?;

    // Sign
    let signature = Signature::<BBSplus<<DefaultCiphersuite as zkryptium::schemes::algorithms::Scheme>::Ciphersuite>>::sign(
        Some(&msg_bytes),
        &sk,
        &pk,
        header_bytes.as_deref(),
    )
    .map_err(|e| format!("Failed to sign: {:?}", e))?;

    Ok(hex::encode(signature.to_bytes()))
}

/// Verify a BBS signature
///
/// # Arguments
/// * `signature` - Signature as hex string
/// * `messages` - Array of messages (as plaintext strings)
/// * `public_key` - Public key as hex string
/// * `header` - Optional header as plaintext string
///
/// # Returns
/// Ok(()) if signature is valid, Err otherwise
///
/// # Example
/// ```
/// use bbs::{generate_keypair, sign, verify};
/// let (sk, pk) = generate_keypair().unwrap();
/// let messages = vec!["Alice".to_string()];
/// let signature = sign(&messages, &sk, &pk, None).unwrap();
/// verify(&signature, &messages, &pk, None).unwrap();
/// ```
pub fn verify(
    signature: &str,
    messages: &[String],
    public_key: &str,
    header: Option<&str>,
) -> Result<(), String> {
    // Decode inputs
    let sig_bytes = hex::decode(signature).map_err(|e| format!("Invalid signature hex: {}", e))?;
    let pk_bytes = hex::decode(public_key).map_err(|e| format!("Invalid public key hex: {}", e))?;

    // Convert plaintext messages to bytes
    let msg_bytes: Vec<Vec<u8>> = messages
        .iter()
        .map(|m| m.as_bytes().to_vec())
        .collect();

    let header_bytes = header.map(|h| h.as_bytes().to_vec());

    // Reconstruct public key and signature
    let pk = BBSplusPublicKey::from_bytes(&pk_bytes)
        .map_err(|e| format!("Failed to parse public key: {:?}", e))?;

    // Convert Vec<u8> to fixed-size array for signature
    let sig_array: [u8; 80] = sig_bytes
        .try_into()
        .map_err(|_| format!("Signature must be exactly 80 bytes"))?;

    let sig = Signature::<BBSplus<<DefaultCiphersuite as zkryptium::schemes::algorithms::Scheme>::Ciphersuite>>::from_bytes(&sig_array)
        .map_err(|e| format!("Failed to parse signature: {:?}", e))?;

    // Verify
    sig.verify(&pk, Some(&msg_bytes), header_bytes.as_deref())
        .map_err(|e| format!("Verification failed: {:?}", e))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::keys::generate_keypair;

    #[test]
    fn test_sign_and_verify() {
        let (sk, pk) = generate_keypair().unwrap();
        let messages = vec![
            "Alice".to_string(),
            "30".to_string(),
        ];

        let signature = sign(&messages, &sk, &pk, None).unwrap();
        assert!(!signature.is_empty());

        let verify_result = verify(&signature, &messages, &pk, None);
        assert!(verify_result.is_ok());
    }

    #[test]
    fn test_verify_invalid_signature() {
        let (sk, pk) = generate_keypair().unwrap();
        let messages = vec![
            "Alice".to_string(),
        ];

        let signature = sign(&messages, &sk, &pk, None).unwrap();

        // Try to verify with different messages
        let wrong_messages = vec![
            "Bob".to_string(),
        ];

        let verify_result = verify(&signature, &wrong_messages, &pk, None);
        assert!(verify_result.is_err());
    }
}
