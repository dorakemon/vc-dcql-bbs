// BBS Key Generation
//
// This module provides functions for generating BBS keypairs

use zkryptium::{
    keys::pair::KeyPair,
    schemes::algorithms::{BBSplus, BbsBls12381Sha256},
};

pub type DefaultCiphersuite = BbsBls12381Sha256;

/// Generate a BBS keypair from random key material
///
/// # Returns
/// A tuple of (secret_key, public_key) as hex strings
///
/// # Example
/// ```
/// use bbs::generate_keypair;
/// let (sk, pk) = generate_keypair().unwrap();
/// ```
pub fn generate_keypair() -> Result<(String, String), String> {
    let mut rng = rand::thread_rng();
    use rand::Rng;

    let key_material: Vec<u8> = (0..32).map(|_| rng.gen()).collect();

    let keypair = KeyPair::<BBSplus<<DefaultCiphersuite as zkryptium::schemes::algorithms::Scheme>::Ciphersuite>>::generate(
        &key_material,
        None,
        None,
    )
    .map_err(|e| format!("Failed to generate keypair: {:?}", e))?;

    let sk = hex::encode(keypair.private_key().to_bytes());
    let pk = hex::encode(keypair.public_key().to_bytes());

    Ok((sk, pk))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_generate_keypair() {
        let result = generate_keypair();
        assert!(result.is_ok());
        let (sk, pk) = result.unwrap();
        assert!(!sk.is_empty());
        assert!(!pk.is_empty());
    }
}
