// BBS Signature Implementation using zkryptium
//
// This module provides a simple interface for:
// - Generating BBS keypairs
// - Generating BBS signatures
// - Verifying BBS signatures
// - Creating selective disclosure proofs
// - Verifying selective disclosure proofs

pub mod keys;
pub mod signature;
pub mod proof;

// Re-export public API
pub use keys::generate_keypair;
pub use signature::{sign, verify};
pub use proof::{create_proof, verify_proof};
