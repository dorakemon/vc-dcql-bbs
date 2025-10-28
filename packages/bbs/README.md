# BBS

BBS signature implementation using zkryptium.

## Usage

```rust
use bbs::{generate_keypair, sign, verify, create_proof, verify_proof};

// Generate keypair
let (sk, pk) = generate_keypair().unwrap();

// Sign messages (plaintext strings)
let messages = vec!["Alice".to_string(), "30".to_string()];
let sig = sign(&messages, &sk, &pk, None).unwrap();

// Verify signature
verify(&sig, &messages, &pk, None).unwrap();

// Create selective disclosure proof (disclose only index 0)
let proof = create_proof(&sig, &messages, &pk, &[0], None, None).unwrap();

// Verify proof with disclosed message
let disclosed = vec!["Alice".to_string()];
verify_proof(&proof, &disclosed, &[0], &pk, None, None).unwrap();
```

## Test

```bash
cargo test -p bbs
```
