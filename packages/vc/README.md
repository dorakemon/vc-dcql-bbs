# vc - Verifiable Credentials with BBS Signatures

A Rust library for creating and verifying Verifiable Credentials using BBS signatures with Data Integrity Proofs.

## Installation

Add this to your `Cargo.toml`:

```toml
[dependencies]
vc = { path = "../vc" }
bbs = { path = "../bbs" }
```

## Usage

### Signing a Credential

```rust
use vc::sign_credential;
use bbs::generate_keypair;

// Generate BBS keypair
let (sk, pk) = generate_keypair().unwrap();

// Unsigned credential
let unsigned_vc = r#"{
  "@context": [
    "https://www.w3.org/2018/credentials/v1",
    "https://www.w3.org/ns/data-integrity/v1"
  ],
  "type": "VerifiableCredential",
  "issuer": "did:example:issuer1",
  "issuanceDate": "2023-01-01T00:00:00Z",
  "credentialSubject": {
    "id": "did:example:subject1",
    "name": "Alice"
  }
}"#;

// Sign the credential
let signed_vc = sign_credential(unsigned_vc, &sk, &pk).unwrap();
println!("{}", signed_vc);
```

### Verifying a Credential

```rust
use vc::verify_credential;

// Verify the signed credential
let result = verify_credential(&signed_vc, &pk);
assert!(result.is_ok());
```

## Testing

Run the tests:

```bash
cargo test -p vc
```

Run integration tests with output:

```bash
cargo test -p vc --test integration_test -- --nocapture
```

## License

MIT
