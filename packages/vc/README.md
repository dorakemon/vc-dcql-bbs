# vc - Verifiable Credentials with BBS+ Signatures

A Rust library for creating and verifying Verifiable Credentials using BBS+ signatures with Data Integrity Proofs.

## Features

- ✅ Sign Verifiable Credentials using BBS+ signatures
- ✅ Verify BBS+ signed Verifiable Credentials
- ✅ Support for did:key format for public keys
- ✅ JSON Path flattening for message preparation
- ✅ Data Integrity Proof format (cryptosuite: bbs-2025-dorakemon)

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

## How It Works

1. **JSON Flattening**: The credential is flattened using JSON Path to create a list of key-value pairs
   - Example: `/credentialSubject/name` → `"Alice"` becomes message: `/credentialSubject/name:"Alice"`
2. **Message Format**: Each message includes both the JSON Path (key) and the value in format `path:value`
   - This ensures that both the structure and content of the credential are signed
3. **BBS Signature**: Messages are signed using BBS+ with the `@context` as the header
   - The header binds the signature to the specific JSON-LD context
4. **did:key Encoding**: The public key is encoded in did:key format (multicodec 0xeb for BLS12-381 G2)
5. **Data Integrity Proof**: A proof object is added to the credential with:
   - Cryptosuite: `bbs-2025-dorakemon`
   - Verification Method: did:key format
   - Proof Value: Multibase-encoded signature

## Example Output

```json
{
  "@context": ["https://www.w3.org/2018/credentials/v1"],
  "type": "VerifiableCredential",
  "issuer": "did:example:issuer1",
  "credentialSubject": {
    "id": "did:example:subject1",
    "name": "Alice"
  },
  "proof": {
    "type": "DataIntegrityProof",
    "cryptosuite": "bbs-2025-dorakemon",
    "verificationMethod": "did:key:zUC7...",
    "proofPurpose": "assertionMethod",
    "proofValue": "z...",
    "created": "2025-10-28T01:49:22Z"
  }
}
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

## Dependencies

- `json-path-flatten`: JSON flattening with JSON Path keys
- `bbs`: BBS+ signature scheme
- `did-key-bls12381`: DID key encoding/decoding for BLS12-381 G2 keys
- `serde`/`serde_json`: JSON serialization
- `chrono`: Timestamp handling

## License

MIT
