# did-key-bls12381

Encode and decode BLS12381 G2 public keys to/from DID key format.

## Usage

```rust
use bbs::generate_keypair;
use did_key_bls12381::{encode_did_key, decode_did_key};

// Generate BBS keypair
let (_, public_key) = generate_keypair().unwrap();

// Encode public key to DID key
let did_key = encode_did_key(&public_key).unwrap();
// did:key:zUC7DS4Khgob...

// Decode DID key back to public key
let decoded_pk = decode_did_key(&did_key).unwrap();
assert_eq!(public_key, decoded_pk);
```

## Testing

```bash
cargo test -p did-key-bls12381
```

Test vectors are in `fixtures/test-vectors.json`.

## References

This implementation is based on [@transmute/did-key-bls12381](https://github.com/transmute-industries/did-key.js/tree/main/packages/did-key-bls12381) by Transmute Industries.
