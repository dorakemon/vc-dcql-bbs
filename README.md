# dcql-bbs-vc

A monorepo for DCQL BBS-based Verifiable Credentials processing.

## Structure

```
dcql-bbs-vc/
├── packages/
    ├── bbs/                  # BBS signature implementation
    ├── did-key-bls12381/     # DID Key with BLS12381
    ├── json-path-flatten/    # JSON to JSON Pointer path converter
    ├── vc/                   # Verifiable Credentials processing
    └── vp-dcql/              # Verifiable Presentation with DCQL
```

## Packages

### bbs

BBS signature implementation using zkryptium.

### did-key-bls12381

DID Key implementation for BLS12381 curve.

### json-path-flatten

A Rust library that converts JSON structures into key-value pairs with JSON Pointer keys (RFC 6901).

See [packages/json-path-flatten/README.md](./packages/json-path-flatten/README.md) for details.

### vc

Verifiable Credentials processing library with BBS signatures.

### vp-dcql

Verifiable Presentation implementation with DCQL (Decentralized Credential Query Language).

## Development

### Running All Tests

Run all tests in the workspace:

```bash
cargo test
```

### Running Tests for Specific Package

```bash
cargo test -p json-path-flatten
```

### Building All Packages

```bash
cargo build
```

## License

MIT
