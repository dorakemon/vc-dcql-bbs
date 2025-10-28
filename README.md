# dcql-bbs-vc

A monorepo for DCQL BBS-based Verifiable Credentials processing.

## Structure

```
dcql-bbs-vc/
├── packages/
    └── json-path-flatten/    # JSON to JSON Pointer path converter
```

## Packages

### json-path-flatten

A Rust library that converts JSON structures into key-value pairs with JSON Pointer keys (RFC 6901).

See [packages/json-path-flatten/README.md](./packages/json-path-flatten/README.md) for details.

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
