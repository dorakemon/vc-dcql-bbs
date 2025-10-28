# json-path-flatten

A Rust library that converts JSON structures into key-value pairs with JSON Pointer keys.

## Overview

Flattens complex JSON structures and explicitly represents the path to each value using JSON Pointer notation.

## Installation

```toml
[dependencies]
json-path-flatten = "0.1.0"
```

## Usage Example

```rust
use json_path_flatten::flatten_json;

let json = r#"{
  "name": "Alice",
  "age": 30,
  "address": {
    "city": "Tokyo",
    "zip": "100-0001"
  }
}"#;

let flattened = flatten_json(json).unwrap();
// {
//   "/name": "Alice",
//   "/age": 30,
//   "/address/city": "Tokyo",
//   "/address/zip": "100-0001"
// }
```
