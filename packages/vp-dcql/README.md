# vp-dcql

Generate Verifiable Presentations from DCQL queries with BBS selective disclosure.

## Usage

This library accepts **multiple VCs as an array** and automatically selects matching credentials based on the DCQL query's `type_values`.

```rust
use vp_dcql::create_presentation;

let dcql_query = r#"{
  "credentials": [{
    "id": "location_credential",
    "format": "ldp_vc",
    "meta": {
      "type_values": ["VerifiableCredential", "PlaceInfo"]
    },
    "claims": [{
      "path": ["credentialSubject", "maximumAttendeeCapacity"]
    }]
  }]
}"#;

// Array of signed VCs - the function will match by type
let signed_vcs = r#"[
  {...},  // PlaceInfo credential
  {...}   // Other credential
]"#;

let vp = create_presentation(
    dcql_query,
    signed_vcs,
    Some("verifierChallenge")
).unwrap();
```

### Credential Matching

- The function accepts an **array of VCs** (even if you have only one VC, wrap it in an array)
- For each credential query in the DCQL, it searches through the VCs to find a match based on:
  - `format` (e.g., "ldp_vc")
  - `type_values` (e.g., ["VerifiableCredential", "PlaceInfo"])
- The first matching VC for each query is used
- If no match is found for any query, an error is returned

## See Also

- `fixtures/dcql.json` - Example DCQL query
- `fixtures/vc.json` - Example signed credential
- `fixtures/vp.json` - Example generated VP
