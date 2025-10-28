# vp-dcql

Generate Verifiable Presentations from DCQL queries with BBS selective disclosure.

## Usage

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

let signed_vc = r#"{...}"#; // BBS signed credential

let vp = create_presentation(
    dcql_query,
    signed_vc,
    Some("verifierChallenge")
).unwrap();
```

## See Also

- `fixtures/dcql.json` - Example DCQL query
- `fixtures/vc.json` - Example signed credential
- `fixtures/vp.json` - Example generated VP
