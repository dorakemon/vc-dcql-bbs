# VC Fixtures

This directory contains example Verifiable Credentials signed with BBS+ signatures.

## Files

- `signed-credential.json`: Example of a signed Verifiable Credential with Data Integrity Proof using BBS+ signature

## Structure

A signed VC contains:
- `@context`: The JSON-LD context array
- `id`: Unique identifier for the credential
- `type`: Type of the credential (e.g., "VerifiableCredential")
- `issuer`: DID of the issuer
- `issuanceDate`: When the credential was issued
- `expirationDate`: When the credential expires
- `credentialSubject`: The claims about the subject
- `proof`: Data Integrity Proof containing:
  - `type`: "DataIntegrityProof"
  - `cryptosuite`: "bbs-2025-dorakemon"
  - `verificationMethod`: did:key format public key
  - `proofPurpose`: "assertionMethod"
  - `proofValue`: The BBS+ signature (multibase encoded)
  - `created`: Timestamp when the proof was created

## Usage

These fixtures can be used for testing and as examples for creating your own VCs.
