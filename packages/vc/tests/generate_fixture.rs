// This test generates a fixture file with a real signed credential
use vc::sign_credential;
use bbs::generate_keypair;
use std::fs;

#[test]
#[ignore] // Run explicitly with: cargo test -p vc --test generate_fixture -- --ignored --nocapture
fn generate_signed_credential_fixture() {
    let (sk, pk) = generate_keypair().unwrap();

    // Read the unsigned document from samples
    let unsigned_vc = include_str!("../../../samples/unsigned-document.json");

    // Sign the credential
    let signed_vc = sign_credential(unsigned_vc, &sk, &pk).unwrap();

    // Write to fixtures (using env::current_dir to find the right path)
    let fixture_path = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("fixtures")
        .join("signed-credential.json");

    fs::write(&fixture_path, &signed_vc).unwrap();

    println!("Generated fixture saved to: {:?}", fixture_path);
    println!("\nPublic Key (hex): {}", pk);
    println!("\nSigned Credential:\n{}", signed_vc);
}
