//! Cross-implementation test vectors (`testdata/digest_vectors.json`).
//! The same file is consumed by the web client tests so browser-side registration
//! and Rust scanners always agree.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use serde::Deserialize;
use st_core::{DigestSalt, Hints, SecretType, digest_normalized, normalize, prepare};

#[derive(Deserialize)]
struct File {
    vectors: Vec<Vector>,
    salted_vectors: Vec<SaltedVector>,
}

#[derive(Deserialize)]
struct SaltedVector {
    salt: DigestSalt,
    #[serde(rename = "type")]
    secret_type: SecretType,
    raw: String,
    canonical: String,
    digest: String,
}

#[derive(Deserialize)]
struct Vector {
    #[serde(rename = "type")]
    secret_type: SecretType,
    raw: String,
    canonical: String,
    digest: String,
    hints: Hints,
}

fn load() -> File {
    let path = concat!(env!("CARGO_MANIFEST_DIR"), "/../../testdata/digest_vectors.json");
    serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap()
}

/// Legacy installations: `SHA-256("secrettrace/v1\0" || canonical)`.
#[test]
fn shared_vectors() {
    let file = load();
    assert!(!file.vectors.is_empty());
    let legacy = DigestSalt::LEGACY;

    for v in &file.vectors {
        let canonical = normalize(v.secret_type, &v.raw).unwrap();
        assert_eq!(canonical.as_str(), v.canonical, "canonical for {:?}", v.raw);
        assert_eq!(digest_normalized(&legacy, &canonical).to_hex(), v.digest, "digest for {:?}", v.raw);

        let (digest, hints) = prepare(&legacy, v.secret_type, &v.raw).unwrap();
        assert_eq!(digest.to_hex(), v.digest);
        assert_eq!(hints, v.hints, "hints for {:?}", v.raw);
    }
}

/// Salted installations: `SHA-256("secrettrace/v2\0" || salt || canonical)`.
#[test]
fn shared_salted_vectors() {
    let file = load();
    assert!(!file.salted_vectors.is_empty());
    for v in &file.salted_vectors {
        assert!(!v.salt.is_legacy());
        let canonical = normalize(v.secret_type, &v.raw).unwrap();
        assert_eq!(canonical.as_str(), v.canonical, "canonical for {:?}", v.raw);
        assert_eq!(digest_normalized(&v.salt, &canonical).to_hex(), v.digest, "digest for {:?}", v.raw);
        assert_eq!(prepare(&v.salt, v.secret_type, &v.raw).unwrap().0.to_hex(), v.digest);
    }
}
