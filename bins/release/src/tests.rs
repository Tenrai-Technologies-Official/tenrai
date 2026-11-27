use super::*;
use crate::manifest::{Artifact, MANIFEST_FORMAT};
use std::time::{SystemTime, UNIX_EPOCH};

fn document() -> ReleaseManifest {
    ReleaseManifest {
        format: MANIFEST_FORMAT,
        version: "0.1.0".into(),
        commit: "a".repeat(40),
        artifacts: vec![Artifact {
            path: "bin/tenraid".into(),
            bytes: 12,
            sha384: "11".repeat(48),
        }],
    }
}

#[test]
fn scripted_signing_requires_the_exact_manifest_digest() {
    let document = document();
    let digest = hex::encode(document.digest().unwrap());
    assert_eq!(
        approve_signing_manifest(&document, Some(&digest)).unwrap(),
        document.digest().unwrap()
    );
    assert!(approve_signing_manifest(&document, Some(&"00".repeat(48))).is_err());
}

#[test]
fn release_documents_are_never_overwritten() {
    let nonce = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let path = std::env::temp_dir().join(format!("tenrai-release-{nonce}.json"));
    write_new_json(&path, &document()).unwrap();
    assert!(write_new_json(&path, &document()).is_err());
    let _ = std::fs::remove_file(path);
}
