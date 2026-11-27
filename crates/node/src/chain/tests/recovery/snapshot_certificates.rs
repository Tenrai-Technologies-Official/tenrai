//! A snapshot package carries no certificate of its own: its head comes from a verified bridge,
//! and every certified cut its continuation brings is bound by the cut ID, except for the cut's
//! certificate, which must be a quorum of the committee that finalized the cut.

use crate::StorageConfig;
use crate::chain::bootstrap::ChainStore;
use crate::chain::engine::CutEngine;
use crate::chain::engine::tests::{directory, manifest, seats};
use crate::chain::snapshot_fixture::{forge_cut_certificates, stage_snapshot};

/// A dev chain a few cuts long; its continuation names the head and the anchors of its work.
fn source(path: &std::path::Path) -> CutEngine {
    let chain = ChainStore::open(path, &manifest()).unwrap();
    let mut engine = CutEngine::new(chain, seats()).unwrap();
    for _ in 0..4 {
        engine.advance().unwrap();
    }
    engine
}

#[test]
fn a_continuation_cut_with_a_forged_certificate_never_stages() {
    let root = directory("snapshot-forged-certificate");
    let source = source(&root.join("source"));
    let (_, genesis) = manifest().build().unwrap();

    let forged = stage_snapshot(
        &source,
        genesis.clone(),
        &root.join("forged"),
        &root.join("forged-package"),
        StorageConfig::default(),
        forge_cut_certificates,
    );
    let error = forged.err().expect("a forged cut certificate is refused");
    let mut reasons = error.to_string();
    let mut cause = std::error::Error::source(&error);
    while let Some(inner) = cause {
        reasons = format!("{reasons} / {inner}");
        cause = inner.source();
    }
    assert!(
        reasons.contains("bad certificate"),
        "refused for its certificate: {reasons}"
    );

    let honest = stage_snapshot(
        &source,
        genesis,
        &root.join("honest"),
        &root.join("honest-package"),
        StorageConfig::default(),
        |continuation| continuation,
    );
    assert!(honest.is_ok(), "the unchanged package stages");
    drop(honest);
    drop(source);
    let _ = std::fs::remove_dir_all(&root);
}
