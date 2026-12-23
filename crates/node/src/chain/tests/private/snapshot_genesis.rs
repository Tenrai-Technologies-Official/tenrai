//! Private rules from genesis still initialize their state at certified cut one.
use super::*;
use tenrai_traidag::disabled_compute_root;

#[test]
fn snapshots_with_private_genesis_rules_preserve_the_first_private_anchor() {
    let root = directory("private-genesis-snapshot");
    std::fs::create_dir_all(&root).unwrap();
    let (source_path, mut manifest) = private_chain("private-genesis-snapshot-source");
    start_private_with(&mut manifest, true);
    let mut source = open(&source_path, &manifest);
    assert_eq!(source.chain().rules().private_transfers_from(), Some(0));
    assert_eq!(
        source.chain().genesis_state().state().compute_root(),
        disabled_compute_root()
    );

    assert!(
        source
            .chain()
            .store()
            .finalized_state(source.chain().genesis(), source.chain().rules())
            .unwrap()
            .tsp2_state()
            .unwrap()
            .is_none()
    );

    source.advance().unwrap();
    let first = locator_at(&source, 1);
    let node = restored(&source, &manifest, &root, "one", StorageConfig::default());
    same_chain(&source, &node);
    assert_eq!(state(&node).record_count(), 0);
    drop(node);

    let (_, bytes) = registration(&source, SENDER_ENTROPY);
    source.admit_private_registration(&bytes).unwrap();
    source.advance().unwrap();
    source.advance().unwrap();
    let mut node = restored(&source, &manifest, &root, "three", StorageConfig::default());
    same_chain(&source, &node);
    assert_eq!(state(&node).record_count(), 1);
    let restored_anchor = node
        .chain()
        .store()
        .tsp2_anchor_state(node.chain().genesis(), node.chain().rules(), first)
        .unwrap()
        .unwrap();
    assert_eq!(restored_anchor.head().height(), 1);
    assert_eq!(restored_anchor.record_count(), 0);

    // The real private anchor is mandatory; an implicit genesis cannot stand in for cut one.
    let (_, genesis) = manifest.build().unwrap();
    let refused = stage_snapshot(
        &source,
        genesis,
        &root.join("missing"),
        &root.join("missing-package"),
        StorageConfig::default(),
        |continuation| {
            with_records(continuation, |records| {
                records.retain(|record| {
                    record.kind() != Kind::PrivateAnchor
                        || tenrai_traidag::CutCandidate::from_bytes(&record.value().unwrap())
                            .unwrap()
                            .commitment()
                            .height()
                            != 1
                });
            })
        },
    );
    assert!(
        refused.is_err(),
        "cut one cannot be replaced by an implicit genesis anchor"
    );

    // A restored full node exports its own correct continuation and follows the next real cut.
    let second = restored(&node, &manifest, &root, "second", StorageConfig::default());
    same_chain(&source, &second);
    drop(second);
    let outcome = source.advance_detailed().unwrap();
    node.apply_certified_cut(outcome.payload).unwrap();
    same_chain(&source, &node);
    drop(node);
    let node = CutEngine::new(
        ChainStore::open(root.join("three"), &manifest).unwrap(),
        Vec::new(),
    )
    .unwrap();
    same_chain(&source, &node);
    drop((node, source));
    let _ = std::fs::remove_dir_all(&root);
    let _ = std::fs::remove_dir_all(&source_path);
}
