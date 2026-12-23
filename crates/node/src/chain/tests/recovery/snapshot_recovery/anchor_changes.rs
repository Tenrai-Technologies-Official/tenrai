use super::*;
use crate::chain::engine::tests::mine_for_availability;
use crate::chain::restart_tests::{funded_manifest, signed_payment_to};
use tenrai_primitives::SpendLock;
use tenrai_traidag::patricia::ValidationLimits;
use tenrai_traidag::{
    AnchorChange, OutPoint, SegmentDescriptor, SnapshotFrame, SnapshotFrameKind, SnapshotNamespace,
    SnapshotSegment, StateSnapshotManifest, UtxoMap, encode_segment_frames, visit_segment_frames,
};
use tenrai_traidag_storage::{
    BootstrapRecoveryStreamVerifier, ExportedSnapshotArtifact, GenesisStateNodes,
    RocksSnapshotStateNodeSink, RocksSnapshotStateNodeSinkLimits, TraiDagStore,
    VerifiedBootstrapRecovery,
};

/// A head a few cuts above genesis whose cuts each ran a mined block, so every one changed the
/// outputs, exported as a snapshot and its continuation.
struct Exported {
    source: CutEngine,
    head: FinalizedHead,
    artifact: ExportedSnapshotArtifact,
    continuation: tenrai_traidag_storage::AdmittedBootstrapContinuation,
}

fn exported(label: &str) -> Exported {
    let fixture = funded_manifest();
    let (rules, genesis_state) = fixture.manifest.build().unwrap();
    let genesis = genesis_state.descriptor();
    let chain = ChainStore::open(directory(label), &fixture.manifest).unwrap();
    let mut source = CutEngine::new(chain, seats()).unwrap();
    source.advance().unwrap();
    // Each payment hands the coin back to its owner, so every cut that runs one spends an output
    // and creates another.
    let owner = SpendLock::for_mldsa65(fixture.owner.public_key().as_bytes());
    let (mut outpoint, mut amount) = (fixture.outpoint, fixture.amount);
    for _ in 0..4 {
        let height = source.chain().finalized_head().unwrap().height();
        let payment = signed_payment_to(&source, outpoint, amount, &fixture.owner, height, owner);
        let next = OutPoint {
            transaction_id: payment.transaction_id(),
            output_index: 0,
        };
        let next_amount = payment.body().outputs()[0].amount;
        let body = WorkBody::new(
            ParentSet::new(Vec::new()).unwrap(),
            vec![payment],
            rules.genesis().execution_rules().work_body(),
        )
        .unwrap();
        mine_for_availability(&mut source, height + 1, body);
        for _ in 0..8 {
            source.advance().unwrap();
            if coin(&source, next).is_some() {
                break;
            }
        }
        assert_eq!(coin(&source, next), Some(next_amount), "the payment ran");
        (outpoint, amount) = (next, next_amount);
    }
    let mut head = source.chain().finalized_head().unwrap();
    for _ in 0..2 {
        head = source.advance().unwrap();
    }
    let store = source.chain().store();
    let artifact = store
        .export_finalized_snapshot(genesis, rules, locator(head), export_limits())
        .unwrap();
    let continuation = store
        .export_bootstrap_continuation_for_artifact(
            genesis,
            rules,
            &artifact,
            semantic_limits().state_nodes(),
            continuation_limits(),
        )
        .unwrap();
    Exported {
        source,
        head,
        artifact,
        continuation,
    }
}

fn coin(node: &CutEngine, outpoint: OutPoint) -> Option<u128> {
    let chain = node.chain();
    let view = chain
        .store()
        .finalized_state(chain.genesis(), chain.rules())
        .unwrap();
    UtxoMap::from_root(view.state().utxo().root())
        .get(&view.state_nodes(), outpoint)
        .unwrap()
        .map(|record| record.amount())
}

fn locator(head: FinalizedHead) -> FinalizedStateLocator {
    FinalizedStateLocator::new(head.height(), head.cut_id(), head.state_root())
}

fn anchor_frames(
    manifest: &StateSnapshotManifest,
    segments: &[SnapshotSegment],
) -> Vec<SnapshotFrame> {
    let mut frames = Vec::new();
    for (descriptor, segment) in manifest.segments().iter().zip(segments) {
        if descriptor.namespace() != SnapshotNamespace::AnchorChanges {
            continue;
        }
        visit_segment_frames(segment.namespace(), segment.bytes(), |kind, key, value| {
            frames.push(SnapshotFrame::new(kind, key, value.to_vec()).unwrap());
            Ok::<_, std::convert::Infallible>(())
        })
        .unwrap();
    }
    frames
}

/// The snapshot with its anchor changes replaced, and a manifest that fits, as a provider that
/// writes both could serve them.
fn with_anchor_frames(
    exported: &Exported,
    frames: &[SnapshotFrame],
) -> (StateSnapshotManifest, Vec<SnapshotSegment>) {
    let manifest = exported.artifact.manifest();
    let mut descriptors = Vec::new();
    let mut segments = Vec::new();
    for (descriptor, segment) in manifest.segments().iter().zip(exported.artifact.segments()) {
        if descriptor.namespace() != SnapshotNamespace::AnchorChanges {
            descriptors.push(*descriptor);
            segments.push(segment.clone());
            continue;
        }
        let changed = SnapshotSegment::new(
            descriptor.namespace(),
            descriptor.index(),
            encode_segment_frames(descriptor.namespace(), frames).unwrap(),
        )
        .unwrap();
        descriptors.push(
            SegmentDescriptor::new(
                descriptor.namespace(),
                descriptor.index(),
                descriptor.namespace_root(),
                changed.commitment(),
                u32::try_from(changed.bytes().len()).unwrap(),
            )
            .unwrap(),
        );
        segments.push(changed);
    }
    let rebuilt = StateSnapshotManifest::new(
        exported.source.chain().genesis(),
        manifest.anchor_cut_id(),
        manifest.state(),
        descriptors,
    )
    .unwrap();
    (rebuilt, segments)
}

fn verify(
    exported: &Exported,
    manifest: &StateSnapshotManifest,
    segments: &[SnapshotSegment],
) -> Result<VerifiedBootstrapRecovery, String> {
    let chain = exported.source.chain();
    VerifiedBootstrapRecovery::verify(
        chain.genesis(),
        TrustedFinalizedCheckpoint::for_test(chain.genesis().genesis_id(), exported.head),
        &[],
        chain.rules(),
        manifest,
        &exported.continuation,
        segments,
        semantic_limits(),
    )
    .map_err(|error| error.to_string())
}

fn change_of(frame: &SnapshotFrame) -> AnchorChange {
    AnchorChange::decode(frame.key(), frame.value()).unwrap()
}

fn frame_of(change: &AnchorChange) -> SnapshotFrame {
    SnapshotFrame::new(
        SnapshotFrameKind::AnchorChange,
        Hash384(change.key()),
        change.encode_value(),
    )
    .unwrap()
}

#[test]
fn a_package_rebuilds_every_anchor_state_from_its_changes() {
    let exported = exported("anchor-changes-whole");
    let chain = exported.source.chain();
    let (rules, genesis) = (chain.rules(), chain.genesis());
    let manifest = exported.artifact.manifest();
    let segments = exported.artifact.segments();
    let frames = anchor_frames(manifest, segments);
    assert!(
        !frames.is_empty(),
        "the cuts below the head changed outputs"
    );

    // Both checks take the package as written: in memory and through a sink on disk.
    let recovery = verify(&exported, manifest, segments).unwrap();
    let sink_path = directory("anchor-changes-sink");
    let _ = std::fs::remove_dir_all(&sink_path);
    let sink =
        RocksSnapshotStateNodeSink::create(&sink_path, RocksSnapshotStateNodeSinkLimits::default())
            .unwrap();
    let mut stream = BootstrapRecoveryStreamVerifier::new(
        genesis,
        TrustedFinalizedCheckpoint::for_test(genesis.genesis_id(), exported.head),
        &[],
        rules,
        manifest,
        &exported.continuation,
        semantic_limits(),
        sink,
    )
    .unwrap();
    for segment in segments {
        stream = stream.accept_segment(segment).unwrap();
    }
    stream
        .finish()
        .unwrap()
        .into_parts()
        .state_nodes
        .close_and_remove()
        .unwrap();

    // A restored store keeps the complete anchors and the deltas between them.
    // Exporting the same head must produce the same anchor changes.
    let (_, genesis_state) = manifest_for_restore();
    let genesis_nodes = GenesisStateNodes::new(genesis_state.nodes().iter().cloned()).unwrap();
    let restored_path = directory("anchor-changes-restored");
    let _ = std::fs::remove_dir_all(&restored_path);
    let restored = TraiDagStore::restore_verified_snapshot_to_fresh_path(
        &restored_path,
        rules,
        genesis_state.bundle(),
        &genesis_nodes,
        recovery,
    )
    .unwrap();
    for height in 1..exported.head.height() {
        let locator = restored
            .finalized_locator_at(genesis, rules, height)
            .unwrap()
            .unwrap();
        let view = restored
            .finalized_work_state_at(genesis, rules, locator)
            .unwrap();
        UtxoMap::from_root(view.state().utxo().root())
            .validate_structure(&view.state_nodes(), ValidationLimits { max_nodes: 1 << 20 })
            .unwrap_or_else(|error| panic!("the anchor at {height} is not whole: {error}"));
    }
    let again = restored
        .export_finalized_snapshot(genesis, rules, locator(exported.head), export_limits())
        .unwrap();
    assert_eq!(anchor_frames(again.manifest(), again.segments()), frames);
    drop(restored);
    let _ = std::fs::remove_dir_all(restored_path);
}

#[test]
fn a_package_with_other_anchor_changes_is_refused() {
    let exported = exported("anchor-changes-tampered");
    let frames = anchor_frames(exported.artifact.manifest(), exported.artifact.segments());
    assert!(frames.len() >= 2);
    let refused = |name: &str, frames: Vec<SnapshotFrame>, reason: &str| {
        let (manifest, segments) = with_anchor_frames(&exported, &frames);
        match verify(&exported, &manifest, &segments) {
            Ok(_) => panic!("{name}: accepted"),
            Err(error) => assert!(error.contains(reason), "{name}: refused for {error}"),
        }
    };

    let mut left_out = frames.clone();
    left_out.remove(0);
    refused(
        "a change left out",
        left_out,
        "is not the one its certified cut commits",
    );

    refused(
        "no changes at all",
        Vec::new(),
        "is not the one its certified cut commits",
    );

    let mut twice = frames.clone();
    twice.insert(1, frames[0].clone());
    refused("a change sent twice", twice, "do not run down by height");

    let mut swapped = frames.clone();
    swapped.swap(0, frames.len() - 1);
    refused("the first and last change swapped", swapped, "");

    let first = change_of(&frames[0]);
    let mut other_height = frames.clone();
    other_height[0] = frame_of(&AnchorChange::new(
        first.height() + 1,
        first.map(),
        first.key(),
        first.value().cloned(),
    ));
    refused("a change moved a height up", other_height, "");

    let mut below = frames.clone();
    below.push(frame_of(&AnchorChange::new(
        0,
        first.map(),
        first.key(),
        None,
    )));
    refused(
        "a change below the oldest anchor",
        below,
        "does not lead down to",
    );

    let present = frames
        .iter()
        .position(|frame| change_of(frame).value().is_some())
        .expect("a change that brings an output back");
    let mut other_value = frames.clone();
    let mut value = frames[present].value().to_vec();
    *value.last_mut().unwrap() ^= 1;
    other_value[present] = SnapshotFrame::new(
        SnapshotFrameKind::AnchorChange,
        frames[present].key(),
        value,
    )
    .unwrap();
    refused("a byte of an output changed", other_value, "");
}

fn manifest_for_restore() -> (tenrai_traidag::RuleSchedule, tenrai_traidag::GenesisState) {
    funded_manifest().manifest.build().unwrap()
}

/// A pruned node that started from the package drops the anchor states it rebuilt once its floor
/// passes them, as it drops the states it ran itself, and keeps its head whole.
#[test]
fn rebuilt_anchor_states_go_once_the_floor_passes_them() {
    let exported = exported("anchor-changes-released");
    let source = exported.source.chain();
    let (rules, genesis) = (source.rules(), source.genesis());
    let roots_at = |heights: std::ops::Range<u64>| -> Vec<Hash384> {
        heights
            .map(|height| {
                let locator = source
                    .store()
                    .finalized_locator_at(genesis, rules, height)
                    .unwrap()
                    .unwrap();
                source
                    .store()
                    .finalized_work_state_at(genesis, rules, locator)
                    .unwrap()
                    .state()
                    .utxo()
                    .root()
            })
            .collect()
    };
    let old_roots = roots_at(1..exported.head.height());
    let start = genesis.finalized_head();
    let genesis_root = source
        .store()
        .finalized_work_state_at(
            genesis,
            rules,
            FinalizedStateLocator::new(0, start.cut_id(), start.state_root()),
        )
        .unwrap()
        .state()
        .utxo()
        .root();
    let package_path = directory("anchor-changes-released-package");
    let package_limits = BootstrapBundlePackageLimits::new(
        SnapshotRestoreLimits::new(u16::MAX as usize, 256 * 1024 * 1024).unwrap(),
        continuation_limits(),
        512 * 1024 * 1024,
    )
    .unwrap();
    let mut staging = LocalMaskedBootstrapBundlePackageStaging::begin(
        &package_path,
        [0x73; 32],
        genesis,
        rules,
        package_limits,
        BootstrapBundlePackageMetadata::new(
            exported.artifact.manifest().encode(),
            exported.continuation.encode().unwrap(),
        )
        .unwrap(),
    )
    .unwrap();
    for (descriptor, segment) in exported
        .artifact
        .manifest()
        .segments()
        .iter()
        .zip(exported.artifact.segments())
    {
        staging
            .write_segment(*descriptor, segment.bytes().to_vec())
            .unwrap();
    }
    let package = staging.finish().unwrap();
    let (_, genesis_state) = manifest_for_restore();
    let target = directory("anchor-changes-released-target");
    let mut session = ChainStore::begin_session(&target, rules, genesis_state).unwrap();
    let chain = session
        .stage_local_masked_peer_snapshot_package(
            StorageConfig::pruned(3).unwrap(),
            package,
            TrustedFinalizedCheckpoint::for_test(genesis.genesis_id(), exported.head),
            &[],
            semantic_limits(),
            None,
        )
        .unwrap()
        .activate_at_snapshot()
        .unwrap();
    let whole = |chain: &ChainStore, root| {
        let view = chain
            .store()
            .finalized_state(chain.genesis(), chain.rules())
            .unwrap();
        UtxoMap::from_root(root)
            .validate_structure(&view.state_nodes(), ValidationLimits { max_nodes: 1 << 20 })
            .is_ok()
    };
    assert!(old_roots.iter().all(|root| whole(&chain, *root)));
    let kept = chain
        .store()
        .state_release_counts_for_measurement()
        .unwrap();
    println!(
        "released after the start, at the snapshot {}: {kept:?} (height, nodes)",
        exported.head.height()
    );
    assert!(!kept.is_empty(), "the rebuilt nodes are kept as released");

    let mut node = CutEngine::new(chain, seats()).unwrap();
    node.keep_state_history_cuts(1);
    for _ in 0..110 {
        node.advance().unwrap();
    }
    // A job between installs expires the old releases a little later than an install would.
    assert!(
        node.chain()
            .store()
            .settle_state_expiry_for_measurement(std::time::Duration::from_secs(60))
            .unwrap()
    );
    assert!(
        node.chain().store().state_history_floor() > exported.head.height(),
        "the floor passed the snapshot"
    );
    println!(
        "released after the cuts: {:?}, floor {}",
        node.chain()
            .store()
            .state_release_counts_for_measurement()
            .unwrap(),
        node.chain().store().state_history_floor()
    );
    // Opened anew, so every read comes from the disk and none from the node cache.
    drop(node);
    let chain = ChainStore::open(&target, &funded_manifest().manifest).unwrap();
    let head = chain
        .store()
        .finalized_state(genesis, rules)
        .unwrap()
        .state()
        .utxo()
        .root();
    assert!(whole(&chain, head), "the head lost a node");
    // The package reconstructs every earlier state that differs from the snapshot.
    // Genesis nodes stay pinned. Snapshot nodes are retained with
    // the cuts this node executes.
    let snapshot_root = exported.artifact.manifest().state().utxo().root();
    let rebuilt: Vec<_> = old_roots
        .iter()
        .filter(|root| **root != snapshot_root && **root != genesis_root)
        .collect();
    assert!(!rebuilt.is_empty());
    for root in rebuilt {
        assert!(
            !whole(&chain, *root),
            "a rebuilt anchor state stayed whole below the floor"
        );
    }
    drop(chain);
    let _ = std::fs::remove_dir_all(package_path);
    let _ = std::fs::remove_dir_all(target);
}
