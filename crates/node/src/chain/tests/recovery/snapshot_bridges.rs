//! Chains with short days pass epoch ends and day ends: every epoch end gets a snapshot bridge
//! built from the node's own finalized chain, the stored bridges form one verified path from
//! genesis, and each day's stake pool closes, pays out and goes while the chain goes on.

use crate::chain::bootstrap::ChainStore;
use crate::chain::engine::CutEngine;
use crate::chain::engine::tests::{directory, manifest, seats};
use crate::chain::snapshot_limits::{bootstrap_package_limits, snapshot_semantic_limits};
use crate::chain::snapshot_packages::export_snapshot_package;
use crate::genesis::manifest::GenesisManifest;
use tenrai_auth::{ML_DSA65_SIGNING_RANDOMNESS_BYTES, MlDsa65KeygenSeed};
use tenrai_traidag::{
    CertifiedSnapshotBridgeLimits, FinalityTracker, FinalityTrackerError, FinalizedHead,
    SnapshotBridgeBody, SnapshotBridgeCertificate, SnapshotBridgeSignature,
    TrustedGenesisFinalityBundle, VerifiedSnapshotAnchor, next_snapshot_bridge_anchor_height,
};
use tenrai_traidag_storage::BootstrapBundlePackage;
use tenrai_traidag_storage::SnapshotBridgeBuildError;

/// Short enough that a test passes several days, long enough to pay out a day's stake pool
/// (256 cuts at most), and a day's subsidy divides evenly into its cuts.
pub(crate) const DAY_CUTS: u64 = 512;
const HEIGHT: u64 = 2 * DAY_CUTS + 3;

pub(crate) fn short_day_manifest() -> GenesisManifest {
    let mut manifest = manifest();
    manifest.cuts_per_day = Some(DAY_CUTS);
    manifest
}

/// Advances `engine` to `height`, naming the cut that failed.
pub(crate) fn grow(engine: &mut CutEngine, height: u64) {
    let started = std::time::Instant::now();
    let from = engine.chain().finalized_head().unwrap().height();
    while engine.chain().finalized_head().unwrap().height() < height {
        if let Err(error) = engine.advance() {
            let next = engine.chain().finalized_head().unwrap().height() + 1;
            panic!("cut {next} failed: {error}");
        }
    }
    let cuts = height.saturating_sub(from).max(1);
    eprintln!(
        "grew {cuts} cuts in {:.1} s, {:.0} ms a cut",
        started.elapsed().as_secs_f64(),
        started.elapsed().as_secs_f64() * 1_000.0 / cuts as f64
    );
}

pub(crate) fn genesis_anchor(chain: &ChainStore) -> VerifiedSnapshotAnchor {
    let state = chain.genesis_state();
    TrustedGenesisFinalityBundle::for_test(chain.rules(), chain.genesis(), state.state())
        .verified_local_opening(chain.rules(), chain.genesis(), state.head(), state.state())
        .unwrap()
}

fn sign(body: SnapshotBridgeBody, seed: &MlDsa65KeygenSeed) -> SnapshotBridgeCertificate {
    let signature =
        SnapshotBridgeSignature::sign(body, 0, seed, [9; ML_DSA65_SIGNING_RANDOMNESS_BYTES])
            .unwrap();
    SnapshotBridgeCertificate::new(body, vec![signature]).unwrap()
}

/// Signs the bridge to the epoch end at `height` with the test seat and stores it.
pub(crate) fn store_bridge(chain: &ChainStore, height: u64) {
    let (genesis, rules, store) = (chain.genesis(), chain.rules(), chain.store());
    let body = store
        .snapshot_bridge_body_at(genesis, rules, height)
        .unwrap()
        .unwrap();
    let bridge = store
        .certified_snapshot_bridge(genesis, rules, sign(body, &seats()[0].seed))
        .unwrap();
    store
        .store_snapshot_bridge_on_local_chain(genesis, rules, &bridge, genesis_anchor(chain))
        .unwrap();
}

/// The heights a bridge path from genesis passes, up to `head`.
pub(crate) fn epoch_ends(chain: &ChainStore, head: u64) -> Vec<u64> {
    let mut ends = Vec::new();
    let mut source = 0;
    loop {
        let target = next_snapshot_bridge_anchor_height(chain.rules(), source).unwrap();
        if target > head {
            return ends;
        }
        ends.push(target);
        source = target;
    }
}

#[test]
fn every_epoch_end_gets_a_bridge_from_the_local_chain() {
    let path = directory("snapshot-bridges");
    {
        let chain = ChainStore::open(&path, &short_day_manifest()).unwrap();
        let mut engine = CutEngine::new(chain, seats()).unwrap();
        // Old state goes as on a full or pruned node, so the second range starts from a
        // source whose spent outputs are deleted already.
        engine.keep_state_history_cuts(0);
        grow(&mut engine, HEIGHT);
        let chain = engine.chain();
        let store = chain.store();
        let (genesis, rules) = (chain.genesis(), chain.rules());
        let anchor = genesis_anchor(chain);
        let ends = epoch_ends(chain, HEIGHT);
        assert_eq!(ends.len(), 2, "epoch ends {ends:?}");
        assert!(
            store.state_history_floor() > ends[0],
            "the state of the first epoch end is thinned"
        );

        for height in 1..=HEIGHT {
            let body = store
                .snapshot_bridge_body_at(genesis, rules, height)
                .unwrap();
            assert_eq!(body.is_some(), ends.contains(&height), "height {height}");
        }
        assert!(
            store
                .snapshot_bridge_body_at(genesis, rules, HEIGHT + DAY_CUTS)
                .unwrap()
                .is_none(),
            "an epoch end not finalized yet has no body"
        );

        let seed = &seats()[0].seed;
        for &height in &ends {
            store_bridge(chain, height);
        }
        let path = store
            .load_rooted_certified_snapshot_bridge_path_from_anchor(
                genesis,
                rules,
                anchor,
                CertifiedSnapshotBridgeLimits::standard(),
            )
            .unwrap();
        let targets = path
            .iter()
            .map(|bridge| bridge.target().head().height())
            .collect::<Vec<_>>();
        assert_eq!(targets, ends);

        // A genesis-trusting client verifies the bridge path and the preceding epoch's cuts
        // even after the provider has pruned their state.
        let bundle =
            TrustedGenesisFinalityBundle::for_test(rules, genesis, chain.genesis_state().state());
        let mut client = FinalityTracker::from_trust_root(bundle).unwrap();
        let proof_at = |height| {
            store
                .finalized_cut_proof_at(genesis, rules, height)
                .unwrap()
                .unwrap()
                .encode()
                .unwrap()
        };
        let near_an_end = |height: u64| ends.iter().any(|end| height.abs_diff(*end) <= 2);
        for height in (1..=HEIGHT).filter(|height| height % 37 == 0 || near_an_end(*height)) {
            while client.needs_bridge_for(height).unwrap() {
                let after = client.anchor().head();
                let (key, bytes) = store
                    .certified_snapshot_bridge_bytes_after(after)
                    .unwrap()
                    .expect("every epoch end has its bridge");
                assert_eq!(client.advance(&bytes).unwrap(), key.target_head().height());
            }
            let verified = client.verify_cut(&proof_at(height)).unwrap();
            let stored = store
                .raw_certified_cut_at(genesis, rules, height)
                .unwrap()
                .unwrap();
            assert_eq!(
                verified.head(),
                FinalizedHead::from_candidate(stored.candidate())
            );
            assert_eq!(verified.state(), stored.candidate().state());
        }
        assert_eq!(client.anchor().head().height(), *ends.last().unwrap());
        assert!(
            matches!(
                client.verify_cut(&proof_at(1)),
                Err(FinalityTrackerError::Behind)
            ),
            "a client never goes back"
        );
        let bundle =
            TrustedGenesisFinalityBundle::for_test(rules, genesis, chain.genesis_state().state());
        let fresh = FinalityTracker::from_trust_root(bundle).unwrap();
        assert!(
            matches!(
                fresh.verify_cut(&proof_at(HEIGHT)),
                Err(FinalityTrackerError::NeedsBridge(height)) if height == *ends.last().unwrap()
            ),
            "a client without the bridges cannot verify a later epoch"
        );

        // A certificate for a range this chain did not finalize builds nothing.
        let first = store
            .snapshot_bridge_body_at(genesis, rules, ends[0])
            .unwrap()
            .unwrap();
        let second = store
            .snapshot_bridge_body_at(genesis, rules, ends[1])
            .unwrap()
            .unwrap();
        let forged = SnapshotBridgeBody::new(
            first.source_head(),
            second.target_head(),
            second.target_epoch(),
            second.attesting_validator_set_id(),
        );
        assert!(matches!(
            store.certified_snapshot_bridge(genesis, rules, sign(forged, seed)),
            Err(SnapshotBridgeBuildError::BodyMismatch)
        ));

        let outsider = MlDsa65KeygenSeed::from_bytes([0x45; 32]);
        let foreign = store
            .certified_snapshot_bridge(genesis, rules, sign(second, &outsider))
            .unwrap();
        assert!(
            store
                .store_snapshot_bridge_on_local_chain(genesis, rules, &foreign, anchor)
                .is_err()
        );

        // Export the newest epoch end while its state is retained.
        // The package must verify against the bridge path and be written once.
        let target = path.last().unwrap().target();
        let mut source = anchor;
        let mut committees = Vec::new();
        for stored in &path {
            let (next, proven) = stored
                .bridge()
                .verify_committees_from_anchor(
                    rules,
                    genesis,
                    source,
                    CertifiedSnapshotBridgeLimits::standard(),
                )
                .unwrap();
            source = next;
            committees.extend(proven);
        }
        assert_eq!(source, target);
        let packages = chain.database_path().with_file_name("packages");
        let written = export_snapshot_package(chain, target.head(), &packages, &|| false)
            .unwrap()
            .expect("the newest epoch end gets a package");
        let package = BootstrapBundlePackage::load(
            &written,
            genesis,
            rules,
            bootstrap_package_limits().unwrap(),
        )
        .unwrap();
        let recovered = package
            .verify(
                target.trusted_checkpoint(),
                &committees,
                snapshot_semantic_limits().unwrap(),
            )
            .unwrap();
        assert_eq!(recovered.head(), target.head());
        assert!(
            export_snapshot_package(chain, target.head(), &packages, &|| false)
                .unwrap()
                .is_none()
        );
        let _ = std::fs::remove_dir_all(&packages);
        let _ = std::fs::remove_dir_all(packages.with_file_name("packages.staging"));
    }
    let _ = std::fs::remove_dir_all(&path);
}

fn files_below(root: &std::path::Path) -> std::collections::BTreeMap<std::path::PathBuf, Vec<u8>> {
    let mut files = std::collections::BTreeMap::new();
    let mut pending = vec![root.to_path_buf()];
    while let Some(directory) = pending.pop() {
        for entry in std::fs::read_dir(directory).unwrap() {
            let path = entry.unwrap().path();
            if path.is_dir() {
                pending.push(path);
            } else {
                let name = path.strip_prefix(root).unwrap().to_path_buf();
                files.insert(name, std::fs::read(path).unwrap());
            }
        }
    }
    files
}

/// A package written beside an earlier one holds exactly what one written from the store alone
/// holds, and an earlier package that was damaged on the disk costs time and nothing else.
#[test]
fn a_package_written_beside_an_earlier_one_is_the_same_byte_for_byte() {
    let path = directory("package-beside");
    {
        let chain = ChainStore::open(&path, &short_day_manifest()).unwrap();
        let mut engine = CutEngine::new(chain.clone(), seats()).unwrap();
        let (genesis, rules) = (chain.genesis(), chain.rules());
        let dir = |name: &str| chain.database_path().with_file_name(name);

        grow(&mut engine, DAY_CUTS);
        let first = chain.finalized_head().unwrap();
        let earlier = export_snapshot_package(&chain, first, &dir("beside"), &|| false)
            .unwrap()
            .unwrap();
        let damaged = dir("damaged").join(earlier.file_name().unwrap());
        std::fs::create_dir_all(damaged.join("segments")).unwrap();
        for (name, bytes) in files_below(&earlier) {
            std::fs::write(damaged.join(name), bytes).unwrap();
        }
        let segment = std::fs::read_dir(damaged.join("segments"))
            .unwrap()
            .map(|entry| entry.unwrap().path())
            .max_by_key(|path| std::fs::metadata(path).unwrap().len())
            .unwrap();
        let mut bytes = std::fs::read(&segment).unwrap();
        let middle = bytes.len() / 2;
        bytes[middle] ^= 1;
        std::fs::write(&segment, bytes).unwrap();

        grow(&mut engine, 2 * DAY_CUTS);
        let head = chain.finalized_head().unwrap();
        let alone = export_snapshot_package(&chain, head, &dir("alone"), &|| false)
            .unwrap()
            .unwrap();
        let beside = export_snapshot_package(&chain, head, &dir("beside"), &|| false)
            .unwrap()
            .unwrap();
        let after_damage = export_snapshot_package(&chain, head, &dir("damaged"), &|| false)
            .unwrap()
            .unwrap();
        let expected = files_below(&alone);
        assert!(
            files_below(&beside) == expected,
            "the same as from the store alone"
        );
        assert!(
            files_below(&after_damage) == expected,
            "the same beside a damaged package"
        );

        let package = BootstrapBundlePackage::load(
            &beside,
            genesis,
            rules,
            bootstrap_package_limits().unwrap(),
        )
        .unwrap();
        let checkpoint =
            tenrai_traidag::TrustedFinalizedCheckpoint::for_test(genesis.genesis_id(), head);
        assert_eq!(
            package
                .verify(checkpoint, &[], snapshot_semantic_limits().unwrap())
                .unwrap()
                .head(),
            head
        );
        for name in [
            "alone",
            "beside",
            "damaged",
            "alone.staging",
            "beside.staging",
            "damaged.staging",
        ] {
            let _ = std::fs::remove_dir_all(dir(name));
        }
    }
    let _ = std::fs::remove_dir_all(&path);
}

/// Force at least 100 segments for a full genesis map.
const SMALL_SEGMENT_BYTES: usize = 2_048;

/// Use a short epoch and enough genesis outputs to span many segments.
fn crowded_short_day_manifest() -> GenesisManifest {
    use tenrai_primitives::{Address, AddressNetwork, SpendLock};

    let mut document: serde_json::Value = serde_json::from_slice(include_bytes!(
        "../../../../../../config/development.traidag.json"
    ))
    .unwrap();
    let allocations = document["allocations"].as_array_mut().unwrap();
    let added = tenrai_traidag::genesis::allocation::MAX_GENESIS_ALLOCATIONS - allocations.len();
    let treasury = allocations
        .iter()
        .enumerate()
        .max_by_key(|(_, entry)| entry["amount"].as_u64())
        .map(|(index, _)| index)
        .unwrap();
    let amount = allocations[treasury]["amount"].as_u64().unwrap();
    allocations[treasury]["amount"] = (amount - added as u64 * 1_000).into();
    for index in 0..added {
        let mut commitment = [0x5b_u8; 40];
        commitment[..8].copy_from_slice(&(index as u64).to_be_bytes());
        let address = Address::new(SpendLock::key_mldsa65(commitment).unwrap())
            .to_text(AddressNetwork::Development);
        allocations.push(serde_json::json!({ "address": address, "amount": 1_000 }));
    }
    let mut manifest = GenesisManifest::from_json(&serde_json::to_vec(&document).unwrap()).unwrap();
    manifest.cuts_per_day = Some(DAY_CUTS);
    manifest
}

/// The segments of the outputs map in a package's files.
fn outputs_segments(files: &std::collections::BTreeMap<std::path::PathBuf, Vec<u8>>) -> usize {
    files
        .keys()
        .filter(|name| {
            name.parent() == Some(std::path::Path::new("segments"))
                && name
                    .file_name()
                    .and_then(|name| name.to_str())
                    .is_some_and(|name| name.starts_with("00-"))
        })
        .count()
}

/// Whether the store holds the states the export of `head` reads.
fn held_for(chain: &ChainStore, head: FinalizedHead) -> bool {
    chain
        .store()
        .package_export_hold()
        .unwrap()
        .is_some_and(|hold| hold.locator().height() == head.height())
}

/// Interrupt after the requested segment count and check the staged files.
fn stopped_export(
    chain: &ChainStore,
    head: FinalizedHead,
    packages: &std::path::Path,
    stop: usize,
) {
    use crate::chain::snapshot_packages::SnapshotPackageExportError;
    use tenrai_traidag_storage::{SnapshotExportError, SnapshotPackageWriteError};

    chain.store().stop_package_after_segments_for_test(stop);
    let stopped = export_snapshot_package(chain, head, packages, &|| false);
    chain.store().stop_package_after_segments_for_test(0);
    assert!(
        matches!(
            stopped,
            Err(SnapshotPackageExportError::Package(
                SnapshotPackageWriteError::Snapshot(SnapshotExportError::Stopping)
            ))
        ),
        "the export stops after {stop} segments: {stopped:?}"
    );
    let staged = staged_progress(packages, head);
    assert!(staged.is_file(), "the stopped export notes how far it came");
    assert!(
        staged.with_extension("").is_dir(),
        "and keeps what it wrote"
    );
}

/// Where the export of `head` into `packages` notes how far it came.
fn staged_progress(packages: &std::path::Path, head: FinalizedHead) -> std::path::PathBuf {
    let mut staging = packages.file_name().unwrap().to_os_string();
    staging.push(".staging");
    packages
        .with_file_name(staging)
        .join(format!("height-{:020}.progress", head.height()))
}

/// A resumed package must pass full validation before it can be served.
fn checked_in_full(
    written: &std::path::Path,
    genesis: tenrai_traidag::GenesisDescriptor,
    rules: tenrai_traidag::RuleSchedule,
    head: FinalizedHead,
) {
    let package =
        BootstrapBundlePackage::load(written, genesis, rules, bootstrap_package_limits().unwrap())
            .unwrap();
    assert!(
        !package.is_checked_for(head),
        "a package that went on is not taken as checked"
    );
    let checkpoint =
        tenrai_traidag::TrustedFinalizedCheckpoint::for_test(genesis.genesis_id(), head);
    assert_eq!(
        package
            .verify(checkpoint, &[], snapshot_semantic_limits().unwrap())
            .unwrap()
            .head(),
        head
    );
    package.record_checked(head).unwrap();
}

/// Resuming must reproduce an uninterrupted export byte for byte.
/// Corrupt progress or segment data invalidates the affected suffix.
#[test]
fn a_package_export_that_stops_goes_on_to_the_same_bytes() {
    let path = directory("package-goes-on");
    {
        let chain = ChainStore::open(&path, &crowded_short_day_manifest()).unwrap();
        let mut engine = CutEngine::new(chain.clone(), seats()).unwrap();
        let (genesis, rules) = (chain.genesis(), chain.rules());
        let base = chain.database_path().to_path_buf();
        let dir = |name: &str| base.with_file_name(name);
        chain
            .store()
            .cap_package_segments_for_test(SMALL_SEGMENT_BYTES);

        grow(&mut engine, DAY_CUTS);
        let head = chain.finalized_head().unwrap();
        let whole = export_snapshot_package(&chain, head, &dir("whole"), &|| false)
            .unwrap()
            .unwrap();
        assert_eq!(chain.store().package_went_on_after_for_test(), 0);
        let expected = files_below(&whole);
        let outputs = outputs_segments(&expected);
        assert!(outputs >= 8, "the outputs map fills {outputs} segments");
        let goes_on = |chain: &ChainStore, packages: &std::path::Path, after: usize, why: &str| {
            let written = export_snapshot_package(chain, head, packages, &|| false)
                .unwrap()
                .unwrap();
            assert_eq!(
                chain.store().package_went_on_after_for_test(),
                after,
                "{why}"
            );
            assert!(
                held_for(chain, head),
                "{why}: the hold stays until the package is checked"
            );
            checked_in_full(&written, genesis, rules, head);
            assert!(files_below(&written) == expected, "{why}: the same package");
        };

        let step = (outputs / 12).max(1);
        let mut stops: Vec<usize> = (1..outputs).step_by(step).collect();
        stops.push(outputs - 1);
        stops.dedup();
        let mut names = vec!["whole".to_owned()];
        for stop in stops {
            let name = format!("stopped-{stop}");
            stopped_export(&chain, head, &dir(&name), stop);
            goes_on(
                &chain,
                &dir(&name),
                stop,
                &format!("a stop after {stop} segments"),
            );
            names.push(name);
        }

        let torn = dir("torn");
        stopped_export(&chain, head, &torn, 3);
        let progress = staged_progress(&torn, head);
        let mut noted = std::fs::read(&progress).unwrap();
        let last = noted.len() - 1;
        noted[last] ^= 1;
        std::fs::write(&progress, noted).unwrap();
        goes_on(&chain, &torn, 2, "a torn last note costs its segment");
        names.push("torn".to_owned());

        let changed = dir("changed");
        stopped_export(&chain, head, &changed, 4);
        let segment = staged_progress(&changed, head)
            .with_extension("")
            .join("segments")
            .join("00-00000001.bin");
        let mut bytes = std::fs::read(&segment).unwrap();
        let middle = bytes.len() / 2;
        bytes[middle] ^= 1;
        std::fs::write(&segment, &bytes).unwrap();
        assert_eq!(
            std::fs::metadata(&segment).unwrap().len(),
            u64::try_from(bytes.len()).unwrap(),
            "the changed segment keeps its size"
        );
        goes_on(
            &chain,
            &changed,
            1,
            "a changed segment is written again with those after it",
        );
        names.push("changed".to_owned());

        // Rebuild an invalid resumed package while its hold keeps the states it reads.
        let rejected = dir("rejected");
        stopped_export(&chain, head, &rejected, 2);
        let written = export_snapshot_package(&chain, head, &rejected, &|| false)
            .unwrap()
            .unwrap();
        assert_eq!(chain.store().package_went_on_after_for_test(), 2);
        assert!(held_for(&chain, head));
        std::fs::remove_dir_all(&written).unwrap();
        let again = export_snapshot_package(&chain, head, &rejected, &|| false)
            .unwrap()
            .unwrap();
        assert_eq!(
            chain.store().package_went_on_after_for_test(),
            0,
            "written again from nothing"
        );
        assert!(
            files_below(&again) == expected,
            "the package written again is the same"
        );
        assert_eq!(
            chain.store().package_export_hold().unwrap(),
            None,
            "a package written whole lets its hold go"
        );
        names.push("rejected".to_owned());

        // A hold of the same end that names another start, as after a start that read other
        // committees or another continuation, leaves nothing a stopped export wrote usable.
        let rebound = dir("rebound");
        stopped_export(&chain, head, &rebound, 3);
        let held = chain.store().package_export_hold().unwrap().unwrap();
        chain
            .store()
            .hold_package_export(tenrai_traidag_storage::PackageExportHold::new(
                held.locator(),
                held.floor(),
                tenrai_primitives::Hash384([7; 48]),
            ))
            .unwrap();
        let written = export_snapshot_package(&chain, head, &rebound, &|| false)
            .unwrap()
            .unwrap();
        assert_eq!(
            chain.store().package_went_on_after_for_test(),
            0,
            "notes written under another hold start the export again"
        );
        assert!(
            files_below(&written) == expected,
            "the same after a new start"
        );
        names.push("rebound".to_owned());

        let foreign = dir("foreign");
        stopped_export(&chain, head, &foreign, 3);
        let progress = staged_progress(&foreign, head);
        let mut noted = std::fs::read(&progress).unwrap();
        noted[20] ^= 1;
        std::fs::write(&progress, noted).unwrap();
        let written = export_snapshot_package(&chain, head, &foreign, &|| false)
            .unwrap()
            .unwrap();
        assert_eq!(
            chain.store().package_went_on_after_for_test(),
            0,
            "notes of another snapshot start the export again"
        );
        assert!(
            files_below(&written) == expected,
            "the same after a new start"
        );
        names.push("foreign".to_owned());

        // Reopen the store and resume the interrupted package export.
        let restarted = dir("restarted");
        stopped_export(&chain, head, &restarted, 3);
        drop(engine);
        drop(chain);
        let chain = ChainStore::open(&path, &crowded_short_day_manifest()).unwrap();
        chain
            .store()
            .cap_package_segments_for_test(SMALL_SEGMENT_BYTES);
        crate::chain::snapshot_packages::remove_interrupted_package(&restarted).unwrap();
        assert!(
            staged_progress(&restarted, head).is_file(),
            "the start keeps the note of how far the export came"
        );
        goes_on(&chain, &restarted, 3, "the export goes on after a restart");
        names.push("restarted".to_owned());
        drop(chain);

        for name in names {
            let _ = std::fs::remove_dir_all(dir(&name));
            let _ = std::fs::remove_dir_all(dir(&format!("{name}.staging")));
        }
    }
    let _ = std::fs::remove_dir_all(&path);
}

/// A validator keeps its key in the finality service, not among the engine's seats; that key
/// signs bridges, and signer safety holds it to one range per source and epoch.
#[test]
fn the_finality_key_signs_bridges_once_per_range() {
    let path = directory("bridge-signer");
    {
        let chain = ChainStore::open(&path, &short_day_manifest()).unwrap();
        let engine = CutEngine::new(chain.clone(), Vec::new()).unwrap();
        let host = crate::p2p::host::NodeHost::new(std::sync::Arc::new(
            crate::chain::engine::EngineLock::new(engine),
        ));
        let committee = host.successor_committee().unwrap();
        let source = chain.genesis().finalized_head();
        let target = |height: u64| {
            let mut record = source.encode();
            record[50..58].copy_from_slice(&height.to_be_bytes());
            record[58..66].copy_from_slice(&height.to_be_bytes());
            record[162..210].copy_from_slice(committee.validator_set_id().as_bytes());
            FinalizedHead::decode_record(&record).unwrap().into_head()
        };
        let body =
            SnapshotBridgeBody::new(source, target(DAY_CUTS), 0, committee.validator_set_id());
        assert!(
            host.sign_snapshot_bridge(body, &committee)
                .unwrap()
                .is_empty()
        );

        host.set_snapshot_bridge_signer(MlDsa65KeygenSeed::from_bytes(*seats()[0].seed.as_bytes()));
        let signatures = host.sign_snapshot_bridge(body, &committee).unwrap();
        assert_eq!(signatures.len(), 1);
        signatures[0].verify(body, &committee).unwrap();
        assert_eq!(
            host.sign_snapshot_bridge(body, &committee).unwrap().len(),
            1
        );
        let other = SnapshotBridgeBody::new(
            source,
            target(DAY_CUTS - 1),
            0,
            committee.validator_set_id(),
        );
        assert!(host.sign_snapshot_bridge(other, &committee).is_err());
    }
    let _ = std::fs::remove_dir_all(&path);
}

/// Each day closes its stake pool, the next cut settles and drops it while the pool of the new
/// day stays open; before the payout bookkeeping knew this, the chain stopped one cut later.
#[test]
fn each_day_closes_settles_and_drops_its_stake_pool() {
    let path = directory("stake-days");
    {
        let chain = ChainStore::open(&path, &short_day_manifest()).unwrap();
        let mut engine = CutEngine::new(chain, seats()).unwrap();
        let days = 2;
        grow(&mut engine, days * DAY_CUTS + 5);
        let chain = engine.chain();
        let store = chain.store();
        let view = store
            .finalized_state(chain.genesis(), chain.rules())
            .unwrap();
        let record = view.settlement_record().unwrap();
        assert_eq!(record.next_interval_to_close(), days, "both days closed");
        assert_eq!(
            record.open_stake_pool_count(),
            1,
            "only the running day's pool is left"
        );
        let reader = view.state_nodes();
        let settlement = view.settlement_state().unwrap();
        for interval in 0..days {
            assert!(
                settlement.stake_pool(&reader, interval).unwrap().is_none(),
                "the pool of day {interval} was settled and dropped"
            );
        }
        let open = settlement.stake_pool(&reader, days).unwrap().unwrap();
        assert!(open.is_open());
        // Every cut earns stake income, and what a settled pool did not pay out carries on into
        // the next one, so no atom of it is lost.
        let head = chain.finalized_head().unwrap().height();
        let summaries = (1..=head)
            .map(|height| store.cut_summary(height).unwrap().unwrap())
            .collect::<Vec<_>>();
        for day in 0..days {
            let income: u128 = summaries
                [(day * DAY_CUTS) as usize..((day + 1) * DAY_CUTS) as usize]
                .iter()
                .map(|summary| summary.stake_rewards())
                .sum();
            assert!(income > 0, "day {day} earned stake income for its pool");
        }
        let earned: u128 = summaries
            .iter()
            .map(|summary| summary.stake_rewards())
            .sum();
        let paid: u128 = summaries
            .iter()
            .flat_map(|summary| summary.stake_payouts())
            .map(|payout| payout.amount)
            .sum();
        assert_eq!(
            open.accrued_atoms() + record.stake_carry_atoms() + paid,
            earned,
            "stake income is paid out or still held"
        );
    }
    let _ = std::fs::remove_dir_all(&path);
}
