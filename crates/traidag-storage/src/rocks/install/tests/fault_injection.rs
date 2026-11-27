use super::super::*;
use super::validated_install_tests::{validated_height_one_request, validated_install_limits};
use super::{bundle_and_nodes, test_directory};
use crate::{CertifiedCutInstallError, StateWrite, ValidatedCutInstall, ValidatedCutInstallError};
use tenrai_traidag::patricia::StateMap;
use tenrai_traidag::{AvailabilityQueue, CommitteeMembers, ConsensusProfile};

#[path = "sync_failure.rs"]
mod sync_failure;

struct Money {
    head: tenrai_traidag::FinalizedHead,
    minted: u128,
    burned: u128,
    work_reserve: u128,
    stake_reserve: u128,
    schedule_height: u64,
    utxo_root: Hash384,
    utxo_total: u128,
    state_root: Hash384,
}

fn money(store: &TraiDagStore, genesis: GenesisDescriptor, profile: ConsensusProfile) -> Money {
    let finalized = store.finalized_state(genesis, profile.into()).unwrap();
    let accounting = finalized
        .emission_accounting_record()
        .unwrap()
        .accounting(profile.emission(), profile.execution_rules().chain_id())
        .unwrap();
    let state = finalized.state();
    Money {
        head: finalized.head(),
        minted: accounting.minted_atoms(),
        burned: accounting.burned_atoms(),
        work_reserve: accounting.work_reserve_atoms(),
        stake_reserve: accounting.stake_reserve_atoms(),
        schedule_height: accounting.last_applied_schedule_height(),
        utxo_root: state.utxo().root(),
        utxo_total: state.utxo().subtotal(),
        state_root: state.root(),
    }
}

fn assert_same_money(before: &Money, after: &Money, what: &str) {
    assert_eq!(before.head, after.head, "{what}: finalized head moved");
    assert_eq!(before.minted, after.minted, "{what}: minted atoms changed");
    assert_eq!(before.burned, after.burned, "{what}: burned atoms changed");
    assert_eq!(
        before.work_reserve, after.work_reserve,
        "{what}: work reserve changed"
    );
    assert_eq!(
        before.stake_reserve, after.stake_reserve,
        "{what}: stake reserve changed"
    );
    assert_eq!(
        before.schedule_height, after.schedule_height,
        "{what}: emission schedule advanced"
    );
    assert_eq!(before.utxo_root, after.utxo_root, "{what}: UTXO root moved");
    assert_eq!(
        before.utxo_total, after.utxo_total,
        "{what}: UTXO supply changed"
    );
    assert_eq!(
        before.state_root, after.state_root,
        "{what}: state root moved"
    );
}

fn fixture() -> (
    ConsensusProfile,
    GenesisStateBundle,
    GenesisStateNodes,
    GenesisDescriptor,
) {
    let (profile, bundle, nodes) = bundle_and_nodes(RegistrationQueue::default().root());
    let genesis = bundle.descriptor();
    (profile, bundle, nodes, genesis)
}

fn open(
    path: &std::path::Path,
    profile: ConsensusProfile,
    bundle: &GenesisStateBundle,
    nodes: &GenesisStateNodes,
) -> TraiDagStore {
    TraiDagStore::open_with_genesis_state(path, profile.into(), bundle, nodes).unwrap()
}

#[test]
fn a_crash_before_the_install_batch_leaves_the_predecessor_whole() {
    let (profile, bundle, nodes, genesis) = fixture();
    let path = test_directory("fault-before-batch");
    let before = {
        let store = open(&path, profile, &bundle, &nodes);
        let before = money(&store, genesis, profile);
        let request = validated_height_one_request(&store, profile, &bundle);
        let candidate_state = request.certified().candidate().state();
        drop(request);
        assert_ne!(candidate_state.root(), before.state_root);
        before
    };

    let reopened = open(&path, profile, &bundle, &nodes);
    let after = money(&reopened, genesis, profile);
    assert_same_money(&before, &after, "crash before the batch");
    assert_eq!(after.head.height(), 0);

    drop(reopened);
    let _ = std::fs::remove_dir_all(path);
}

#[test]
fn a_crash_after_the_install_batch_leaves_the_successor_whole() {
    let (profile, bundle, nodes, genesis) = fixture();
    let path = test_directory("fault-after-batch");
    let expected = {
        let store = open(&path, profile, &bundle, &nodes);
        let request = validated_height_one_request(&store, profile, &bundle);
        store
            .install_validated_cut(
                genesis,
                profile.into(),
                &request,
                validated_install_limits(),
            )
            .unwrap();
        money(&store, genesis, profile)
    };
    assert_eq!(expected.head.height(), 1);

    let reopened = open(&path, profile, &bundle, &nodes);
    let after = money(&reopened, genesis, profile);
    assert_same_money(&expected, &after, "crash after the batch");

    let cut_id = after.head.cut_id();
    for column in [
        schema::CF_CUT,
        schema::CF_VERIFIED_FINALITY,
        schema::CF_CUT_STATE,
        schema::CF_CUT_EXECUTION,
    ] {
        assert!(
            reopened
                .db
                .get_cf(&reopened.cf(column).unwrap(), cut_id.as_bytes())
                .unwrap()
                .is_some(),
            "{column} did not survive the reopen"
        );
    }
    assert_eq!(
        reopened
            .db
            .get_cf(
                &reopened.cf(schema::CF_CUT_HEIGHT).unwrap(),
                1_u64.to_be_bytes()
            )
            .unwrap()
            .as_deref(),
        Some(cut_id.as_bytes().as_slice()),
        "the height index did not survive the reopen"
    );

    drop(reopened);
    let _ = std::fs::remove_dir_all(path);
}

#[test]
fn replaying_a_cut_after_a_reopen_mints_nothing_a_second_time() {
    let (profile, bundle, nodes, genesis) = fixture();
    let path = test_directory("fault-replay-money");
    let (request_bytes, expected) = {
        let store = open(&path, profile, &bundle, &nodes);
        let request = validated_height_one_request(&store, profile, &bundle);
        store
            .install_validated_cut(
                genesis,
                profile.into(),
                &request,
                validated_install_limits(),
            )
            .unwrap();
        (request, money(&store, genesis, profile))
    };

    let reopened = open(&path, profile, &bundle, &nodes);
    let after_reopen = money(&reopened, genesis, profile);
    assert_same_money(&expected, &after_reopen, "reopen");

    for attempt in 0..3 {
        let error = reopened
            .install_validated_cut(
                genesis,
                profile.into(),
                &request_bytes,
                validated_install_limits(),
            )
            .expect_err("a replayed cut must not install again");
        assert!(
            matches!(
                error,
                ValidatedCutInstallError::Certificate(_)
                    | ValidatedCutInstallError::Predecessor(_)
                    | ValidatedCutInstallError::Persistence(
                        CertifiedCutInstallError::Replay | CertifiedCutInstallError::StaleCut
                    )
            ),
            "attempt {attempt} failed for an unexpected reason: {error}"
        );
        let after = money(&reopened, genesis, profile);
        assert_same_money(&expected, &after, "replay");
    }

    drop(reopened);
    let _ = std::fs::remove_dir_all(path);
}

#[test]
fn a_committee_object_written_before_a_crash_has_no_consensus_effect() {
    let (profile, bundle, nodes, genesis) = fixture();
    let path = test_directory("fault-orphan-committee");
    let orphan_root = {
        let store = open(&path, profile, &bundle, &nodes);
        let before = money(&store, genesis, profile);

        let mut members = bundle.committee_members().as_slice().to_vec();
        members[0].weight += 1;
        let orphan = CommitteeMembers::new(members).unwrap();
        let orphan_root = store.put_committee_members(&orphan).unwrap();
        assert_ne!(
            orphan_root,
            bundle.epoch_snapshot().committee_members_root()
        );

        let after = money(&store, genesis, profile);
        assert_same_money(&before, &after, "orphan committee object");
        orphan_root
    };

    let reopened = open(&path, profile, &bundle, &nodes);
    assert!(
        reopened
            .committee_members(profile.into(), orphan_root)
            .is_ok(),
        "the orphan object should still be readable by its own root"
    );
    assert_eq!(
        reopened
            .finalized_state(genesis, profile.into())
            .unwrap()
            .active_committee()
            .unwrap()
            .validator_set_id(),
        bundle.epoch_snapshot().committee().validator_set_id(),
        "an unreferenced membership object must not change the active committee"
    );

    let request = validated_height_one_request(&reopened, profile, &bundle);
    reopened
        .install_validated_cut(
            genesis,
            profile.into(),
            &request,
            validated_install_limits(),
        )
        .expect("an orphan object must not block a later install");

    drop(reopened);
    let _ = std::fs::remove_dir_all(path);
}

#[test]
fn losing_the_genesis_membership_stops_the_node_instead_of_continuing() {
    let (profile, bundle, nodes, _) = fixture();
    let path = test_directory("fault-missing-committee");
    let root = bundle.epoch_snapshot().committee_members_root();
    {
        let store = open(&path, profile, &bundle, &nodes);
        let stored = store
            .db
            .get_cf(
                &store.cf(schema::CF_COMMITTEE_MEMBERS).unwrap(),
                root.as_bytes(),
            )
            .unwrap()
            .expect("genesis bootstrap stores the membership");
        assert_eq!(stored, bundle.committee_members().encode());

        let mut batch = WriteBatch::default();
        batch.delete_cf(
            &store.cf(schema::CF_COMMITTEE_MEMBERS).unwrap(),
            root.as_bytes(),
        );
        store.write_sync(batch).unwrap();
        assert!(store.committee_members(profile.into(), root).is_err());
    }

    assert!(
        TraiDagStore::open_with_genesis_state(&path, profile.into(), &bundle, &nodes).is_err(),
        "a store that lost its genesis membership must refuse to reopen"
    );
    let _ = std::fs::remove_dir_all(path);
}

#[test]
fn an_unreferenced_state_node_changes_no_root_and_cannot_be_read_back() {
    let (profile, bundle, nodes, genesis) = fixture();
    let path = test_directory("fault-unreferenced-node");
    let junk = Hash384([0x7c; 48]);
    let expected = {
        let store = open(&path, profile, &bundle, &nodes);
        let request = validated_height_one_request(&store, profile, &bundle);

        let padded = ValidatedCutInstall::new(
            request.certified().clone(),
            request.availability_receipt().clone(),
            tenrai_traidag::pos::CutTransitionProof::ordinary(),
            request.parent_precommit_receipt().clone(),
            request.emission(),
            request.emission_accounting(),
            request.execution().clone(),
            request.daa_state(),
            AvailabilityQueue::default(),
            vec![StateWrite::new(junk, vec![9; 64])],
            Vec::new(),
            Vec::new(),
        )
        .unwrap();
        store
            .install_validated_cut(genesis, profile.into(), &padded, validated_install_limits())
            .expect("the install accepts an unreferenced state node");

        let clean = {
            let fresh = test_directory("fault-unreferenced-baseline");
            let baseline = open(&fresh, profile, &bundle, &nodes);
            let request = validated_height_one_request(&baseline, profile, &bundle);
            baseline
                .install_validated_cut(
                    genesis,
                    profile.into(),
                    &request,
                    validated_install_limits(),
                )
                .unwrap();
            let clean = money(&baseline, genesis, profile);
            drop(baseline);
            let _ = std::fs::remove_dir_all(fresh);
            clean
        };
        let padded_money = money(&store, genesis, profile);
        assert_same_money(&clean, &padded_money, "unreferenced state node");
        padded_money
    };

    let reopened = open(&path, profile, &bundle, &nodes);
    let after = money(&reopened, genesis, profile);
    assert_same_money(&expected, &after, "reopen with an unreferenced node");

    assert!(
        reopened
            .db
            .get_cf(
                &reopened.cf(schema::CF_STATE_NODE).unwrap(),
                junk.as_bytes()
            )
            .unwrap()
            .is_some(),
        "the unreferenced node is stored"
    );
    let reader = reopened
        .finalized_state(genesis, profile.into())
        .unwrap()
        .state_nodes();
    for config in tenrai_traidag::patricia::maps::CONSENSUS_MAPS {
        assert!(
            StateMap::from_root(config, junk).total(&reader).is_err(),
            "a node stored under a key it does not hash to must never read back as valid"
        );
    }

    drop(reopened);
    let _ = std::fs::remove_dir_all(path);
}

#[test]
fn every_durable_write_in_the_cut_path_is_one_atomic_batch() {
    let (profile, bundle, nodes, genesis) = fixture();
    let path = test_directory("fault-atomic-batch");
    {
        let store = open(&path, profile, &bundle, &nodes);
        let request = validated_height_one_request(&store, profile, &bundle);
        let before: Vec<usize> = schema::COLUMN_FAMILY_NAMES
            .into_iter()
            .map(|column| count(&store, column))
            .collect();

        store
            .install_validated_cut(
                genesis,
                profile.into(),
                &request,
                validated_install_limits(),
            )
            .unwrap();

        let after: Vec<usize> = schema::COLUMN_FAMILY_NAMES
            .into_iter()
            .map(|column| count(&store, column))
            .collect();
        let grew: Vec<&str> = schema::COLUMN_FAMILY_NAMES
            .into_iter()
            .zip(before.iter().zip(after.iter()))
            .filter(|(_, (before, after))| after > before)
            .map(|(column, _)| column)
            .collect();

        assert!(
            !grew.contains(&schema::CF_COMMITTEE_MEMBERS),
            "an unchanged committee must not be rewritten by an ordinary cut"
        );
        assert!(
            grew.contains(&schema::CF_CUT) && grew.contains(&schema::CF_CUT_HEIGHT),
            "the cut record and its height index must both land: {grew:?}"
        );
    }
    let _ = std::fs::remove_dir_all(path);
}

fn count(store: &TraiDagStore, column: &str) -> usize {
    store
        .db
        .iterator_cf(
            &store.cf_by_name(column).unwrap(),
            rocksdb::IteratorMode::Start,
        )
        .count()
}

/// Builds the registration record that belongs to one validated request.
fn registration_for(
    request: &ValidatedCutInstall,
    profile: ConsensusProfile,
) -> crate::CutRegistrationRecord {
    let candidate = request.certified().candidate();
    crate::CutRegistrationRecord::from_finalized_cut(
        tenrai_traidag::FinalizedHead::decode_record(
            &tenrai_traidag::FinalizedHead::from_candidate(candidate).encode(),
        )
        .unwrap(),
        candidate.commitment(),
        Vec::new(),
        profile.admission().registration_limits(),
        crate::MAX_CUT_REGISTRATION_ENTRIES,
    )
    .expect("an empty cut has the empty registration root")
}

#[test]
fn a_head_and_the_history_that_serves_it_arrive_together() {
    let (profile, bundle, nodes, genesis) = fixture();
    let path = test_directory("fault-history-batch");
    let cut_id = {
        let store = open(&path, profile, &bundle, &nodes);
        let request = validated_height_one_request(&store, profile, &bundle).with_history(
            registration_for(
                &validated_height_one_request(&store, profile, &bundle),
                profile,
            ),
            Vec::new(),
        );
        store
            .install_validated_cut(
                genesis,
                profile.into(),
                &request,
                validated_install_limits(),
            )
            .unwrap();
        request.certified().candidate().id()
    };

    // Crash right after the synced write; the head and its record must both be there.
    let reopened = open(&path, profile, &bundle, &nodes);
    assert_eq!(money(&reopened, genesis, profile).head.height(), 1);
    assert!(
        reopened.raw_registration_record(cut_id).unwrap().is_some(),
        "the head came back without the history that serves it"
    );
    assert!(
        reopened
            .historical_cut(genesis, profile.into(), 1)
            .unwrap()
            .is_some(),
        "the reopened node can serve the height it advanced to"
    );
    assert!(
        reopened
            .verify_archive_checkpoint(genesis, profile.into())
            .is_ok(),
        "the archive checkpoint follows the same durable install"
    );

    drop(reopened);
    let _ = std::fs::remove_dir_all(path);
}

#[test]
fn a_node_that_lost_its_registration_record_stops_claiming_it_can_serve() {
    let (profile, bundle, nodes, genesis) = fixture();
    let path = test_directory("fault-history-missing");
    let store = open(&path, profile, &bundle, &nodes);
    let request = validated_height_one_request(&store, profile, &bundle).with_history(
        registration_for(
            &validated_height_one_request(&store, profile, &bundle),
            profile,
        ),
        Vec::new(),
    );
    store
        .install_validated_cut(
            genesis,
            profile.into(),
            &request,
            validated_install_limits(),
        )
        .unwrap();
    let cut_id = request.certified().candidate().id();
    let expected = money(&store, genesis, profile);
    assert!(
        store
            .historical_cut(genesis, profile.into(), 1)
            .unwrap()
            .is_some()
    );

    // Remove the durable record without updating the store's cached state.
    store
        .db
        .delete_cf(
            &store.cf(schema::CF_WORK_REGISTRATION).unwrap(),
            cut_id.as_bytes(),
        )
        .unwrap();

    assert!(
        store
            .historical_cut(genesis, profile.into(), 1)
            .unwrap()
            .is_none(),
        "the node stops offering a height it can no longer back"
    );
    assert!(
        store
            .install_validated_cut(
                genesis,
                profile.into(),
                &request,
                validated_install_limits()
            )
            .is_err(),
        "the cut is still not installable a second time"
    );
    assert_same_money(&expected, &money(&store, genesis, profile), "lost record");

    drop(store);
    let _ = std::fs::remove_dir_all(path);
}
