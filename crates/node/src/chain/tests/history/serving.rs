use crate::chain::bootstrap::ChainStore;
use crate::chain::engine::CutEngine;
use crate::chain::engine::tests::{directory, engine, manifest, mine_to};
use crate::chain::follow::{CutAnnouncement, CutPayload};
use rocksdb::{DB, Options};
use tenrai_primitives::Hash384;
use tenrai_traidag_storage::{MAX_CUT_REGISTRATION_ENTRIES, RetainedWork, RetainedWorkError};

fn availability_ids(cut: &CutAnnouncement) -> Vec<Hash384> {
    cut.availability_receipt
        .outcome()
        .descriptors()
        .iter()
        .map(|descriptor| descriptor.block_id())
        .collect()
}

/// Runs a node forward, mining once so at least one cut registers work.
fn produce(path: &std::path::PathBuf, cuts: usize) -> Vec<CutAnnouncement> {
    let mut node = engine(path);
    let mut announcements = Vec::with_capacity(cuts);
    for height in 0..cuts {
        if height == 1 {
            mine_to(&mut node, u64::try_from(height).unwrap() + 1, [7; 40], 0);
        }
        announcements.push(node.advance_detailed().unwrap().payload.announcement());
    }
    drop(node);
    announcements
}

/// Reopens the store with no in-memory cut cache at all.
fn reopened(path: &std::path::PathBuf) -> CutEngine {
    CutEngine::new(
        ChainStore::open(path, &manifest()).unwrap(),
        crate::chain::engine::tests::seats(),
    )
    .unwrap()
}

#[test]
fn a_restarted_node_serves_the_same_range_it_served_before() {
    let path = directory("history-range");
    let before = produce(&path, 4);

    let node = reopened(&path);
    let after = node.cuts_from(1, before.len()).unwrap();
    assert_eq!(after.len(), before.len(), "the whole range comes back");
    for (after, before) in after.iter().zip(&before) {
        assert_eq!(after.candidate, before.candidate);
        assert_eq!(after.certificate.encode(), before.certificate.encode());
        assert_eq!(after.transition_proof, before.transition_proof);
        assert_eq!(
            after.registrations, before.registrations,
            "registration order survives the restart"
        );
        assert_eq!(
            availability_ids(after),
            availability_ids(before),
            "availability order survives the restart"
        );
    }
    drop(node);
    let _ = std::fs::remove_dir_all(&path);
}

#[test]
fn a_restarted_node_still_holds_the_work_a_cut_names() {
    let path = directory("history-work");
    let before = produce(&path, 4);
    let registering = before
        .iter()
        .find(|cut| !cut.registrations.is_empty())
        .expect("one cut registers the mined work");
    let block_id = registering.registrations[0];

    let node = reopened(&path);
    assert!(
        node.pool().get(block_id).is_none(),
        "the body comes from disk"
    );
    let work = node
        .retained_work(block_id)
        .unwrap()
        .expect("the body survives the restart");
    assert_eq!(work.header.block_id(), block_id);
    drop(node);
    let _ = std::fs::remove_dir_all(&path);
}

#[test]
fn a_restarted_node_serves_historical_availability_work() {
    let path = directory("history-availability-work");
    let cuts = produce(&path, 4);
    let availability = cuts
        .iter()
        .find(|cut| !availability_ids(cut).is_empty())
        .expect("one cut certifies mined work availability");
    let block_id = availability_ids(availability)[0];
    assert!(
        cuts.iter().any(|cut| cut.registrations.contains(&block_id)),
        "a later cut registers the block"
    );

    let node = reopened(&path);
    assert!(node.pool().get(block_id).is_none());
    let (header, _) = node
        .chain()
        .store()
        .historical_available_work(node.chain().rules(), block_id)
        .unwrap()
        .expect("the availability replay still has the block after a restart");
    assert_eq!(header.block_id(), block_id);
    drop(node);

    // A registered block is on disk once: with its body gone, no second copy serves it.
    let database_path = path.join("traidag.rocks");
    let options = Options::default();
    let families = DB::list_cf(&options, &database_path).unwrap();
    let database = DB::open_cf(&options, &database_path, families).unwrap();
    database
        .delete_cf(
            &database.cf_handle("work_body").unwrap(),
            block_id.as_bytes(),
        )
        .unwrap();
    drop(database);

    let node = reopened(&path);
    assert!(node.retained_work(block_id).unwrap().is_none());
    assert!(
        node.chain()
            .store()
            .historical_available_work(node.chain().rules(), block_id)
            .unwrap()
            .is_none()
    );
    drop(node);
    let _ = std::fs::remove_dir_all(&path);
}

#[test]
fn a_range_past_the_head_stops_instead_of_inventing_cuts() {
    let path = directory("history-past");
    let before = produce(&path, 3);

    let node = reopened(&path);
    let served = node.cuts_from(1, before.len() + 5).unwrap();
    assert_eq!(served.len(), before.len(), "nothing beyond the head");
    assert!(
        node.cuts_from(before.len() as u64 + 1, 4)
            .unwrap()
            .is_empty()
    );
    drop(node);
    let _ = std::fs::remove_dir_all(&path);
}

#[test]
fn work_stored_under_the_wrong_identifier_is_rejected() {
    let path = directory("history-identity");
    let before = produce(&path, 4);
    let registering = before
        .iter()
        .find(|cut| !cut.registrations.is_empty())
        .expect("one cut registers work");
    let block_id = registering.registrations[0];
    let registration_height = registering.candidate.commitment().height();

    let node = reopened(&path);
    let rules = node.chain().rules();
    let work = node.retained_work(block_id).unwrap().unwrap();
    let retained = RetainedWork::new(&work.header, &work.body, registration_height, rules).unwrap();
    assert_eq!(
        RetainedWork::decode(Hash384([9; 48]), retained.header(), retained.body(), rules,)
            .unwrap_err(),
        RetainedWorkError::IdentityMismatch,
        "the key is never authority for the identity"
    );
    drop(node);
    let _ = std::fs::remove_dir_all(&path);
}

#[test]
fn a_truncated_retained_header_is_rejected() {
    let path = directory("history-truncated");
    let before = produce(&path, 4);
    let registering = before
        .iter()
        .find(|cut| !cut.registrations.is_empty())
        .expect("one cut registers work");
    let block_id = registering.registrations[0];
    let registration_height = registering.candidate.commitment().height();

    let node = reopened(&path);
    let rules = node.chain().rules();
    let work = node.retained_work(block_id).unwrap().unwrap();
    let retained = RetainedWork::new(&work.header, &work.body, registration_height, rules).unwrap();
    let header = retained.header();
    assert_eq!(
        RetainedWork::decode(
            block_id,
            &header[..header.len() - 1],
            retained.body(),
            rules,
        )
        .unwrap_err(),
        RetainedWorkError::HeaderLength
    );
    drop(node);
    let _ = std::fs::remove_dir_all(&path);
}

#[test]
fn a_registration_record_only_decodes_against_its_own_cut() {
    let path = directory("history-record");
    produce(&path, 4);
    let node = reopened(&path);
    let chain = node.chain();
    let limits = chain.rules().genesis().admission().registration_limits();

    let first = chain
        .store()
        .historical_cut(chain.genesis(), chain.rules(), 1)
        .unwrap()
        .expect("height one is retained");
    let second = chain
        .store()
        .historical_cut(chain.genesis(), chain.rules(), 2)
        .unwrap()
        .expect("height two is retained");
    assert_ne!(first.candidate.id(), second.candidate.id());

    let record = tenrai_traidag_storage::CutRegistrationRecord::from_finalized_cut(
        tenrai_traidag::FinalizedHead::decode_record(
            &tenrai_traidag::FinalizedHead::from_candidate(first.candidate).encode(),
        )
        .unwrap(),
        first.candidate.commitment(),
        Vec::new(),
        limits,
        MAX_CUT_REGISTRATION_ENTRIES,
    );
    if let Ok(record) = record {
        assert!(
            record
                .require_finalized_cut(
                    tenrai_traidag::FinalizedHead::decode_record(
                        &tenrai_traidag::FinalizedHead::from_candidate(second.candidate).encode(),
                    )
                    .unwrap(),
                    second.candidate.commitment(),
                )
                .is_err(),
            "a record never validates against another cut"
        );
    }
    drop(node);
    let _ = std::fs::remove_dir_all(&path);
}

#[test]
fn a_restarted_node_keeps_following_from_where_it_stopped() {
    let path = directory("history-continue");
    produce(&path, 3);

    let mut node = reopened(&path);
    let before = node.chain().finalized_head().unwrap();
    let head = node.advance().unwrap();
    assert_eq!(head.height(), before.height() + 1);

    let served = node.cuts_from(head.height(), 1).unwrap();
    assert_eq!(served.len(), 1);
    assert_eq!(served[0].candidate.id(), head.cut_id());
    drop(node);
    let _ = std::fs::remove_dir_all(&path);
}

/// One cut with two work blocks, so the stored order can be permuted.
fn two_registrations(path: &std::path::PathBuf) -> CutAnnouncement {
    let mut node = engine(path);
    node.advance().unwrap();
    mine_to(&mut node, 2, [7; 40], 0);
    mine_to(&mut node, 2, [8; 40], 1);
    let produced = node.advance_detailed().unwrap();
    assert_eq!(
        produced.payload.availability_admissions.len(),
        2,
        "the cut makes both blocks available"
    );
    assert_eq!(
        produced.payload.registrations.len(),
        2,
        "the same cut registers both blocks"
    );
    let announcement = produced.payload.announcement();
    drop(node);
    announcement
}

#[test]
fn a_reordered_registration_record_is_rejected_not_repaired() {
    let path = directory("history-order");
    let announcement = two_registrations(&path);
    let node = reopened(&path);
    let chain = node.chain();
    let limits = chain.rules().genesis().admission().registration_limits();
    let height = announcement.candidate.commitment().height();

    let record = tenrai_traidag_storage::CutRegistrationRecord::from_finalized_cut(
        tenrai_traidag::FinalizedHead::decode_record(
            &tenrai_traidag::FinalizedHead::from_candidate(announcement.candidate).encode(),
        )
        .unwrap(),
        announcement.candidate.commitment(),
        Vec::new(),
        limits,
        MAX_CUT_REGISTRATION_ENTRIES,
    );
    assert!(record.is_err(), "an empty list is not this cut's batch");

    let stored = chain
        .store()
        .historical_cut(chain.genesis(), chain.rules(), height)
        .unwrap()
        .expect("the cut is retained");
    assert_eq!(stored.registrations.len(), 2);

    // Swap the two entries; only the order is wrong.
    let canonical = rebuilt_record(&node, height);
    let mut permuted = canonical.clone();
    let prefix = tenrai_traidag_storage::CUT_REGISTRATION_RECORD_PREFIX_BYTES;
    let entry = tenrai_traidag_storage::CUT_REGISTRATION_RECORD_ENTRY_BYTES;
    permuted[prefix..prefix + entry]
        .copy_from_slice(&canonical[prefix + entry..prefix + 2 * entry]);
    permuted[prefix + entry..prefix + 2 * entry]
        .copy_from_slice(&canonical[prefix..prefix + entry]);
    assert_ne!(permuted, canonical, "the bytes really changed");

    let error = tenrai_traidag_storage::CutRegistrationRecord::decode(
        &permuted,
        limits,
        MAX_CUT_REGISTRATION_ENTRIES,
    )
    .unwrap_err();
    assert!(
        matches!(
            error,
            tenrai_traidag_storage::CutRegistrationRecordError::Batch(
                tenrai_traidag::RegistrationBatchError::NonCanonicalOrder
            )
        ),
        "a permuted record is refused: {error}"
    );

    assert!(
        tenrai_traidag_storage::CutRegistrationRecord::decode(
            &canonical,
            limits,
            MAX_CUT_REGISTRATION_ENTRIES
        )
        .is_ok(),
        "the untouched record still decodes"
    );
    drop(node);
    let _ = std::fs::remove_dir_all(&path);
}

/// The canonical stored bytes for one height, taken back out of the store.
fn rebuilt_record(node: &CutEngine, height: u64) -> Vec<u8> {
    let chain = node.chain();
    let cut_id = chain.store().cut_id_at_height(height).unwrap().unwrap();
    chain
        .store()
        .raw_registration_record(cut_id)
        .unwrap()
        .expect("the record is stored")
}

#[test]
fn a_pruned_node_serves_only_what_is_left_and_says_so() {
    let path = directory("history-pruned");
    let before = produce(&path, 5);
    let node = reopened(&path);
    let chain = node.chain();
    assert_eq!(node.cuts_from(1, 8).unwrap().len(), before.len());

    // Prune the oldest height; the cut stays, its replay history goes.
    assert!(chain.store().forget_history_at(1).unwrap());

    assert!(
        node.cuts_from(1, 8).unwrap().is_empty(),
        "a range starting in pruned history is refused"
    );
    let rest = node.cuts_from(2, 8).unwrap();
    assert_eq!(
        rest.len(),
        before.len() - 1,
        "everything above the horizon is still served"
    );
    assert_eq!(rest[0].candidate, before[1].candidate);

    let horizon = chain
        .store()
        .retained_horizon(
            chain.genesis(),
            chain.rules(),
            chain.finalized_head().unwrap().height(),
        )
        .unwrap();
    assert_eq!(horizon, 2, "the node names the lowest height it can back");
    drop(node);
    let _ = std::fs::remove_dir_all(&path);
}

#[test]
fn a_missing_work_body_stops_history_at_its_cut() {
    let path = directory("history-pruned-body");
    let before = produce(&path, 5);
    let registered = before
        .iter()
        .find(|cut| !cut.registrations.is_empty())
        .expect("one cut registers the mined work");
    let height = registered.candidate.commitment().height();
    let block_id = registered.registrations[0];

    let database_path = path.join("traidag.rocks");
    let options = Options::default();
    let families = DB::list_cf(&options, &database_path).unwrap();
    let database = DB::open_cf(&options, &database_path, families).unwrap();
    database
        .delete_cf(
            &database.cf_handle("work_body").unwrap(),
            block_id.as_bytes(),
        )
        .unwrap();
    drop(database);

    let node = reopened(&path);
    assert!(
        node.cuts_from(height, 4).unwrap().is_empty(),
        "a node does not offer a cut when it cannot supply all of its work"
    );
    assert_eq!(
        node.chain().storage_status().unwrap().body_history_floor,
        height + 1,
        "the advertised floor advances past a detected gap"
    );
    assert!(
        !node.cuts_from(height + 1, 4).unwrap().is_empty(),
        "history above the unavailable cut remains usable"
    );
    let horizon = node
        .chain()
        .store()
        .retained_horizon(
            node.chain().genesis(),
            node.chain().rules(),
            node.chain().finalized_head().unwrap().height(),
        )
        .unwrap();
    assert_eq!(horizon, height + 1);

    drop(node);

    let reopened = reopened(&path);
    assert_eq!(
        reopened
            .chain()
            .storage_status()
            .unwrap()
            .body_history_floor,
        height + 1,
        "the serving boundary survives a restart"
    );
    drop(reopened);
    let _ = std::fs::remove_dir_all(&path);
}

#[test]
fn a_corrupt_work_body_advances_the_served_history_floor() {
    let path = directory("history-corrupt-body");
    let before = produce(&path, 5);
    let registered = before
        .iter()
        .find(|cut| !cut.registrations.is_empty())
        .expect("one cut registers the mined work");
    let height = registered.candidate.commitment().height();
    let block_id = registered.registrations[0];

    let database_path = path.join("traidag.rocks");
    let options = Options::default();
    let families = DB::list_cf(&options, &database_path).unwrap();
    let database = DB::open_cf(&options, &database_path, families).unwrap();
    database
        .put_cf(
            &database.cf_handle("work_body").unwrap(),
            block_id.as_bytes(),
            [0_u8],
        )
        .unwrap();
    drop(database);

    let node = reopened(&path);
    assert!(node.cuts_from(height, 1).unwrap().is_empty());
    assert_eq!(
        node.chain().storage_status().unwrap().body_history_floor,
        height + 1,
        "malformed retained work is never advertised as syncable"
    );
    drop(node);
    let _ = std::fs::remove_dir_all(&path);
}

#[test]
fn a_short_range_from_a_pruned_peer_is_not_the_end_of_the_chain() {
    let path = directory("history-short");
    let before = produce(&path, 5);
    let node = reopened(&path);
    assert!(node.chain().store().forget_history_at(3).unwrap());

    // From height one a peer gets the cuts below the gap and nothing more.
    let served = node.cuts_from(1, 8).unwrap();
    assert_eq!(served.len(), 2, "the run stops at the gap");
    assert_eq!(
        node.chain().finalized_head().unwrap().height(),
        before.len() as u64,
        "the head is still well past what could be served"
    );
    drop(node);
    let _ = std::fs::remove_dir_all(&path);
}

#[test]
fn a_restarted_node_validates_fresh_work_against_its_finalized_anchors() {
    let path = directory("history-anchors");
    produce(&path, 3);

    // No sync, no relay: straight from disk.
    let mut node = reopened(&path);
    let head = node.chain().finalized_head().unwrap();
    let anchor = node
        .work_anchor()
        .expect("a restarted node knows its own head anchor");
    assert_eq!(anchor.finalized_height(), head.height());

    // Fresh work against that anchor has to be admitted right away.
    let block_id = mine_to(&mut node, head.height() + 1, [9; 40], 0);
    assert!(node.pool().get(block_id).is_some());
    drop(node);
    let _ = std::fs::remove_dir_all(&path);
}

#[test]
fn a_restarted_node_resolves_historical_finalized_states_from_storage() {
    let path = directory("history-anchors-window");
    produce(&path, 4);

    let node = reopened(&path);
    let head = node.chain().finalized_head().unwrap();
    for height in 1..=head.height() {
        let locator = node
            .chain()
            .store()
            .finalized_locator_at(node.chain().genesis(), node.chain().rules(), height)
            .unwrap()
            .expect("every installed height has a locator");
        assert_eq!(locator.height(), height);
        let state = node
            .chain()
            .store()
            .finalized_state_at(node.chain().genesis(), node.chain().rules(), locator)
            .unwrap();
        assert_eq!(
            state.head().height(),
            height,
            "the durable locator resolves the finalized state"
        );
    }
    drop(node);
    let _ = std::fs::remove_dir_all(&path);
}

#[test]
fn work_against_an_unknown_anchor_is_still_refused() {
    let path = directory("history-anchors-unknown");
    produce(&path, 3);

    let node = reopened(&path);
    let head = node.chain().finalized_head().unwrap();
    let error = node
        .pool()
        .anchors()
        .resolve(Hash384([9; 48]), head.height() + 1)
        .unwrap_err();
    assert_eq!(
        error.to_string(),
        tenrai_traidag::AnchorIndexError::UnknownWorkReference.to_string(),
        "restoring the index does not invent anchors"
    );
    drop(node);
    let _ = std::fs::remove_dir_all(&path);
}

/// Several blocks per cut, so every identifier is checked, not just the first.
fn produce_wide(path: &std::path::PathBuf, cuts: usize, per_cut: u32) -> Vec<CutAnnouncement> {
    let mut node = engine(path);
    let mut announcements = Vec::with_capacity(cuts.saturating_add(1));
    node.advance().unwrap();
    for _ in 1..cuts {
        let height = node.chain().finalized_head().unwrap().height() + 1;
        for skip in 0..per_cut {
            mine_to(&mut node, height, [7; 40], skip);
        }
        announcements.push(node.advance_detailed().unwrap().payload.announcement());
    }
    announcements.push(node.advance_detailed().unwrap().payload.announcement());
    drop(node);
    announcements
}

#[test]
fn an_archive_node_serves_every_work_body_its_cuts_name_after_a_restart() {
    let path = directory("history-every-body");
    let before = produce_wide(&path, 5, 6);
    let named: Vec<(Hash384, u64)> = before
        .iter()
        .flat_map(|cut| {
            let registration_height = cut.candidate.commitment().height();
            cut.registrations
                .iter()
                .copied()
                .map(move |block_id| (block_id, registration_height))
        })
        .collect();
    assert!(named.len() >= 20, "the fixture has to name real work");

    let node = reopened(&path);
    let queued: Vec<Hash384> = node
        .queue()
        .entries()
        .iter()
        .map(|entry| entry.registered().block_id())
        .collect();
    for block_id in &queued {
        assert!(
            node.pool().get(*block_id).is_some(),
            "the reopened pool holds the work its queue still owes"
        );
    }
    assert_eq!(node.pool().len(), queued.len(), "and holds nothing else");

    let mut missing = Vec::new();
    for (block_id, _) in &named {
        match node.retained_work(*block_id).unwrap() {
            Some(work) => {
                assert_eq!(
                    work.header.block_id(),
                    *block_id,
                    "the stored body must re-derive its own identifier"
                );
            }
            None => missing.push(*block_id),
        }
    }
    assert!(
        missing.is_empty(),
        "an archive node must serve every body its cuts name, missing {} of {}",
        missing.len(),
        named.len()
    );

    drop(node);
    let _ = std::fs::remove_dir_all(&path);
}

#[test]
fn a_new_node_replays_every_cut_from_a_node_that_keeps_each_block_once() {
    let path = directory("history-replay-once");
    let produced = produce_wide(&path, 6, 3);
    let source = reopened(&path);
    let registered = produced
        .iter()
        .map(|cut| cut.registrations.len())
        .sum::<usize>();
    assert!(registered > 0);
    let (counted, full) = source.chain().store().availability_history_forms().unwrap();
    assert_eq!(
        counted, registered,
        "each registered block keeps only a count"
    );
    assert_eq!(full, 0, "no block is stored twice");

    let follower_path = directory("history-replay-once-follower");
    let mut follower = engine(&follower_path);
    let head = source.chain().finalized_head().unwrap();
    for height in 1..=head.height() {
        let announcement = source.cuts_from(height, 1).unwrap().remove(0);
        let served = |id: &Hash384| {
            source
                .retained_work(*id)
                .unwrap()
                .expect("the restarted source serves every block a cut names")
        };
        let registrations = announcement.registrations.iter().map(served).collect();
        let availability_admissions = availability_ids(&announcement).iter().map(served).collect();
        follower
            .apply_certified_cut(CutPayload {
                candidate: announcement.candidate,
                certificate: announcement.certificate,
                parent_precommit_receipt: announcement.parent_precommit_receipt,
                transition_proof: announcement.transition_proof,
                registrations,
                availability_receipt: announcement.availability_receipt,
                availability_admissions,
                private: announcement.private,
            })
            .unwrap();
    }
    assert_eq!(follower.chain().finalized_head().unwrap(), head);
    drop(follower);
    drop(source);
    let _ = std::fs::remove_dir_all(&path);
    let _ = std::fs::remove_dir_all(&follower_path);
}
