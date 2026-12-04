//! A sync worker and a stage no worker owns. A snapshot's tail that broke off in a cut leaves that
//! cut's stage behind; the live sync takes the cut over and replays it. A stage another worker
//! owns, or one of another cut, it leaves alone.

use super::*;
use crate::chain::follow::CutPayload;
use tenrai_primitives::Hash384;

/// The follower at the producer's first cut, and the producer's next cut, which registers a block.
fn the_next_cut(pair: &mut Pair) -> CutPayload {
    let first = advance_with_receipt(&mut pair.producer);
    pair.follower.apply_certified_cut(first.payload).unwrap();
    mine_to(&mut pair.producer, 2, [7; 40], 0);
    advance_with_receipt(&mut pair.producer).payload
}

/// Worker `owner` fetches the cut's block, replays the cut and installs it.
fn replay_as(pair: &mut Pair, payload: CutPayload, owner: u64) {
    let announcement = payload.announcement();
    let candidate_id = announcement.candidate.id();
    let height = announcement.candidate.commitment().height();
    let raw = payload.registrations[0].clone();
    let authorized = pair
        .follower
        .prepare_owned_sync_work(candidate_id, height, owner, raw.header, raw.body)
        .unwrap()
        .expect("the body is new to the follower")
        .authorize()
        .unwrap();
    assert!(pair.follower.commit_owned_sync_work(authorized).unwrap());
    let prepared = pair
        .follower
        .builder()
        .unwrap()
        .build(|copy| copy.prepare_owned_sync_cut(payload, owner))
        .unwrap();
    let mut retire_through = None;
    pair.follower
        .install_owned_prepared_cut(prepared, candidate_id, height, owner, &mut retire_through)
        .unwrap();
    assert_eq!(retire_through, Some(height));
    CutEngine::retire_voted_work(pair.follower.chain().store(), height);
    assert_eq!(pair.follower.sync_staged_height(), None);
    assert_same_state(&pair.producer, &pair.follower);
}

#[test]
fn a_sync_worker_takes_over_the_stage_of_its_cut_that_nobody_owns() {
    let mut pair = pair("follow-unowned-takeover");
    let payload = the_next_cut(&mut pair);
    let announcement = payload.announcement();
    let height = announcement.candidate.commitment().height();

    // A snapshot's tail begins the cut's stage for its work, then breaks off.
    pair.follower.missing_work(&announcement).unwrap();
    assert_eq!(
        pair.follower.sync_staged_height(),
        None,
        "the tail's stage has no owner"
    );

    pair.follower
        .missing_owned_sync_work(&announcement, 41)
        .expect("the live sync takes the cut over");
    assert_eq!(pair.follower.sync_staged_height(), Some(height));
    replay_as(&mut pair, payload, 41);
    pair.cleanup();
}

#[test]
fn a_sync_worker_leaves_the_stage_another_worker_owns() {
    let mut pair = pair("follow-owned-elsewhere");
    let payload = the_next_cut(&mut pair);
    let announcement = payload.announcement();
    let height = announcement.candidate.commitment().height();
    pair.follower
        .missing_owned_sync_work(&announcement, 41)
        .unwrap();

    assert!(matches!(
        pair.follower.missing_owned_sync_work(&announcement, 42),
        Err(CutEngineError::Follow(FollowError::StagingContext))
    ));
    assert_eq!(
        pair.follower.sync_staged_height(),
        Some(height),
        "worker 41 keeps its stage"
    );
    replay_as(&mut pair, payload, 41);
    pair.cleanup();
}

#[test]
fn a_sync_worker_leaves_an_unowned_stage_of_another_cut() {
    let mut pair = pair("follow-unowned-elsewhere");
    let payload = the_next_cut(&mut pair);
    let announcement = payload.announcement();
    let height = announcement.candidate.commitment().height();
    let elsewhere = Hash384([9; 48]);
    pair.follower
        .begin_unowned_stage_for_test(elsewhere, height)
        .unwrap();

    assert!(matches!(
        pair.follower.missing_owned_sync_work(&announcement, 41),
        Err(CutEngineError::Follow(FollowError::StagingContext))
    ));
    // Only once that stage is gone may the worker begin its own.
    pair.follower.discard_unowned_staged_cut(elsewhere);
    pair.follower
        .missing_owned_sync_work(&announcement, 41)
        .unwrap();
    assert_eq!(pair.follower.sync_staged_height(), Some(height));
    replay_as(&mut pair, payload, 41);
    pair.cleanup();
}
