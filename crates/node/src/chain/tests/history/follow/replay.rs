use super::*;

#[test]
fn a_follower_replays_an_empty_cut_into_the_same_state() {
    let mut pair = pair("follow-empty");
    for _ in 0..3 {
        let produced = advance_with_receipt(&mut pair.producer);
        let followed = pair
            .follower
            .apply_certified_cut(produced.payload.clone())
            .unwrap();
        assert_eq!(followed.head, produced.head);
        assert_same_state(&pair.producer, &pair.follower);
    }
    pair.cleanup();
}

#[test]
fn a_follower_replays_work_admitted_and_registered_in_one_cut_then_executed() {
    let mut pair = pair("follow-work");
    let produced = advance_with_receipt(&mut pair.producer);
    pair.follower.apply_certified_cut(produced.payload).unwrap();

    let block_id = mine_to(&mut pair.producer, 2, [7; 40], 0);
    let before_utxo = utxo_root(&pair.producer);

    let registered = advance_with_receipt(&mut pair.producer);
    assert_eq!(
        block_ids(&registered.payload.availability_admissions),
        vec![block_id]
    );
    assert_eq!(block_ids(&registered.payload.registrations), vec![block_id]);
    assert!(registered.paid.is_empty());
    assert_eq!(pair.producer.queue().entries().len(), 1);
    assert_eq!(
        utxo_root(&pair.producer),
        before_utxo,
        "registration alone cannot change the UTXO set"
    );

    pair.follower
        .apply_certified_cut(registered.payload)
        .unwrap();
    assert_same_state(&pair.producer, &pair.follower);
    assert_eq!(utxo_root(&pair.follower), before_utxo);
    assert!(
        pair.follower.pool().get(block_id).is_some(),
        "the registered body stays until the cut that runs it"
    );
    assert_eq!(pair.follower.queue().entries().len(), 1);

    let executed = advance_with_receipt(&mut pair.producer);
    let followed = pair.follower.apply_certified_cut(executed.payload).unwrap();
    assert_eq!(followed.paid.len(), executed.paid.len());
    assert_same_state(&pair.producer, &pair.follower);
    pair.cleanup();
}

#[test]
fn a_follower_keeps_extra_pending_work_outside_a_certified_availability_cut() {
    let mut pair = pair("follow-extra-pending-work");
    let first = advance_with_receipt(&mut pair.producer);
    pair.follower.apply_certified_cut(first.payload).unwrap();

    let admitted = mine_to(&mut pair.producer, 2, [7; 40], 0);
    let extra = mine_to(&mut pair.follower, 2, [8; 40], 0);

    let available = advance_with_receipt(&mut pair.producer);
    assert_eq!(
        available
            .payload
            .availability_admissions
            .iter()
            .map(|work| work.header.block_id())
            .collect::<Vec<_>>(),
        vec![admitted]
    );

    pair.follower
        .apply_certified_cut(available.payload)
        .unwrap();
    assert_same_state(&pair.producer, &pair.follower);
    assert!(
        pair.follower
            .pool()
            .pending_availability_work_by_id(extra)
            .is_some(),
        "local work outside the certified transition remains pending"
    );

    let later = advance_with_receipt(&mut pair.follower);
    assert!(
        later
            .payload
            .availability_admissions
            .iter()
            .any(|work| work.header.block_id() == extra),
        "the follower can admit the preserved work in a later cut"
    );
    pair.cleanup();
}

#[test]
fn a_staged_registration_replays_without_a_held_body() {
    let mut pair = pair("follow-staged-registration");
    let first = advance_with_receipt(&mut pair.producer);
    pair.follower.apply_certified_cut(first.payload).unwrap();

    let block_id = mine_to(&mut pair.producer, 2, [7; 40], 0);
    let registered = advance_with_receipt(&mut pair.producer);
    assert_eq!(block_ids(&registered.payload.registrations), vec![block_id]);
    let announcement = registered.payload.announcement();
    assert_eq!(
        pair.follower.missing_work(&announcement).unwrap(),
        vec![block_id],
        "a node that never saw the block fetches it once for both of its roles"
    );
    let raw = registered.payload.registrations[0].clone();
    pair.follower
        .stage_sync_work(
            announcement.candidate.id(),
            announcement.candidate.commitment().height(),
            raw.header,
            raw.body,
        )
        .unwrap();
    let prepared = pair
        .follower
        .prepare_certified_cut(registered.payload)
        .expect("the body staged for registration also serves its availability");
    pair.follower.install_prepared_cut(prepared).unwrap();
    assert!(pair.follower.pool().get(block_id).is_some());
    assert_same_state(&pair.producer, &pair.follower);
    pair.cleanup();
}

#[test]
fn an_owned_sync_stage_cannot_be_installed_by_another_worker() {
    let mut pair = pair("follow-owned-stage");
    let first = advance_with_receipt(&mut pair.producer);
    pair.follower.apply_certified_cut(first.payload).unwrap();

    let block_id = mine_to(&mut pair.producer, 2, [7; 40], 0);
    let registered = advance_with_receipt(&mut pair.producer);
    assert_eq!(block_ids(&registered.payload.registrations), vec![block_id]);
    let announcement = registered.payload.announcement();
    let candidate_id = announcement.candidate.id();
    let height = announcement.candidate.commitment().height();
    assert_eq!(pair.follower.sync_staged_height(), None);
    pair.follower
        .missing_owned_sync_work(&announcement, 41)
        .unwrap();
    assert_eq!(pair.follower.sync_staged_height(), Some(height));
    assert!(matches!(
        pair.follower.missing_work(&announcement),
        Err(CutEngineError::Follow(FollowError::StagingContext))
    ));

    let raw = registered.payload.registrations[0].clone();
    let prepared = pair
        .follower
        .prepare_owned_sync_work(candidate_id, height, 41, raw.header, raw.body)
        .unwrap()
        .expect("the body is new to the follower");
    let authorized = prepared.authorize().unwrap();
    assert!(pair.follower.commit_owned_sync_work(authorized).unwrap());
    let wrong_prepared = pair
        .follower
        .builder()
        .unwrap()
        .build(|copy| copy.prepare_owned_sync_cut(registered.payload.clone(), 41))
        .unwrap();

    let mut retire_through = None;
    let error = pair
        .follower
        .install_owned_prepared_cut(
            wrong_prepared,
            candidate_id,
            height,
            42,
            &mut retire_through,
        )
        .expect_err("another worker cannot install this staged cut");
    assert_eq!(retire_through, None);
    assert!(matches!(
        error,
        CutEngineError::Follow(FollowError::StagingContext)
    ));
    let prepared = pair
        .follower
        .builder()
        .unwrap()
        .build(|copy| copy.prepare_owned_sync_cut(registered.payload, 41))
        .unwrap();
    pair.follower
        .install_owned_prepared_cut(prepared, candidate_id, height, 41, &mut retire_through)
        .unwrap();
    assert_eq!(retire_through, Some(height));
    CutEngine::retire_voted_work(pair.follower.chain().store(), height);
    assert_eq!(pair.follower.sync_staged_height(), None);
    assert_same_state(&pair.producer, &pair.follower);
    pair.cleanup();
}

#[test]
fn sync_bodies_checked_and_staged_in_any_order_give_the_same_state() {
    let mut pair = pair("follow-sync-order");
    let first = advance_with_receipt(&mut pair.producer);
    pair.follower.apply_certified_cut(first.payload).unwrap();
    for reward in [7, 8, 9] {
        mine_to(&mut pair.producer, 2, [reward; 40], 0);
    }
    let registered = advance_with_receipt(&mut pair.producer);
    assert_eq!(registered.payload.registrations.len(), 3);
    let announcement = registered.payload.announcement();
    let candidate_id = announcement.candidate.id();
    let height = announcement.candidate.commitment().height();
    pair.follower
        .missing_owned_sync_work(&announcement, 41)
        .unwrap();

    let prepared = registered
        .payload
        .registrations
        .iter()
        .map(|raw| {
            pair.follower
                .prepare_owned_sync_work(
                    candidate_id,
                    height,
                    41,
                    raw.header.clone(),
                    raw.body.clone(),
                )
                .unwrap()
                .expect("every body is new to the follower")
        })
        .collect::<Vec<_>>();
    let mut authorized = prepared
        .into_iter()
        .rev()
        .map(|work| work.authorize().unwrap())
        .collect::<Vec<_>>();
    authorized.swap(0, 1);
    for work in authorized {
        assert!(pair.follower.commit_owned_sync_work(work).unwrap());
    }

    let prepared = pair
        .follower
        .builder()
        .unwrap()
        .build(|copy| copy.prepare_owned_sync_cut(registered.payload, 41))
        .unwrap();
    let mut retire_through = None;
    pair.follower
        .install_owned_prepared_cut(prepared, candidate_id, height, 41, &mut retire_through)
        .unwrap();
    assert_eq!(retire_through, Some(height));
    CutEngine::retire_voted_work(pair.follower.chain().store(), height);
    assert_same_state(&pair.producer, &pair.follower);
    pair.cleanup();
}

#[test]
fn a_sync_body_checked_outside_the_lock_cannot_join_a_stage_that_changed() {
    let mut pair = pair("follow-sync-stale");
    let first = advance_with_receipt(&mut pair.producer);
    pair.follower.apply_certified_cut(first.payload).unwrap();
    mine_to(&mut pair.producer, 2, [7; 40], 0);
    let registered = advance_with_receipt(&mut pair.producer);
    let announcement = registered.payload.announcement();
    let candidate_id = announcement.candidate.id();
    let height = announcement.candidate.commitment().height();
    pair.follower
        .missing_owned_sync_work(&announcement, 41)
        .unwrap();
    let raw = registered.payload.registrations[0].clone();
    let authorized = pair
        .follower
        .prepare_owned_sync_work(
            candidate_id,
            height,
            41,
            raw.header.clone(),
            raw.body.clone(),
        )
        .unwrap()
        .expect("the body is new to the follower")
        .authorize()
        .unwrap();

    pair.follower.discard_owned_sync_stage(candidate_id, 41);
    pair.follower
        .missing_owned_sync_work(&announcement, 42)
        .unwrap();
    assert!(matches!(
        pair.follower.commit_owned_sync_work(authorized),
        Err(CutEngineError::Follow(FollowError::StagingContext))
    ));
    assert_eq!(
        pair.follower.sync_staged_height(),
        Some(height),
        "the stale body leaves the new owner's stage alone"
    );
    assert!(
        pair.follower
            .prepare_owned_sync_work(candidate_id, height, 42, raw.header, raw.body)
            .unwrap()
            .is_some(),
        "the new owner still stages the body itself"
    );
    pair.cleanup();
}

#[test]
fn only_a_sync_worker_stage_counts_as_a_certified_height_to_follow() {
    let mut pair = pair("follow-sync-height");
    let first = advance_with_receipt(&mut pair.producer);
    pair.follower.apply_certified_cut(first.payload).unwrap();
    mine_to(&mut pair.producer, 2, [7; 40], 0);
    let registered = advance_with_receipt(&mut pair.producer);
    let announcement = registered.payload.announcement();
    pair.follower.missing_work(&announcement).unwrap();
    assert_eq!(
        pair.follower.sync_staged_height(),
        None,
        "a relayed cut keeps the local round going"
    );
    pair.cleanup();
}

#[test]
fn a_follower_replays_a_staged_cut_on_a_copy() {
    let mut pair = pair("follow-copy");
    let first = advance_with_receipt(&mut pair.producer);
    pair.follower.apply_certified_cut(first.payload).unwrap();
    let block_id = mine_to(&mut pair.producer, 2, [7; 40], 0);
    let registered = advance_with_receipt(&mut pair.producer);
    let announcement = registered.payload.announcement();
    assert_eq!(
        pair.follower.missing_work(&announcement).unwrap(),
        vec![block_id]
    );
    let raw = registered.payload.registrations[0].clone();
    pair.follower
        .stage_sync_work(
            announcement.candidate.id(),
            announcement.candidate.commitment().height(),
            raw.header,
            raw.body,
        )
        .unwrap();
    pair.follower.admit_cut_work(&registered.payload).unwrap();
    let prepared = pair
        .follower
        .builder()
        .unwrap()
        .build(|copy| copy.prepare_certified_cut(registered.payload))
        .expect("the copy carries the staged body");
    pair.follower.install_prepared_cut(prepared).unwrap();
    assert!(pair.follower.pool().get(block_id).is_some());
    assert_same_state(&pair.producer, &pair.follower);
    pair.cleanup();
}

#[test]
fn a_cut_that_skips_a_height_is_rejected_then_accepted_in_order() {
    let mut pair = pair("follow-order");
    let first = advance_with_receipt(&mut pair.producer);
    let second = advance_with_receipt(&mut pair.producer);
    assert_eq!(
        pair.follower
            .apply_certified_cut(second.payload.clone())
            .unwrap_err()
            .to_string(),
        FollowError::Height.to_string(),
        "a cut two heights ahead does not follow the local head"
    );
    pair.follower.apply_certified_cut(first.payload).unwrap();
    pair.follower.apply_certified_cut(second.payload).unwrap();
    assert_same_state(&pair.producer, &pair.follower);
    pair.cleanup();
}

#[test]
fn a_cut_with_a_skipped_pacing_slot_is_rejected() {
    let mut pair = pair("follow-pacing-slot");
    let mut payload = advance_with_receipt(&mut pair.producer).payload;
    let commitment = payload.candidate.commitment();
    with_commitment(
        &mut payload,
        CutCommitment::new(
            commitment.chain_id(),
            commitment.protocol_version(),
            commitment.height(),
            commitment.pacing_slot() + 1,
            commitment.previous_cut_id(),
            commitment.execution_id(),
            commitment.registration_root(),
            commitment.post_state_root(),
            commitment.validator_set_id(),
            commitment.params_hash(),
            commitment.transition_id(),
            commitment.availability_outcome_id(),
            commitment.availability_certificate_id(),
            commitment.parent_precommit_receipt_id(),
        ),
    );

    assert_eq!(
        pair.follower
            .apply_certified_cut(payload)
            .unwrap_err()
            .to_string(),
        FollowError::PacingSlot.to_string()
    );
    pair.cleanup();
}

#[test]
fn a_cut_receipt_must_match_its_candidate_commitment() {
    let mut pair = pair("follow-receipt-commitment");
    let mut payload = advance_with_receipt(&mut pair.producer).payload;
    let commitment = payload.candidate.commitment();
    with_commitment(
        &mut payload,
        CutCommitment::new(
            commitment.chain_id(),
            commitment.protocol_version(),
            commitment.height(),
            commitment.pacing_slot(),
            commitment.previous_cut_id(),
            commitment.execution_id(),
            commitment.registration_root(),
            commitment.post_state_root(),
            commitment.validator_set_id(),
            commitment.params_hash(),
            commitment.transition_id(),
            Hash384([0xa5; 48]),
            commitment.availability_certificate_id(),
            commitment.parent_precommit_receipt_id(),
        ),
    );

    assert!(matches!(
        pair.follower.apply_certified_cut(payload),
        Err(CutEngineError::Follow(
            FollowError::AvailabilityReceiptMismatch
        ))
    ));
    pair.cleanup();
}

#[test]
fn a_cut_receipt_certificate_must_match_its_candidate_commitment() {
    let mut pair = pair("follow-receipt-certificate");
    let mut payload = advance_with_receipt(&mut pair.producer).payload;
    let commitment = payload.candidate.commitment();
    with_commitment(
        &mut payload,
        CutCommitment::new(
            commitment.chain_id(),
            commitment.protocol_version(),
            commitment.height(),
            commitment.pacing_slot(),
            commitment.previous_cut_id(),
            commitment.execution_id(),
            commitment.registration_root(),
            commitment.post_state_root(),
            commitment.validator_set_id(),
            commitment.params_hash(),
            commitment.transition_id(),
            commitment.availability_outcome_id(),
            Hash384([0xa6; 48]),
            commitment.parent_precommit_receipt_id(),
        ),
    );

    assert!(matches!(
        pair.follower.apply_certified_cut(payload),
        Err(CutEngineError::Follow(
            FollowError::AvailabilityReceiptMismatch
        ))
    ));
    pair.cleanup();
}

#[test]
fn the_same_cut_is_not_installed_twice() {
    let mut pair = pair("follow-duplicate");
    let produced = advance_with_receipt(&mut pair.producer);
    pair.follower
        .apply_certified_cut(produced.payload.clone())
        .unwrap();
    assert_eq!(
        pair.follower
            .apply_certified_cut(produced.payload)
            .unwrap_err()
            .to_string(),
        FollowError::Height.to_string(),
        "a replayed cut no longer follows the head"
    );
    assert_eq!(pair.follower.chain().finalized_head().unwrap().height(), 1);
    pair.cleanup();
}
