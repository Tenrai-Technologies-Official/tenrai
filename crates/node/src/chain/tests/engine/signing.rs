use super::*;

pub(crate) fn validator_endpoint(marker: u8) -> ValidatorOverlayEndpoint {
    let mut peer_id = vec![0, 32];
    peer_id.extend([marker; 32]);
    ValidatorOverlayEndpoint::new(
        vec![marker; 32],
        peer_id,
        vec![
            ValidatorOverlayRoute::tcp(
                ValidatorOverlayHost::ipv4([198, 51, 100, marker]),
                9_000 + u16::from(marker),
            )
            .unwrap(),
        ],
    )
    .unwrap()
}

#[test]
fn an_epochal_committee_change_rebinds_the_same_validator_key() {
    let local = MlDsa65KeygenSeed::from_bytes([0x71; 32]);
    let other = MlDsa65KeygenSeed::from_bytes([0x72; 32]);
    let current = ActiveCommittee::new(
        Hash384([0x31; 48]),
        1,
        100,
        vec![ActiveValidator {
            validator_id: Hash384([0x12; 48]),
            consensus_public_key: *local.public_key().as_bytes(),
            endpoint: validator_endpoint(0x12),
            weight: 100,
        }],
        CommitteeLimits {
            max_active_validators: 2,
            required_coverage_bps: 10_000,
        },
    )
    .unwrap();
    let successor = ActiveCommittee::new(
        Hash384([0x32; 48]),
        1,
        100,
        vec![
            ActiveValidator {
                validator_id: Hash384([0x11; 48]),
                consensus_public_key: *other.public_key().as_bytes(),
                endpoint: validator_endpoint(0x11),
                weight: 60,
            },
            ActiveValidator {
                validator_id: Hash384([0x12; 48]),
                consensus_public_key: *local.public_key().as_bytes(),
                endpoint: validator_endpoint(0x12),
                weight: 40,
            },
        ],
        CommitteeLimits {
            max_active_validators: 2,
            required_coverage_bps: 10_000,
        },
    )
    .unwrap();
    let mut seat = CommitteeSeat {
        signer_index: 0,
        seed: local,
    };

    seat.rebind(&current).unwrap();
    assert_eq!(seat.signer_index, 0);
    seat.rebind(&successor).unwrap();
    assert_eq!(seat.signer_index, 1);
}

#[test]
fn a_removed_validator_key_cannot_keep_a_successor_committee_seat() {
    let local = MlDsa65KeygenSeed::from_bytes([0x73; 32]);
    let other = MlDsa65KeygenSeed::from_bytes([0x74; 32]);
    let current = ActiveCommittee::new(
        Hash384([0x33; 48]),
        1,
        100,
        vec![ActiveValidator {
            validator_id: Hash384([0x13; 48]),
            consensus_public_key: *local.public_key().as_bytes(),
            endpoint: validator_endpoint(0x13),
            weight: 100,
        }],
        CommitteeLimits {
            max_active_validators: 1,
            required_coverage_bps: 10_000,
        },
    )
    .unwrap();
    let successor = ActiveCommittee::new(
        Hash384([0x34; 48]),
        1,
        100,
        vec![ActiveValidator {
            validator_id: Hash384([0x14; 48]),
            consensus_public_key: *other.public_key().as_bytes(),
            endpoint: validator_endpoint(0x14),
            weight: 100,
        }],
        CommitteeLimits {
            max_active_validators: 1,
            required_coverage_bps: 10_000,
        },
    )
    .unwrap();
    let mut seat = CommitteeSeat {
        signer_index: 0,
        seed: local,
    };

    seat.rebind(&current).unwrap();
    assert!(matches!(
        seat.rebind(&successor),
        Err(CutEngineError::InactiveSeat)
    ));
    assert_eq!(seat.signer_index, 0);
}

#[test]
fn an_empty_cut_is_produced_certified_and_installed() {
    let path = directory("advance");
    let mut engine = engine(&path);
    assert_eq!(engine.chain().finalized_head().unwrap().height(), 0);

    let head = engine.advance().unwrap();
    assert_eq!(head.height(), 1);
    assert_eq!(
        engine.chain().finalized_head().unwrap(),
        head,
        "the installed head is what the store reports"
    );
    drop(engine);
    let _ = std::fs::remove_dir_all(&path);
}

#[test]
fn consecutive_cuts_chain_onto_each_other() {
    let path = directory("chain");
    let mut engine = engine(&path);

    let first = engine.advance().unwrap();
    let second = engine.advance().unwrap();
    assert_eq!(second.height(), 2);
    assert_ne!(second.cut_id(), first.cut_id());
    assert_ne!(second.state_root(), first.state_root());
    drop(engine);
    let _ = std::fs::remove_dir_all(&path);
}

#[test]
fn a_restarted_node_records_the_predecessor_quorum_in_attendance() {
    let path = directory("attendance-restart");
    let first;
    let initialized_root;
    {
        let mut engine = engine(&path);
        first = engine.advance().unwrap();
        initialized_root = engine
            .chain()
            .store()
            .finalized_state(engine.chain().genesis(), engine.chain().rules())
            .unwrap()
            .state()
            .attendance_root();
        assert_ne!(initialized_root, AttendanceState::empty().root());
    }

    let mut restarted =
        CutEngine::new(ChainStore::open(&path, &manifest()).unwrap(), seats()).unwrap();
    let second = restarted.advance().unwrap();
    let view = restarted
        .chain()
        .store()
        .finalized_state(restarted.chain().genesis(), restarted.chain().rules())
        .unwrap();
    let attendance_root = view.state().attendance_root();
    assert_ne!(attendance_root, initialized_root);

    let records = AttendanceState::from_root(attendance_root)
        .load(&view.state_nodes())
        .unwrap();
    let active = records.active_window().unwrap();
    let slot = attendance_slot_at_finalized_height(
        restarted.chain().rules().at(second.height()).epoch_rules(),
        first.height(),
    )
    .unwrap();
    assert!(active.claimed(0, slot.slot()).unwrap());

    drop(restarted);
    let _ = std::fs::remove_dir_all(&path);
}

#[test]
fn a_cut_carries_the_head_precommits_its_slot_has_not_credited() {
    let path = directory("parent-precommits");
    let mut engine = engine(&path);
    for _ in 0..3 {
        engine.advance().unwrap();
    }
    let (rules, genesis, store) = (
        engine.chain().rules(),
        engine.chain().genesis(),
        engine.chain().store(),
    );
    let carried = |height: u64| -> Vec<u32> {
        let record = store
            .raw_certified_cut_at(genesis, rules, height)
            .unwrap()
            .unwrap();
        record
            .parent_precommit_receipt()
            .certificate()
            .map(|certificate| {
                certificate
                    .signatures()
                    .iter()
                    .map(|signed| signed.signer_index)
                    .collect()
            })
            .unwrap_or_default()
    };
    let slot = |height: u64| {
        attendance_slot_at_finalized_height(rules.at(height + 1).epoch_rules(), height).unwrap()
    };

    assert!(carried(1).is_empty(), "genesis has no precommits");
    assert_eq!(carried(2), vec![0]);
    let expected: Vec<u32> = if slot(2) == slot(1) {
        Vec::new()
    } else {
        vec![0]
    };
    assert_eq!(carried(3), expected);

    let view = store.finalized_state(genesis, rules).unwrap();
    let records = AttendanceState::from_root(view.state().attendance_root())
        .load(&view.state_nodes())
        .unwrap();
    assert!(
        records
            .active_window()
            .unwrap()
            .claimed(0, slot(2).slot())
            .unwrap()
    );

    drop(engine);
    let _ = std::fs::remove_dir_all(&path);
}

#[test]
fn a_restarted_engine_loads_a_retained_anchor_only_when_work_names_it() {
    let path = directory("lazy-anchor");
    {
        let mut engine = engine(&path);
        for _ in 0..4 {
            engine.advance().unwrap();
        }
    }

    let mut engine =
        CutEngine::new(ChainStore::open(&path, &manifest()).unwrap(), seats()).unwrap();
    let head = engine.chain().finalized_head().unwrap();
    assert_eq!(engine.pool().anchors().len(), 1);
    assert_eq!(
        engine.pool().anchors().work_refs(),
        std::collections::BTreeSet::from([head.cut_id()])
    );

    let (_, historical) = engine
        .chain()
        .store()
        .finalized_anchor_at(
            engine.chain().genesis(),
            engine.chain().rules(),
            head.height() - 1,
        )
        .unwrap();
    let rules = engine.chain().rules().genesis().execution_rules();
    let body = WorkBody::new(
        ParentSet::new(Vec::new()).unwrap(),
        Vec::new(),
        rules.work_body(),
    )
    .unwrap();
    let header = WorkHeader::new(
        rules.chain_id(),
        historical.work_ref(),
        body.parents_root(),
        body.payload_root(),
        u32::try_from(body.encode().len()).unwrap(),
        rules.work_mass().payload_mass(&body).unwrap(),
        RewardLock::key_mldsa65([0x9a; 40]).unwrap(),
        [0; 32],
        [0; 32],
    )
    .unwrap();
    engine
        .ensure_anchor_for_raw_work(head.height() + 1, &header)
        .unwrap();
    assert_eq!(engine.pool().anchors().len(), 2);
    assert_eq!(
        engine
            .pool()
            .anchors()
            .resolve(historical.work_ref(), head.height() + 1)
            .unwrap()
            .work_ref(),
        historical.work_ref()
    );

    engine
        .ensure_anchor_for_raw_work(head.height() + 1, &header)
        .unwrap();
    assert_eq!(engine.pool().anchors().len(), 2);

    let (_, expired) = engine
        .chain()
        .store()
        .finalized_anchor_at(
            engine.chain().genesis(),
            engine.chain().rules(),
            head.height() - 2,
        )
        .unwrap();
    let expired_header = WorkHeader::new(
        rules.chain_id(),
        expired.work_ref(),
        body.parents_root(),
        body.payload_root(),
        u32::try_from(body.encode().len()).unwrap(),
        rules.work_mass().payload_mass(&body).unwrap(),
        RewardLock::key_mldsa65([0x9b; 40]).unwrap(),
        [0; 32],
        [0; 32],
    )
    .unwrap();
    let expired_height = expired
        .finalized_height()
        .checked_add(expired.registration_window_heights())
        .unwrap()
        .checked_add(1)
        .unwrap();
    assert!(matches!(
        engine.ensure_anchor_for_raw_work(expired_height, &expired_header),
        Err(CutEngineError::AnchorIndex(
            tenrai_traidag::AnchorIndexError::RegistrationOutsideWindow
        ))
    ));
    assert_eq!(engine.pool().anchors().len(), 2);
    drop(engine);
    let _ = std::fs::remove_dir_all(&path);
}

#[test]
fn recent_cut_inventory_uses_the_served_cut_index() {
    let path = directory("served-cut-index");
    let mut engine = engine(&path);
    let head = engine.advance().unwrap();

    assert_eq!(
        engine.holds_cuts(&[head.cut_id(), Hash384::ZERO]),
        vec![true, false]
    );

    drop(engine);
    let _ = std::fs::remove_dir_all(path);
}

#[test]
fn served_cut_inventory_evicts_the_oldest_identifier() {
    let path = directory("served-cut-eviction");
    let mut engine = engine(&path);
    let first = cut_id_for_height(0);
    let last_height = u64::try_from(MAX_SERVED_CUTS).unwrap();
    let last = cut_id_for_height(last_height);

    for height in 0..=last_height {
        engine.remember(height, cut_id_for_height(height));
    }

    assert_eq!(engine.served_cut_ids.len(), MAX_SERVED_CUTS);
    assert_eq!(engine.served_cut_heights.len(), MAX_SERVED_CUTS);
    assert_eq!(engine.holds_cuts(&[first, last]), vec![false, true]);

    drop(engine);
    let _ = std::fs::remove_dir_all(path);
}

fn cut_id_for_height(height: u64) -> Hash384 {
    let mut bytes = [0_u8; 48];
    bytes[..8].copy_from_slice(&height.to_be_bytes());
    Hash384(bytes)
}

#[test]
fn reopening_after_a_cut_reaches_the_same_root() {
    let path = directory("restart");
    let expected = {
        let mut engine = engine(&path);
        engine.advance().unwrap();
        engine.advance().unwrap()
    };

    let reopened = ChainStore::open(&path, &manifest()).unwrap();
    let head = reopened.finalized_head().unwrap();
    assert_eq!(head, expected);
    assert_eq!(head.height(), 2);
    drop(reopened);
    let _ = std::fs::remove_dir_all(&path);
}

#[test]
fn a_node_without_a_seat_cannot_certify() {
    let path = directory("no-seat");
    let mut engine =
        CutEngine::new(ChainStore::open(&path, &manifest()).unwrap(), Vec::new()).unwrap();
    assert!(matches!(
        engine.build_uncertified_candidate(tenrai_traidag::CutTransitionProof::ordinary()),
        Err(CutEngineError::AvailabilityReceiptUnavailable)
    ));
    assert!(
        matches!(engine.advance(), Err(CutEngineError::NoSeat)),
        "a node that holds no seat must not install cuts"
    );
    drop(engine);
    let _ = std::fs::remove_dir_all(&path);
}

#[test]
fn a_proposal_candidate_stays_nonfinal_until_its_certificate_is_installed() {
    let path = directory("proposal-candidate");
    let mut engine = engine(&path);
    let before = engine.chain().finalized_head().unwrap();
    let receipt = receipt_for_current_head(&engine);
    let build = engine
        .build_receipt_candidate(CutTransitionProof::ordinary(), receipt)
        .unwrap();
    let body = ProposalBody::new(
        before.chain_id(),
        before.protocol_version(),
        before.validator_set_id(),
        before.height() + 1,
        0,
        build.candidate().id(),
        None,
        Hash384::ZERO,
    )
    .unwrap();
    let proposal = Proposal::sign(
        body,
        0,
        &seats()[0].seed,
        [0; ML_DSA65_SIGNING_RANDOMNESS_BYTES],
    )
    .unwrap();
    let envelope = ProposalEnvelope::new(
        ProposalEnvelopeParts {
            proposal,
            candidate: build.candidate(),
            parent_precommit_receipt: build.parent_precommit_receipt().clone(),
            transition: build.transition_proof().clone(),
            registration_ids: build
                .registrations()
                .iter()
                .map(|entry| entry.registered.block_id())
                .collect(),
            availability_receipt: build.availability_receipt().clone(),
            polc: None,
        },
        ProposalEnvelopeLimits::for_rules(engine.chain().rules()).unwrap(),
    )
    .unwrap();

    let prepared = engine.prepare_proposal_candidate(envelope).unwrap();
    assert_eq!(engine.chain().finalized_head().unwrap(), before);
    let certificate = certify(engine.chain().store(), &seats(), &prepared.produced).unwrap();
    let certified = engine
        .prepare_certified_proposal_candidate(prepared, certificate, None)
        .unwrap();
    engine.install_candidate(certified).unwrap();
    assert_eq!(
        engine.chain().finalized_head().unwrap().height(),
        before.height() + 1
    );

    drop(engine);
    let _ = std::fs::remove_dir_all(&path);
}

#[test]
fn a_local_signer_refuses_a_second_vote_for_the_same_slot() {
    let path = directory("signer-safety");
    let node = engine(&path);
    let chain = node.chain();
    let first = VoteBody::new(
        chain.genesis().chain_id(),
        chain.rules().genesis().execution_rules().protocol_version(),
        Hash384([0x91; 48]),
        4,
        3,
        VotePhase::Prevote,
        Hash384([0x92; 48]),
    );
    certify_votes(chain.store(), &seats(), first).unwrap();

    let conflicting = VoteBody::new(
        chain.genesis().chain_id(),
        chain.rules().genesis().execution_rules().protocol_version(),
        Hash384([0x91; 48]),
        4,
        3,
        VotePhase::Prevote,
        Hash384([0x93; 48]),
    );
    let error = certify_votes(chain.store(), &seats(), conflicting).unwrap_err();
    assert!(matches!(
        error,
        CutEngineError::SignerSafety(SignerSafetyStoreError::Equivocation)
    ));

    drop(node);
    let _ = std::fs::remove_dir_all(&path);
}
