use super::*;

#[test]
fn exact_byte_boundaries_select_only_complete_genuine_links() {
    let (profile, genesis, checkpoint, bridge) = joined_fixture();
    let rules = profile.into();
    let standard = CertifiedSnapshotBridgeLimits::standard();
    let one = CertifiedSnapshotBridge::new(
        bridge.source_state(),
        bridge.links()[..1].to_vec(),
        standard,
    )
    .unwrap();
    let one_bytes = one.encode(rules, standard).unwrap();
    let all_bytes = bridge.encode(rules, standard).unwrap();
    for budget in [one_bytes.len(), all_bytes.len() - 1] {
        let limits = CertifiedSnapshotBridgeLimits::new(64, budget).unwrap();
        let selected = CertifiedSnapshotBridge::bounded_prefix(
            rules,
            bridge.source_state(),
            bridge.links(),
            limits,
        )
        .unwrap();
        assert_eq!(selected.links().len(), 1);
        assert_eq!(selected.encode(rules, limits).unwrap(), one_bytes);
        selected
            .verify_from_checkpoint(rules, genesis, checkpoint, limits)
            .unwrap();
    }
    let insufficient = CertifiedSnapshotBridgeLimits::new(64, one_bytes.len() - 1).unwrap();
    assert!(matches!(
        CertifiedSnapshotBridge::bounded_prefix(
            rules,
            bridge.source_state(),
            bridge.links(),
            insufficient,
        ),
        Err(CertifiedSnapshotBridgeError::EncodingLimit)
    ));
    let exact = CertifiedSnapshotBridgeLimits::new(64, all_bytes.len()).unwrap();
    let selected = CertifiedSnapshotBridge::bounded_prefix(
        rules,
        bridge.source_state(),
        bridge.links(),
        exact,
    )
    .unwrap();
    assert_eq!(selected.encode(rules, exact).unwrap(), all_bytes);
    selected
        .verify_from_checkpoint(rules, genesis, checkpoint, exact)
        .unwrap();
    let count_limit = CertifiedSnapshotBridgeLimits::new(1, all_bytes.len()).unwrap();
    assert_eq!(
        CertifiedSnapshotBridge::bounded_prefix(
            rules,
            bridge.source_state(),
            bridge.links(),
            count_limit,
        )
        .unwrap()
        .links()
        .len(),
        1
    );
    assert!(matches!(
        CertifiedSnapshotBridge::bounded_prefix(rules, bridge.source_state(), &[], standard,),
        Err(CertifiedSnapshotBridgeError::Empty)
    ));
    assert!(CertifiedSnapshotBridgeLimits::new(0, one_bytes.len()).is_err());
    assert!(CertifiedSnapshotBridgeLimits::new(65, one_bytes.len()).is_err());
    assert!(CertifiedSnapshotBridgeLimits::new(1, 0).is_err());
}

#[test]
fn every_current_rule_bounded_single_link_fits_the_rpc_byte_ceiling() {
    let profile = profile();
    assert_eq!(profile.committee_limits().max_active_validators, 64);
    let maximum =
        CertifiedSnapshotBridge::maximum_single_link_encoded_bytes(profile.into()).unwrap();
    assert_eq!(maximum, 682_131);
    assert!(maximum < TraiDagStore::MAX_SNAPSHOT_BRIDGE_RESPONSE_BYTES);
}

fn full_segment_fixture() -> (
    ConsensusProfile,
    GenesisDescriptor,
    TrustedFinalizedCheckpoint,
    CertifiedSnapshotBridge,
) {
    let profile = profile();
    let rules = profile.execution_rules();
    let keys = [
        MlDsa65KeygenSeed::from_bytes([151; 32]),
        MlDsa65KeygenSeed::from_bytes([152; 32]),
    ];
    let validators = keys
        .iter()
        .enumerate()
        .map(|(index, key)| ActiveValidator {
            validator_id: Hash384([153 + u8::try_from(index).unwrap(); 48]),
            consensus_public_key: key.public_key().to_bytes(),
            endpoint: validator_endpoint(153 + u8::try_from(index).unwrap()),
            weight: 1,
        })
        .collect();
    let committee = ActiveCommittee::new(
        rules.chain_id(),
        rules.protocol_version(),
        2,
        validators,
        profile.committee_limits(),
    )
    .unwrap();
    let members = committee.members().unwrap();
    let mut snapshot = EpochSnapshot::from_committee(
        profile.into(),
        0,
        0,
        EpochSnapshotOrigin::Genesis,
        Hash384([155; 48]),
        Hash384([156; 48]),
        &committee,
    )
    .unwrap();
    let (initial_epoch_state, _) = epoch_state(profile, snapshot.clone());
    let source_state = state(profile, 1, initial_epoch_state.root(), 157);
    let source_head = head(profile, source_state, 158, committee.validator_set_id());
    let genesis = GenesisDescriptor::new(
        profile,
        Hash384([159; 48]),
        Hash384([160; 48]),
        committee.validator_set_id(),
    )
    .unwrap();
    let checkpoint = TrustedFinalizedCheckpoint::for_test(genesis.genesis_id(), source_head);
    let mut prior = source_head;
    let mut links = Vec::new();
    for index in 0_u8..64 {
        let (epoch_state, nodes) = epoch_state(profile, snapshot.clone());
        let proof = epoch_state
            .prove_snapshot(&nodes, snapshot.epoch())
            .unwrap();
        let next_snapshot = snapshot.extended().unwrap();
        let (next_epoch_state, _) = super::super::epoch_state(profile, next_snapshot.clone());
        let height = next_snapshot_bridge_anchor_height(profile.into(), prior.height()).unwrap();
        let target =
            candidate_with_epoch_state(profile, &committee, height, index, next_epoch_state.root());
        let target_head = FinalizedHead::from_candidate(target);
        let body = SnapshotBridgeBody::new(
            prior,
            target_head,
            profile.epoch_rules().epoch_at_finalized_height(height),
            committee.validator_set_id(),
        );
        links.push(CertifiedSnapshotBridgeLink::new(
            target,
            target_certificate_with_signers(target, &keys, &[0, 1], index),
            snapshot_bridge_certificate_with_signers(body, &keys, &[0, 1], index.wrapping_add(64)),
            SnapshotBridgeCommitteeWitness::new(&snapshot, &proof, &members),
        ));
        prior = target_head;
        snapshot = next_snapshot;
    }
    let bridge = CertifiedSnapshotBridge::new(
        source_state,
        links,
        CertifiedSnapshotBridgeLimits::standard(),
    )
    .unwrap();
    (profile, genesis, checkpoint, bridge)
}

#[test]
fn a_genuine_full_segment_is_served_in_byte_bounded_verifiable_prefixes_without_writes() {
    let (profile, genesis, checkpoint, bridge) = full_segment_fixture();
    let rules = profile.into();
    let standard = CertifiedSnapshotBridgeLimits::standard();
    let original_bytes = bridge.encode(rules, standard).unwrap();
    assert!(original_bytes.len() > TraiDagStore::MAX_SNAPSHOT_BRIDGE_RESPONSE_BYTES);
    let path = test_directory("bridge-prefix-byte-cap");
    let store = TraiDagStore::open_with_genesis(&path, genesis).unwrap();
    let stored = store
        .store_certified_snapshot_bridge_from_checkpoint(
            genesis, rules, checkpoint, &bridge, standard,
        )
        .unwrap();
    let original = store
        .certified_snapshot_bridge_bytes_after(checkpoint.head())
        .unwrap()
        .unwrap();
    assert_eq!(original.1, original_bytes);
    let sequence = store.db.latest_sequence_number();
    let mut after = checkpoint.head();
    let mut verified = None;
    let mut link_count = 0;
    let mut responses = 0;
    while after != stored.target().head() {
        let (source, target, bytes) = store
            .certified_snapshot_bridge_prefix_after(rules, after, 64)
            .unwrap()
            .unwrap();
        assert_eq!(source, after);
        assert!(target.height() > source.height());
        assert!(bytes.len() <= TraiDagStore::MAX_SNAPSHOT_BRIDGE_RESPONSE_BYTES);
        let prefix = CertifiedSnapshotBridge::decode(rules, &bytes, standard).unwrap();
        assert!(!prefix.links().is_empty());
        assert!(prefix.links().len() < 64);
        assert_eq!(
            target,
            FinalizedHead::from_candidate(prefix.links().last().unwrap().target())
        );
        let anchor = match verified {
            None => prefix
                .verify_from_checkpoint(rules, genesis, checkpoint, standard)
                .unwrap(),
            Some(anchor) => prefix
                .verify_from_anchor(rules, genesis, anchor, standard)
                .unwrap(),
        };
        assert_eq!(anchor.head(), target);
        link_count += prefix.links().len();
        responses += 1;
        assert!(responses <= 64);
        after = target;
        verified = Some(anchor);
    }
    assert!(responses > 1);
    assert_eq!(link_count, 64);
    assert_eq!(verified.unwrap(), stored.target());
    assert_eq!(
        store
            .certified_snapshot_bridge_bytes_after(checkpoint.head())
            .unwrap()
            .unwrap(),
        original
    );
    assert_eq!(store.db.latest_sequence_number(), sequence);
    drop(store);
    remove_test_directory(path);
}
