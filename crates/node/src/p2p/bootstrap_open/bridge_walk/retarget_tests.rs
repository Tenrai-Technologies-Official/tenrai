use super::*;
use crate::chain::engine::tests::manifest;

fn state() -> RetargetState {
    RetargetState {
        discovery: None,
        offers: BTreeMap::new(),
        rejected: VecDeque::new(),
        retries: 0,
        resume_hint: None,
        verified_resume_target: false,
        verified_package_failed: false,
        _memory: None,
    }
}

fn target(height: u64) -> PeerBootstrapTarget {
    let (rules, genesis) = manifest().build().unwrap();
    let mut bytes = genesis.descriptor().finalized_head().encode();
    bytes[50..58].copy_from_slice(&height.to_be_bytes());
    bytes[58..66].copy_from_slice(&height.to_be_bytes());
    bytes[66..74].copy_from_slice(&height.to_be_bytes());
    let head = FinalizedHead::decode_record(&bytes).unwrap().into_head();
    let checkpoint = TrustedFinalizedCheckpoint::for_test(genesis.descriptor().genesis_id(), head);
    PeerBootstrapTarget::new(
        rules,
        genesis,
        checkpoint,
        crate::chain::snapshot_limits::bootstrap_package_limits().unwrap(),
        crate::chain::snapshot_limits::snapshot_semantic_limits().unwrap(),
    )
}

#[test]
fn a_poisoned_source_cannot_hide_another_peer_at_the_same_authenticated_target() {
    let mut state = state();
    let now = Instant::now();
    let bad = PeerId::random();
    let honest = PeerId::random();
    let target = Hash384([1; 48]);
    assert!(!state.has_failed_verified_package());
    state.reject(target, &[bad], now);
    assert!(state.has_failed_verified_package());
    assert_eq!(state.eligible(target, &[bad, honest], now), vec![honest]);
    assert_eq!(
        state.eligible(Hash384([2; 48]), &[bad, honest], now),
        vec![bad, honest]
    );
    assert_eq!(
        state.eligible(target, &[bad, honest], now + REJECTED_RETRY),
        vec![bad, honest]
    );
}

#[test]
fn repeated_rotating_target_failures_keep_a_bounded_local_quarantine() {
    let mut state = state();
    let now = Instant::now();
    for index in 0..1_000_u64 {
        let mut hash = [3; 48];
        hash[..8].copy_from_slice(&index.to_be_bytes());
        state.reject(Hash384(hash), &[PeerId::random()], now);
    }
    assert_eq!(state.rejected.len(), MAX_REJECTED_TARGET_PEERS);
    for _ in 0..100 {
        assert!(state.delay() <= Duration::from_secs(30));
    }
}

#[test]
fn a_later_honest_group_keeps_its_old_authenticated_target_across_newer_offers() {
    let mut state = state();
    let peers = (0..48).map(|_| PeerId::random()).collect::<Vec<_>>();
    let old = target(10);
    state.remember(old.clone(), &peers[40..]);
    state.remember(target(100), &peers[..40]);
    let mut targets = vec![target(103), target(102), target(101)];
    state.extend(&mut targets);
    assert!(
        targets
            .iter()
            .any(|target| target.snapshot_head() == old.snapshot_head())
    );
    assert_eq!(state.offers.len(), MAX_PINNED_SNAPSHOT_PEERS);
    state.remember(target(200), &[PeerId::random()]);
    assert_eq!(state.offers.len(), MAX_PINNED_SNAPSHOT_PEERS);
}

#[test]
fn a_local_retry_hint_only_activates_after_a_matching_bridge_verified_target_exists() {
    let mut state = state();
    let old = target(10);
    state.resume_hint = Some(old.checkpoint_id());
    state.observe_verified_target(&target(100), None);
    assert!(!state.resumes_verified_target());
    state.observe_verified_target(&old, None);
    assert!(state.resumes_verified_target());
}

#[test]
fn an_old_active_store_hint_cannot_enable_retries_for_an_ineligible_replacement() {
    let mut state = state();
    let old = target(10);
    state.resume_hint = Some(old.checkpoint_id());
    state.observe_verified_target(&old, Some(10));
    assert!(!state.resumes_verified_target());
    state.observe_verified_target(&old, Some(9));
    assert!(state.resumes_verified_target());
}

#[test]
fn retained_committee_context_has_a_physical_reservation_beyond_hint_file_bytes() {
    let path = std::path::Path::new("unused-source-only-fixture");
    let (rules, genesis) = manifest().build().unwrap();
    let store = RecoveryStore {
        data_dir: path,
        rules,
        genesis,
        storage_config: StorageConfig::full(7).unwrap(),
    };
    let three = retained_context_bytes(&store, 3).unwrap();
    let bytes = retained_context_bytes(&store, MAX_PINNED_SNAPSHOT_PEERS).unwrap();
    println!("bootstrap retained context reservation: peers3={three} bytes, peers48={bytes} bytes");
    assert!(three < bytes);
    assert_eq!((three - (8 << 20)) / 22, (bytes - (8 << 20)) / 67);
    assert!(retained_context_bytes(&store, 0).is_err());
    assert!(retained_context_bytes(&store, MAX_PINNED_SNAPSHOT_PEERS + 1).is_err());
    let committees = u64::from(rules.widest_committee_limits().max_active_validators)
        * 8_192
        * KEPT_BRIDGE_COMMITTEES as u64
        * MAX_PINNED_SNAPSHOT_PEERS as u64;
    assert!(bytes > committees);
    assert!(bytes > 4_096);
}
