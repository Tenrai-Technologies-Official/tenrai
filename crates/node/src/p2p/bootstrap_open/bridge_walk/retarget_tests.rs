use super::*;
use crate::chain::engine::tests::{manifest, validator_endpoint};
use tenrai_auth::MlDsa65KeygenSeed;
use tenrai_traidag::{ActiveValidator, CommitteeLimits};

fn state() -> RetargetState {
    RetargetState {
        discovery: None,
        offers: BTreeMap::new(),
        rejected: VecDeque::new(),
        retries: 0,
        resume_hint: None,
        verified_resume_target: false,
        verified_package_failed: false,
        peers: 1,
        members: 0,
        memory: None,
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

fn source_only_store() -> RecoveryStore<'static> {
    let (rules, genesis) = manifest().build().unwrap();
    RecoveryStore {
        data_dir: std::path::Path::new("unused-source-only-fixture"),
        rules,
        genesis,
        storage_config: StorageConfig::full(7).unwrap(),
    }
}

#[test]
fn the_retained_context_is_reserved_for_the_committees_a_chain_seats() {
    let store = source_only_store();
    let bytes = |peers, members| retained_context_bytes(&store, peers, members).unwrap();
    let (few, most) = (
        bytes(MAX_PINNED_SNAPSHOT_PEERS, 5),
        bytes(MAX_PINNED_SNAPSHOT_PEERS, 256),
    );
    // Every configured peer may name a target of its own, with the committees of its last links.
    let named = |members: u64| {
        members * 8_192 * KEPT_BRIDGE_COMMITTEES as u64 * 2 * MAX_PINNED_SNAPSHOT_PEERS as u64
    };
    assert!(few > named(5) && most > named(256));
    assert!(few < 256 << 20, "five validators reserve {few} bytes");
    assert!(most < 2 << 30, "a full committee reserves {most} bytes");
    assert!(bytes(3, 5) < few);
    assert!(retained_context_bytes(&store, 0, 5).is_err());
    assert!(retained_context_bytes(&store, MAX_PINNED_SNAPSHOT_PEERS + 1, 5).is_err());
}

#[test]
fn the_reservation_follows_the_widest_committee_of_the_walk() {
    let committee = |members: u8| {
        ActiveCommittee::new(
            Hash384([0x31; 48]),
            1,
            u128::from(members),
            (1..=members)
                .map(|marker| ActiveValidator {
                    validator_id: Hash384([marker; 48]),
                    consensus_public_key: *MlDsa65KeygenSeed::from_bytes([marker; 32])
                        .public_key()
                        .as_bytes(),
                    endpoint: validator_endpoint(marker),
                    weight: 1,
                })
                .collect(),
            CommitteeLimits {
                max_active_validators: 64,
                required_coverage_bps: 10_000,
            },
        )
        .unwrap()
    };
    let store = source_only_store();
    let mut state = RetargetState::new(&store, 3).unwrap();
    let reserved = |state: &RetargetState| state.memory.as_ref().unwrap().bytes();
    let at_genesis = reserved(&state);

    state.cover(&store, &[committee(5), committee(9)]).unwrap();
    let widest = reserved(&state);
    assert_eq!(widest, retained_context_bytes(&store, 3, 9).unwrap());
    assert!(widest > at_genesis);

    state.cover(&store, &[committee(4)]).unwrap();
    state.cover(&store, &[]).unwrap();
    assert_eq!(reserved(&state), widest);
}
