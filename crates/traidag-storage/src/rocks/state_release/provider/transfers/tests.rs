use super::*;
use crate::rocks::retention_tests::genesis;

fn pins() -> TransferPins {
    TransferPins {
        policy: Some(Policy {
            genesis: genesis(),
            raw: PruningPolicy::new(2, 2_500).unwrap(),
            compact: PruningPolicy::new(2, 2_500).unwrap(),
            maximum_cut_bytes: 128 * 1024 * 1024,
            hard_height_span: 34_560,
        }),
        entries: Vec::new(),
    }
}

fn start(pins: &mut TransferPins, identity: u8, height: u64, now: Instant) -> bool {
    pins.begin(
        [identity; 32],
        height,
        Hash384([height as u8; 48]),
        100,
        1_000,
        now,
    )
    .unwrap()
}

#[test]
fn final_phase_pins_package_metadata_and_raw_tail_with_distinct_floors() {
    let mut pins = pins();
    let now = Instant::now();
    assert!(start(&mut pins, 1, 90, now));
    assert_eq!(pins.caps(100, 1_000, now), (Some(91), Some(90)));
    assert_eq!(pins.packages(100, 1_000, now), vec![90]);
    assert!(pins.acknowledge([1; 32], 95, 100, 1_010, now));
    assert_eq!(pins.caps(100, 1_010, now), (Some(96), Some(95)));
    assert!(pins.packages(100, 1_010, now).is_empty());
    assert!(!pins.acknowledge([1; 32], 95, 100, 1_011, now));
}

#[test]
fn raw_ranges_and_foreign_peer_claims_do_not_advance_a_pin() {
    let mut pins = pins();
    let now = Instant::now();
    assert!(start(&mut pins, 1, 90, now));
    assert!(!pins.acknowledge([2; 32], 99, 100, 1_001, now));
    assert!(!pins.acknowledge([1; 32], 101, 100, 1_001, now));
    assert!(!pins.acknowledge([1; 32], 89, 100, 1_001, now));
    assert_eq!(pins.caps(100, 1_001, now), (Some(91), Some(90)));
}

#[test]
fn offset_skips_earn_only_actual_new_bytes_and_replays_earn_no_idle_renewal() {
    let mut pins = pins();
    let now = Instant::now();
    assert!(start(&mut pins, 1, 90, now));
    let later = now + Duration::from_secs(200);
    assert!(
        !pins
            .progress(
                [1; 32],
                90,
                Hash384([90; 48]),
                u64::MAX - 4,
                4 << 20,
                100,
                1_200,
                later
            )
            .unwrap()
    );
    for _ in 0..4 {
        assert!(
            !pins
                .progress(
                    [1; 32],
                    90,
                    Hash384([90; 48]),
                    u64::MAX - 4,
                    4 << 20,
                    100,
                    1_200,
                    later
                )
                .unwrap()
        );
    }
    assert_eq!(pins.entries[0].uncommitted_bytes, 4 << 20);
    assert_eq!(
        pins.caps(100, 1_301, now + Duration::from_secs(301)),
        (None, None)
    );
}

#[test]
fn successful_distinct_progress_survives_restart_but_never_resets_the_hard_deadline() {
    let mut pins = pins();
    let now = Instant::now();
    assert!(start(&mut pins, 1, 90, now));
    let later = now + Duration::from_secs(200);
    for marker in 1..=4 {
        assert_eq!(
            pins.progress(
                [1; 32],
                90,
                Hash384([90; 48]),
                marker,
                4 << 20,
                100,
                1_200,
                later
            )
            .unwrap(),
            marker == 4
        );
    }
    let bytes = codec::encode(&pins).unwrap();
    let mut restored = codec::decode(
        &bytes,
        pins.policy.unwrap(),
        1_201,
        later + Duration::from_secs(1),
    )
    .unwrap();
    assert_eq!(
        restored.caps(100, 1_201, later + Duration::from_secs(1)),
        (Some(91), Some(90))
    );
    assert!(
        !restored
            .progress(
                [1; 32],
                90,
                Hash384([90; 48]),
                4,
                16 << 20,
                100,
                1_201,
                later
            )
            .unwrap()
    );
    assert!(
        !restored
            .begin(
                [1; 32],
                90,
                Hash384([90; 48]),
                100,
                1_000 + HARD_LIMIT_SECONDS,
                later
            )
            .unwrap()
    );
    assert_eq!(restored.entries[0].issued, 1_000);
}

#[test]
fn restart_with_expired_idle_or_rolled_back_wall_clock_never_renews_a_lease() {
    let mut pins = pins();
    let now = Instant::now();
    assert!(start(&mut pins, 1, 90, now));
    let bytes = codec::encode(&pins).unwrap();
    for unix in [999, 1_301] {
        let restored = codec::decode(&bytes, pins.policy.unwrap(), unix, now).unwrap();
        assert_eq!(restored.caps(100, unix, now), (None, None));
    }
}

#[test]
fn sybil_transfers_cannot_pin_more_than_two_packages_or_eight_identities() {
    let mut pins = pins();
    let now = Instant::now();
    for identity in 1..=8 {
        assert!(start(
            &mut pins,
            identity,
            90 + u64::from(identity % 2),
            now
        ));
    }
    assert!(!start(&mut pins, 9, 90, now));
    assert!(
        !pins
            .begin([1; 32], 92, Hash384([92; 48]), 100, 1_001, now)
            .unwrap()
    );
    assert_eq!(pins.entries.len(), 8);
    assert_eq!(pins.packages(100, 1_001, now), vec![90, 91]);
}

#[test]
fn the_extra_history_budget_and_height_deadline_are_checked_without_peer_selected_floors() {
    let mut pins = pins();
    let now = Instant::now();
    assert!(start(&mut pins, 1, 90, now));
    let policy = pins.policy.unwrap();
    let budget_edge = policy.raw.retained_cuts() - 1 + 91 + 1_024;
    assert!(policy.within_history_budget(100, 91, 90));
    assert!(!policy.within_history_budget(budget_edge, 91, 90));
    assert_eq!(pins.caps(budget_edge, 1_000, now), (None, None));
    assert_eq!(
        pins.caps(pins.entries[0].height_deadline, 1_000, now),
        (None, None)
    );
    assert!(
        !pins
            .begin([2; 32], 90, Hash384([90; 48]), budget_edge + 1, 1_000, now)
            .unwrap()
    );
}

#[test]
fn twelve_hours_of_real_progress_inside_the_two_day_baseline_spends_no_extra_tail_quota() {
    let mut pins = pins();
    let now = Instant::now();
    assert!(start(&mut pins, 1, 90, now));
    for step in 1_u64..=360 {
        let elapsed = step * 120;
        let head = 100 + elapsed * 1_000 / 2_500;
        let instant = now + Duration::from_secs(elapsed);
        for chunk in 1..=4 {
            pins.progress(
                [1; 32],
                90,
                Hash384([90; 48]),
                (step - 1) * 4 + chunk,
                4 << 20,
                head,
                1_000 + elapsed,
                instant,
            )
            .unwrap();
        }
        assert_eq!(
            pins.caps(head, 1_000 + elapsed, instant),
            (Some(91), Some(90))
        );
        let policy = pins.policy.unwrap();
        assert_eq!(policy.raw.target_floor(head).saturating_sub(91), 0);
    }
    assert_eq!(pins.entries[0].expires, 1_000 + HARD_LIMIT_SECONDS);
}

#[test]
fn the_bounded_durable_bundle_reopens_without_renewing_progress() {
    use crate::rocks::test_support::{remove_test_directory, test_directory};
    use crate::rocks::{TraiDagStore, schema};
    use rocksdb::WriteBatch;

    let mut pins = pins();
    let now = Instant::now();
    for identity in 1..=8 {
        assert!(start(&mut pins, identity, 90, now));
    }
    let bytes = codec::encode(&pins).unwrap();
    assert!(bytes.len() < 2_048);
    let path = test_directory("provider-transfers-durable-bundle");
    let store = TraiDagStore::open_with_genesis(&path, genesis()).unwrap();
    let mut batch = WriteBatch::default();
    batch.put_cf(&store.cf(schema::CF_RETENTION).unwrap(), codec::KEY, &bytes);
    store.write_sync(batch).unwrap();
    drop(store);
    let store = TraiDagStore::open_with_genesis(&path, genesis()).unwrap();
    let restored = store
        .db
        .get_cf(&store.cf(schema::CF_RETENTION).unwrap(), codec::KEY)
        .unwrap()
        .unwrap();
    assert_eq!(restored, bytes);
    let restored = codec::decode(&restored, pins.policy.unwrap(), 1_301, now).unwrap();
    assert_eq!(restored.entries.len(), 8);
    assert_eq!(restored.caps(100, 1_301, now), (None, None));
    drop(store);
    remove_test_directory(path);
}

#[test]
fn local_lease_rows_reject_duplicate_identities_bad_versions_lengths_and_deadlines() {
    let mut pins = pins();
    let now = Instant::now();
    assert!(start(&mut pins, 1, 90, now));
    let policy = pins.policy.unwrap();
    let bytes = codec::encode(&pins).unwrap();
    assert!(codec::decode(&bytes[..bytes.len() - 1], policy, 1_000, now).is_err());
    let mut version = bytes.clone();
    version[1] = 2;
    assert!(codec::decode(&version, policy, 1_000, now).is_err());
    let mut duplicate = bytes.clone();
    duplicate[50] = 2;
    duplicate.extend_from_slice(&bytes[51..]);
    assert!(codec::decode(&duplicate, policy, 1_000, now).is_err());
    let mut deadline = bytes.clone();
    deadline[51 + 32 + 8 + 48 + 8 + 1 + 8] ^= 1;
    assert!(codec::decode(&deadline, policy, 1_000, now).is_err());
}
