use super::*;

#[test]
fn a_wanted_block_reports_its_whole_wait_and_the_part_after_it_was_queued() {
    let start = Instant::now();
    let id = Hash384([1; 48]);
    let mut timeline = WantedTimeline::default();
    timeline.queued(id, start);
    assert!(
        timeline.admitted(id, start).is_none(),
        "a block nobody wanted is not followed"
    );

    timeline.wanted(id, start);
    timeline.wanted(id, start + Duration::from_millis(400));
    timeline.queued(id, start + Duration::from_millis(700));
    let times = timeline
        .admitted(id, start + Duration::from_millis(1_000))
        .expect("the wanted block is followed");
    assert_eq!(
        times.total,
        Duration::from_millis(1_000),
        "the first want counts"
    );
    assert_eq!(times.since_queued, Some(Duration::from_millis(300)));
    assert!(
        timeline.admitted(id, start).is_none(),
        "each block reports once"
    );
}

#[test]
fn a_wanted_block_reports_each_detour_once_and_others_report_none() {
    let start = Instant::now();
    let [wanted, other] = [Hash384([2; 48]), Hash384([3; 48])];
    let mut timeline = WantedTimeline::default();
    timeline.wanted(wanted, start);
    for detour in [
        Detour::Incomplete,
        Detour::Busy,
        Detour::Busy,
        Detour::Early,
        Detour::Whole,
    ] {
        timeline.detour(wanted, detour);
        timeline.detour(other, detour);
    }
    let times = timeline.admitted(wanted, start).expect("it is followed");
    assert_eq!(
        times.detours,
        Detours {
            incomplete: 1,
            busy: 2,
            early: 1,
            whole: 1,
        }
    );
    timeline.wanted(wanted, start);
    assert_eq!(
        timeline.admitted(wanted, start).map(|times| times.detours),
        Some(Detours::default()),
        "a block wanted again starts without detours"
    );
    assert!(timeline.admitted(other, start).is_none());
}

fn tracked_id(index: usize) -> Hash384 {
    let mut bytes = [0_u8; 48];
    bytes[40..].copy_from_slice(&u64::try_from(index + 1).unwrap().to_be_bytes());
    Hash384(bytes)
}

#[test]
fn wanted_timing_capacity_refuses_extra_objects_and_resumes_after_admission() {
    let now = Instant::now();
    let mut timeline = WantedTimeline::default();
    for index in 0..MAX_TRACKED {
        let id = tracked_id(index);
        timeline.wanted(id, now);
        timeline.queued(id, now + Duration::from_millis(1));
        timeline.detour(id, Detour::Busy);
    }
    assert_eq!(timeline.wanted.len(), MAX_TRACKED);
    assert_eq!(timeline.queued.len(), MAX_TRACKED);
    assert_eq!(timeline.detours.len(), MAX_TRACKED);

    let extra = tracked_id(MAX_TRACKED);
    timeline.wanted(extra, now + Duration::from_millis(2));
    timeline.queued(extra, now + Duration::from_millis(2));
    timeline.detour(extra, Detour::Whole);
    assert_eq!(timeline.wanted.len(), MAX_TRACKED);
    assert!(!timeline.wanted.contains_key(&extra));
    assert!(!timeline.queued.contains_key(&extra));
    assert!(!timeline.detours.contains_key(&extra));

    // Refreshing a tracked block at capacity must preserve its first timestamp
    // and occupy the same entry.
    timeline.wanted(tracked_id(0), now + Duration::from_millis(3));
    let completed = timeline
        .admitted(tracked_id(0), now + Duration::from_millis(4))
        .unwrap();
    assert_eq!(completed.total, Duration::from_millis(4));
    assert_eq!(completed.since_queued, Some(Duration::from_millis(3)));
    assert_eq!(completed.detours.busy, 1);
    assert_eq!(timeline.wanted.len(), MAX_TRACKED - 1);
    assert_eq!(timeline.queued.len(), MAX_TRACKED - 1);
    assert_eq!(timeline.detours.len(), MAX_TRACKED - 1);

    timeline.wanted(extra, now + Duration::from_millis(5));
    assert_eq!(timeline.wanted.len(), MAX_TRACKED);
    let resumed = timeline
        .admitted(extra, now + Duration::from_millis(6))
        .unwrap();
    assert_eq!(resumed.total, Duration::from_millis(1));
    assert!(resumed.since_queued.is_none());
    assert_eq!(resumed.detours, Detours::default());
    assert!(
        timeline
            .admitted(extra, now + Duration::from_millis(7))
            .is_none()
    );
}

#[test]
fn full_wanted_timing_cache_reclaims_expired_coupled_state_at_sixty_seconds() {
    let now = Instant::now();
    let mut timeline = WantedTimeline::default();
    for index in 0..MAX_TRACKED - 1 {
        let id = tracked_id(index);
        timeline.wanted(id, now);
        timeline.queued(id, now);
        timeline.detour(id, Detour::Busy);
    }
    let fresh = tracked_id(MAX_TRACKED - 1);
    timeline.wanted(fresh, now + Duration::from_secs(1));
    timeline.queued(fresh, now + Duration::from_secs(1));
    timeline.detour(fresh, Detour::Whole);
    let extra = tracked_id(MAX_TRACKED);
    timeline.wanted(extra, now + FORGET_AFTER - Duration::from_nanos(1));
    assert_eq!(timeline.wanted.len(), MAX_TRACKED);
    assert!(!timeline.wanted.contains_key(&extra));

    // Exactly the expiry boundary: only the younger entry and the replacement
    // survive, and expired queued timestamps/detours must not stay allocated.
    let expired_at = now + FORGET_AFTER;
    timeline.wanted(extra, expired_at);
    assert_eq!(timeline.wanted.len(), 2);
    assert_eq!(timeline.queued.len(), 1);
    assert_eq!(timeline.detours.len(), 1);
    assert!(timeline.wanted.contains_key(&fresh));
    assert!(timeline.wanted.contains_key(&extra));
    assert!(timeline.admitted(tracked_id(0), expired_at).is_none());
    let kept = timeline.admitted(fresh, expired_at).unwrap();
    assert_eq!(kept.total, FORGET_AFTER - Duration::from_secs(1));
    assert_eq!(
        kept.since_queued,
        Some(FORGET_AFTER - Duration::from_secs(1))
    );
    assert_eq!(kept.detours.whole, 1);
    assert!(timeline.queued.is_empty());
    assert!(timeline.detours.is_empty());
    let resumed = timeline
        .admitted(extra, expired_at + Duration::from_millis(1))
        .unwrap();
    assert_eq!(resumed.total, Duration::from_millis(1));
    assert_eq!(resumed.detours, Detours::default());
    assert!(timeline.wanted.is_empty());
}
