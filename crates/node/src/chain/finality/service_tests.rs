use super::*;
use crate::chain::engine::EngineLock;
use crate::chain::engine::tests::{directory, engine, seats};
use crate::p2p::consensus::{ConsensusEvent, ConsensusIngressTicket, ConsensusMessage};
use crate::p2p::host::NodeHost;
use crate::{DiskPressure, DiskPressureConfig, DiskPressureMode, DiskPressureMonitor};
use std::sync::Arc;
use tenrai_auth::ML_DSA65_SIGNING_RANDOMNESS_BYTES;
use tenrai_primitives::Hash384;
use tenrai_traidag::{FinalizedHead, Vote, VoteBody, VotePhase};
use tokio::time::{sleep, timeout};

#[test]
fn reading_the_finalized_head_does_not_hold_the_engine_during_storage_install() {
    use std::sync::mpsc::{self, RecvTimeoutError};

    let path = directory("finality-reconcile-storage-install");
    let engine = engine(&path);
    let store = engine.chain().store().clone();
    let config = FinalityConfig::for_rules(engine.chain().rules()).unwrap();
    let shared = Arc::new(EngineLock::new(engine));
    let mut actor = FinalityActor::new(Arc::clone(&shared), seats().remove(0), config).unwrap();
    let (started, ready) = mpsc::channel();
    let (done, completion) = mpsc::channel();

    let (worker, waiting, writable) = store.with_install_lock_for_test(|| {
        let worker = std::thread::spawn(move || {
            started.send(()).unwrap();
            done.send(actor.reconcile_head().unwrap()).unwrap();
            actor
        });
        ready.recv_timeout(Duration::from_secs(2)).unwrap();
        let waiting = completion.recv_timeout(Duration::from_millis(100));
        let writable = shared.try_write().is_ok();
        (worker, waiting, writable)
    });
    let mut actor = worker.join().unwrap();
    assert_eq!(waiting, Err(RecvTimeoutError::Timeout));
    assert!(
        writable,
        "the checked storage read must leave the engine writable"
    );
    assert!(!completion.recv_timeout(Duration::from_secs(2)).unwrap());

    let (done, completion) = mpsc::channel();
    let writer = shared.write().unwrap();
    let worker = std::thread::spawn(move || {
        done.send(actor.reconcile_head().unwrap()).unwrap();
        actor
    });
    let result = completion.recv_timeout(Duration::from_secs(2));
    drop(writer);
    let mut actor = worker.join().unwrap();
    assert_eq!(result, Ok(false), "an unchanged head needs no engine guard");

    let head = shared.write().unwrap().advance().unwrap();
    assert!(actor.reconcile_head().unwrap());
    assert_eq!(actor.position(), (head.height() + 1, 0));
    assert!(!actor.reconcile_head().unwrap());
    drop((actor, shared, store));
    let _ = std::fs::remove_dir_all(path);
}

/// A pacemaker with these waits in milliseconds: cut interval, proposal, prevote, precommit.
fn paced([cut, proposal, prevote, precommit]: [u64; 4]) -> Pacemaker {
    let rules = crate::chain::engine::tests::manifest().build().unwrap().0;
    let mut pacemaker = Pacemaker::new(FinalityConfig::for_rules(rules).unwrap(), 1);
    pacemaker.waits = FinalityWaits {
        cut_interval: Duration::from_millis(cut),
        proposal_timeout: Duration::from_millis(proposal),
        prevote_timeout: Duration::from_millis(prevote),
        precommit_timeout: Duration::from_millis(precommit),
        proposal_grace: Duration::from_millis(proposal / 5),
    };
    pacemaker.reset();
    pacemaker
}

#[test]
fn a_proposal_wait_goes_on_for_its_grace_once_per_height() {
    let mut pacemaker = paced([2_500, 2_500, 1_250, 1_250]);
    assert!(pacemaker.follow_height(7));
    let grace = Duration::from_millis(500);
    let asked = Instant::now();
    assert_eq!(pacemaker.extend_proposal_wait(), Some(grace));
    let wake = pacemaker.proposal_wait.next_wake(Instant::now());
    assert!(wake >= asked + grace);
    assert!(wake <= Instant::now() + grace);
    assert_eq!(pacemaker.extend_proposal_wait(), None, "once per height");

    pacemaker.reset();
    pacemaker.enter_view(1);
    assert_eq!(
        pacemaker.extend_proposal_wait(),
        None,
        "neither a later view nor waits started over give another"
    );

    assert!(pacemaker.follow_height(8));
    pacemaker.phase = PacemakerPhase::Prevote;
    assert_eq!(
        pacemaker.extend_proposal_wait(),
        None,
        "only a proposal wait"
    );
    pacemaker.phase = PacemakerPhase::Proposal;
    assert_eq!(
        pacemaker.extend_proposal_wait(),
        Some(grace),
        "the next height has its own"
    );
}

#[test]
fn a_grace_that_ran_out_counts_once() {
    let mut pacemaker = paced([2_500, 2_500, 1_250, 1_250]);
    assert!(pacemaker.follow_height(7));
    assert!(!pacemaker.grace_ran_out(), "no grace ran yet");
    assert!(pacemaker.grace_left());
    assert!(pacemaker.extend_proposal_wait().is_some());
    assert!(!pacemaker.grace_left());
    assert!(pacemaker.grace_ran_out());
    assert!(!pacemaker.grace_ran_out(), "counted once");

    assert!(pacemaker.extend_proposal_wait().is_none());
    pacemaker.enter_view(1);
    assert!(!pacemaker.grace_ran_out(), "a new view waits as usual");

    assert!(pacemaker.follow_height(8));
    assert!(pacemaker.extend_proposal_wait().is_some());
    pacemaker.phase = PacemakerPhase::Prevote;
    assert!(
        !pacemaker.grace_ran_out(),
        "the proposal came within the grace"
    );
    pacemaker.phase = PacemakerPhase::Proposal;
    pacemaker.rearm_current_phase();
    assert!(
        !pacemaker.grace_ran_out(),
        "a wait started over is no grace"
    );
}

#[test]
fn the_grace_is_a_fifth_of_a_cut_interval() {
    let rules = crate::chain::engine::tests::manifest().build().unwrap().0;
    let config = FinalityConfig::for_rules(rules).unwrap();
    let waits = config.waits(1);
    assert_eq!(waits.proposal_grace * 5, waits.cut_interval);
    assert!(waits.proposal_grace < waits.proposal_timeout);
}

#[test]
fn only_a_running_proposal_wait_ends_early() {
    let mut pacemaker = paced([300, 400, 200, 200]);
    assert!(!pacemaker.timed_out());
    assert!(pacemaker.end_proposal_wait());
    assert!(pacemaker.timed_out());
    assert!(
        !pacemaker.end_proposal_wait(),
        "a wait that ended does not end again"
    );

    pacemaker.phase = PacemakerPhase::Prevote;
    pacemaker.prevote_wait = Some(GrowingWait::new(Instant::now(), Duration::from_secs(1)));
    assert!(
        !pacemaker.end_proposal_wait(),
        "a vote wait is never cut short"
    );
    assert!(!pacemaker.timed_out());
}

#[test]
fn the_wait_ends_only_for_a_proposer_that_abstained_at_this_height() {
    let path = directory("finality-service-abstained-proposer");
    let engine = engine(&path);
    let config = FinalityConfig::for_rules(engine.chain().rules()).unwrap();
    let node = NodeHost::new(Arc::new(EngineLock::new(engine)));
    let mut service = attach_finality_service(node.clone(), seats().remove(0), config).unwrap();
    let mut pacemaker = Pacemaker::new(config, 1);
    service.reconcile_cut_feed(&mut pacemaker, false).unwrap();
    let (height, view) = service.actor.position();
    let proposer = service.actor.round().expected_proposer(view).unwrap();
    let validator_set_id = service.actor.round().validator_set_id();
    node.set_abstention_committee(service.actor.round().committee());

    service
        .end_wait_for_abstained_proposer(&mut pacemaker)
        .unwrap();
    assert!(!pacemaker.timed_out(), "without a word the wait runs");
    node.note_abstention(validator_set_id, Hash384([0xab; 48]), height..=height);
    node.note_abstention(validator_set_id, proposer, height + 1..=height + 2);
    service
        .end_wait_for_abstained_proposer(&mut pacemaker)
        .unwrap();
    assert!(
        !pacemaker.timed_out(),
        "another member's word or another height changes nothing"
    );

    node.note_abstention(validator_set_id, proposer, height..=height + 1);
    service
        .end_wait_for_abstained_proposer(&mut pacemaker)
        .unwrap();
    assert!(pacemaker.timed_out());
    assert_eq!(service.abstained_wait_ended, Some((height, view)));

    drop(service);
    drop(node);
    let _ = std::fs::remove_dir_all(path);
}

#[test]
fn a_round_cannot_finalize_before_its_profile_interval() {
    let pacemaker = paced([300, 75, 75, 150]);
    assert!(
        !pacemaker.allows_finality_at(pacemaker.finality_not_before - Duration::from_millis(1))
    );
    assert!(pacemaker.allows_finality_at(pacemaker.finality_not_before));
}

#[test]
fn the_cut_interval_is_served_once_per_height() {
    let mut pacemaker = paced([40, 400, 200, 200]);
    assert_eq!(pacemaker.next_wake(), pacemaker.finality_not_before);
    assert!(!pacemaker.interval_ended(), "the interval has not passed");

    std::thread::sleep(Duration::from_millis(60));
    assert!(pacemaker.interval_ended());
    assert!(!pacemaker.interval_ended(), "acted on once");
    assert_eq!(
        pacemaker.next_wake(),
        pacemaker.proposal_wait.next_wake(Instant::now())
    );
    assert!(!pacemaker.timed_out());

    pacemaker.reset();
    assert_eq!(pacemaker.next_wake(), pacemaker.finality_not_before);
}

#[test]
fn only_the_height_that_opened_leaves_the_early_messages() {
    let mut held = vec![3, 4, 5, 6, 5];

    assert_eq!(early::split(&mut held, 5, |height| *height), vec![5, 5]);
    assert_eq!(held, vec![6]);
    assert!(early::is_next(6, 5));
    assert!(!early::is_next(7, 5));
    assert!(
        !early::is_next(1, 0),
        "a seat without an open round holds nothing"
    );
}

#[test]
fn availability_messages_of_the_next_view_wait_until_the_round_is_there() {
    let mut held = vec![(5, 0), (5, 1), (5, 2), (6, 0), (4, 3)];

    assert_eq!(
        early::split(&mut held, (5, 1), |position| *position),
        vec![(5, 1)]
    );
    assert_eq!(
        held,
        vec![(5, 2), (6, 0)],
        "later views and heights keep waiting"
    );
}

#[test]
fn the_next_interval_counts_from_when_finalizing_began() {
    let mut pacemaker = paced([300, 300, 150, 150]);
    let due = pacemaker.finality_not_before;

    pacemaker.finalized(due, 2);
    assert_eq!(
        pacemaker.finality_not_before,
        due + pacemaker.waits.cut_interval
    );
    assert!(!pacemaker.interval_served);

    let late = pacemaker.finality_not_before + Duration::from_millis(100);
    pacemaker.finalized(late, 3);
    assert_eq!(
        pacemaker.finality_not_before,
        late + pacemaker.waits.cut_interval
    );

    let early = pacemaker.finality_not_before - Duration::from_millis(50);
    pacemaker.finalized(early, 4);
    assert_eq!(
        pacemaker.finality_not_before,
        late + pacemaker.waits.cut_interval * 2,
        "no cut finalizes before its interval"
    );
}

#[test]
fn a_released_interval_ends_now_and_the_next_one_is_a_full_interval() {
    let mut pacemaker = paced([300, 300, 150, 150]);
    let due = pacemaker.finality_not_before;
    let now = Instant::now();

    assert_eq!(pacemaker.release(now), Some(due - now));
    assert!(pacemaker.allows_finality_at(now));
    assert_eq!(
        pacemaker.release(now),
        None,
        "an interval that ended does not end again"
    );
    assert_eq!(pacemaker.release(now + Duration::from_millis(5)), None);

    let since = now + Duration::from_millis(20);
    pacemaker.finalized(since, 2);
    assert_eq!(
        pacemaker.finality_not_before,
        since + pacemaker.waits.cut_interval,
        "the next height waits a full interval from this node's own finalization"
    );
    assert_eq!(
        pacemaker.release(since + pacemaker.waits.cut_interval),
        None,
        "nothing ends at or after the end of an interval"
    );
}

/// The development committee has one member: nobody else can have installed its open height.
#[test]
fn a_validator_without_other_members_waits_out_its_own_interval() {
    let path = directory("finality-service-quorum-release");
    let engine = engine(&path);
    let config = FinalityConfig::for_rules(engine.chain().rules()).unwrap();
    let node = NodeHost::new(Arc::new(EngineLock::new(engine)));
    let mut service = attach_finality_service(node.clone(), seats().remove(0), config).unwrap();
    let mut pacemaker = Pacemaker::new(config, 1);
    service.reconcile_cut_feed(&mut pacemaker, false).unwrap();
    let (height, _) = service.actor.position();
    pacemaker.follow_height(height);
    let own = service.actor.round().committee().active()[0].validator_id;
    let now = std::time::Instant::now();
    {
        let holdings = node.holdings();
        let mut book = holdings.lock().unwrap();
        book.note(own, height + 3, None, &[], now);
        for marker in [0x77, 0x78, 0x79] {
            book.note(Hash384([marker; 48]), height + 3, None, &[], now);
        }
    }
    assert!(
        !service.release_interval(&mut pacemaker),
        "its own report and strangers end no interval"
    );
    assert!(!pacemaker.allows_finality());

    drop(service);
    drop(node);
    let _ = std::fs::remove_dir_all(path);
}

#[test]
fn a_cut_from_the_sync_starts_the_waits_over() {
    let mut pacemaker = paced([300, 300, 150, 150]);
    assert!(pacemaker.follow_height(5));
    pacemaker.proposal_wait = GrowingWait::new(Instant::now(), Duration::ZERO);
    assert!(pacemaker.timed_out(), "the wait of height 5 is over");

    assert!(pacemaker.follow_height(6), "the sync installed height 5");
    assert!(!pacemaker.timed_out(), "height 6 gets its own wait");
    assert!(!pacemaker.follow_height(6));

    pacemaker.finalized(Instant::now(), 7);
    assert!(
        !pacemaker.follow_height(7),
        "a local finalization already moved on"
    );
}

#[test]
fn the_waits_follow_slow_links_and_not_the_cut_rhythm() {
    let path = directory("finality-service-waits");
    let engine = engine(&path);
    let rules = engine.chain().rules();
    let cut = Duration::from_millis(u64::from(
        rules
            .genesis()
            .operating_work()
            .rate()
            .target_cut_interval_millis(),
    ));

    let waits = FinalityConfig::for_rules(rules).unwrap().waits(1);

    assert_eq!(waits.proposal_timeout, cut);
    assert_eq!(waits.prevote_timeout, cut / 2);
    assert_eq!(waits.precommit_timeout, cut / 2);
    drop(engine);
    let _ = std::fs::remove_dir_all(path);
}

#[test]
fn a_prolonged_round_can_outwait_the_old_fixed_latency_ceiling() {
    let mut pacemaker = paced([300, 75, 75, 150]);
    pacemaker.enter_view(100);
    assert!(pacemaker.proposal_wait.duration() > Duration::from_millis(75 * 4));
    assert!(!pacemaker.timed_out());
    let now = Instant::now();
    assert!(pacemaker.next_wake() <= now + Duration::from_secs(60));
}

#[test]
fn a_joined_view_starts_with_the_timeouts_the_others_use_there() {
    let waits = [300, 75, 75, 150];
    let mut walked = paced(waits);
    walked.enter_view(1);
    walked.enter_view(2);
    let mut joined = paced(waits);
    joined.phase = PacemakerPhase::Precommit;

    joined.enter_view(2);

    assert!(matches!(joined.phase, PacemakerPhase::Proposal));
    assert_eq!(
        joined.proposal_wait.duration(),
        walked.proposal_wait.duration()
    );
    joined.enter_view(u64::MAX);
    assert_eq!(joined.view, u64::MAX);
    assert!(joined.proposal_wait.duration() > Duration::from_secs(60));
    assert!(!joined.timed_out());
}

#[test]
fn an_external_cut_rebases_the_attached_actor_and_pacemaker() {
    let path = directory("finality-service-external-cut");
    let engine = engine(&path);
    let config = FinalityConfig::for_rules(engine.chain().rules()).unwrap();
    let node = NodeHost::new(Arc::new(EngineLock::new(engine)));
    let mut service = attach_finality_service(node.clone(), seats().remove(0), config).unwrap();
    let mut pacemaker = Pacemaker::new(config, 1);
    pacemaker.enter_view(1);

    let head = node.produce().unwrap();
    service.reconcile_cut_feed(&mut pacemaker, false).unwrap();

    assert_eq!(service.actor.round().context().height(), head.height() + 1);
    assert_eq!(service.actor.round().view(), 0);
    assert_eq!(pacemaker.view, 0);

    pacemaker.enter_view(1);
    service.reconcile_cut_feed(&mut pacemaker, false).unwrap();
    assert_eq!(pacemaker.view, 1);

    drop(service);
    drop(node);
    let _ = std::fs::remove_dir_all(path);
}

/// Between a cut from the sync and its notice on the cut feed, the availability round must not
/// run on the finality round of the height before.
#[test]
fn the_rounds_follow_a_cut_from_the_sync_before_availability_acts() {
    let path = directory("finality-service-sync-cut-availability");
    let engine = engine(&path);
    let config = FinalityConfig::for_rules(engine.chain().rules()).unwrap();
    let node = NodeHost::new(Arc::new(EngineLock::new(engine)));
    let mut service = attach_finality_service(node.clone(), seats().remove(0), config).unwrap();
    service.drive_availability(false).unwrap();

    let head = node.produce().unwrap();
    service.drive_availability(false).unwrap();
    assert_eq!(service.actor.round().context().height(), head.height() + 1);

    let head = node.produce().unwrap();
    service.drive_availability(true).unwrap();
    assert_eq!(service.actor.round().context().height(), head.height() + 1);
    assert!(service.actor.holds_availability_receipt());

    drop(service);
    drop(node);
    let _ = std::fs::remove_dir_all(path);
}

/// A validator that fell behind votes nothing at a height whose certified cut the sync collects,
/// and takes part again once that stage is gone.
#[test]
fn a_height_the_sync_holds_a_certified_cut_for_gets_no_local_vote() {
    let path = directory("finality-service-follows-sync");
    let source_path = directory("finality-service-follows-sync-source");
    let engine = engine(&path);
    let mut source = crate::chain::engine::tests::engine(&source_path);
    let config = FinalityConfig::for_rules(engine.chain().rules()).unwrap();
    let shared = Arc::new(EngineLock::new(engine));
    let node = NodeHost::new(Arc::clone(&shared));
    let mut service = attach_finality_service(node.clone(), seats().remove(0), config).unwrap();
    let announcement = crate::chain::engine::tests::advance_with_receipt(&mut source)
        .payload
        .announcement();
    shared
        .write()
        .unwrap()
        .missing_owned_sync_work(&announcement, 41)
        .unwrap();

    service.drive_availability(true).unwrap();
    assert!(service.follows_sync());
    assert!(!service.actor.holds_availability_receipt());
    assert!(!service.request_missing_work().unwrap());

    shared
        .write()
        .unwrap()
        .discard_owned_sync_stage(announcement.candidate.id(), 41);
    service.drive_availability(true).unwrap();
    assert!(!service.follows_sync());
    assert!(service.actor.holds_availability_receipt());

    drop(service);
    drop(node);
    drop(shared);
    drop(source);
    let _ = std::fs::remove_dir_all(path);
    let _ = std::fs::remove_dir_all(source_path);
}

/// Between a cut the sync installed and the plan of the next one, a validator whose sync still
/// holds certified cuts keeps following.
#[test]
fn a_validator_keeps_following_between_two_cuts_of_its_sync() {
    let path = directory("finality-service-sync-backlog");
    let source_path = directory("finality-service-sync-backlog-source");
    let engine = engine(&path);
    let mut source = crate::chain::engine::tests::engine(&source_path);
    let config = FinalityConfig::for_rules(engine.chain().rules()).unwrap();
    let node = NodeHost::new(Arc::new(EngineLock::new(engine)));
    let mut service = attach_finality_service(node.clone(), seats().remove(0), config).unwrap();
    let announcement = crate::chain::engine::tests::advance_with_receipt(&mut source)
        .payload
        .announcement();
    assert!(matches!(
        node.plan_sync_cut(&announcement, &[], 41).unwrap(),
        crate::p2p::host::SyncCutPlan::Missing(_)
    ));
    node.submit_owned_sync_cut(announcement, 41).unwrap();
    let next = crate::chain::engine::tests::advance_with_receipt(&mut source)
        .payload
        .announcement();
    node.plan_sync_cut(&next, &[], 42).unwrap();
    service.drive_availability(true).unwrap();
    assert!(service.follows_sync());
    assert!(!service.actor.holds_availability_receipt());
    node.submit_owned_sync_cut(next, 42).unwrap();
    service.drive_availability(true).unwrap();
    assert!(!service.follows_sync());
    assert!(service.actor.holds_availability_receipt());

    drop(service);
    drop(node);
    drop(source);
    let _ = std::fs::remove_dir_all(path);
    let _ = std::fs::remove_dir_all(source_path);
}

#[test]
fn a_local_finality_result_announces_the_committed_cut() {
    let path = directory("finality-service-local-cut");
    let engine = engine(&path);
    let config = FinalityConfig::for_rules(engine.chain().rules()).unwrap();
    let shared = Arc::new(EngineLock::new(engine));
    let node = NodeHost::new(Arc::clone(&shared));
    let mut cuts = node.subscribe_cuts();
    let mut service = attach_finality_service(node.clone(), seats().remove(0), config).unwrap();
    let mut pacemaker = Pacemaker::new(config, 1);
    pacemaker.enter_view(1);
    let candidate = shared.read().unwrap().build_candidate().unwrap();
    let head = shared
        .write()
        .unwrap()
        .install_candidate(candidate)
        .unwrap()
        .head;

    service
        .handle_progress(
            FinalityProgress::Finalized(head),
            Instant::now(),
            &mut pacemaker,
        )
        .unwrap();
    let announcement = cuts.try_recv().unwrap();

    assert_eq!(FinalizedHead::from_candidate(announcement.candidate), head);
    assert_eq!(pacemaker.view, 0);

    drop(service);
    drop(node);
    drop(shared);
    let _ = std::fs::remove_dir_all(path);
}

#[test]
fn storage_pressure_defers_finality_startup_until_storage_recovers() {
    let path = directory("finality-service-storage-pressure");
    let engine = engine(&path);
    let config = FinalityConfig::for_rules(engine.chain().rules()).unwrap();
    let monitor = DiskPressureMonitor::new(
        &path,
        DiskPressureConfig::new(
            DiskPressureMode::Enforce,
            100,
            200,
            300,
            Duration::from_secs(1),
        )
        .unwrap(),
    );
    assert_eq!(monitor.observe_probe_result(Ok(100)), DiskPressure::Hard);
    let node = NodeHost::with_disk_pressure(Arc::new(EngineLock::new(engine)), monitor.clone());
    let mut service = attach_finality_service(node.clone(), seats().remove(0), config).unwrap();
    let mut pacemaker = Pacemaker::new(config, 1);
    let mut storage_paused = false;

    assert!(service.actor.round().local_is_proposer().unwrap());
    assert!(!service.recovery_loaded);
    assert!(!service.availability.is_active());
    assert!(
        !service
            .resume_if_storage_ready(&mut pacemaker, &mut storage_paused)
            .unwrap()
    );
    assert!(!service.recovery_loaded);
    assert!(!service.availability.is_active());
    assert!(
        !service
            .advance_timeout_if_storage_ready(&mut pacemaker, &mut storage_paused)
            .unwrap()
    );
    assert!(
        !service
            .drive_if_storage_ready(&mut pacemaker, &mut storage_paused)
            .unwrap()
    );
    assert!(!service.actor.round().has_proposal_at(0));
    assert!(service.actor.pending_outbound.is_empty());
    assert!(
        service
            .actor
            .chain()
            .unwrap()
            .store()
            .validator_outbox(8)
            .unwrap()
            .is_empty()
    );

    pacemaker.proposal_wait = GrowingWait::new(Instant::now(), Duration::ZERO);
    assert!(pacemaker.timed_out());
    assert_eq!(monitor.observe_probe_result(Ok(301)), DiskPressure::Healthy);
    let resumed = Instant::now();
    assert!(
        service
            .resume_if_storage_ready(&mut pacemaker, &mut storage_paused)
            .unwrap()
    );
    // The interval and the proposal wait start again at the resume, however long the proposal
    // it then builds and signs takes.
    let waits = pacemaker.waits;
    assert!(pacemaker.finality_not_before >= resumed + waits.cut_interval);
    assert!(
        !pacemaker
            .proposal_wait
            .is_due(resumed + waits.proposal_timeout - Duration::from_millis(1))
    );
    assert!(service.recovery_loaded);
    assert!(service.availability.is_active());
    assert!(service.actor.round().has_proposal_at(0));
    assert!(!service.actor.pending_outbound.is_empty());
    assert!(
        !service
            .actor
            .chain()
            .unwrap()
            .store()
            .validator_outbox(8)
            .unwrap()
            .is_empty()
    );

    drop(service);
    drop(node);
    let _ = std::fs::remove_dir_all(path);
}

#[tokio::test]
async fn storage_pressure_keeps_consensus_ingress_queued_until_recovery() {
    let path = directory("finality-service-storage-pressure-inbox");
    let engine = engine(&path);
    let config = FinalityConfig::for_rules(engine.chain().rules()).unwrap();
    let monitor = DiskPressureMonitor::new(
        &path,
        DiskPressureConfig::new(
            DiskPressureMode::Enforce,
            100,
            200,
            300,
            Duration::from_secs(1),
        )
        .unwrap(),
    );
    assert_eq!(monitor.observe_probe_result(Ok(100)), DiskPressure::Hard);
    let node = NodeHost::with_disk_pressure(Arc::new(EngineLock::new(engine)), monitor.clone());
    let service = attach_finality_service(node.clone(), seats().remove(0), config).unwrap();
    let round = service.actor.round();
    let ticket = ConsensusIngressTicket::from_sequence(7);
    let vote = Vote::sign(
        VoteBody::new(
            round.context().chain_id(),
            round.context().protocol_version(),
            round.validator_set_id(),
            round.context().height(),
            round.view(),
            VotePhase::Prevote,
            Hash384::ZERO,
        ),
        0,
        &seats()[0].seed,
        [7; ML_DSA65_SIGNING_RANDOMNESS_BYTES],
    )
    .unwrap();
    let mut results = node.take_consensus_ingress_results().unwrap();
    let task = service.spawn().unwrap();

    node.admit_consensus(ConsensusEvent {
        ticket,
        message: ConsensusMessage::Vote(vote),
    })
    .unwrap();
    sleep(Duration::from_millis(25)).await;
    assert!(matches!(
        results.try_recv(),
        Err(tokio::sync::mpsc::error::TryRecvError::Empty)
    ));

    assert_eq!(monitor.observe_probe_result(Ok(301)), DiskPressure::Healthy);
    // The service polls storage once a second and replays the cut feed
    // before the queued vote. Allow time for the poll on a busy runner.
    let result = timeout(Duration::from_secs(30), results.recv())
        .await
        .expect("finality service should resume")
        .expect("consensus ingress result should be delivered")
        .into_inner();
    assert_eq!(result.ticket(), ticket);

    task.abort();
    let _ = task.await;
    drop(results);
    drop(node);
    let _ = std::fs::remove_dir_all(path);
}

#[test]
fn a_full_availability_result_mailbox_backpressures_without_losing_the_result() {
    let path = directory("finality-service-availability-result-backpressure");
    let engine = engine(&path);
    let config = FinalityConfig::for_rules(engine.chain().rules()).unwrap();
    let node = NodeHost::new(Arc::new(EngineLock::new(engine)));
    let mut service = attach_finality_service(node.clone(), seats().remove(0), config).unwrap();
    let mut results = node.take_availability_ingress_results().unwrap();

    let mut sequence = 1_u64;
    loop {
        let result = AvailabilityIngressResult::new(
            AvailabilityIngressTicket::from_sequence(sequence),
            AvailabilityIngressDisposition::Rejected,
        );
        match node.report_availability_ingress(result) {
            Ok(()) => sequence = sequence.checked_add(1).unwrap(),
            Err(AvailabilityChannelError::Full) => break,
            Err(error) => panic!("unexpected availability result mailbox error: {error:?}"),
        }
    }

    let expected = AvailabilityIngressTicket::from_sequence(sequence);
    assert!(
        !service
            .report_availability_ingress(
                expected,
                AvailabilityIngressDisposition::AcceptedForLocalProcessing
            )
            .unwrap()
    );
    assert!(service.pending_availability_result.is_some());
    assert!(matches!(
        service.report_availability_ingress(
            AvailabilityIngressTicket::from_sequence(sequence.checked_add(1).unwrap()),
            AvailabilityIngressDisposition::Rejected,
        ),
        Err(FinalityError::AvailabilityIngressResultPending)
    ));

    drop(results.try_recv().unwrap());
    assert!(service.flush_availability_ingress_result().unwrap());
    assert!(service.pending_availability_result.is_none());

    let mut delivered = false;
    while let Ok(result) = results.try_recv() {
        if result.into_inner().ticket() == expected {
            delivered = true;
            break;
        }
    }
    assert!(delivered);

    drop(service);
    drop(results);
    drop(node);
    let _ = std::fs::remove_dir_all(path);
}

#[test]
fn an_unavailable_availability_result_mailbox_stops_the_service_cleanly() {
    let path = directory("finality-service-availability-result-unavailable");
    let engine = engine(&path);
    let config = FinalityConfig::for_rules(engine.chain().rules()).unwrap();
    let node = NodeHost::new(Arc::new(EngineLock::new(engine)));
    let mut service = attach_finality_service(node.clone(), seats().remove(0), config).unwrap();
    drop(node.take_availability_ingress_results().unwrap());

    assert!(matches!(
        service.report_availability_ingress(
            AvailabilityIngressTicket::from_sequence(1),
            AvailabilityIngressDisposition::Rejected,
        ),
        Err(FinalityError::AvailabilityIngressResultUnavailable)
    ));
    assert!(service.pending_availability_result.is_none());

    drop(service);
    drop(node);
    let _ = std::fs::remove_dir_all(path);
}
