use super::*;
use crate::chain::engine::{hold_replays_of, release_replays_of};
use crate::chain::finality::proposal_checks::{CheckedProposal, HUNG_AFTER, ProposalChecks};
use std::time::Duration;
use tokio::sync::mpsc::UnboundedReceiver;

/// Gives the actor its proposal thread; the replays it finishes come back here.
fn with_checks(actor: &mut FinalityActor) -> UnboundedReceiver<CheckedProposal> {
    let (done, results) = tokio::sync::mpsc::unbounded_channel();
    actor.attach_proposal_checks(done);
    results
}

fn submitted(actor: &FinalityActor) -> usize {
    actor
        .proposal_checks
        .as_ref()
        .map_or(0, ProposalChecks::submitted)
}

#[test]
fn a_proposal_replayed_on_its_thread_gets_a_vote_only_after_the_replay() {
    let path = directory("proposal-check-thread");
    let mut engine = test_engine(&path);
    let (proposal, _) = one_cut_in_two_views(&mut engine);
    let candidate_id = proposal.candidate().id();
    let mut actor = actor(engine);
    let mut results = with_checks(&mut actor);

    actor
        .admit(ConsensusMessage::Proposal(Box::new(proposal.clone())))
        .unwrap();
    assert!(
        !actor.round().has_proposal_at(0),
        "nothing is admitted before the replay"
    );
    actor
        .admit(ConsensusMessage::Proposal(Box::new(proposal)))
        .unwrap();
    assert_eq!(
        submitted(&actor),
        1,
        "a repeated delivery starts no second replay"
    );

    actor
        .finish_proposal_check(results.blocking_recv().unwrap())
        .unwrap();
    assert!(actor.prepared.contains_key(&candidate_id));
    assert!(actor.round().has_proposal_at(0));
    assert!(actor.checking.is_empty());
    assert!(actor.deferred.is_empty());

    drop(actor);
    let _ = std::fs::remove_dir_all(path);
}

#[test]
fn a_cut_replayed_while_its_view_closed_serves_the_next_view() {
    let path = directory("proposal-check-view");
    let mut engine = test_engine(&path);
    let (late, current) = one_cut_in_two_views(&mut engine);
    let candidate_id = late.candidate().id();
    let mut actor = actor(engine);
    let mut results = with_checks(&mut actor);

    actor
        .admit(ConsensusMessage::Proposal(Box::new(late)))
        .unwrap();
    close_view_with_nil_votes(&mut actor);
    assert_eq!(actor.round().view(), 1);
    actor
        .finish_proposal_check(results.blocking_recv().unwrap())
        .unwrap();
    assert!(actor.prepared.contains_key(&candidate_id));

    actor
        .admit(ConsensusMessage::Proposal(Box::new(current.clone())))
        .unwrap();
    assert_eq!(submitted(&actor), 1, "the next view names the same cut");
    assert!(actor.round().has_proposal_at(1));
    assert_eq!(actor.prepared[&candidate_id].envelope(), &current);

    drop(actor);
    let _ = std::fs::remove_dir_all(path);
}

#[test]
fn a_replay_that_ends_after_the_head_moved_changes_nothing() {
    let path = directory("proposal-check-late");
    let mut engine = test_engine(&path);
    let (proposal, _) = one_cut_in_two_views(&mut engine);
    let candidate_id = proposal.candidate().id();
    let mut actor = actor(engine);
    let mut results = with_checks(&mut actor);

    actor
        .admit(ConsensusMessage::Proposal(Box::new(proposal)))
        .unwrap();
    let late = results.blocking_recv().unwrap();
    assert!(late.result.is_ok());
    advance_with_receipt(&mut actor.engine.write().unwrap());

    actor.finish_proposal_check(late).unwrap();
    assert!(!actor.prepared.contains_key(&candidate_id));
    assert!(actor.checking.is_empty());

    drop(actor);
    let _ = std::fs::remove_dir_all(path);
}

#[test]
fn a_failed_replay_rejects_the_proposal_and_runs_no_more_on_that_head() {
    let path = directory("proposal-check-failed");
    let mut engine = test_engine(&path);
    mine_for_the_next_cut(&mut engine);
    let receipt = receipt_for_current_head(&engine);
    let build = engine
        .build_receipt_candidate(CutTransitionProof::ordinary(), receipt.clone())
        .unwrap();
    assert_eq!(build.registrations().len(), 1);
    // The proposal names none of the blocks its availability receipt selects.
    let unannounced = envelope(
        &engine,
        build.candidate(),
        build.parent_precommit_receipt().clone(),
        build.transition_proof().clone(),
        Vec::new(),
        receipt,
    );
    let candidate_id = unannounced.candidate().id();
    let mut actor = actor(engine);
    let mut results = with_checks(&mut actor);

    actor
        .admit(ConsensusMessage::Proposal(Box::new(unannounced.clone())))
        .unwrap();
    let failed = results.blocking_recv().unwrap();
    assert!(failed.result.is_err());
    actor.finish_proposal_check(failed).unwrap();
    assert!(!actor.prepared.contains_key(&candidate_id));
    assert!(actor.deferred.is_empty());
    assert!(!actor.round().has_proposal_at(0));

    assert!(matches!(
        actor.admit(ConsensusMessage::Proposal(Box::new(unannounced))),
        Err(FinalityError::ProposalReplayFailed(_))
    ));
    assert_eq!(submitted(&actor), 1);

    drop(actor);
    let _ = std::fs::remove_dir_all(path);
}

#[test]
fn a_proposal_whose_blocks_are_missing_waits_deferred_without_a_new_replay() {
    let source_path = directory("proposal-check-missing-source");
    let follower_path = directory("proposal-check-missing-follower");
    let mut source = test_engine(&source_path);
    advance_with_receipt(&mut source);
    mine(&mut source, 2);
    let receipt = receipt_for_current_head(&source);
    let build = source
        .build_receipt_candidate(CutTransitionProof::ordinary(), receipt.clone())
        .unwrap();
    let unknown = envelope(
        &source,
        build.candidate(),
        build.parent_precommit_receipt().clone(),
        build.transition_proof().clone(),
        build
            .registrations()
            .iter()
            .map(|entry| entry.registered.block_id())
            .collect(),
        receipt,
    );
    let mut follower = test_engine(&follower_path);
    advance_with_receipt(&mut follower);
    let mut actor = actor(follower);
    let mut results = with_checks(&mut actor);

    actor
        .admit(ConsensusMessage::Proposal(Box::new(unknown)))
        .unwrap();
    let waiting = results.blocking_recv().unwrap();
    assert!(waiting.result.is_err());
    actor.finish_proposal_check(waiting).unwrap();
    assert_eq!(actor.deferred.len(), 1, "the proposal waits for its blocks");
    assert!(actor.checking.is_empty());
    assert!(actor.failed_checks.is_empty());
    assert_eq!(
        submitted(&actor),
        1,
        "no new replay before the blocks arrive"
    );

    drop(actor);
    drop(source);
    let _ = std::fs::remove_dir_all(source_path);
    let _ = std::fs::remove_dir_all(follower_path);
}

#[test]
fn a_proposal_waits_deferred_while_no_thread_takes_its_check() {
    let path = directory("proposal-check-stopped");
    let mut engine = test_engine(&path);
    let (proposal, _) = one_cut_in_two_views(&mut engine);
    let candidate_id = proposal.candidate().id();
    let mut actor = actor(engine);
    let (done, _results) = tokio::sync::mpsc::unbounded_channel();
    actor.proposal_checks = Some(ProposalChecks::stopped(done));
    let runs = proposal_runs();

    actor
        .admit(ConsensusMessage::Proposal(Box::new(proposal)))
        .unwrap();
    assert_eq!(proposal_runs(), runs, "the service never replays in place");
    assert!(!actor.prepared.contains_key(&candidate_id));
    assert!(!actor.round().has_proposal_at(0));
    assert_eq!(actor.deferred.len(), 1, "the proposal waits for a thread");
    assert!(actor.checks_waiting);

    drop(actor);
    let _ = std::fs::remove_dir_all(path);
}

#[test]
fn a_check_that_hangs_moves_to_a_new_thread_and_never_to_the_service() {
    let path = directory("proposal-check-hung");
    let mut engine = test_engine(&path);
    let (proposal, _) = one_cut_in_two_views(&mut engine);
    let candidate_id = proposal.candidate().id();
    let mut actor = actor(engine);
    let mut results = with_checks(&mut actor);
    let given_up = |actor: &FinalityActor| {
        actor
            .proposal_checks
            .as_ref()
            .map_or(0, ProposalChecks::given_up)
    };
    let runs = proposal_runs();
    hold_replays_of(candidate_id);

    actor
        .admit(ConsensusMessage::Proposal(Box::new(proposal)))
        .unwrap();
    assert_eq!(submitted(&actor), 1);
    std::thread::sleep(HUNG_AFTER + Duration::from_millis(200));
    actor.watch_proposal_checks();
    assert_eq!(given_up(&actor), 1);
    assert_eq!(
        submitted(&actor),
        2,
        "the deferred proposal went to the new thread"
    );

    // The new thread hangs on the same reads; no third thread starts while the first runs.
    std::thread::sleep(HUNG_AFTER + Duration::from_millis(200));
    actor.watch_proposal_checks();
    assert_eq!(given_up(&actor), 1);
    assert_eq!(submitted(&actor), 2);
    assert_eq!(proposal_runs(), runs, "the service never replays in place");

    release_replays_of(candidate_id);
    let checked = results.blocking_recv().unwrap();
    assert_eq!(
        checked.generation, 2,
        "the thread given up on reports nothing"
    );
    actor.finish_proposal_check(checked).unwrap();
    assert!(actor.prepared.contains_key(&candidate_id));
    assert!(actor.round().has_proposal_at(0));
    assert!(actor.checking.is_empty());

    drop(actor);
    let _ = std::fs::remove_dir_all(path);
}

#[test]
fn a_result_of_a_thread_given_up_on_counts_for_nothing() {
    let path = directory("proposal-check-generation");
    let mut engine = test_engine(&path);
    let (proposal, _) = one_cut_in_two_views(&mut engine);
    let candidate_id = proposal.candidate().id();
    let mut actor = actor(engine);
    let mut results = with_checks(&mut actor);

    actor
        .admit(ConsensusMessage::Proposal(Box::new(proposal)))
        .unwrap();
    let mut late = results.blocking_recv().unwrap();
    late.generation += 1;
    actor.finish_proposal_check(late).unwrap();
    assert!(!actor.prepared.contains_key(&candidate_id));
    assert_eq!(
        actor.checking.len(),
        1,
        "the check still waits for its own thread"
    );

    drop(actor);
    let _ = std::fs::remove_dir_all(path);
}

/// Both threads wait for the same store: no third thread starts, the service never replays in
/// place and signs nothing for the proposal, and the watchdog, which reads the threads on its own,
/// sees the stall it stops the process for. The restart itself runs in a process of its own in the
/// watchdog's tests.
#[test]
fn checks_that_hang_on_both_threads_stall_without_a_third_thread_or_a_vote() {
    let path = directory("proposal-check-stalled");
    let mut engine = test_engine(&path);
    let (proposal, _) = one_cut_in_two_views(&mut engine);
    let candidate_id = proposal.candidate().id();
    let body = proposal.proposal().body();
    let mut actor = actor(engine);
    let _results = with_checks(&mut actor);
    let chain = actor.chain().unwrap();
    let signed_before = chain
        .store()
        .validator_outbound_for_height_all(body.height())
        .unwrap()
        .len();
    let runs = proposal_runs();
    let health = actor.proposal_checks_health().unwrap();
    hold_replays_of(candidate_id);

    actor
        .admit(ConsensusMessage::Proposal(Box::new(proposal.clone())))
        .unwrap();
    std::thread::sleep(HUNG_AFTER + Duration::from_millis(200));
    actor.watch_proposal_checks();
    std::thread::sleep(HUNG_AFTER + Duration::from_millis(200));
    actor.watch_proposal_checks();
    std::thread::sleep(Duration::from_millis(400));
    actor.watch_proposal_checks();
    actor
        .admit(ConsensusMessage::Proposal(Box::new(proposal)))
        .unwrap();
    assert!(
        health
            .stalled_for()
            .is_some_and(|stalled| stalled >= Duration::from_millis(400)),
        "the watchdog sees the stall"
    );
    assert_eq!(
        actor
            .proposal_checks
            .as_ref()
            .map_or(0, ProposalChecks::given_up),
        1,
        "no third thread"
    );
    assert_eq!(proposal_runs(), runs, "the service never replays in place");
    assert!(!actor.round().has_proposal_at(0));
    let slot = VoteIntentSlot::new(
        body.protocol_version(),
        body.validator_set_id(),
        body.height(),
        body.view(),
        VotePhase::Prevote,
    );
    assert!(
        chain
            .store()
            .vote_intent(actor.seat.signer_index, slot)
            .unwrap()
            .is_none()
    );
    assert_eq!(
        chain
            .store()
            .validator_outbound_for_height_all(body.height())
            .unwrap()
            .len(),
        signed_before,
        "nothing was signed while the checks hung"
    );

    // The service's stop does not wait for the hung threads.
    let stopped = std::time::Instant::now();
    drop(actor);
    assert!(stopped.elapsed() < Duration::from_secs(5));
    release_replays_of(candidate_id);
    drop(chain);
    let _ = std::fs::remove_dir_all(path);
}
