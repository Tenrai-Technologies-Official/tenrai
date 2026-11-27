use super::*;
use crate::chain::engine::CommitteeSeat;
use crate::chain::engine::tests::directory;
use crate::chain::finality::tests::view_progress::{
    signed_progress_vote, weighted_actor, weighted_vote,
};
use crate::p2p::consensus::ConsensusMessage;
use std::sync::Arc;
use tenrai_auth::MlDsa65KeygenSeed;
use tenrai_primitives::Hash384;
use tenrai_traidag::nil_value;

fn pacemaker_for(actor: &FinalityActor) -> Pacemaker {
    let mut clock = Pacemaker::new(actor.config, actor.position().0);
    clock.waits.prevote_timeout = Duration::from_secs(4);
    clock.waits.precommit_timeout = Duration::from_secs(5);
    clock.follow_height(actor.position().0);
    clock
}

#[test]
fn a_local_vote_and_partial_power_never_arm_a_vote_wait() {
    let path = directory("finality-no-quorum-clock");
    let (mut actor, signers) = weighted_actor(&path);
    actor.on_proposal_timeout_with_finality(false).unwrap();
    let mut clock = pacemaker_for(&actor);
    clock.observe(&actor).unwrap();
    assert!(matches!(clock.phase, PacemakerPhase::Prevote));
    assert!(clock.prevote_wait.is_none());
    let ahead = Instant::now() + Duration::from_secs(120);
    assert!(clock.active_wait().is_none());
    assert!(!clock.timed_out());
    assert!(
        clock.next_wake() <= ahead,
        "an unarmed wait still uses bounded native timer slices"
    );
    // Another authentic signature for the existing signer cannot add weight.
    let same = weighted_vote(&actor, &signers[0], VotePhase::Prevote, nil_value());
    assert!(actor.admit(ConsensusMessage::Vote(same)).is_err());
    clock.observe(&actor).unwrap();
    assert!(clock.prevote_wait.is_none());
    drop(actor);
    let _ = std::fs::remove_dir_all(path);
}

#[test]
fn the_first_late_quorum_gets_a_full_wait_and_duplicates_do_not_reset_it() {
    let path = directory("finality-full-late-quorum-clock");
    let (mut actor, signers) = weighted_actor(&path);
    actor.on_proposal_timeout_with_finality(false).unwrap();
    let mut clock = pacemaker_for(&actor);
    clock.observe(&actor).unwrap();
    // A proposal timer from long before the quorum must not become the new phase's deadline.
    clock.proposal_wait.end_early(Instant::now());
    actor
        .admit(ConsensusMessage::Vote(weighted_vote(
            &actor,
            &signers[1],
            VotePhase::Prevote,
            Hash384([91; 48]),
        )))
        .unwrap();
    let before = Instant::now();
    assert!(matches!(
        clock.elapsed(&mut actor).unwrap(),
        FinalityProgress::Pending
    ));
    let wait = clock.prevote_wait.unwrap();
    assert!(wait.remaining(before) >= Duration::from_secs(4));
    assert!(!actor.round().has_local_vote(VotePhase::Precommit));
    let original_wake = wait.next_wake(before);
    clock.observe(&actor).unwrap();
    assert_eq!(clock.prevote_wait.unwrap().next_wake(before), original_wake);
    // The prevote deadline permits one nil precommit.
    // Arm the precommit timer only after an authenticated precommit quorum.
    clock
        .prevote_wait
        .as_mut()
        .unwrap()
        .end_early(Instant::now());
    clock.elapsed(&mut actor).unwrap();
    assert!(actor.round().has_local_vote(VotePhase::Precommit));
    assert!(clock.precommit_wait.is_none());
    actor
        .admit(ConsensusMessage::Vote(weighted_vote(
            &actor,
            &signers[1],
            VotePhase::Precommit,
            Hash384([92; 48]),
        )))
        .unwrap();
    let before = Instant::now();
    clock.elapsed(&mut actor).unwrap();
    assert!(clock.precommit_wait.unwrap().remaining(before) >= Duration::from_secs(5));
    assert_eq!(
        actor.round().view(),
        0,
        "an old phase's wake cannot expire a new quorum wait"
    );
    drop(actor);
    let _ = std::fs::remove_dir_all(path);
}

#[test]
fn distant_view_progress_yields_after_one_bounded_schedule_jump_per_dispatch() {
    let path = directory("finality-service-bounded-view-progress");
    let (actor, signers) = weighted_actor(&path);
    let config = actor.config;
    let node = NodeHost::new(Arc::clone(&actor.engine));
    let local = CommitteeSeat {
        signer_index: signers[0].signer_index,
        seed: MlDsa65KeygenSeed::from_bytes(*signers[0].seed.as_bytes()),
    };
    let mut service = attach_finality_service(node.clone(), local, config).unwrap();
    service.actor = actor;
    for signer in &signers[1..] {
        let vote = signed_progress_vote(&service.actor, signer, 1_000);
        service.actor.admit(ConsensusMessage::Vote(vote)).unwrap();
    }
    let mut clock = Pacemaker::new(config, service.actor.position().0);
    let mut paused = false;
    assert!(
        service
            .drive_if_storage_ready(&mut clock, &mut paused)
            .unwrap()
    );
    assert_eq!(
        service.actor.round().view(),
        crate::chain::finality::MAX_VIEW_JOIN_STEPS_PER_TURN
    );
    assert_eq!(service.actor.view_join_target().unwrap(), Some(1_000));
    assert!(service.actor.deferred.is_empty());
    drop(service);
    drop(node);
    let _ = std::fs::remove_dir_all(path);
}

#[test]
fn real_vote_ingress_uses_one_shared_view_jump_budget() {
    use crate::p2p::consensus::{ConsensusEvent, ConsensusIngressTicket};
    let path = directory("finality-ingress-shared-view-budget");
    let (actor, signers) = weighted_actor(&path);
    let config = actor.config;
    let node = NodeHost::new(Arc::clone(&actor.engine));
    let local = CommitteeSeat {
        signer_index: signers[0].signer_index,
        seed: MlDsa65KeygenSeed::from_bytes(*signers[0].seed.as_bytes()),
    };
    let mut service = attach_finality_service(node.clone(), local, config).unwrap();
    service.actor = actor;
    let mut clock = Pacemaker::new(config, service.actor.position().0);
    let mut paused = false;
    for signer in &signers[1..] {
        let vote = signed_progress_vote(&service.actor, signer, 1_000);
        let before = service.actor.round().view();
        service
            .handle_inbound(
                ConsensusEvent {
                    ticket: ConsensusIngressTicket::from_sequence(
                        u64::from(signer.signer_index) + 1,
                    ),
                    message: ConsensusMessage::Vote(vote),
                },
                &mut clock,
                &mut paused,
            )
            .unwrap();
        assert!(
            service.actor.round().view() - before
                <= crate::chain::finality::MAX_VIEW_JOIN_STEPS_PER_TURN
        );
    }
    assert_eq!(
        service.actor.round().view(),
        crate::chain::finality::MAX_VIEW_JOIN_STEPS_PER_TURN
    );
    assert_eq!(service.actor.view_join_target().unwrap(), Some(1_000));
    drop(service);
    drop(node);
    let _ = std::fs::remove_dir_all(path);
}
