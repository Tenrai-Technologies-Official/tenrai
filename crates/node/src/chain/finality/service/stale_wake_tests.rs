use super::*;
use crate::chain::engine::{
    EngineLock,
    tests::{directory, engine, seats},
};
use std::sync::Arc;
use tenrai_traidag::VotePhase;
use tenrai_traidag_storage::ValidatorOutboundClass;

#[test]
fn an_expired_old_proposal_wake_cannot_vote_nil_at_a_new_publicly_installed_height() {
    let path = directory("finality-stale-public-sync-wake");
    let engine = engine(&path);
    let config = FinalityConfig::for_rules(engine.chain().rules()).unwrap();
    let node = NodeHost::new(Arc::new(EngineLock::new(engine)));
    let mut service = attach_finality_service(node.clone(), seats().remove(0), config).unwrap();
    let mut clock = Pacemaker::new(config, service.actor.position().0);
    service.reconcile_cut_feed(&mut clock, false).unwrap();
    let old = service.actor.position();
    clock.proposal_wait.end_early(Instant::now());
    assert!(clock.timed_out());
    let installed = node.produce().unwrap();
    assert_eq!(installed.height(), old.0);
    assert_eq!(
        service.actor.position(),
        old,
        "the service has not processed its cut-feed notice"
    );
    let started = Instant::now();
    assert!(matches!(
        clock.elapsed(&mut service.actor).unwrap(),
        FinalityProgress::Pending
    ));
    assert_eq!(service.actor.position(), (installed.height() + 1, 0));
    assert!(!service.actor.round().has_local_vote(VotePhase::Prevote));
    assert!(!service.actor.round().has_local_vote(VotePhase::Precommit));
    let entries = service
        .actor
        .chain()
        .unwrap()
        .store()
        .validator_outbound_for_height_all(installed.height() + 1)
        .unwrap();
    assert!(
        entries
            .iter()
            .all(|entry| entry.message().class() != ValidatorOutboundClass::Vote),
        "an old wake cannot create a nil vote for the new height"
    );
    assert_eq!(clock.height, installed.height() + 1);
    assert!(
        clock.proposal_wait.remaining(started)
            >= config.waits(installed.height() + 1).proposal_timeout
    );
    assert!(
        !clock.timed_out(),
        "the new round receives its full proposal wait"
    );
    drop(service);
    drop(node);
    let _ = std::fs::remove_dir_all(path);
}
