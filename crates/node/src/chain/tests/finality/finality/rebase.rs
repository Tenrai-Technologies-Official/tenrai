use super::*;
use crate::chain::engine::EngineLock;

#[test]
fn an_external_cut_rebases_the_actor_before_the_next_round() {
    let path = directory("finality-external-rebase");
    let engine = Arc::new(EngineLock::new(test_engine(&path)));
    let config = FinalityConfig::for_rules(engine.read().unwrap().chain().rules()).unwrap();
    let mut actor = FinalityActor::new(Arc::clone(&engine), seats().remove(0), config).unwrap();
    let initial_height = actor.round().context().height();
    advance_nil_round(&mut actor, false);
    assert_eq!(actor.round().view(), 1);

    let node = NodeHost::new(engine);
    let head = node.produce().unwrap();
    assert_eq!(head.height(), initial_height);

    assert!(actor.reconcile_head().unwrap());
    assert_eq!(actor.round().context().height(), head.height() + 1);
    assert_eq!(actor.round().view(), 0);
    assert!(!actor.reconcile_head().unwrap());
    assert_eq!(node.head().unwrap(), head);

    drop(actor);
    drop(node);
    let _ = std::fs::remove_dir_all(path);
}

#[tokio::test]
async fn finality_inbox_is_bound_before_its_task_is_scheduled() {
    let path = directory("finality-attach");
    let engine = test_engine(&path);
    let config = FinalityConfig::for_rules(engine.chain().rules()).unwrap();
    let node = NodeHost::new(Arc::new(EngineLock::new(engine)));

    let service = attach_finality_service(node.clone(), seats().remove(0), config).unwrap();
    assert!(node.take_consensus_inbox().is_none());

    let task = service.spawn().unwrap();
    task.abort();
    let _ = task.await;
    drop(node);
    let _ = std::fs::remove_dir_all(path);
}

fn holds_no_certificate(actor: &FinalityActor) -> bool {
    actor
        .pending_outbound
        .iter()
        .all(|message| !matches!(message, ConsensusMessage::Certificate(_)))
}

#[test]
fn a_finalized_certificate_stays_with_this_validator() {
    let path = directory("finality-certificate-stays");
    let engine = test_engine(&path);
    let proposal = empty_envelope(&engine);
    let candidate = proposal.candidate();
    let mut actor = actor(engine);

    actor
        .admit(ConsensusMessage::Proposal(Box::new(proposal)))
        .unwrap();
    actor
        .admit(ConsensusMessage::Certificate(certificate(candidate)))
        .unwrap();
    assert!(matches!(
        actor.drive().unwrap(),
        FinalityProgress::Finalized(_)
    ));
    assert!(holds_no_certificate(&actor));

    drop(actor);
    let _ = std::fs::remove_dir_all(path);
}

/// A finalized cut is announced as its install returned it, which is the cut the store serves.
#[test]
fn an_installed_cut_is_announced_as_the_store_serves_it() {
    let path = directory("finality-installed-cut");
    let engine = test_engine(&path);
    let proposal = empty_envelope(&engine);
    let candidate = proposal.candidate();
    let mut actor = actor(engine);

    actor
        .admit(ConsensusMessage::Proposal(Box::new(proposal)))
        .unwrap();
    actor
        .admit(ConsensusMessage::Certificate(certificate(candidate)))
        .unwrap();
    let FinalityProgress::Finalized(head) = actor.drive().unwrap() else {
        panic!("the certified cut installs");
    };
    let announced = actor
        .take_installed_cut(head)
        .expect("the install keeps its announcement");
    let chain = actor.chain().unwrap();
    let stored = chain
        .store()
        .servable_historical_cut(chain.genesis(), chain.rules(), head.height())
        .unwrap()
        .expect("the store serves the installed cut");
    assert_eq!(announced.candidate, stored.candidate);
    assert_eq!(announced.certificate, stored.certificate);
    assert_eq!(
        announced.parent_precommit_receipt,
        stored.parent_precommit_receipt
    );
    assert_eq!(announced.transition_proof, stored.transition_proof);
    assert_eq!(announced.registrations, stored.registrations);
    assert_eq!(announced.availability_receipt, stored.availability_receipt);
    assert!(
        actor.take_installed_cut(head).is_none(),
        "a cut is announced once"
    );

    drop(chain);
    drop(actor);
    let _ = std::fs::remove_dir_all(path);
}

/// Two validators that install the same certified cut a second apart hold the same head, and
/// with it the same state root: the time of an install is no input to the state.
#[test]
fn a_certified_cut_installed_at_different_times_leaves_the_same_state() {
    let paths = [
        directory("finality-install-time-early"),
        directory("finality-install-time-late"),
    ];
    let mut actors = paths
        .iter()
        .map(|path| actor(test_engine(path)))
        .collect::<Vec<_>>();
    let proposal = {
        let engine = actors[0].engine.read().unwrap();
        empty_envelope(&engine)
    };
    let candidate = proposal.candidate();

    let mut heads = Vec::new();
    for actor in &mut actors {
        actor
            .admit(ConsensusMessage::Proposal(Box::new(proposal.clone())))
            .unwrap();
        actor
            .admit(ConsensusMessage::Certificate(certificate(candidate)))
            .unwrap();
        let FinalityProgress::Finalized(head) = actor.drive().unwrap() else {
            panic!("the certified cut installs");
        };
        heads.push(head);
        std::thread::sleep(std::time::Duration::from_millis(1_100));
    }
    assert_eq!(heads[0], heads[1]);
    let stored = actors
        .iter()
        .map(|actor| {
            let chain = actor.chain().unwrap();
            let cut = chain
                .store()
                .servable_historical_cut(chain.genesis(), chain.rules(), heads[0].height())
                .unwrap()
                .expect("both serve the installed cut");
            (cut.candidate, cut.certificate, cut.availability_receipt)
        })
        .collect::<Vec<_>>();
    assert_eq!(stored[0], stored[1]);

    drop(actors);
    for path in paths {
        let _ = std::fs::remove_dir_all(path);
    }
}

/// One validator checks the availability records of the proposal while the votes run, the
/// other at the install: both install the same cut and keep the same records.
#[test]
fn availability_records_checked_ahead_install_the_same_cut() {
    let paths = [
        directory("finality-availability-ahead"),
        directory("finality-availability-at-install"),
    ];
    let mut actors = paths
        .iter()
        .map(|path| actor(test_engine(path)))
        .collect::<Vec<_>>();
    let proposal = {
        let engine = actors[0].engine.read().unwrap();
        empty_envelope(&engine)
    };
    let candidate = proposal.candidate();
    for actor in &mut actors {
        actor
            .admit(ConsensusMessage::Proposal(Box::new(proposal.clone())))
            .unwrap();
    }

    let (precheck, next_prefix) = actors[0]
        .next_install_precheck()
        .expect("the prepared proposal is checked ahead");
    assert!(precheck.run().unwrap(), "the head did not move");
    let next_prefix = next_prefix.expect("the next cut's prefix runs before the install");
    assert!(next_prefix.before_install());
    assert!(
        next_prefix.precompute().unwrap(),
        "it ran on the proposal's new state"
    );
    assert!(
        actors[0]
            .prechecked_availability
            .lock()
            .unwrap()
            .as_ref()
            .is_some_and(|checked| checked.candidate() == candidate)
    );

    let mut heads = Vec::new();
    for actor in &mut actors {
        actor
            .admit(ConsensusMessage::Certificate(certificate(candidate)))
            .unwrap();
        let FinalityProgress::Finalized(head) = actor.drive().unwrap() else {
            panic!("the certified cut installs");
        };
        heads.push(head);
    }
    assert!(
        actors[0].prechecked_availability.lock().unwrap().is_none(),
        "the install took the checked records"
    );
    assert_eq!(heads[0], heads[1]);

    // The next cut is the same whether its prefix ran before the install or after it.
    let runs = PREFIX_RUNS.with(std::cell::Cell::get);
    let next = actors
        .iter()
        .map(|actor| empty_envelope(&actor.engine.read().unwrap()).candidate())
        .collect::<Vec<_>>();
    assert_eq!(
        PREFIX_RUNS.with(std::cell::Cell::get),
        runs + 1,
        "only the validator without the prefix ran it"
    );
    assert_eq!(next[0], next[1]);
    let stored = actors
        .iter()
        .map(|actor| {
            let chain = actor.chain().unwrap();
            let cut = chain
                .store()
                .servable_historical_cut(chain.genesis(), chain.rules(), heads[0].height())
                .unwrap()
                .expect("both serve the installed cut");
            (
                cut.candidate,
                cut.certificate,
                cut.registrations,
                cut.availability_receipt,
            )
        })
        .collect::<Vec<_>>();
    assert_eq!(stored[0], stored[1]);

    drop(actors);
    for path in paths {
        let _ = std::fs::remove_dir_all(path);
    }
}

#[test]
fn a_certificate_kept_through_a_crash_completes_the_height_without_being_sent() {
    let path = directory("finality-kept-certificate");
    let before = {
        let actor = &mut actor(test_engine(&path));
        let before = actor
            .engine
            .read()
            .unwrap()
            .chain()
            .finalized_head()
            .unwrap();
        assert_eq!(
            actor.drive_with_finality(false).unwrap(),
            FinalityProgress::Pending
        );
        let certificate = actor
            .round()
            .pending_finality_certificate()
            .unwrap()
            .unwrap();
        let body = certificate.body();
        let message = ConsensusMessage::Certificate(certificate);
        let outbound = ValidatorOutboundMessage::new(
            ValidatorOutboundClass::Certificate,
            body.chain_id(),
            body.height(),
            body.view(),
            validator_certificate_outbound_id(body),
            message.encode().unwrap(),
        )
        .unwrap();
        actor
            .chain()
            .unwrap()
            .store()
            .record_certified_outbound(body, outbound)
            .unwrap();
        before
    };

    let mut restored = reopened_actor(&path);
    assert!(holds_no_certificate(&restored));
    assert!(matches!(
        restored.drive().unwrap(),
        FinalityProgress::Finalized(head) if head.height() == before.height() + 1
    ));

    drop(restored);
    let _ = std::fs::remove_dir_all(path);
}

/// A validator that restarts behind the chain restores the round it signed a proposal in, and the
/// sync may install that height from another validator first. The proposal then no longer follows
/// the head; the actor goes on at the next height instead of ending the finality service.
#[test]
fn a_height_the_sync_installs_before_the_restore_moves_the_round_on() {
    let path = directory("finality-restore-behind-sync");
    let producer_path = directory("finality-restore-behind-sync-producer");
    {
        let signer = &mut actor(test_engine(&path));
        assert_eq!(
            signer.drive_with_finality(false).unwrap(),
            FinalityProgress::Pending
        );
    }
    let mut restored = actor(test_engine(&path));
    let height = restored.round().context().height();
    let mut producer = test_engine(&producer_path);
    let produced = advance_with_receipt(&mut producer);
    restored
        .engine
        .write()
        .unwrap()
        .apply_certified_cut(produced.payload)
        .unwrap();
    let head = restored.chain().unwrap().finalized_head().unwrap();
    assert_eq!(head.height(), height);

    restored.restore_outbox().unwrap();
    assert_eq!(restored.round().context().height(), height + 1);
    assert!(!restored.reconcile_head().unwrap());

    drop(restored);
    drop(producer);
    let _ = std::fs::remove_dir_all(path);
    let _ = std::fs::remove_dir_all(producer_path);
}
