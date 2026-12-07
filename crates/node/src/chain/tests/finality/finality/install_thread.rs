use super::*;

#[test]
fn a_certified_cut_installs_on_its_own_thread_before_the_next_height_opens() {
    let path = directory("finality-installer");
    let engine = test_engine(&path);
    let before = engine.chain().finalized_head().unwrap();
    let proposal = empty_envelope(&engine);
    let candidate = proposal.candidate();
    let mut actor = actor(engine);
    let (done, mut installs) = tokio::sync::mpsc::unbounded_channel();
    actor.attach_installer(done);

    actor
        .admit(ConsensusMessage::Proposal(Box::new(proposal.clone())))
        .unwrap();
    actor
        .admit(ConsensusMessage::Certificate(certificate(candidate)))
        .unwrap();
    assert_eq!(actor.drive().unwrap(), FinalityProgress::Pending);
    assert!(actor.is_installing());
    let height = before.height() + 1;
    assert_eq!(actor.position().0, height);

    assert_eq!(actor.drive().unwrap(), FinalityProgress::Pending);
    assert_eq!(
        actor.on_proposal_timeout().unwrap(),
        FinalityProgress::Pending
    );
    assert_eq!(
        actor.on_prevote_timeout().unwrap(),
        FinalityProgress::Pending
    );
    assert_eq!(
        actor.on_precommit_timeout_with_finality(true).unwrap(),
        FinalityProgress::Pending
    );
    assert!(
        !actor
            .admit_for_ingress(ConsensusMessage::Proposal(Box::new(proposal)))
            .unwrap(),
        "the relay can retry a proposal discarded during install"
    );
    assert!(
        actor.prepared.is_empty(),
        "a proposal of the decided height is not prepared again"
    );
    assert!(actor.next_install_precheck().is_none());
    assert_eq!(actor.view_join_target().unwrap(), None);
    assert!(!actor.reconcile_head().unwrap());
    assert_eq!(actor.position().0, height);

    let result = installs
        .blocking_recv()
        .expect("the installer reports the install");
    let FinalityProgress::Finalized(head) = actor.finish_install(result).unwrap() else {
        panic!("the certified cut installs");
    };
    assert_eq!(head.height(), height);
    assert!(!actor.is_installing());
    assert_eq!(actor.position(), (height + 1, 0));
    assert_eq!(
        actor
            .engine
            .read()
            .unwrap()
            .chain()
            .finalized_head()
            .unwrap(),
        head
    );
    assert!(actor.take_installed_cut(head).is_some());

    drop(actor);
    let _ = std::fs::remove_dir_all(path);
}

#[test]
fn a_cancelled_install_leaves_the_durable_head_unchanged() {
    let path = directory("finality-installer-cancelled");
    let engine = test_engine(&path);
    let before = engine.chain().finalized_head().unwrap();
    let proposal = empty_envelope(&engine);
    let candidate = proposal.candidate();
    let mut actor = actor(engine);
    let (done, mut installs) = tokio::sync::mpsc::unbounded_channel();
    actor.attach_installer(done);
    actor
        .admit(ConsensusMessage::Proposal(Box::new(proposal)))
        .unwrap();
    actor
        .admit(ConsensusMessage::Certificate(certificate(candidate)))
        .unwrap();

    let shared = actor.engine.clone();
    let reader = shared.read().unwrap();
    assert_eq!(actor.drive().unwrap(), FinalityProgress::Pending);
    actor.installing.as_ref().unwrap().cancel();
    drop(reader);
    assert!(matches!(
        actor.finish_install(installs.blocking_recv().unwrap()),
        Err(FinalityError::ConflictingCertifiedCut)
    ));
    let chain = actor.chain().unwrap();
    assert_eq!(chain.finalized_head().unwrap(), before);
    assert!(
        chain
            .store()
            .validator_outbound_for_height_all(before.height() + 1)
            .unwrap()
            .iter()
            .all(|entry| {
                entry.message().class()
                    != tenrai_traidag_storage::ValidatorOutboundClass::Certificate
            })
    );

    drop((actor, shared, chain));
    let _ = std::fs::remove_dir_all(path);
}

#[test]
fn the_installer_thread_and_the_service_thread_install_the_same_cut() {
    let paths = [
        directory("finality-installer-thread"),
        directory("finality-installer-inline"),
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
    let (done, mut installs) = tokio::sync::mpsc::unbounded_channel();
    actors[0].attach_installer(done);
    for actor in &mut actors {
        actor
            .admit(ConsensusMessage::Proposal(Box::new(proposal.clone())))
            .unwrap();
        actor
            .admit(ConsensusMessage::Certificate(certificate(candidate)))
            .unwrap();
    }
    assert_eq!(actors[0].drive().unwrap(), FinalityProgress::Pending);
    let FinalityProgress::Finalized(threaded) = actors[0]
        .finish_install(installs.blocking_recv().unwrap())
        .unwrap()
    else {
        panic!("the installer installs the cut");
    };
    let FinalityProgress::Finalized(inline) = actors[1].drive().unwrap() else {
        panic!("the service thread installs the cut");
    };
    assert_eq!(threaded, inline);
    let stored = actors
        .iter()
        .map(|actor| {
            let chain = actor.chain().unwrap();
            let cut = chain
                .store()
                .servable_historical_cut(chain.genesis(), chain.rules(), threaded.height())
                .unwrap()
                .expect("both serve the installed cut");
            (cut.candidate, cut.certificate, cut.registrations)
        })
        .collect::<Vec<_>>();
    assert_eq!(stored[0], stored[1]);

    drop(actors);
    for path in paths {
        let _ = std::fs::remove_dir_all(path);
    }
}

#[test]
fn the_worker_checks_a_proposal_and_runs_the_next_prefix_side_by_side() {
    let path = directory("finality-precheck-alongside");
    let engine = test_engine(&path);
    let proposal = empty_envelope(&engine);
    let candidate = proposal.candidate();
    let mut actor = actor(engine);
    actor
        .admit(ConsensusMessage::Proposal(Box::new(proposal)))
        .unwrap();
    let (precheck, next_prefix) = actor
        .next_install_precheck()
        .expect("the prepared proposal is checked ahead");
    assert!(
        next_prefix
            .as_ref()
            .is_some_and(crate::chain::engine::prefix::PrefixRun::before_install)
    );

    let worker = PrefixWorker::start();
    worker.request_precheck(precheck, next_prefix);
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(60);
    while actor.prechecked_availability.lock().unwrap().is_none() {
        assert!(
            std::time::Instant::now() < deadline,
            "the worker never checked the proposal"
        );
        std::thread::sleep(std::time::Duration::from_millis(10));
    }
    drop(worker);

    actor
        .admit(ConsensusMessage::Certificate(certificate(candidate)))
        .unwrap();
    assert!(matches!(
        actor.drive().unwrap(),
        FinalityProgress::Finalized(_)
    ));
    let runs = PREFIX_RUNS.with(std::cell::Cell::get);
    let _ = empty_envelope(&actor.engine.read().unwrap());
    assert_eq!(
        PREFIX_RUNS.with(std::cell::Cell::get),
        runs,
        "the build took the prefix the worker ran"
    );

    drop(actor);
    let _ = std::fs::remove_dir_all(path);
}

#[test]
fn sync_can_install_a_locally_prepared_cut() {
    let path = directory("finality-installable-certificate");
    let engine = test_engine(&path);
    let proposal = empty_envelope(&engine);
    let candidate = proposal.candidate();
    let mut actor = actor(engine);
    actor
        .admit(ConsensusMessage::Certificate(certificate(candidate)))
        .unwrap();
    assert_eq!(
        actor.install_current_certificate().unwrap(),
        FinalityProgress::Pending
    );
    assert!(!actor.is_installing());
    actor
        .admit(ConsensusMessage::Proposal(Box::new(proposal)))
        .unwrap();
    let (done, mut installs) = tokio::sync::mpsc::unbounded_channel();
    actor.attach_installer(done);
    assert_eq!(
        actor.install_current_certificate().unwrap(),
        FinalityProgress::Pending
    );
    assert!(actor.is_installing());
    assert!(matches!(
        actor.finish_install(installs.blocking_recv().unwrap()),
        Ok(FinalityProgress::Finalized(_))
    ));

    drop(actor);
    let _ = std::fs::remove_dir_all(path);
}
