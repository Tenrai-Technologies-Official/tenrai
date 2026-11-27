use super::*;
use crate::chain::{
    engine::CutEngineError,
    mempool::MempoolError,
    restart_tests::{funded_manifest, reopen_with_manifest, signed_payment},
    transaction_admission::TransactionAdmissionError,
};
use crate::p2p::host::HostError;
use crate::p2p::swarm::{
    inventory::InventoryId,
    relay::{FetchReadiness, RelayFetch},
    work::LiveTransactionsOutcome,
};
use std::time::{Duration, Instant};
use tenrai_primitives::{NativeBranch, NativeLock, SpendLock};
use tenrai_traidag::{PaymentError, WireTransaction, Witness};

fn complete(
    fixture: &Fixture,
    swarm: &mut Swarm<Behaviour>,
    runner: &mut RunnerState,
    peer: PeerId,
    id: Hash384,
    result: Result<Hash384, HostError>,
) {
    assert!(
        runner
            .sessions
            .get_mut(&peer)
            .unwrap()
            .start_transaction_admission()
    );
    handle_completion(
        &fixture.node,
        swarm,
        runner,
        &queues(),
        WorkCompletion::LiveTransactions {
            peer,
            session_generation: 1,
            requested: vec![id],
            result: Ok(LiveTransactionsOutcome {
                missing: Vec::new(),
                results: vec![(id, result)],
                took: Duration::ZERO,
            }),
        },
    );
    assert_eq!(
        runner.sessions.get(&peer).unwrap().transaction_admissions(),
        0
    );
}

fn request_from(runner: &mut RunnerState, peer: PeerId, id: Hash384) {
    let now = Instant::now();
    runner
        .relay
        .observe_remote(peer, InventoryId::Transaction(id), now);
    assert!(runner.relay.reserve_fetch(
        &RelayFetch::Transactions {
            peer,
            ids: vec![id]
        },
        now
    ));
}

fn assert_known(runner: &mut RunnerState, id: Hash384) {
    // A mere in-flight request expires after 15 s; a validated Known entry still suppresses refetch.
    let after_request = Instant::now() + Duration::from_secs(20);
    runner.relay.observe_remote(
        PeerId::random(),
        InventoryId::Transaction(id),
        after_request,
    );
    assert!(
        runner
            .relay
            .next_fetch(after_request, |_, _| FetchReadiness::Ready)
            .is_none()
    );
}

#[test]
fn an_unverified_higher_mass_witness_cannot_hide_the_valid_signed_transaction() {
    let _guard = ENGINE_FIXTURE_LOCK.lock().unwrap();
    let funding = funded_manifest();
    let path = directory("runner-transaction-witness-retry");
    let mut engine = reopen_with_manifest(&path, &funding.manifest).unwrap();
    engine.advance().unwrap();
    let valid = signed_payment(&engine, funding.outpoint, funding.amount, &funding.owner);
    let rules = engine.chain().rules().genesis().execution_rules();
    let alternate = WireTransaction::new(
        valid.body().clone(),
        vec![
            Witness::native(
                NativeLock::Timelock {
                    owner: SpendLock::for_mldsa65(funding.owner.public_key().as_bytes()),
                    not_before_height: 1,
                },
                NativeBranch::Claim,
                Vec::new(),
                funding.owner.public_key().to_bytes(),
                [0; tenrai_traidag::MLDSA65_SIGNATURE_BYTES],
            )
            .unwrap(),
        ],
        rules.ledger().transaction_limits(),
    )
    .unwrap();
    assert_eq!(alternate.transaction_id(), valid.transaction_id());
    assert_ne!(alternate.witness_id(), valid.witness_id());
    assert!(
        rules.ledger().mass_rules().mass(&alternate).unwrap()
            > rules.ledger().mass_rules().mass(&valid).unwrap()
    );
    let fixture = Fixture {
        node: NodeHost::new(Arc::new(EngineLock::new(engine))),
        cuts: Vec::new(),
        path,
    };
    let mut swarm = swarm(&fixture.node);
    let mut runner = state(&fixture.node, &fixture.path, *swarm.local_peer_id());
    let first = PeerId::random();
    let second = PeerId::random();
    for peer in [first, second] {
        runner.sessions.insert(
            peer,
            authenticated_session(&fixture, 1, 1).with_generation(1),
        );
    }
    let id = valid.transaction_id();
    request_from(&mut runner, first, id);
    runner
        .relay
        .observe_remote(second, InventoryId::Transaction(id), Instant::now());
    let refused = fixture
        .node
        .submit_transaction_bytes(&alternate.canonical_bytes());
    assert!(
        matches!(
            &refused,
            Err(HostError::Engine(CutEngineError::TransactionAdmission(
                TransactionAdmissionError::Payment(PaymentError::FeeTooLow)
            )))
        ),
        "the alternate must reach the pre-authorization fee check: {refused:?}"
    );
    assert!(fixture.node.transaction_bytes(id).unwrap().is_none());
    complete(&fixture, &mut swarm, &mut runner, first, id, refused);

    let fetch = runner
        .relay
        .next_fetch(Instant::now(), |_, _| FetchReadiness::Ready)
        .unwrap();
    assert!(
        matches!(&fetch, RelayFetch::Transactions { peer, ids } if *peer == second && ids == &vec![id])
    );
    assert!(runner.relay.reserve_fetch(&fetch, Instant::now()));
    let accepted = fixture
        .node
        .submit_transaction_bytes(&valid.canonical_bytes());
    assert_eq!(accepted.as_ref().unwrap(), &id);
    complete(&fixture, &mut swarm, &mut runner, second, id, accepted);
    assert_known(&mut runner, id);
    assert_eq!(
        fixture.node.transaction_bytes(id).unwrap(),
        Some(valid.canonical_bytes())
    );

    // A duplicate is known because the genuine body is actually held, even when this copy's witness differs.
    runner.relay = RelayState::new();
    let duplicate_peer = PeerId::random();
    runner.sessions.insert(
        duplicate_peer,
        authenticated_session(&fixture, 1, 3).with_generation(1),
    );
    request_from(&mut runner, duplicate_peer, id);
    let duplicate = fixture
        .node
        .submit_transaction_bytes(&alternate.canonical_bytes());
    assert!(matches!(
        &duplicate,
        Err(HostError::Mempool(MempoolError::Duplicate))
    ));
    complete(
        &fixture,
        &mut swarm,
        &mut runner,
        duplicate_peer,
        id,
        duplicate,
    );
    assert_known(&mut runner, id);
    assert_eq!(
        fixture.node.transaction_bytes(id).unwrap(),
        Some(valid.canonical_bytes())
    );
    drop(runner);
    drop(swarm);
    fixture.close();
}

#[test]
fn local_pool_rejections_back_off_one_provider_without_hiding_other_witnesses() {
    let _guard = ENGINE_FIXTURE_LOCK.lock().unwrap();
    let fixture = Fixture::new("runner-pool-policy-retry");
    let mut swarm = swarm(&fixture.node);
    let mut runner = state(&fixture.node, &fixture.path, *swarm.local_peer_id());
    let first = PeerId::random();
    let second = PeerId::random();
    for peer in [first, second] {
        runner.sessions.insert(
            peer,
            authenticated_session(&fixture, 0, 1).with_generation(1),
        );
    }
    // These are real completion-policy tests; the host's fee/signature path is exercised above.
    for (index, error) in [
        MempoolError::Full,
        MempoolError::WireCapacity,
        MempoolError::MassCapacity,
        MempoolError::TransactionFit,
        MempoolError::InputConflict,
        MempoolError::StatefulCapacity,
        MempoolError::TemplateScheduler,
        MempoolError::FeeMassMismatch,
        MempoolError::ZeroMass,
        MempoolError::AccountingOverflow,
    ]
    .into_iter()
    .enumerate()
    {
        let id = Hash384([u8::try_from(index + 1).unwrap(); 48]);
        request_from(&mut runner, first, id);
        runner
            .relay
            .observe_remote(second, InventoryId::Transaction(id), Instant::now());
        complete(
            &fixture,
            &mut swarm,
            &mut runner,
            first,
            id,
            Err(HostError::Mempool(error)),
        );

        assert!(
            runner.sessions.contains_key(&first),
            "local policy does not accuse the provider"
        );
        let fetch = runner
            .relay
            .next_fetch(Instant::now(), |_, _| FetchReadiness::Ready)
            .unwrap();
        assert!(
            matches!(&fetch, RelayFetch::Transactions { peer, ids } if *peer == second && ids == &vec![id])
        );
        assert!(runner.relay.reserve_fetch(&fetch, Instant::now()));
        // Finish this synthetic policy case before the next independent inventory item.
        complete(&fixture, &mut swarm, &mut runner, second, id, Ok(id));
    }
    drop(runner);
    drop(swarm);
    fixture.close();
}
