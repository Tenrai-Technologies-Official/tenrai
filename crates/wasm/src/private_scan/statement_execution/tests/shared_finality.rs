//! Real independent ML-DSA quorums: only verified heads can affect the shared root guard.
use super::*;
use crate::wallet_finality::Shared;
fn serve(fixture: &Fixture, scan: &mut PrivateScan, target: CutCandidate) -> Result<(), ApiError> {
    let head = FinalizedHead::from_candidate(target);
    let private = Tsp2ChainState::read(head, target.state(), |id| {
        fixture.private_values.get(&id).cloned()
    })
    .unwrap();
    scan.start_head_only();
    scan.take_anchor(&json!({"api_version":1,"height":head.height(),"head":hex::encode(head.encode()),
        "state":hex::encode(target.state().encode()),"record":hex::encode(private.record_bytes()),
        "registry":hex::encode(private.registry_bytes()),"notes":0,"records":0,"confidential_atoms":"0"}).to_string())?;
    scan.take_cut_proof(&fixture.proof(target, fixture.genesis_witness()))?;
    assert_eq!(
        serde_json::from_str::<Value>(&scan.next()?).map_err(|_| ApiError::Response)?["kind"],
        "done"
    );
    Ok(())
}
#[test]
fn two_independent_scan_contexts_share_genuine_conflict_halt_and_durable_reopen() {
    let fixture = Fixture::new(93);
    let shared = Shared::default();
    let root = WalletRoot::new(&[14; 32], "").unwrap();
    let mut first = fixture.scan();
    first.attach_shared(shared.clone()).unwrap();
    let epoch = fixture.bundle.state().epoch_state_root();
    serve(&fixture, &mut first, fixture.cut(9, epoch, &[], &[])).unwrap();
    assert!(
        shared.ready(fixture.bundle).is_err(),
        "new verified money state needs durable ACK"
    );
    let sealed = shared
        .seal(&root, "development", Some(&fixture.manifest))
        .unwrap();
    shared
        .acknowledge("development", Some(&fixture.manifest), &sealed)
        .unwrap();
    shared.ready(fixture.bundle).unwrap();
    let mut other = fixture.scan();
    other.attach_shared(shared.clone()).unwrap();
    assert!(
        serve(
            &fixture,
            &mut other,
            fixture.cut(9, epoch, &[Hash384([88; 48])], &[])
        )
        .is_err()
    );
    assert!(
        shared
            .halted("development", Some(&fixture.manifest))
            .unwrap()
    );
    assert!(first.money_ready().is_err());
    assert!(other.money_ready().is_err());
    let halted = shared
        .seal(&root, "development", Some(&fixture.manifest))
        .unwrap();
    shared
        .acknowledge("development", Some(&fixture.manifest), &halted)
        .unwrap();
    let reopened = Shared::default();
    reopened
        .restore(&root, "development", Some(&fixture.manifest), &halted)
        .unwrap();
    assert!(reopened.bind(fixture.bundle).is_err());
    assert!(reopened.all_ready().is_err());
}
#[test]
fn malformed_peer_proof_or_wrong_trust_cannot_set_the_genuine_conflict_latch() {
    let fixture = Fixture::new(94);
    let shared = Shared::default();
    let mut scan = fixture.scan();
    scan.attach_shared(shared.clone()).unwrap();
    assert!(
        scan.take_cut_proof(r#"{"api_version":1,"height":9,"proof":"00"}"#)
            .is_err()
    );
    assert!(
        !shared
            .halted("development", Some(&fixture.manifest))
            .unwrap()
    );
    let root = WalletRoot::new(&[14; 32], "").unwrap();
    let sealed = shared
        .seal(&root, "development", Some(&fixture.manifest))
        .unwrap();
    let other = Fixture::new(95);
    assert!(
        shared
            .restore(&root, "development", Some(&other.manifest), &sealed)
            .is_err()
    );
    assert!(
        !shared
            .halted("development", Some(&fixture.manifest))
            .unwrap()
    );
    let mut tampered = sealed.clone();
    let last = tampered.len() - 1;
    tampered[last] ^= 1;
    assert!(
        shared
            .restore(&root, "development", Some(&fixture.manifest), &tampered)
            .is_err()
    );
    assert!(
        !shared
            .halted("development", Some(&fixture.manifest))
            .unwrap()
    );
}
#[test]
fn a_stale_exact_ack_cannot_authorize_a_later_verified_generation() {
    let fixture = Fixture::new(96);
    let shared = Shared::default();
    let root = WalletRoot::new(&[14; 32], "").unwrap();
    let mut scan = fixture.scan();
    scan.attach_shared(shared.clone()).unwrap();
    let stale = shared
        .seal(&root, "development", Some(&fixture.manifest))
        .unwrap();
    serve(
        &fixture,
        &mut scan,
        fixture.cut(9, fixture.bundle.state().epoch_state_root(), &[], &[]),
    )
    .unwrap();
    assert!(
        shared
            .acknowledge("development", Some(&fixture.manifest), &stale)
            .is_err()
    );
    assert!(shared.ready(fixture.bundle).is_err());
    let current = shared
        .seal(&root, "development", Some(&fixture.manifest))
        .unwrap();
    shared
        .acknowledge("development", Some(&fixture.manifest), &current)
        .unwrap();
    shared.ready(fixture.bundle).unwrap();
}

#[test]
fn genuine_statement_and_paid_item_receipts_share_the_same_root_conflict_observer() {
    for paid in [false, true] {
        let fixture = Fixture::new(if paid { 98 } else { 97 });
        let shared = Shared::default();
        let root = WalletRoot::new(&[14; 32], "").unwrap();
        let digest = Hash384([71; 48]);
        let first = fixture.cut(
            1,
            fixture.bundle.state().epoch_state_root(),
            &[Hash384([72; 48])],
            &[digest],
        );
        let second = fixture.cut(
            1,
            fixture.bundle.state().epoch_state_root(),
            &[Hash384([73; 48])],
            &[digest],
        );
        let items = if paid {
            json!({"api_version":1,"height":1,"registrations":[digest.to_hex()],"statements":[]})
                .to_string()
        } else {
            fixture.items(1, &[("transfer", digest)])
        };
        let verify = |target: CutCandidate, work: &[Hash384]| {
            let context = StatementContext {
                checkpoint: FinalizedHead::from_candidate(target),
                height: 1,
                finality: FinalityTracker::from_trust_root(fixture.bundle).unwrap(),
            };
            let expected = if paid {
                Tsp2ItemId::Registration(digest)
            } else {
                Tsp2ItemId::Statement(Tsp2StatementId {
                    class: Tsp2StatementClass::Transfer,
                    digest,
                })
            };
            context.verify_item(
                expected,
                &digest.to_hex(),
                if paid { "private_register" } else { "transfer" },
                &fixture.proof(target, fixture.genesis_witness()),
                &fixture.view(target, work),
                &items,
                |head| shared.observe(fixture.bundle, head),
            )
        };
        verify(first, &[Hash384([72; 48])]).unwrap();
        let sealed = shared
            .seal(&root, "development", Some(&fixture.manifest))
            .unwrap();
        shared
            .acknowledge("development", Some(&fixture.manifest), &sealed)
            .unwrap();
        assert!(verify(second, &[Hash384([73; 48])]).is_err());
        assert!(
            shared
                .halted("development", Some(&fixture.manifest))
                .unwrap()
        );
    }
}

#[test]
fn maximum_per_chain_observation_window_and_conflict_fit_the_provider_bound() {
    let fixture = Fixture::new(99);
    let shared = Shared::default();
    let root = WalletRoot::new(&[14; 32], "").unwrap();
    let epoch = fixture.bundle.state().epoch_state_root();
    for height in 1..=64 {
        let mut scan = fixture.scan();
        scan.attach_shared(shared.clone()).unwrap();
        serve(&fixture, &mut scan, fixture.cut(height, epoch, &[], &[])).unwrap();
    }
    let mut conflicting = fixture.scan();
    conflicting.attach_shared(shared.clone()).unwrap();
    assert!(
        serve(
            &fixture,
            &mut conflicting,
            fixture.cut(64, epoch, &[Hash384([89; 48])], &[])
        )
        .is_err()
    );
    let sealed = shared
        .seal(&root, "development", Some(&fixture.manifest))
        .unwrap();
    assert!(
        sealed.len() > 32 * 1024 && sealed.len() <= 65_536,
        "64 genuine observed heads and a conflict have a finite per-chain seal"
    );
    shared
        .acknowledge("development", Some(&fixture.manifest), &sealed)
        .unwrap();
    let reopened = Shared::default();
    reopened
        .restore(&root, "development", Some(&fixture.manifest), &sealed)
        .unwrap();
    assert!(
        reopened
            .halted("development", Some(&fixture.manifest))
            .unwrap()
    );
}
