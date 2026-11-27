use super::*;
use crate::journal::RequestScope;
fn binding(id: &str, account: u32, chain: Hash384, recovery_only: bool) -> RequestScope {
    RequestScope::from_fields(
        Some("bound-payment"),
        Some(id.into()),
        Some(account),
        Some(chain.to_hex()),
        Some(recovery_only),
    )
    .unwrap()
    .unwrap()
}
fn intent() -> crate::transfer::PublicIntent {
    crate::transfer::PublicIntent::burn("1", "minimum").unwrap()
}
#[tokio::test]
async fn empty_fence_or_absent_original_never_authorizes_a_recovery_only_payment() {
    let fixture = Fixture::new().await;
    let mut session = fixture.session().await;
    let operation = OperationLock::acquire(&fixture.vault).unwrap();
    let identity = session.public_archive_identity().unwrap();
    let scope = binding(&identity, 0, CHAIN, false);
    session
        .begin_public_request(Some("bound-payment"), intent(), Some(&scope))
        .unwrap();
    let recover = binding(&identity, 0, CHAIN, true);
    session
        .begin_public_request(Some("bound-payment"), intent(), Some(&recover))
        .unwrap();
    let error = crate::transfer::earlier(&mut session, Some("bound-payment"), &operation)
        .await
        .unwrap_err();
    assert!(
        error
            .downcast_ref::<crate::journal::RequestNotArchived>()
            .is_some()
    );
    assert!(fixture.server.wires.lock().unwrap().is_empty());
    assert_eq!(session.waiting().count(), 0);
}
#[tokio::test]
async fn a_foreign_archive_account_or_chain_is_rejected_before_replay_or_signing() {
    let fixture = Fixture::new().await;
    let mut session = fixture.session().await;
    let _operation = OperationLock::acquire(&fixture.vault).unwrap();
    let identity = session.public_archive_identity().unwrap();
    for wrong in [
        binding(&"cd".repeat(32), 0, CHAIN, true),
        binding(&identity, 1, CHAIN, true),
        binding(&identity, 0, Hash384([2; 48]), true),
    ] {
        assert!(wrong.check_sealed(&identity, 0, CHAIN, true).is_err());
    }
    assert!(
        session
            .begin_public_request(
                Some("bound-payment"),
                intent(),
                Some(&binding(&identity, 0, CHAIN, true))
            )
            .is_err()
    );
    assert!(fixture.server.wires.lock().unwrap().is_empty());
}
