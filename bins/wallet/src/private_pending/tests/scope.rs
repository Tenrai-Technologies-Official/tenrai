use super::*;
fn scope(journal: &Journal<'_>, recovery: bool) -> crate::journal::RequestScope {
    crate::journal::RequestScope::from_fields(
        Some("private-7"),
        Some(journal.public_identity().unwrap()),
        Some(0),
        Some(tenrai_primitives::Hash384([7; 48]).to_hex()),
        Some(recovery),
    )
    .unwrap()
    .unwrap()
}
#[test]
fn restored_new_authority_does_not_reuse_old_private_payment_id() {
    let original = Fixture::new();
    let journal = original.journal();
    let scope = scope(&journal, false);
    journal
        .check_private_scope(Some("private-7"), Some(&scope))
        .unwrap();
    let restored = Fixture::new();
    assert!(
        restored
            .journal()
            .check_private_scope(Some("private-7"), Some(&scope))
            .is_err()
    );
    assert!(restored.journal().lookup("private-7").unwrap().is_none());
}
#[test]
fn recovery_requires_authenticated_existing_private_request() {
    let fixture = Fixture::new();
    let journal = fixture.journal();
    let recovery = scope(&journal, true);
    let error = journal
        .check_private_scope(Some("private-7"), Some(&recovery))
        .unwrap_err();
    assert!(error.is::<crate::journal::RequestNotArchived>());
    let mut entry = intent(7);
    entry.request_id = "private-7".into();
    journal.prepare(entry).unwrap();
    journal
        .check_private_scope(Some("private-7"), Some(&recovery))
        .unwrap();
    let other = fixture.journal_scope(1);
    assert!(
        other
            .check_private_scope(Some("private-7"), Some(&recovery))
            .is_err()
    );
}
#[test]
fn scope_cannot_cross_chain_or_be_used_without_request_id() {
    let fixture = Fixture::new();
    let journal = fixture.journal();
    let bad = crate::journal::RequestScope::from_fields(
        Some("private-7"),
        Some(journal.public_identity().unwrap()),
        Some(0),
        Some(tenrai_primitives::Hash384([8; 48]).to_hex()),
        Some(false),
    )
    .unwrap()
    .unwrap();
    assert!(
        journal
            .check_private_scope(Some("private-7"), Some(&bad))
            .is_err()
    );
    assert!(journal.check_private_scope(None, Some(&bad)).is_err());
}
