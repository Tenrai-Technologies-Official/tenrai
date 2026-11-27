use super::*;
use crate::private_pending::{
    Entry, Journal as PrivateJournal, Kind, PublicInput, Request as PrivateRequest,
};
#[tokio::test]
async fn private_enter_intents_reappear_in_public_session_reservations_after_reopen() {
    let fixture = Fixture::new().await;
    let mut session = fixture.session().await;
    let key = session.operations_key().unwrap();
    let journal = PrivateJournal::new(
        &fixture.vault,
        session.account.account(),
        &key,
        session.private_journal_poison(),
    )
    .unwrap();
    let point = OutPoint {
        transaction_id: Hash384([61; 48]),
        output_index: 0,
    };
    let request = PrivateRequest {
        kind: Kind::Enter,
        destination: "fixture-private-owner".into(),
        amount: 100,
        leaves: Vec::new(),
    };
    let entry = Entry::intent(
        "enter-owned".into(),
        &request,
        Hash384([62; 48]),
        40,
        100,
        vec![PublicInput {
            transaction: point.transaction_id.to_hex(),
            index: point.output_index,
            amount: 102,
        }],
        Vec::new(),
        100,
        2,
    )
    .unwrap();
    journal.prepare(entry.clone()).unwrap();
    session.reload_private_pending().unwrap();
    assert!(session.reserved().contains(&point));
    assert!(session.pending_conflicts(point, None).unwrap());
    let mut reopened = fixture.session().await;
    reopened.reload_private_pending().unwrap();
    assert!(reopened.reserved().contains(&point));
    journal.abort_preparing("enter-owned").unwrap();
    let mut next = entry;
    next.request_id = "new-owner".into();
    journal.prepare(next).unwrap();
    assert!(
        journal.abort_preparing("enter-owned").is_err(),
        "the closed owner cannot discard a new owner's hold"
    );
    let mut reopened = fixture.session().await;
    reopened.reload_private_pending().unwrap();
    assert!(reopened.reserved().contains(&point));
}
