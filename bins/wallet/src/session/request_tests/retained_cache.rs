//! Payments to new addresses extend the persisted coin inventory through live updates,
//! empty cuts and daemon restarts.
use super::live_outage::{FUNDS, fund};
use super::*;

const PAYMENT: u128 = 250_000_000;
const REWARD: u128 = 52_734_375_000;

fn quiet() -> crate::live::Sink {
    Arc::new(|_, _| {})
}

fn unused_receive_address(fixture: &Fixture) -> String {
    let wallet = Wallet::open(&fixture.vault, PASSWORD)
        .unwrap()
        .unlock("")
        .unwrap();
    wallet
        .address_at(DerivationPath::new(0, AddressBranch::Receive, 1).unwrap())
        .unwrap()
        .to_text(AddressNetwork::Development)
}

fn arrive(fixture: &Fixture, height: u64, to: &str, incoming: Vec<(Hash384, u128, &'static str)>) {
    let mut live = fixture.server.live.lock().unwrap();
    let state = live.as_mut().unwrap();
    state.height = height;
    state.incoming_at = height;
    state.incoming_to = Some(to.to_owned());
    state.incoming = incoming;
}

#[tokio::test]
async fn money_on_an_unused_address_keeps_the_retained_coin_inventory_complete() {
    let fixture = Fixture::new().await;
    fund(&fixture, false);
    let mut session = fixture.retained_session().await;
    let fresh = unused_receive_address(&fixture);
    let window = session.account.addresses().len();
    assert!(session.account.owned(&fresh).is_some(), "inside the window");
    assert_eq!(session.account.total().unwrap(), FUNDS);

    // Report the payment and mining reward 60 cuts later.
    arrive(
        &fixture,
        100,
        &fresh,
        vec![
            (Hash384([71; 48]), PAYMENT, "regular"),
            (Hash384([72; 48]), REWARD, "work_reward"),
        ],
    );
    let changes = session
        .service
        .changes(std::slice::from_ref(&fresh), 40)
        .await
        .unwrap()
        .changes;
    assert_eq!(changes.len(), 1);
    crate::live::apply_for_test(&mut session, quiet(), &changes)
        .await
        .unwrap();
    assert_eq!(
        session.account.addresses().len(),
        window + 1,
        "the first use grows the window by an address"
    );
    session.account.ensure_complete().unwrap();
    assert_eq!(session.account.indexed_height(), 100);
    assert_eq!(session.account.total().unwrap(), FUNDS + PAYMENT + REWARD);
    assert_eq!(session.account.outputs().unwrap(), 3);

    // A cut without address events must still advance the inventory checkpoint.
    fixture.server.live.lock().unwrap().as_mut().unwrap().height = 101;
    session.refresh().await.unwrap();
    session.account.ensure_complete().unwrap();
    assert_eq!(session.account.indexed_height(), 101);

    // Resume from the retained inventory after restart.
    drop(session);
    let reopened = fixture.retained_session().await;
    assert_eq!(reopened.account.indexed_height(), 101);
    assert_eq!(reopened.account.total().unwrap(), FUNDS + PAYMENT + REWARD);
    assert_eq!(reopened.account.outputs().unwrap(), 3);
}
