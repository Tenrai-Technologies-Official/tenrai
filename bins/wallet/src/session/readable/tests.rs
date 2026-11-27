use super::*;

const ID: &str = "8d743524b3b4bf79650d90734161ec5d714341ba07b6666affe90e59d4a6e572416fecd53874d3ad20b323f5c153617b";

fn listed(rows: Vec<Doc>) -> Vec<String> {
    history(&Doc::new().list("transactions", rows))
}

#[test]
fn an_empty_history_says_so() {
    assert_eq!(listed(Vec::new()), ["  No transactions yet."]);
}

#[test]
fn every_transaction_reads_as_what_happened_and_its_id() {
    let lines = listed(vec![
        Doc::new()
            .put("transaction", ID)
            .put("status", "final")
            .put("amount", "-5.00042815")
            .put("kind", "sent")
            .put("height", 242)
            .put("confirmations", 15)
            .put("sources", "regular,work_reward"),
        Doc::new()
            .put("transaction", ID)
            .put("status", "final")
            .put("amount", "+2.50000000")
            .put("kind", "received")
            .put("height", 259)
            .put("confirmations", 1)
            .put("sources", "regular")
            .put("payload_text", "thanks"),
        Doc::new()
            .put("transaction", ID)
            .put("status", "final")
            .put("amount", "+0.86805555")
            .put("kind", "received")
            .put("height", 128)
            .put("confirmations", 129)
            .put("sources", "work_reward"),
    ]);
    assert_eq!(
        lines,
        [
            "       -5.00042815 TRAI  sent, final in cut 242, 15 confirmations".to_owned(),
            format!("                         {ID}"),
            "       +2.50000000 TRAI  received, final in cut 259, 1 confirmation, message: thanks"
                .to_owned(),
            format!("                         {ID}"),
            "       +0.86805555 TRAI  mining reward, final in cut 128, 129 confirmations"
                .to_owned(),
            format!("                         {ID}"),
        ]
    );
}

#[test]
fn a_chat_message_is_named_never_shown() {
    let lines = listed(vec![
        Doc::new()
            .put("transaction", ID)
            .put("status", "final")
            .put("amount", "+0.00000001")
            .put("kind", "received")
            .put("height", 300)
            .put("confirmations", 2)
            .put("sources", "regular")
            .put("payload_text", serde_json::Value::Null)
            .put("messenger", true),
    ]);
    assert_eq!(
        lines[0],
        "       +0.00000001 TRAI  received, final in cut 300, 2 confirmations, messenger"
    );
}

#[test]
fn payments_on_their_way_are_marked() {
    let lines = listed(vec![
        Doc::new()
            .put("transaction", ID)
            .put("status", "unconfirmed")
            .put("amount", "1.25000000")
            .put("kind", "incoming"),
        Doc::new()
            .put("transaction", ID)
            .put("status", "pending")
            .put("amount", "-1.25005575")
            .put("kind", "batch_payment")
            .put("valid_until", 2184),
    ]);
    assert_eq!(lines[0], "        1.25000000 TRAI  incoming, unconfirmed");
    assert_eq!(
        lines[2],
        "       -1.25005575 TRAI  batch payment pending, valid until cut 2184"
    );
}
