use super::*;

fn sample() -> Doc {
    Doc::new()
        .put("balance", "1.25000000")
        .list("pending", Vec::new())
        .list(
            "outputs",
            vec![
                Doc::new()
                    .put("address", "dtrai1a")
                    .put("amount", "1.00000000")
                    .put("mine", true),
            ],
        )
        .doc("service", Doc::new().put("network", "development"))
        .put("memo", "two words")
        .put("missing", Value::Null)
}

#[test]
fn documents_become_key_value_lines_in_their_own_order() {
    assert_eq!(
        sample().lines(),
        [
            "balance=1.25000000",
            "pending=none",
            "outputs: address=dtrai1a amount=1.00000000 mine=true",
            "service.network=development",
            "memo=\"two words\"",
            "missing=none",
        ]
    );
}

#[test]
fn json_keeps_the_field_order() {
    assert_eq!(
        json(&sample()),
        "{\"balance\":\"1.25000000\",\"pending\":[],\"outputs\":[{\"address\":\"dtrai1a\",\"amount\":\"1.00000000\",\"mine\":true}],\"service\":{\"network\":\"development\"},\"memo\":\"two words\",\"missing\":null}"
    );
}

#[test]
fn service_text_cannot_steer_the_terminal() {
    let document = Doc::new()
        .put("owner", "dtrai1\u{1b}[2Jx")
        .list("items", vec![Doc::new().put("note", "a\u{202e}b")]);
    let lines = document.lines();
    assert!(
        lines
            .iter()
            .all(|line| !line.chars().any(tenrai_wallet::is_unsafe_char))
    );
    let json = json(&document);
    assert!(!json.chars().any(tenrai_wallet::is_unsafe_char));
    assert!(!json.contains("\\u001b"));
}

#[test]
fn log_lines_redact_payloads_at_every_depth() {
    let payload = "scanner-marker-8f97e97f-3f35-4d4d-a4c2-cf6b51959286";
    let payload_hex = hex::encode(payload);
    let document = Doc::new()
        .put("payload", payload)
        .put("payload_text", payload)
        .put("payload_hex", payload_hex.clone())
        .put("wire_hex", payload_hex)
        .list(
            "recipient_payloads",
            vec![Doc::new().put("payload_text", payload)],
        )
        .doc(
            "nested",
            Doc::new().doc("again", Doc::new().put("payload_text", payload)),
        );

    let line = document.log_inline();
    assert!(!line.contains(payload));
    assert!(!line.contains(&hex::encode(payload)));
    assert_eq!(line.matches("redacted(bytes=").count(), 6);
    assert!(line.contains(&format!(
        "sha384={}",
        sha384_domain_hash(LOG_PAYLOAD_DOMAIN, &[payload.as_bytes()])
    )));
}

#[test]
fn waits_read_like_the_web_wallet() {
    const DAY: u64 = 86_400_000;
    assert_eq!(duration(10 * DAY), "10 d");
    assert_eq!(duration(9 * DAY + 5 * 3_600_000 + 1), "9 d 5 h");
    assert_eq!(duration(3 * 3_600_000 + 7 * 60_000), "3 h 7 min");
    assert_eq!(duration(2 * 3_600_000), "2 h");
    assert_eq!(duration(42 * 60_000), "42 min");
    assert_eq!(duration(0), "about a minute");
}

#[test]
fn amounts_carry_their_sign() {
    assert_eq!(trai(125_000_000), "1.25000000");
    assert_eq!(signed_trai(-50), "-0.00000050");
    assert_eq!(signed_trai(100_000_000), "+1.00000000");
}

#[test]
fn a_recovery_phrase_is_numbered_four_words_in_a_row() {
    let phrase = (1..=24)
        .map(|number| format!("word{number}"))
        .collect::<Vec<_>>()
        .join(" ");
    let rows = word_rows(&phrase);
    assert_eq!(rows.len(), 6);
    assert_eq!(
        rows[0],
        "   1. word1        2. word2        3. word3        4. word4"
    );
    assert!(rows[5].ends_with("24. word24"));
}

#[test]
fn an_error_that_quotes_its_cause_says_it_once() {
    let invalid =
        tenrai_wallet::SpendError::Transaction(tenrai_wire::TransactionError::WireTooLarge);
    let error = anyhow::Error::from(invalid).context("cannot stake");
    assert_eq!(
        error_text(&error),
        "cannot stake: the transaction is invalid: transaction exceeds the manifest byte limit"
    );
}
