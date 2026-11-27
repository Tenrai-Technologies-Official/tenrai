use super::*;

const ADDRESS: &str =
    "dtrai1qyq3zyg3zyg3zyg3zyg3zyg3zyg3zyg3zyg3zyg3zyg3zyg3zyg3zyg3zyg3zyg3zygs45vp8k";

#[test]
fn a_password_field_can_carry_a_fixed_difficulty() {
    let fixed = |value| Some(ShareDifficulty::from_u64(value));
    assert_eq!(split_password("secret"), ("secret", None));
    assert_eq!(split_password(""), ("", None));
    assert_eq!(split_password("d=65536"), ("", fixed(65_536)));
    assert_eq!(split_password("sec,ret,d=1000"), ("sec,ret", fixed(1_000)));
    assert_eq!(split_password("x,d=abc"), ("x,d=abc", None));
    assert_eq!(split_password("d=0.5"), ("d=0.5", None));
}

#[test]
fn blocks_pay_the_address_in_the_login() {
    let payout = Address::parse(ADDRESS).unwrap().address.lock();
    let miner = Miner::new(payout, ADDRESS, "rig7".into());
    assert_eq!(miner.payout, payout);
    assert_eq!(miner.login, format!("{ADDRESS}.rig7"));
    assert_eq!(miner.label, "rig7 (dtrai1qyq3zyg3..)");
    let login = format!("{ADDRESS}.rig 7<b>");
    let (address, worker) = split_login(&login);
    assert_eq!((address, worker.as_str()), (ADDRESS, "rig_7_b_"));
    assert!(
        Address::parse_for_network("rig7", tenrai_primitives::AddressNetwork::Development).is_err()
    );
}

#[test]
fn miner_text_in_the_log_is_printable_ascii() {
    assert_eq!(
        printable("tenrai-miner/0.1.0\n\u{1b}[2J\u{202e}", MAX_AGENT_CHARS),
        "tenrai-miner/0.1.0[2J"
    );
    assert_eq!(
        printable(&"x".repeat(500), MAX_AGENT_CHARS).len(),
        MAX_AGENT_CHARS
    );
}

#[test]
fn unauthenticated_sessions_keep_the_original_authorization_deadline() {
    let opened_at = TokioInstant::now();
    let later = opened_at + Duration::from_secs(4);
    assert_eq!(
        session_deadline(opened_at, later, false),
        opened_at + AUTH_TIMEOUT
    );
    assert_eq!(session_timeout_reason(false), "authorization timeout");
}

#[test]
fn authenticated_sessions_expire_after_inbound_idle_time() {
    let opened_at = TokioInstant::now();
    let last_inbound = opened_at + Duration::from_secs(4);
    assert_eq!(
        session_deadline(opened_at, last_inbound, true),
        last_inbound + SESSION_IDLE_TIMEOUT
    );
    assert_eq!(session_timeout_reason(true), "session idle timeout");
}

fn request_budget() -> TokenBucket {
    TokenBucket::per_minute_count(
        u64::from(SESSION_MESSAGES_PER_SECOND) * 60,
        SESSION_MESSAGE_BURST,
    )
    .unwrap()
}

fn until_refused(next: impl Fn() -> Inbound) -> (u32, String) {
    let mut requests = request_budget();
    let mut through = 0;
    loop {
        match screen(next(), &mut requests) {
            Screened::Junk(reason) => return (through, reason),
            Screened::Nothing | Screened::Line(_) | Screened::Message(_) => through += 1,
        }
        assert!(
            through <= SESSION_MESSAGE_BURST * 2,
            "the budget never ran out"
        );
    }
}

#[test]
fn empty_lines_and_control_frames_spend_the_request_budget() {
    for empty in ["", " ", "\t \t"] {
        let (through, reason) = until_refused(|| Inbound::Line(empty.to_owned()));
        assert_eq!(reason, "sent requests too fast", "{empty:?}");
        assert!(
            (SESSION_MESSAGE_BURST..SESSION_MESSAGE_BURST + 16).contains(&through),
            "{empty:?}: {through}"
        );
    }
    let (through, reason) = until_refused(|| Inbound::Control);
    assert_eq!(reason, "sent requests too fast");
    assert!((SESSION_MESSAGE_BURST..SESSION_MESSAGE_BURST + 16).contains(&through));
}

#[test]
fn a_miner_that_sends_an_empty_line_now_and_then_is_served() {
    let mut requests = request_budget();
    for _ in 0..3 {
        assert!(matches!(
            screen(Inbound::Line(String::new()), &mut requests),
            Screened::Nothing
        ));
    }
    let subscribe = r#"{"id":1,"method":"mining.subscribe","params":["miner"]}"#;
    assert!(matches!(
        screen(Inbound::Line(subscribe.to_owned()), &mut requests),
        Screened::Line(line) if line == subscribe
    ));
}

#[test]
fn junk_is_refused_at_once_and_spends_no_budget() {
    let mut requests = request_budget();
    for _ in 0..SESSION_MESSAGE_BURST * 2 {
        assert!(matches!(
            screen(Inbound::Junk("sent a binary WebSocket message".into()), &mut requests),
            Screened::Junk(reason) if reason == "sent a binary WebSocket message"
        ));
    }
    assert!(matches!(
        screen(Inbound::Line("{}".into()), &mut requests),
        Screened::Line(_)
    ));
}
