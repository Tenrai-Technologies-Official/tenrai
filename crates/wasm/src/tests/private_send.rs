use crate::{error::ApiError, private_scan::PrivateScan, private_send};
use serde_json::{Value, json};
use tenrai_auth::WalletRoot;

const MANIFEST: &str = include_str!("../../../../config/development.traidag.json");
const FEE: u128 = 33_831_080;
const TRAI: u128 = 100_000_000;

fn scan(marker: u8) -> PrivateScan {
    let root = WalletRoot::new(&[marker; 32], "").unwrap();
    PrivateScan::open(&root, "development", Some(MANIFEST), 0, None, None).unwrap()
}

fn plan(amount: u128, to_itself: bool, coins: &[u128]) -> Value {
    let coins: Vec<String> = coins.iter().map(u128::to_string).collect();
    let coins = serde_json::to_string(&coins).unwrap();
    serde_json::from_str(&private_send::plan_enter(&amount.to_string(), to_itself, &coins).unwrap())
        .unwrap()
}

#[test]
fn the_rules_name_what_this_build_proves_and_checks() {
    let rules: Value = serde_json::from_str(&private_send::rules().unwrap()).unwrap();
    assert_eq!(rules["fee_atoms"], FEE.to_string());
    assert_eq!(rules["minimum_note_atoms"], "100000");
    assert_eq!(rules["validity_cuts"], 360);
    for digest in ["verifier_keys_digest", "schedule_digest"] {
        assert_eq!(rules[digest].as_str().unwrap().len(), 96, "{digest}");
    }
}

#[test]
fn an_enter_takes_the_largest_coin_that_covers_it_and_names_its_notes() {
    let answer = plan(10 * TRAI, false, &[5 * TRAI, 40 * TRAI, 20 * TRAI]);
    assert_eq!(answer["inputs"], json!([1]));
    let rest = 40 * TRAI - 10 * TRAI - FEE;
    assert_eq!(answer["rest_atoms"], rest.to_string());
    assert_eq!(
        answer["notes"],
        json!([(10 * TRAI).to_string(), rest.to_string()])
    );
}

#[test]
fn an_enter_to_itself_without_a_rest_still_makes_two_notes() {
    let answer = plan(10 * TRAI - FEE, true, &[10 * TRAI]);
    assert_eq!(answer["rest_atoms"], "0");
    let notes: Vec<u128> = answer["notes"]
        .as_array()
        .unwrap()
        .iter()
        .map(|note| note.as_str().unwrap().parse().unwrap())
        .collect();
    assert_eq!(notes.len(), 2);
    assert_eq!(notes.iter().sum::<u128>(), 10 * TRAI - FEE);
}

#[test]
fn an_enter_plan_says_what_stands_in_the_way() {
    assert_eq!(plan(10 * TRAI, false, &[TRAI])["problem"], "not_enough");
    assert_eq!(
        plan(10 * TRAI, false, &[10 * TRAI])["problem"],
        "not_enough"
    );
    assert_eq!(
        plan(9 * TRAI, false, &[TRAI; 12])["problem"],
        "too_many_coins"
    );
}

#[test]
fn an_enter_plan_refuses_amounts_that_are_not_canonical() {
    for amount in ["", "01", "-1", "1.5", "1e3", " 1"] {
        assert!(
            private_send::plan_enter(amount, false, "[\"1000\"]").is_err(),
            "{amount}"
        );
        let coins = serde_json::to_string(&[amount]).unwrap();
        assert!(
            private_send::plan_enter("1000", false, &coins).is_err(),
            "{amount}"
        );
    }
}

#[test]
fn nothing_is_planned_or_built_before_a_refresh_verified_an_anchor() {
    let mut scan = scan(1);
    let refused = |error: ApiError, expected: &str| match error {
        ApiError::PrivateScan(message) => assert_eq!(message, expected),
        other => panic!("unverified state failed through another path: {other}"),
    };
    refused(scan.registration().unwrap_err(), "the head is not verified");
    refused(
        scan.records_from().unwrap_err(),
        "the refresh has no verified cut yet",
    );
    refused(
        scan.registered(None).unwrap_err(),
        "the head is not verified",
    );
    refused(
        scan.begin_selection("1000", "[]").unwrap_err(),
        "the private inventory is not verified",
    );
    let own = scan.private_address();
    assert!(
        scan.prepare_transfer(&json!({ "to": own, "amount": "1000" }).to_string())
            .is_err()
    );
    assert!(
        scan.prepare_exit(&json!({ "to": own, "notes": [0] }).to_string())
            .is_err()
    );
}

#[test]
fn a_statement_request_with_an_unknown_field_is_refused() {
    let mut scan = scan(2);
    let own = scan.private_address();
    let request = json!({ "to": own, "amount": "1000", "proof_mode": "skip" }).to_string();
    assert!(
        !scan
            .prepare_transfer(&request)
            .err()
            .unwrap()
            .to_string()
            .contains("refresh")
    );
    let request = json!({ "to": own, "notes": [0], "fee": "0" }).to_string();
    assert!(
        !scan
            .prepare_exit(&request)
            .err()
            .unwrap()
            .to_string()
            .contains("refresh")
    );
}

#[test]
fn sealed_sends_open_only_for_their_account_and_only_unchanged() {
    let owner = scan(3);
    let plaintext = br#"[{"digest":"statement on its way"}]"#;
    let sealed = owner.seal_sends(plaintext);
    assert_eq!(owner.open_sends(&sealed).unwrap(), plaintext);
    assert!(
        !sealed
            .windows(plaintext.len())
            .any(|bytes| bytes == plaintext)
    );
    assert_ne!(sealed, owner.seal_sends(plaintext));
    assert!(scan(4).open_sends(&sealed).is_err());
    for position in [0, sealed.len() / 2, sealed.len() - 1] {
        let mut changed = sealed.clone();
        changed[position] ^= 1;
        assert!(owner.open_sends(&changed).is_err(), "{position}");
    }
    assert!(owner.open_sends(&sealed[..sealed.len() - 1]).is_err());
    assert!(owner.open_sends(&[]).is_err());
}

#[test]
fn record_pages_and_target_selection_require_a_verified_anchor() {
    let mut scan = scan(5);
    assert!(scan.begin_records("[]").is_err());
    for rows in [
        json!([]),
        json!([{"record_index":3,"owner":"ab".repeat(41),"record":"00"}]),
    ] {
        let page = json!({"api_version":1,"records":rows,"next":null}).to_string();
        assert!(scan.take_records(&page).is_err());
    }
    assert!(scan.records.is_none());
}
