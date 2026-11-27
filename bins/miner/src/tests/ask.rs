use super::*;

const ADDRESS: &str =
    "dtrai1qyq3zyg3zyg3zyg3zyg3zyg3zyg3zyg3zyg3zyg3zyg3zyg3zyg3zyg3zyg3zyg3zygs45vp8k";

fn answered(answers: &str, config: Option<&Path>) -> (Result<String>, String) {
    let mut shown = Vec::new();
    let result = dialog(&mut answers.as_bytes(), &mut shown, config);
    (result, String::from_utf8(shown).unwrap())
}

#[test]
fn a_missing_address_says_what_to_pass_and_where_one_comes_from() {
    let bare = missing(None);
    assert!(bare.contains("--mining-address"));
    assert!(bare.contains("TENRAI_MINING_ADDRESS"));
    assert!(bare.contains("tenrai-wallet"));
    assert!(!bare.contains("put it into"));
    let filed = missing(Some(Path::new("rig/tenrai-miner.json")));
    assert!(filed.contains("\"mining-address\" in rig/tenrai-miner.json"));
}

#[test]
fn a_typed_address_is_checked_and_remembered_for_the_next_start() {
    let config = std::env::temp_dir().join(format!("tenrai-miner-ask-{}.json", std::process::id()));
    std::fs::write(&config, r#"{"mining-address": null, "threads": "4"}"#).unwrap();
    let (address, shown) = answered(&format!("dtrai1mistyped\n {ADDRESS} \n\n"), Some(&config));
    assert_eq!(address.unwrap(), ADDRESS);
    assert!(shown.contains("That is not a Tenrai address"), "{shown}");
    assert!(shown.contains("Saved"), "{shown}");
    let saved = std::fs::read_to_string(&config).unwrap();
    assert!(saved.contains(ADDRESS) && saved.contains("\"threads\": \"4\""));

    std::fs::write(&config, "{}").unwrap();
    let (address, shown) = answered(&format!("{ADDRESS}\nn\n"), Some(&config));
    assert_eq!(address.unwrap(), ADDRESS);
    assert!(!shown.contains("Saved"), "{shown}");
    assert_eq!(std::fs::read_to_string(&config).unwrap(), "{}");
    let _ = std::fs::remove_file(config);
}

#[test]
fn an_empty_answer_or_the_end_of_input_quits() {
    assert!(answered("\n", None).0.is_err());
    assert!(answered("", None).0.is_err());
    let (address, shown) = answered(&format!("{ADDRESS}\n"), None);
    assert_eq!(address.unwrap(), ADDRESS);
    assert!(!shown.contains("Remember it"), "{shown}");
}
