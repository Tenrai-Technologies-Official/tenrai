use super::*;

fn typed_in(arguments: &[&str]) -> Option<String> {
    typed(arguments.iter().map(|argument| (*argument).to_owned()))
}

#[test]
fn the_network_is_found_wherever_it_was_typed() {
    assert_eq!(typed_in(&["tenrai-wallet", "balance"]), None);
    assert_eq!(
        typed_in(&["tenrai-wallet", "--network", "testnet", "balance"]).as_deref(),
        Some("testnet")
    );
    assert_eq!(
        typed_in(&["tenrai-wallet", "balance", "--network=development"]).as_deref(),
        Some("development")
    );
    assert_eq!(typed_in(&["tenrai-wallet", "--network"]), None);
    assert_eq!(
        typed_in(&["tenrai-wallet", "--", "--network", "testnet"]),
        None
    );
}

#[test]
fn only_known_networks_parse() {
    assert_eq!(parse("mainnet"), Ok(Network::Mainnet));
    assert_eq!(parse("testnet100"), Ok(Network::Testnet100));
    assert!(parse("Mainnet").is_err());
    assert!(parse("").is_err());
}
