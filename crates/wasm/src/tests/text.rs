use super::{address, key};
use crate::{error::ApiError, hd, text};

#[test]
fn amounts_convert_without_floating_point() {
    assert_eq!(text::parse_amount("1.5"), Ok("150000000".into()));
    assert_eq!(text::parse_amount("0.00000001"), Ok("1".into()));
    assert_eq!(
        text::parse_amount("200000000"),
        Ok("20000000000000000".into())
    );
    assert_eq!(text::format_amount("150000000"), Ok("1.50000000".into()));
    for rejected in ["1.", ".5", "01", "1.123456789", "1,5", "-1", ""] {
        assert!(
            text::parse_amount(rejected).is_err(),
            "{rejected} must be refused"
        );
    }
    assert!(text::format_amount("007").is_err());
}

#[test]
fn addresses_are_bound_to_their_network_family() {
    let owner = address(&key(31));
    assert_eq!(text::parse_address(&owner, "testnet100"), Ok(owner.clone()));
    assert_eq!(text::parse_address(&owner, "testnet"), Ok(owner.clone()));
    assert_eq!(
        text::parse_address(&owner, "mainnet"),
        Err(ApiError::Field("address"))
    );
    assert_eq!(text::parse_address(&owner, "moon"), Err(ApiError::Network));
}

#[test]
fn wallet_signatures_name_their_purpose() {
    assert!(hd::SigningPurpose::parse("spend").is_ok());
    assert!(hd::SigningPurpose::parse("operation").is_ok());
    assert!(hd::SigningPurpose::parse("possession").is_ok());
    assert_eq!(
        hd::SigningPurpose::parse("other"),
        Err(ApiError::Field("purpose"))
    );
}

#[test]
fn the_burn_address_is_the_same_everywhere() {
    assert_eq!(
        text::burn_address("mainnet").unwrap(),
        "trai1qyqsqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqhhus7s"
    );
    assert_eq!(
        text::burn_address("testnet").unwrap(),
        "ttrai1qyqsqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqfztafh"
    );
    let development = text::burn_address("development").unwrap();
    assert_eq!(
        development,
        "dtrai1qyqsqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqpxq6ml"
    );
    assert_eq!(
        text::parse_address(&development, "development"),
        Ok(development)
    );
    assert!(text::burn_address("elsewhere").is_err());
}
