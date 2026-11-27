use super::*;
use bech32::{Bech32, Hrp};

fn sample_address() -> Address {
    Address::from_mldsa65_public_key(&[0x42; MLDSA65_PUBLIC_KEY_BYTES])
}

#[test]
fn bech32m_addresses_round_trip_on_every_network() {
    let address = sample_address();
    for network in [
        AddressNetwork::Mainnet,
        AddressNetwork::Testnet,
        AddressNetwork::Development,
    ] {
        let text = address.to_text(network);
        assert!(text.starts_with(&format!("{}1", network.hrp())));
        assert!(text.len() <= 90);
        assert_eq!(
            Address::parse(&text),
            Ok(NetworkAddress { address, network })
        );
        assert_eq!(Address::parse_for_network(&text, network), Ok(address));
    }
}

#[test]
fn the_burn_address_is_fixed_on_every_network() {
    for (network, text) in [
        (
            AddressNetwork::Mainnet,
            "trai1qyqsqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqhhus7s",
        ),
        (
            AddressNetwork::Testnet,
            "ttrai1qyqsqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqfztafh",
        ),
        (
            AddressNetwork::Development,
            "dtrai1qyqsqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqpxq6ml",
        ),
    ] {
        assert_eq!(Address::BURN.to_text(network), text);
        assert_eq!(Address::parse_for_network(text, network), Ok(Address::BURN));
    }
    assert_eq!(Address::BURN.lock(), SpendLock::BURN);
}

#[test]
fn only_bech32m_and_lower_case_text_is_accepted() {
    let address = sample_address();
    let mut payload = [0; ADDRESS_PAYLOAD_BYTES];
    payload[0] = ADDRESS_FORMAT_VERSION;
    payload[1..].copy_from_slice(address.lock().as_bytes());
    let hrp = Hrp::parse(AddressNetwork::Mainnet.hrp()).unwrap();
    let old_checksum = bech32::encode::<Bech32>(hrp, &payload).unwrap();
    assert_eq!(
        Address::parse(&old_checksum),
        Err(AddressParseError::InvalidEncoding)
    );

    let text = address.to_text(AddressNetwork::Mainnet);
    assert_eq!(
        Address::parse(&text.to_uppercase()),
        Err(AddressParseError::Uppercase)
    );
}

#[test]
fn payload_and_lock_validation_are_strict() {
    let hrp = Hrp::parse(AddressNetwork::Mainnet.hrp()).unwrap();
    let short = bech32::encode::<Bech32m>(hrp, &[ADDRESS_FORMAT_VERSION]).unwrap();
    assert_eq!(
        Address::parse(&short),
        Err(AddressParseError::InvalidPayloadLength)
    );

    let address = sample_address();
    let mut bad_version = [0; ADDRESS_PAYLOAD_BYTES];
    bad_version[1..].copy_from_slice(address.lock().as_bytes());
    let bad_version = bech32::encode::<Bech32m>(hrp, &bad_version).unwrap();
    assert_eq!(
        Address::parse(&bad_version),
        Err(AddressParseError::UnsupportedFormatVersion)
    );

    let mut bad_lock = [0; ADDRESS_PAYLOAD_BYTES];
    bad_lock[0] = ADDRESS_FORMAT_VERSION;
    bad_lock[1] = 255;
    let bad_lock = bech32::encode::<Bech32m>(hrp, &bad_lock).unwrap();
    assert_eq!(
        Address::parse(&bad_lock),
        Err(AddressParseError::InvalidSpendLock(
            SpendLockError::UnsupportedAuthProfile
        ))
    );
}

#[test]
fn payment_uris_are_network_bound_and_have_no_parameters() {
    let address = sample_address();
    for network in [
        AddressNetwork::Mainnet,
        AddressNetwork::Testnet,
        AddressNetwork::Development,
    ] {
        let uri = address.to_payment_uri(network);
        assert_eq!(
            Address::parse_payment_uri(&uri),
            Ok(NetworkAddress { address, network })
        );
    }

    let text = address.to_text(AddressNetwork::Mainnet);
    assert_eq!(
        Address::parse_payment_uri(&format!("trai:{text}?amount=1")),
        Err(AddressParseError::InvalidPaymentUri)
    );
    assert_eq!(
        Address::parse_payment_uri(&format!("trai-test:{text}")),
        Err(AddressParseError::NetworkMismatch)
    );
}

#[test]
fn address_consensus_encoding_is_the_spend_lock_only() {
    let address = sample_address();
    let bytes = address.to_bytes();
    assert_eq!(bytes.len(), SPEND_LOCK_BYTES);
    assert_eq!(Address::from_bytes(&bytes), Ok(address));
}

#[test]
fn threshold_addresses_use_the_same_bech32m_envelope() {
    let descriptor = ThresholdDescriptor::new(
        2,
        vec![
            [1; MLDSA65_PUBLIC_KEY_BYTES],
            [2; MLDSA65_PUBLIC_KEY_BYTES],
            [3; MLDSA65_PUBLIC_KEY_BYTES],
        ],
    )
    .unwrap();
    let address = Address::from_threshold_descriptor(&descriptor);
    let text = address.to_text(AddressNetwork::Mainnet);
    assert_eq!(
        Address::parse_for_network(&text, AddressNetwork::Mainnet),
        Ok(address)
    );
}
