use super::*;
use std::sync::atomic::{AtomicU64, Ordering};
use tenrai_primitives::{MLDSA65_PUBLIC_KEY_BYTES, ThresholdDescriptor};
use tenrai_wallet::MnemonicWords;

static NEXT: AtomicU64 = AtomicU64::new(0);

fn wallet() -> Wallet {
    let serial = NEXT.fetch_add(1, Ordering::Relaxed);
    let file = std::env::temp_dir().join(format!("tenrai-proof-{}-{serial}", std::process::id()));
    let created = Wallet::create(
        &file,
        b"correct horse battery staple",
        MnemonicWords::TwentyFour,
        "",
    )
    .unwrap();
    let _ = std::fs::remove_file(file);
    created.into_wallet()
}

#[test]
fn a_change_address_found_by_search_proves_its_owner() {
    let wallet = wallet();
    let path = DerivationPath::new(0, AddressBranch::Change, 3).unwrap();
    let address = wallet.address_at(path).unwrap();
    assert_eq!(locate(&wallet, 0, &address).unwrap(), path);
    let request = new_request(&address.to_text(AddressNetwork::Development), 600).unwrap();
    let document = answer(&wallet, path, &request).unwrap();
    let checked = serde_json::to_value(verify(&document, Some(&request)).unwrap()).unwrap();
    assert_eq!(checked["valid"], true);
    assert_eq!(
        checked["verification_words"],
        words(&address, AddressNetwork::Development)
    );
}

#[test]
fn a_proof_holds_for_its_own_request_only() {
    let wallet = wallet();
    let text = wallet.address_text(AddressNetwork::Development);
    let request = new_request(&text, 600).unwrap();
    let document = answer(&wallet, DerivationPath::DEFAULT, &request).unwrap();
    assert!(verify(&document, None).is_ok());
    assert!(verify(&document, Some(&new_request(&text, 600).unwrap())).is_err());
    let mut expired = request.clone();
    expired.expires_at = now() - 1;
    assert!(answer(&wallet, DerivationPath::DEFAULT, &expired).is_err());
    let other = DerivationPath::new(0, AddressBranch::Receive, 1).unwrap();
    assert!(answer(&wallet, other, &request).is_err());
}

#[test]
fn bad_lifetimes_and_threshold_addresses_get_no_request() {
    let text = wallet().address_text(AddressNetwork::Testnet);
    assert!(new_request(&text, 0).is_err());
    assert!(new_request(&text, MAX_ADDRESS_PROOF_VALID_FOR.as_secs() + 1).is_err());
    let members = (1..=3_u8)
        .map(|seed| [seed; MLDSA65_PUBLIC_KEY_BYTES])
        .collect::<Vec<_>>();
    let shared = Address::from_threshold_descriptor(&ThresholdDescriptor::new(2, members).unwrap());
    assert!(new_request(&shared.to_text(AddressNetwork::Testnet), 600).is_err());
}

#[test]
fn a_payment_uri_has_the_words_of_its_address() {
    let address = wallet().address();
    let uri = address.to_payment_uri(AddressNetwork::Mainnet);
    let NetworkAddress {
        address: parsed,
        network,
    } = parse(&uri).unwrap();
    let expected = words(&address, AddressNetwork::Mainnet);
    assert_eq!(words(&parsed, network), expected);
    assert_eq!(expected.split(' ').count(), 6);
    assert_ne!(expected, words(&address, AddressNetwork::Testnet));
}
