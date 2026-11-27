use super::*;
use crate::{SpendLock, ThresholdDescriptor};
use sha2::{Digest, Sha256};

const LIST_SHA256: &str = "55149311582c84d0baafbbbb98ad8329e5c365fba3be78ccb2aaf180a4ddc344";

#[test]
fn the_word_list_is_the_published_one() {
    let digest = Sha256::digest(WORD_LIST.as_bytes());
    assert_eq!(hex::encode(digest), LIST_SHA256);
    let list = address_word_list();
    assert_eq!(list.len(), ADDRESS_WORD_LIST_LEN);
    assert!(list.windows(2).all(|pair| pair[0] < pair[1]));
    assert!(list.iter().all(|word| {
        (4..=8).contains(&word.len()) && word.bytes().all(|byte| byte.is_ascii_lowercase())
    }));
    let prefixes = list
        .iter()
        .map(|word| &word[..4])
        .collect::<std::collections::BTreeSet<_>>();
    assert_eq!(prefixes.len(), ADDRESS_WORD_LIST_LEN);
}

#[test]
fn the_words_follow_the_address_and_its_network() {
    let address = Address::new(SpendLock::key_mldsa65([7; 40]).unwrap());
    let other = Address::new(SpendLock::key_mldsa65([8; 40]).unwrap());
    let words = address_verification_words(&address, AddressNetwork::Mainnet);
    assert_eq!(
        words,
        address_verification_words(&address, AddressNetwork::Mainnet)
    );
    assert_ne!(
        words,
        address_verification_words(&address, AddressNetwork::Testnet)
    );
    assert_ne!(
        words,
        address_verification_words(&other, AddressNetwork::Mainnet)
    );
    assert!(words.iter().all(|word| address_word_list().contains(word)));
}

#[test]
fn threshold_addresses_have_words_too() {
    let members = (1..=3_u8)
        .map(|seed| [seed; crate::MLDSA65_PUBLIC_KEY_BYTES])
        .collect::<Vec<_>>();
    let descriptor = ThresholdDescriptor::new(2, members).unwrap();
    let address = Address::from_threshold_descriptor(&descriptor);
    let words = address_verification_words(&address, AddressNetwork::Development);
    assert!(words.iter().all(|word| address_word_list().contains(word)));
}
