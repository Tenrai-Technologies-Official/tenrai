use crate::{ADDRESS_FORMAT_VERSION, Address, AddressNetwork, sha384_domain_hash};
use std::sync::OnceLock;

/// Hash domain of the address verification words, version 1.
pub const ADDRESS_WORDS_DOMAIN: &[u8] = b"TRAI_ADDRESS_WORDS_V1";
pub const ADDRESS_WORD_COUNT: usize = 6;
pub const ADDRESS_WORD_LIST_LEN: usize = 2_048;
const WORD_BITS: usize = 11;
const WORD_LIST: &str = include_str!("address_words_v1.txt");

/// The 2048 address verification words of version 1, in their fixed order.
pub fn address_word_list() -> &'static [&'static str] {
    static LIST: OnceLock<Vec<&'static str>> = OnceLock::new();
    LIST.get_or_init(|| WORD_LIST.lines().collect())
}

/// Six public words that stand for an address, for comparing it on two screens or reading it out.
/// They are no secret and no recovery phrase, and they do not prove who owns the address.
pub fn address_verification_words(
    address: &Address,
    network: AddressNetwork,
) -> [&'static str; ADDRESS_WORD_COUNT] {
    let digest = sha384_domain_hash(
        ADDRESS_WORDS_DOMAIN,
        &[
            network.hrp().as_bytes(),
            &[ADDRESS_FORMAT_VERSION],
            address.lock().as_bytes(),
        ],
    );
    let list = address_word_list();
    let mut words = [""; ADDRESS_WORD_COUNT];
    for (position, word) in words.iter_mut().enumerate() {
        let index = (position * WORD_BITS..(position + 1) * WORD_BITS)
            .fold(0_usize, |index, bit| {
                (index << 1) | usize::from((digest.0[bit / 8] >> (7 - bit % 8)) & 1)
            });
        *word = list[index];
    }
    words
}

#[cfg(test)]
#[path = "address_words_tests.rs"]
mod tests;
