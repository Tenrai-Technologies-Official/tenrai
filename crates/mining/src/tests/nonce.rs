use super::*;

#[test]
fn the_counter_is_little_endian_in_the_first_eight_bytes() {
    let nonce = compose(&[], 0, 0x0102_0304_0506_0708);
    assert_eq!(nonce[..8], [8, 7, 6, 5, 4, 3, 2, 1]);
    assert_eq!(counter(&nonce), 0x0102_0304_0506_0708);
}

#[test]
fn units_and_prefixes_separate_the_search_space() {
    let prefix = [0xaa, 0xbb];
    let first = compose(&prefix, 1, 5);
    let second = compose(&prefix, 2, 5);
    assert_ne!(first, second);
    assert!(has_prefix(&first, &prefix));
    assert!(!has_prefix(&first, &[0xaa, 0xbc]));
    assert_eq!(first[8..12], 1_u32.to_le_bytes());
    assert_eq!(first[30..], prefix);
}

#[test]
#[should_panic(expected = "nonce prefix is too long")]
fn an_oversized_prefix_is_refused() {
    compose(&[0; MAX_PREFIX_BYTES + 1], 0, 0);
}
