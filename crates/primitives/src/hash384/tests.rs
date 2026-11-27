use super::*;

#[test]
fn domain_changes_the_commitment() {
    assert_ne!(
        sha384_domain_hash(b"TRAI_A", &[b"payload"]),
        sha384_domain_hash(b"TRAI_B", &[b"payload"])
    );
}

#[test]
fn hex_round_trip_is_exact() {
    let value = sha384_domain_hash(b"TRAI_TEST", &[b"tenrai"]);
    assert_eq!(Hash384::from_hex(&value.to_hex()), Ok(value));
}

#[test]
fn a_domain_cannot_absorb_the_first_field() {
    assert_ne!(
        sha384_domain_hash(b"TRAI_AB", &[b"payload"]),
        sha384_domain_hash(b"TRAI_A", &[b"B", b"payload"])
    );
}

#[test]
fn a_field_boundary_cannot_be_moved() {
    assert_ne!(
        sha384_domain_hash(b"TRAI_TEST", &[b"ab", b"c"]),
        sha384_domain_hash(b"TRAI_TEST", &[b"a", b"bc"])
    );
    assert_ne!(
        sha384_domain_hash(b"TRAI_TEST", &[b"abc"]),
        sha384_domain_hash(b"TRAI_TEST", &[b"ab", b"c"])
    );
}

#[test]
fn the_field_count_is_committed() {
    assert_ne!(
        sha384_domain_hash(b"TRAI_TEST", &[]),
        sha384_domain_hash(b"TRAI_TEST", &[b""])
    );
}

#[test]
fn the_framing_matches_an_independently_assembled_preimage() {
    let mut preimage = Vec::new();
    preimage.extend_from_slice(&[0x00, 0x09]);
    preimage.extend_from_slice(b"TRAI_TEST");
    preimage.extend_from_slice(&[0, 0, 0, 0, 0, 0, 0, 2]);
    preimage.extend_from_slice(&[0, 0, 0, 0, 0, 0, 0, 3]);
    preimage.extend_from_slice(b"abc");
    preimage.extend_from_slice(&[0, 0, 0, 0, 0, 0, 0, 1]);
    preimage.extend_from_slice(b"d");

    let expected = Hash384(Sha384::digest(&preimage).into());
    assert_eq!(
        sha384_domain_hash(b"TRAI_TEST", &[b"abc", b"d"]),
        expected,
        "framing drifted from the documented preimage layout"
    );
}

#[test]
fn the_empty_field_list_matches_an_independently_assembled_preimage() {
    let mut preimage = Vec::new();
    preimage.extend_from_slice(&[0x00, 0x06]);
    preimage.extend_from_slice(b"TRAI_A");
    preimage.extend_from_slice(&[0, 0, 0, 0, 0, 0, 0, 0]);

    assert_eq!(
        sha384_domain_hash(b"TRAI_A", &[]),
        Hash384(Sha384::digest(&preimage).into())
    );
}

#[test]
#[should_panic(expected = "commitment domains are literals below 64 KiB")]
fn an_oversized_domain_is_rejected_rather_than_truncated() {
    let domain = vec![b'x'; usize::from(u16::MAX) + 1];
    sha384_domain_hash(&domain, &[b"payload"]);
}
