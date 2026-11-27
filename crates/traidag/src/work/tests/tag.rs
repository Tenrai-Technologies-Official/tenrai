use super::*;

#[test]
fn a_tag_round_trips_and_keeps_the_random_tail() {
    let extranonce = tag_extranonce("/TenraiPool/ #7", [0xaa; 32]).unwrap();
    assert_eq!(extranonce[0], 15);
    assert_eq!(miner_tag(&extranonce), Some("/TenraiPool/ #7"));
    assert!(extranonce[16..].iter().all(|byte| *byte == 0xaa));
}

#[test]
fn the_reference_miner_tag_fits() {
    let tag = "Tenrai Ref v10.12.3";
    let extranonce = tag_extranonce(tag, [0xaa; 32]).unwrap();
    assert_eq!(miner_tag(&extranonce), Some(tag));
}

#[test]
fn an_empty_tag_is_marked_as_absent() {
    let extranonce = tag_extranonce("", [0xaa; 32]).unwrap();
    assert_eq!(extranonce[0], 0);
    assert_eq!(miner_tag(&extranonce), None);
}

#[test]
fn markup_and_oversized_tags_are_refused() {
    for tag in [
        "<script>",
        "a\"b",
        "it's",
        "a&b",
        "back\\slash",
        "tab\there",
        "café",
        " lead",
        "trail ",
    ] {
        assert_eq!(
            tag_extranonce(tag, [0; 32]),
            Err(MinerTagError::Character),
            "{tag}"
        );
    }
    assert_eq!(
        tag_extranonce(&"x".repeat(MAX_MINER_TAG_BYTES + 1), [0; 32]),
        Err(MinerTagError::TooLong)
    );
    assert!(tag_extranonce(&"x".repeat(MAX_MINER_TAG_BYTES), [0; 32]).is_ok());
}

#[test]
fn hostile_headers_decode_as_no_tag() {
    let mut extranonce = [0_u8; 32];
    extranonce[0] = 8;
    extranonce[1..9].copy_from_slice(b"<script>");
    assert_eq!(miner_tag(&extranonce), None);
    extranonce[0] = 31;
    assert_eq!(miner_tag(&extranonce), None);
    extranonce[0] = 2;
    extranonce[1..3].copy_from_slice(&[0xc3, 0xbc]);
    assert_eq!(miner_tag(&extranonce), None);
}
