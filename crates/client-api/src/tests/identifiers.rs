use super::*;

#[test]
fn accepts_an_exact_48_byte_identifier() {
    let expected = Hash384([0xab; 48]);
    let encoded = expected.to_hex();

    assert_eq!(encoded.len(), HASH384_HEX_LENGTH);
    assert_eq!(Hash384Hex::parse(&encoded), Ok(Hash384Hex::new(expected)));
    assert_eq!(
        serde_json::to_string(&Hash384Hex::new(expected)).unwrap(),
        format!("\"{encoded}\"")
    );
}

#[test]
fn rejects_short_and_noncanonical_identifiers() {
    let short = "ab".repeat(47);
    let short_32_byte = "ab".repeat(32);
    let upper = "AB".repeat(48);
    let invalid = format!("{}ag", "ab".repeat(47));

    assert_eq!(Hash384Hex::parse(&short), Err(Hash384HexError::WrongLength));
    assert_eq!(
        Hash384Hex::parse(&short_32_byte),
        Err(Hash384HexError::WrongLength)
    );
    assert_eq!(
        Hash384Hex::parse(&upper),
        Err(Hash384HexError::NonCanonical)
    );
    assert_eq!(
        Hash384Hex::parse(&invalid),
        Err(Hash384HexError::InvalidHex)
    );
    assert!(serde_json::from_str::<Hash384Hex>(&format!("\"{short_32_byte}\"")).is_err());
}
