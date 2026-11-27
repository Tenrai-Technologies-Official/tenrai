use super::*;

fn commitment() -> CutCommitment {
    CutCommitment::new(
        Hash384([13; 48]),
        0x1234,
        0x0102_0304_0506_0708,
        0x1112_1314_1516_1718,
        Hash384([14; 48]),
        Hash384([15; 48]),
        Hash384([16; 48]),
        Hash384([17; 48]),
        Hash384([18; 48]),
        Hash384([19; 48]),
        Hash384([20; 48]),
        Hash384([21; 48]),
        Hash384([22; 48]),
        crate::ParentPrecommitReceipt::not_sampled().id(),
    )
}

#[test]
fn cut_id_has_a_stable_canonical_vector() {
    let cut = commitment();
    assert_eq!(
        cut.id().to_hex(),
        "6b3b0fb920738b2eaf1efad1cca513135360353df94909b60b8205bec2868574bd00897e3a5562cb9406a2eb72923895"
    );
}

#[test]
fn commitment_encoding_is_fixed_and_round_trips() {
    let cut = commitment();
    let encoded = cut.encode();

    assert_eq!(encoded.len(), CUT_COMMITMENT_BYTES);
    assert_eq!(&encoded[0..48], &[13; 48]);
    assert_eq!(&encoded[48..50], &0x1234_u16.to_be_bytes());
    assert_eq!(&encoded[50..58], &0x0102_0304_0506_0708_u64.to_be_bytes());
    assert_eq!(&encoded[58..66], &0x1112_1314_1516_1718_u64.to_be_bytes());
    assert_eq!(&encoded[66..114], &[14; 48]);
    assert_eq!(&encoded[114..162], &[15; 48]);
    assert_eq!(&encoded[162..210], &[16; 48]);
    assert_eq!(&encoded[210..258], &[17; 48]);
    assert_eq!(&encoded[258..306], &[18; 48]);
    assert_eq!(&encoded[306..354], &[19; 48]);
    assert_eq!(&encoded[354..402], &[20; 48]);
    assert_eq!(&encoded[402..450], &[21; 48]);
    assert_eq!(&encoded[450..498], &[22; 48]);
    assert_eq!(
        &encoded[498..546],
        crate::ParentPrecommitReceipt::not_sampled().id().as_bytes()
    );
    assert_eq!(
        cut.parent_precommit_receipt_id(),
        crate::ParentPrecommitReceipt::not_sampled().id()
    );
    assert_eq!(CutCommitment::from_bytes(&encoded), Ok(cut));
}

#[test]
fn commitment_decoder_requires_the_exact_width() {
    let encoded = commitment().encode();
    assert_eq!(
        CutCommitment::from_bytes(&encoded[..CUT_COMMITMENT_BYTES - 1]),
        Err(CutCommitmentError::WrongLength)
    );

    let mut extended = encoded.to_vec();
    extended.push(0);
    assert_eq!(
        CutCommitment::from_bytes(&extended),
        Err(CutCommitmentError::WrongLength)
    );
}

#[test]
fn commitment_identity_detects_tampering_in_each_field() {
    let original = commitment();
    let encoded = original.encode();

    for offset in [
        0, 48, 50, 58, 66, 114, 162, 210, 258, 306, 354, 402, 450, 498,
    ] {
        let mut tampered = encoded;
        tampered[offset] ^= 1;
        let decoded = CutCommitment::from_bytes(&tampered).unwrap();
        assert_ne!(decoded, original);
        assert_ne!(decoded.id(), original.id());
    }
}
