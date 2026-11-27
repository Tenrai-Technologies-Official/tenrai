use super::*;

fn sample_header() -> WorkHeader {
    WorkHeader::new(
        Hash384([1; 48]),
        Hash384([2; 48]),
        Hash384([3; 48]),
        Hash384([4; 48]),
        0x0102_0304,
        0x0102_0304_0506_0708,
        RewardLock::key_mldsa65([5; 40]).unwrap(),
        [6; 32],
        [7; 32],
    )
    .unwrap()
}

#[test]
fn native_rewards_fail_closed_in_constructors_and_wire_decoding() {
    let header = sample_header();
    assert_eq!(
        WorkHeader::new(
            header.chain_id(),
            header.work_ref(),
            header.parents_root(),
            header.payload_root(),
            header.payload_length(),
            header.payload_mass(),
            RewardLock::native_v1([7; 40]),
            header.nonce(),
            header.extranonce(),
        ),
        Err(WorkHeaderError::NativeRewardLock)
    );
    let mut bytes = header.encode();
    bytes[REWARD_LOCK_OFFSET] = 3;
    assert_eq!(
        WorkHeader::from_bytes(&bytes),
        Err(WorkHeaderError::NativeRewardLock)
    );
}

#[test]
fn header_encoding_is_fixed_and_big_endian() {
    let header = sample_header();
    let encoded = header.encode();

    assert_eq!(encoded.len(), WORK_HEADER_BYTES);
    assert_eq!(&encoded[0..48], &[1; 48]);
    assert_eq!(&encoded[48..50], &WORK_HEADER_VERSION.to_be_bytes());
    assert_eq!(encoded[50], TENQ_ALGORITHM_ID);
    assert_eq!(&encoded[51..99], &[2; 48]);
    assert_eq!(&encoded[99..147], &[3; 48]);
    assert_eq!(&encoded[147..195], &[4; 48]);
    assert_eq!(&encoded[195..199], &[1, 2, 3, 4]);
    assert_eq!(&encoded[199..207], &[1, 2, 3, 4, 5, 6, 7, 8]);
    assert_eq!(&encoded[207..248], header.reward_lock().as_bytes());
    assert_eq!(&encoded[248..280], &[6; 32]);
    assert_eq!(&encoded[280..312], &[7; 32]);
    assert_eq!(WorkHeader::from_bytes(&encoded), Ok(header));
}

#[test]
fn proof_preimage_and_block_id_use_separate_domains() {
    let header = sample_header();
    let preimage = header.pow_preimage();

    assert_eq!(preimage.len(), POW_PREIMAGE_BYTES);
    assert_eq!(&preimage[..11], TENQ_POW_DOMAIN);
    assert_eq!(&preimage[11..], &header.encode());
    assert_ne!(
        header.block_id(),
        sha384_domain_hash(TENQ_POW_DOMAIN, &[&header.encode()])
    );
    assert_eq!(
        header.block_id().to_hex(),
        "f8f21968c004f17e7da26cd71edd6f9847f8900ffda72d68f2cf354e7df13377968e55cbb72dca40328cf63f5ca73222"
    );
}

#[test]
fn noncanonical_header_encodings_are_rejected() {
    let header = sample_header();
    assert_eq!(
        WorkHeader::from_bytes(&header.encode()[..WORK_HEADER_BYTES - 1]),
        Err(WorkHeaderError::WrongLength)
    );

    let mut unsupported_algorithm = header.encode();
    unsupported_algorithm[ALGORITHM_OFFSET] = 1;
    assert_eq!(
        WorkHeader::from_bytes(&unsupported_algorithm),
        Err(WorkHeaderError::UnsupportedAlgorithm)
    );

    let mut unsupported_version = header.encode();
    unsupported_version[VERSION_OFFSET..ALGORITHM_OFFSET].copy_from_slice(&2_u16.to_be_bytes());
    assert_eq!(
        WorkHeader::from_bytes(&unsupported_version),
        Err(WorkHeaderError::UnsupportedVersion)
    );
}
