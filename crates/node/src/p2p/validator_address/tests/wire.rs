use super::*;
use crate::p2p::{node_auth::NodeAuthenticator, validator_address::record::RecordFields};
use tenrai_auth::MlDsa65KeygenSeed;

fn record(byte: u8) -> AddressRecord {
    AddressRecord::sign(
        &NodeAuthenticator::new(MlDsa65KeygenSeed::from_bytes([byte; 32])),
        RecordFields {
            chain_id: Hash384([1; 48]),
            validator_id: Hash384([byte; 48]),
            sequence: u64::from(byte),
            issued_at: 10,
            expires_at: 20,
            addresses: vec!["/ip4/203.0.113.5/tcp/28704".parse().unwrap()],
        },
    )
    .unwrap()
}

#[test]
fn digests_and_records_cross_the_wire_unchanged() {
    let digest = AddressRequest::Digest(vec![(Hash384([3; 48]), 9), (Hash384([4; 48]), 1)]);
    let push = AddressRequest::Records(vec![record(1), record(2)]);
    let answer = AddressResponse::Records(vec![record(3)]);

    assert_eq!(
        AddressRequest::decode(&digest.encode().unwrap()).unwrap(),
        digest
    );
    assert_eq!(
        AddressRequest::decode(&push.encode().unwrap()).unwrap(),
        push
    );
    assert_eq!(
        AddressResponse::decode(&answer.encode().unwrap()).unwrap(),
        answer
    );
    assert_eq!(
        AddressResponse::decode(&AddressResponse::Done.encode().unwrap()).unwrap(),
        AddressResponse::Done
    );
}

#[test]
fn a_full_record_batch_fits_into_one_frame() {
    let one = record(5).encode().len();

    assert!(2 + MAX_RECORDS_PER_MESSAGE * (2 + one) <= MAX_MESSAGE_BYTES);
    assert!(MAX_RECORD_BYTES <= usize::from(u16::MAX));
}

#[test]
fn oversized_or_unknown_messages_are_refused() {
    let mut digest = vec![DIGEST, u8::try_from(MAX_DIGEST_ENTRIES + 1).unwrap()];
    digest.extend(std::iter::repeat_n(0, (MAX_DIGEST_ENTRIES + 1) * 56));
    let mut trailing = AddressResponse::Done.encode().unwrap();
    trailing.push(0);

    assert!(AddressRequest::decode(&digest).is_err());
    assert!(AddressRequest::decode(&[DONE]).is_err());
    assert!(AddressResponse::decode(&[DIGEST, 0]).is_err());
    assert!(AddressResponse::decode(&trailing).is_err());
    for size in [MAX_DIGEST_ENTRIES + 1, 256] {
        assert!(
            AddressRequest::Digest(vec![(Hash384::ZERO, 1); size])
                .encode()
                .is_err()
        );
    }
    let oversized = vec![record(1); MAX_RECORDS_PER_MESSAGE + 1];
    assert!(AddressRequest::Records(oversized.clone()).encode().is_err());
    assert!(AddressResponse::Records(oversized).encode().is_err());
}
