use super::*;
use tenrai_primitives::SPEND_LOCK_COMMITMENT_BYTES;

fn record(outpoint: OutPoint, source: UtxoSource) -> UtxoRecord {
    UtxoRecord::new(
        outpoint,
        0x1112_1314,
        SpendLock::key_mldsa65([0x22; SPEND_LOCK_COMMITMENT_BYTES]).unwrap(),
        0x0102_0304_0506_0708,
        source,
    )
    .unwrap()
}

fn outpoint(transaction_marker: u8, output_index: u32) -> OutPoint {
    OutPoint {
        transaction_id: Hash384([transaction_marker; 48]),
        output_index,
    }
}

#[test]
fn fixed_record_vector_round_trips() {
    let record = record(outpoint(0x11, 0x0102_0304), UtxoSource::StakeReward);
    let bytes = record.encode();

    assert_eq!(UTXO_RECORD_BYTES, 118);
    assert_eq!(bytes.len(), UTXO_RECORD_BYTES);
    assert_eq!(&bytes[..48], &[0x11; 48]);
    assert_eq!(&bytes[48..52], &[1, 2, 3, 4]);
    assert_eq!(
        &bytes[52..68],
        &[0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x11, 0x12, 0x13, 0x14]
    );
    assert_eq!(bytes[68], 1);
    assert_eq!(&bytes[69..109], &[0x22; 40]);
    assert_eq!(&bytes[109..117], &[1, 2, 3, 4, 5, 6, 7, 8]);
    assert_eq!(bytes[117], UtxoSource::StakeReward.as_byte());
    assert_eq!(UtxoRecord::decode(&bytes), Ok(record));
    assert_eq!(record.subtotal(), record.amount());
    assert_eq!(
        record.map_key().to_hex(),
        "7371833ae9543bca6b3a98919395b8961301f375c559a82ec9c41fabe98c6d55355da385569302d488ece1dcb0503902"
    );
    assert_eq!(
        record.leaf_commitment().to_hex(),
        "1e23458ebcdf98e44f67fe5ba50b458dfc65af80310b2efd41ac17ad20b5cfd34a4020a2709495a24de292bb0a4082eb"
    );
}

#[test]
fn map_key_and_leaf_bind_the_full_outpoint() {
    let first = record(outpoint(7, 4), UtxoSource::Regular);
    let changed_index = record(outpoint(7, 5), UtxoSource::Regular);
    let changed_transaction = record(outpoint(8, 4), UtxoSource::Regular);

    assert_ne!(first.map_key(), changed_index.map_key());
    assert_ne!(first.map_key(), changed_transaction.map_key());
    assert_ne!(first.leaf_commitment(), changed_index.leaf_commitment());
    assert_ne!(
        first.leaf_commitment(),
        changed_transaction.leaf_commitment()
    );
    assert_ne!(
        &first.encode()[..UTXO_OUTPOINT_BYTES],
        &changed_index.encode()[..UTXO_OUTPOINT_BYTES]
    );
}

#[test]
fn decoder_rejects_noncanonical_records() {
    let record = record(outpoint(3, 1), UtxoSource::WorkReward);
    let bytes = record.encode();
    assert_eq!(
        UtxoRecord::decode(&bytes[..UTXO_RECORD_BYTES - 1]),
        Err(UtxoRecordError::InvalidLength)
    );

    let mut oversized = bytes.to_vec();
    oversized.push(0);
    assert_eq!(
        UtxoRecord::decode(&oversized),
        Err(UtxoRecordError::InvalidLength)
    );

    let mut zero_amount = bytes;
    zero_amount[UTXO_OUTPOINT_BYTES..UTXO_OUTPOINT_BYTES + 16].fill(0);
    assert_eq!(
        UtxoRecord::decode(&zero_amount),
        Err(UtxoRecordError::ZeroAmount)
    );

    let mut invalid_lock = bytes;
    invalid_lock[UTXO_OUTPOINT_BYTES + 16] = 4;
    assert_eq!(
        UtxoRecord::decode(&invalid_lock),
        Err(UtxoRecordError::InvalidLock)
    );

    let mut unsupported_source = bytes;
    unsupported_source[UTXO_RECORD_BYTES - 1] = 5;
    assert_eq!(
        UtxoRecord::decode(&unsupported_source),
        Err(UtxoRecordError::UnsupportedSource)
    );
}

#[test]
fn source_kinds_are_closed() {
    assert_eq!(UtxoSource::from_byte(0), Ok(UtxoSource::Regular));
    assert_eq!(UtxoSource::from_byte(1), Ok(UtxoSource::Genesis));
    assert_eq!(UtxoSource::from_byte(2), Ok(UtxoSource::WorkReward));
    assert_eq!(UtxoSource::from_byte(3), Ok(UtxoSource::StakeReward));
    assert_eq!(UtxoSource::from_byte(4), Ok(UtxoSource::PrivateExit));
    assert_eq!(
        UtxoSource::from_byte(5),
        Err(UtxoRecordError::UnsupportedSource)
    );
    assert_eq!(
        UtxoSource::from_byte(255),
        Err(UtxoRecordError::UnsupportedSource)
    );
}
