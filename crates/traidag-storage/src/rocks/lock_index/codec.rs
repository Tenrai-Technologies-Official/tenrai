//! Local event values; keys, pagination order and returned records stay unchanged.

use super::{
    EVENT_KEY_BYTES, LockEvent, LockEventKind, LockIndexError, SPEND_LOCK_BYTES, SpendLock,
    UtxoRecord, UtxoSource, decode_by_height_key, decode_height, decode_outpoint,
};
use tenrai_primitives::Hash384;

const VERSION: u16 = 2;
const PRESENT: u8 = 0x80;
const SOURCE_MASK: u8 = 0x07;

pub(super) fn by_height_value(
    lock: SpendLock,
    event_height: u64,
    processing_height: u64,
) -> Vec<u8> {
    let mut value = lock.as_bytes().to_vec();
    if event_height != processing_height {
        value.extend_from_slice(&event_height.to_be_bytes());
    }
    value
}

pub(super) fn decode_by_height_value(
    key: &[u8],
    value: &[u8],
) -> Result<(SpendLock, u64), LockIndexError> {
    decode_by_height_key(key)?;
    if value.len() != SPEND_LOCK_BYTES && value.len() != SPEND_LOCK_BYTES + 8 {
        return Err(LockIndexError::Malformed);
    }
    let lock = SpendLock::from_bytes(
        value[..SPEND_LOCK_BYTES]
            .try_into()
            .expect("checked length"),
    )
    .map_err(|_| LockIndexError::Malformed)?;
    let event_height = if value.len() == SPEND_LOCK_BYTES {
        decode_height(&key[1..9])?
    } else {
        decode_height(&value[SPEND_LOCK_BYTES..])?
    };
    Ok((lock, event_height))
}

pub(super) fn event_value(
    record: &UtxoRecord,
    kind: LockEventKind,
    spender: Option<Hash384>,
) -> Vec<u8> {
    let mut bytes = Vec::with_capacity(75);
    bytes.extend_from_slice(&VERSION.to_be_bytes());
    bytes.push(record.source().as_byte() | if spender.is_some() { PRESENT } else { 0 });
    bytes.extend_from_slice(&record.amount().to_be_bytes());
    if kind == LockEventKind::Spent {
        bytes.extend_from_slice(&record.created_finalized_height().to_be_bytes());
    }
    if let Some(spender) = spender {
        bytes.extend_from_slice(spender.as_bytes());
    }
    bytes
}

pub(super) fn decode_event(
    lock: SpendLock,
    key: &[u8],
    value: &[u8],
) -> Result<LockEvent, LockIndexError> {
    if key.len() != EVENT_KEY_BYTES || !key.starts_with(lock.as_bytes()) {
        return Err(LockIndexError::Malformed);
    }
    let height = decode_height(&key[SPEND_LOCK_BYTES..SPEND_LOCK_BYTES + 8])?;
    let kind = match key[SPEND_LOCK_BYTES + 8] {
        0 => LockEventKind::Received,
        1 => LockEventKind::Spent,
        _ => return Err(LockIndexError::Malformed),
    };
    let outpoint = decode_outpoint(&key[SPEND_LOCK_BYTES + 9..])?;
    if value.len() < 19
        || u16::from_be_bytes(value[..2].try_into().expect("checked length")) != VERSION
        || value[2] & !(PRESENT | SOURCE_MASK) != 0
    {
        return Err(LockIndexError::Malformed);
    }
    let source = UtxoSource::from_byte(value[2] & SOURCE_MASK)?;
    let present = value[2] & PRESENT != 0;
    let fields = if kind == LockEventKind::Spent { 27 } else { 19 };
    if value.len() != fields + if present { 48 } else { 0 } {
        return Err(LockIndexError::Malformed);
    }
    let amount = u128::from_be_bytes(value[3..19].try_into().expect("checked length"));
    let created = if kind == LockEventKind::Spent {
        decode_height(&value[19..27])?
    } else {
        height
    };
    let record = UtxoRecord::new(outpoint, amount, lock, created, source)?;
    let spender = present.then(|| Hash384(value[fields..].try_into().expect("checked length")));
    Ok(LockEvent {
        height,
        kind,
        record,
        spender,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::rocks::lock_index::{BY_HEIGHT_KEY_BYTES, by_height_key, event_key};
    use tenrai_traidag::OutPoint;

    fn record(source: UtxoSource) -> UtxoRecord {
        UtxoRecord::new(
            OutPoint {
                transaction_id: Hash384([7; 48]),
                output_index: u32::MAX,
            },
            u128::MAX,
            SpendLock::key_mldsa65([8; 40]).unwrap(),
            42,
            source,
        )
        .unwrap()
    }

    #[test]
    fn event_records_roundtrip_all_sources_spender_states_and_integer_boundaries() {
        for source in [
            UtxoSource::Regular,
            UtxoSource::Genesis,
            UtxoSource::WorkReward,
            UtxoSource::StakeReward,
            UtxoSource::PrivateExit,
        ] {
            let record = record(source);
            for kind in [LockEventKind::Received, LockEventKind::Spent] {
                let height = if kind == LockEventKind::Received {
                    42
                } else {
                    u64::MAX
                };
                let key = event_key(record.lock(), height, kind, record.outpoint());
                for spender in [None, Some(Hash384::ZERO), Some(Hash384([9; 48]))] {
                    let bytes = event_value(&record, kind, spender);
                    let decoded = decode_event(record.lock(), &key, &bytes).unwrap();
                    assert_eq!(decoded.height, height);
                    assert_eq!(decoded.kind, kind);
                    assert_eq!(decoded.record, record);
                    assert_eq!(decoded.spender, spender);
                    assert_eq!(
                        event_value(&decoded.record, decoded.kind, decoded.spender),
                        bytes
                    );
                }
            }
        }
    }

    #[test]
    fn by_height_values_preserve_creation_heights_that_differ_from_processing_height() {
        let record = record(UtxoSource::Regular);
        let key = by_height_key(100, LockEventKind::Received, record.outpoint());
        let compact = by_height_value(record.lock(), 100, 100);
        assert_eq!(compact.len(), 41);
        assert_eq!(
            decode_by_height_value(&key, &compact).unwrap(),
            (record.lock(), 100)
        );
        let exception = by_height_value(record.lock(), 42, 100);
        assert_eq!(exception.len(), 49);
        assert_eq!(
            decode_by_height_value(&key, &exception).unwrap(),
            (record.lock(), 42)
        );
    }

    #[test]
    fn event_values_reject_invalid_flags_versions_and_trailing_bytes() {
        let record = record(UtxoSource::Regular);
        let key = event_key(
            record.lock(),
            42,
            LockEventKind::Received,
            record.outpoint(),
        );
        let mut value = event_value(&record, LockEventKind::Received, None);
        value[2] |= 0x40;
        assert!(decode_event(record.lock(), &key, &value).is_err());
        value[2] = 0;
        value[1] = 3;
        assert!(decode_event(record.lock(), &key, &value).is_err());
        value[1] = 2;
        value.push(0);
        assert!(decode_event(record.lock(), &key, &value).is_err());
        assert!(decode_by_height_value(&[0; BY_HEIGHT_KEY_BYTES - 1], &[0; 41]).is_err());
        let mut incompatible = crate::rocks::lock_index::utxo_value(&record);
        incompatible.push(0);
        incompatible.extend_from_slice(Hash384::ZERO.as_bytes());
        assert_eq!(incompatible.len(), 74);
        assert!(decode_event(record.lock(), &key, &incompatible).is_err());
    }
}
