use super::*;

fn lock(owner: u8) -> SpendLock {
    SpendLock::key_mldsa65([owner; 40]).unwrap()
}
fn ranges() -> Vec<(SpendLock, u64)> {
    vec![(lock(7), 2), (lock(8), 4)]
}
fn binding() -> Hash384 {
    scope(Hash384([1; 48]), Hash384([2; 48]), 10, &ranges())
}
fn last() -> LockEventCursor {
    LockEventCursor {
        height: 7,
        kind: LockEventKind::Spent,
        outpoint: OutPoint {
            transaction_id: Hash384([0xab; 48]),
            output_index: u32::MAX,
        },
    }
}

#[test]
fn batch_cursor_is_fixed224_lower_hex_and_roundtrips_both_active_position_forms() {
    for cursor in [
        Cursor {
            completed: 0,
            last: Some(last()),
        },
        Cursor {
            completed: 1,
            last: None,
        },
    ] {
        let encoded = encode(binding(), cursor);
        assert_eq!(encoded.as_str().len(), 224);
        assert!(
            encoded
                .as_str()
                .bytes()
                .all(|byte| matches!(byte,b'0'..=b'9'|b'a'..=b'f'))
        );
        assert_eq!(
            decode(encoded.as_str(), binding(), 10, &ranges()).unwrap(),
            cursor
        );
    }
}

#[test]
fn scope_binds_trusted_chain_genesis_fixed_target_order_and_each_original_watermark() {
    let current = binding();
    let mut reversed = ranges();
    reversed.reverse();
    let mut changed = ranges();
    changed[0].1 += 1;
    for other in [
        scope(Hash384([3; 48]), Hash384([2; 48]), 10, &ranges()),
        scope(Hash384([1; 48]), Hash384([3; 48]), 10, &ranges()),
        scope(Hash384([1; 48]), Hash384([2; 48]), 11, &ranges()),
        scope(Hash384([1; 48]), Hash384([2; 48]), 10, &reversed),
        scope(Hash384([1; 48]), Hash384([2; 48]), 10, &changed),
    ] {
        assert_ne!(other, current);
        assert!(
            decode(
                encode(
                    current,
                    Cursor {
                        completed: 0,
                        last: Some(last())
                    }
                )
                .as_str(),
                other,
                10,
                &ranges()
            )
            .is_err()
        );
    }
    // There is no limit input in scope: a continuation may choose another bounded page size.
    assert_eq!(
        scope(Hash384([1; 48]), Hash384([2; 48]), 10, &ranges()),
        current
    );
}

#[test]
fn corrupt_version_owner_flag_padding_kind_height_and_transport_encodings_fail_closed() {
    let raw = hex::decode(
        encode(
            binding(),
            Cursor {
                completed: 0,
                last: Some(last()),
            },
        )
        .as_str(),
    )
    .unwrap();
    for (offset, value) in [(0, 0xf1), (49, 2), (49, 64), (50, 2), (59, 2)] {
        let mut bytes = raw.clone();
        bytes[offset] = value;
        assert!(decode(&hex::encode(bytes), binding(), 10, &ranges()).is_err());
    }
    for height in [0_u64, 2, 11] {
        let mut bytes = raw.clone();
        bytes[51..59].copy_from_slice(&height.to_be_bytes());
        assert!(decode(&hex::encode(bytes), binding(), 10, &ranges()).is_err());
    }
    let blank = encode(
        binding(),
        Cursor {
            completed: 1,
            last: None,
        },
    );
    let mut padding = hex::decode(blank.as_str()).unwrap();
    padding[111] = 1;
    assert!(decode(&hex::encode(padding), binding(), 10, &ranges()).is_err());
    for text in [
        "".to_owned(),
        hex::encode(&raw[..111]),
        format!("{}0", hex::encode(&raw)),
        hex::encode(&raw).to_uppercase(),
        "g".repeat(224),
    ] {
        assert!(decode(&text, binding(), 10, &ranges()).is_err());
    }
}

#[test]
fn last_owner_and_empty_interval_bounds_never_index_outside_the_original_request() {
    let ranges = (1..=64)
        .map(|owner| (lock(owner), u64::MAX))
        .collect::<Vec<_>>();
    let binding = scope(Hash384([1; 48]), Hash384([2; 48]), u64::MAX, &ranges);
    let cursor = Cursor {
        completed: 63,
        last: None,
    };
    assert_eq!(
        decode(encode(binding, cursor).as_str(), binding, u64::MAX, &ranges).unwrap(),
        cursor
    );
    assert!(
        decode(
            encode(
                binding,
                Cursor {
                    completed: 64,
                    last: None
                }
            )
            .as_str(),
            binding,
            u64::MAX,
            &ranges
        )
        .is_err()
    );
    assert!(decode(encode(binding, cursor).as_str(), binding, u64::MAX, &[]).is_err());
}
