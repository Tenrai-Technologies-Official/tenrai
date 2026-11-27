use super::*;
use tenrai_primitives::{Address, Hash384, SpendLock};

fn id(marker: u8) -> Hash384Hex {
    Hash384Hex::new(Hash384([marker; 48]))
}

fn record(marker: u8, height: u64) -> UtxoRecord {
    UtxoRecord {
        outpoint: OutPointDto {
            transaction_id: id(marker),
            output_index: 0,
        },
        amount: AtomAmount::new(1),
        created_finalized_height: height,
        source: UtxoSource::Regular,
    }
}

fn anchor() -> UtxoPageAnchor {
    UtxoPageAnchor {
        height: 12,
        cut_id: id(20),
        state_root: id(21),
    }
}

fn lock(marker: u8) -> SpendLock {
    SpendLock::key_mldsa65([marker; 40]).unwrap()
}

fn address(marker: u8) -> String {
    Address::new(lock(marker)).to_text(Network::Mainnet.address_network())
}

#[test]
fn page_anchor_includes_the_finalized_state_root() {
    let value = serde_json::to_value(anchor()).unwrap();
    assert_eq!(value["height"], 12);
    assert_eq!(value["state_root"], id(21).to_hex());
}

#[test]
fn page_cursor_binds_the_lock_anchor_and_outpoint() {
    let after = OutPointDto {
        transaction_id: id(22),
        output_index: 7,
    };
    let cursor = UtxoPageCursor::new(lock(3), anchor(), after).encode();
    let decoded = UtxoPageCursor::decode(&cursor).unwrap();

    assert_eq!(decoded.lock(), lock(3));
    assert_eq!(decoded.anchor(), anchor());
    assert_eq!(decoded.after(), after);

    let mut bytes = hex::decode(cursor.as_str()).unwrap();
    bytes[0] = UTXO_PAGE_CURSOR_VERSION.saturating_add(1);
    let invalid = UtxoCursor::new(hex::encode(bytes)).unwrap();
    assert_eq!(
        UtxoPageCursor::decode(&invalid),
        Err(UtxoPageCursorError::Invalid)
    );
}

#[test]
fn request_rejects_invalid_limits_and_cursors() {
    assert_eq!(
        UtxoPageRequest {
            api_version: ApiVersion::V1,
            cursor: None,
            limit: 0,
        }
        .validate(),
        Err(UtxoPageRequestError::ZeroLimit)
    );
    assert_eq!(
        UtxoPageRequest {
            api_version: ApiVersion::V1,
            cursor: None,
            limit: MAX_UTXO_PAGE_LIMIT + 1,
        }
        .validate(),
        Err(UtxoPageRequestError::LimitTooLarge)
    );
    assert_eq!(
        UtxoCursor::new("cursor/with/slashes".into()),
        Err(UtxoCursorError::InvalidCharacter)
    );
}

#[test]
fn page_rejects_unstable_or_invalid_continuations() {
    let output = record(1, 12);
    let cursor = UtxoPageCursor::new(lock(3), anchor(), output.outpoint).encode();
    let request = UtxoPageRequest {
        api_version: ApiVersion::V1,
        cursor: Some(cursor.clone()),
        limit: 1,
    };
    let repeated = UtxoPage {
        api_version: ApiVersion::V1,
        network: Network::Mainnet,
        address: address(3),
        anchor: anchor(),
        utxos: vec![output],
        next_cursor: Some(cursor),
    };
    assert_eq!(
        repeated.validate_for(&request),
        Err(UtxoPageValidationError::RepeatedCursor)
    );

    let invalid_height = UtxoPage {
        api_version: ApiVersion::V1,
        network: Network::Mainnet,
        address: address(4),
        anchor: anchor(),
        utxos: vec![record(1, 13)],
        next_cursor: None,
    };
    assert_eq!(
        invalid_height.validate(),
        Err(UtxoPageValidationError::RecordAfterAnchor)
    );

    let moved_anchor = UtxoPage {
        api_version: ApiVersion::V1,
        network: Network::Mainnet,
        address: address(5),
        anchor: UtxoPageAnchor {
            height: 13,
            ..anchor()
        },
        utxos: vec![record(1, 12)],
        next_cursor: None,
    };
    assert_eq!(
        moved_anchor.validate_continuation(anchor()),
        Err(UtxoPageValidationError::AnchorChanged)
    );
}

#[test]
fn page_rejects_a_continuation_that_does_not_describe_this_page() {
    let output = record(1, 12);
    let page = |next_cursor| UtxoPage {
        api_version: ApiVersion::V1,
        network: Network::Mainnet,
        address: address(3),
        anchor: anchor(),
        utxos: vec![output.clone()],
        next_cursor: Some(next_cursor),
    };

    let another_lock = UtxoPageCursor::new(lock(4), anchor(), output.outpoint).encode();
    assert_eq!(
        page(another_lock).validate(),
        Err(UtxoPageValidationError::ContinuationAddress)
    );

    let another_anchor = UtxoPageCursor::new(
        lock(3),
        UtxoPageAnchor {
            height: 13,
            ..anchor()
        },
        output.outpoint,
    )
    .encode();
    assert_eq!(
        page(another_anchor).validate(),
        Err(UtxoPageValidationError::ContinuationAnchor)
    );

    let another_outpoint = UtxoPageCursor::new(
        lock(3),
        anchor(),
        OutPointDto {
            transaction_id: id(2),
            output_index: 0,
        },
    )
    .encode();
    assert_eq!(
        page(another_outpoint).validate(),
        Err(UtxoPageValidationError::ContinuationOutPoint)
    );
}

#[test]
fn deserialization_enforces_page_invariants() {
    let document = serde_json::json!({
        "api_version": 1,
        "network": "mainnet",
        "address": "trai1example",
        "anchor": {
            "height": 12,
            "cut_id": id(20),
            "state_root": id(21)
        },
        "utxos": [],
        "next_cursor": "next_page"
    });

    assert!(serde_json::from_value::<UtxoPage>(document).is_err());
}
