use super::*;

fn id(byte: u8) -> Hash384 {
    Hash384([byte; 48])
}

fn statement(class: Tsp2StatementClass, byte: u8) -> Tsp2StatementId {
    Tsp2StatementId {
        class,
        digest: id(byte),
    }
}

fn items() -> Tsp2CutItems {
    Tsp2CutItems::new(
        vec![id(3), id(9)],
        vec![
            statement(Tsp2StatementClass::Transfer, 7),
            statement(Tsp2StatementClass::Enter, 1),
            statement(Tsp2StatementClass::Exit, 2),
        ],
    )
    .unwrap()
}

#[test]
fn the_encoding_reads_back() {
    let items = items();
    let bytes = items.encode();
    assert_eq!(bytes.len(), 2 + 2 * 48 + 3 * STATEMENT_ID_BYTES);
    let read = Tsp2CutItems::from_bytes(&bytes).unwrap();
    assert_eq!(read, items);
    assert_eq!(read.registrations(), [id(3), id(9)]);
}

#[test]
fn an_item_identifier_reads_back_and_refuses_what_it_does_not_know() {
    let items = items();
    let ids: Vec<Tsp2ItemId> = items.ids().collect();
    assert_eq!(ids.len(), 5);
    for item in ids {
        assert_eq!(Tsp2ItemId::from_bytes(&item.encode()), Some(item));
    }
    let mut unknown = Tsp2ItemId::Registration(id(1)).encode();
    unknown[0] = 4;
    assert_eq!(Tsp2ItemId::from_bytes(&unknown), None);
    assert_eq!(
        Tsp2ItemId::from_bytes(&[0; 49]),
        None,
        "an empty identifier"
    );
}

#[test]
fn the_largest_items_fit_their_bound() {
    let registrations = (1..=16).map(id).collect();
    let statements = (1..=4)
        .map(|byte| statement(Tsp2StatementClass::Exit, byte))
        .collect();
    let items = Tsp2CutItems::new(registrations, statements).unwrap();
    assert_eq!(items.encode().len(), TSP2_CUT_ITEMS_MAX_BYTES);
}

#[test]
fn registrations_must_run_in_execution_order() {
    for unordered in [vec![id(9), id(3)], vec![id(3), id(3)]] {
        assert_eq!(
            Tsp2CutItems::new(unordered, Vec::new()),
            Err(Tsp2CutItemsError::RegistrationOrder)
        );
    }
    let mut encoded = items().encode();
    let (first, second) = encoded[1..97].split_at_mut(48);
    first.swap_with_slice(second);
    assert_eq!(
        Tsp2CutItems::from_bytes(&encoded),
        Err(Tsp2CutItemsError::RegistrationOrder)
    );
}

#[test]
fn statements_must_run_in_execution_order() {
    let swapped = vec![
        statement(Tsp2StatementClass::Enter, 1),
        statement(Tsp2StatementClass::Transfer, 7),
    ];
    assert_eq!(
        Tsp2CutItems::new(Vec::new(), swapped),
        Err(Tsp2CutItemsError::StatementOrder)
    );
    let descending = vec![
        statement(Tsp2StatementClass::Exit, 2),
        statement(Tsp2StatementClass::Exit, 1),
    ];
    assert_eq!(
        Tsp2CutItems::new(Vec::new(), descending),
        Err(Tsp2CutItemsError::StatementOrder)
    );
    let twice = vec![
        statement(Tsp2StatementClass::Exit, 2),
        statement(Tsp2StatementClass::Exit, 2),
    ];
    assert_eq!(
        Tsp2CutItems::new(Vec::new(), twice),
        Err(Tsp2CutItemsError::StatementOrder)
    );
}

#[test]
fn counts_identifiers_and_trailing_bytes_are_checked() {
    let many = (0..17).map(|byte| id(byte + 1)).collect();
    assert_eq!(
        Tsp2CutItems::new(many, Vec::new()),
        Err(Tsp2CutItemsError::TooManyRegistrations)
    );
    let many = (1..=5)
        .map(|byte| statement(Tsp2StatementClass::Exit, byte))
        .collect();
    assert_eq!(
        Tsp2CutItems::new(Vec::new(), many),
        Err(Tsp2CutItemsError::TooManyStatements)
    );
    assert_eq!(
        Tsp2CutItems::new(vec![Hash384::ZERO], Vec::new()),
        Err(Tsp2CutItemsError::ZeroId)
    );
    assert_eq!(
        Tsp2CutItems::new(vec![id(1), id(1)], Vec::new()),
        Err(Tsp2CutItemsError::RegistrationOrder)
    );

    let mut trailing = items().encode();
    trailing.push(0);
    assert_eq!(
        Tsp2CutItems::from_bytes(&trailing),
        Err(Tsp2CutItemsError::Encoding)
    );
    let bytes = items().encode();
    assert_eq!(
        Tsp2CutItems::from_bytes(&bytes[..bytes.len() - 1]),
        Err(Tsp2CutItemsError::Encoding)
    );
    let mut class = Tsp2CutItems::new(Vec::new(), vec![statement(Tsp2StatementClass::Exit, 2)])
        .unwrap()
        .encode();
    class[2] = 3;
    assert_eq!(
        Tsp2CutItems::from_bytes(&class),
        Err(Tsp2CutItemsError::Encoding)
    );
    assert_eq!(
        Tsp2CutItems::from_bytes(&[17]),
        Err(Tsp2CutItemsError::TooManyRegistrations)
    );
    assert_eq!(
        Tsp2CutItems::from_bytes(&[0, 5]),
        Err(Tsp2CutItemsError::TooManyStatements)
    );
}
