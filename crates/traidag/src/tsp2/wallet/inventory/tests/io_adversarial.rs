use super::*;

#[test]
fn missing_wrong_order_and_same_generation_valid_page_substitution_cannot_finish_or_change_a_root()
{
    let mut store = Store::new();
    let tree = Tsp2InventoryTree::Notes;
    let first = store
        .run(
            tree,
            None,
            Tsp2InventoryCommand::Put {
                cell: Tsp2InventoryCell::new(key(tree, 1), vec![11]),
            },
        )
        .root
        .unwrap();
    let second = store
        .run(
            tree,
            None,
            Tsp2InventoryCommand::Put {
                cell: Tsp2InventoryCell::new(key(tree, 2), vec![22]),
            },
        )
        .root
        .unwrap();
    assert_ne!(first, second);
    let make = || {
        Tsp2InventoryOperation::new(
            store.binding,
            tree,
            Some(first),
            Tsp2InventoryCommand::Get { key: key(tree, 1) },
        )
        .unwrap()
    };
    let mut missing = make();
    for _ in 0..1024 {
        assert_eq!(
            missing.next(&store.owner, &mut OsRng).unwrap(),
            Some(Tsp2InventoryRequest::Read { id: first })
        );
        assert_eq!(missing.cached_pages(), 0);
    }
    assert!(
        missing.finish().is_err(),
        "missing ciphertext never becomes an empty answer"
    );
    let mut reordered = make();
    reordered.next(&store.owner, &mut OsRng).unwrap();
    assert!(
        reordered
            .take_read(&store.owner, second, &store.pages[&second])
            .is_err(),
        "an unsolicited but authentic page must not consume the pending read"
    );
    assert_eq!(
        reordered.next(&store.owner, &mut OsRng).unwrap(),
        Some(Tsp2InventoryRequest::Read { id: first })
    );
    reordered
        .take_read(&store.owner, first, &store.pages[&first])
        .unwrap();
    assert!(reordered.next(&store.owner, &mut OsRng).unwrap().is_none());
    let result = reordered.finish().unwrap();
    assert_eq!(result.root, Some(first));
    assert!(!result.changed);
    assert_eq!(result.cells.len(), 1);
    assert_eq!(result.cells[0].key(), key(tree, 1));
    assert_eq!(result.cells[0].value(), &[11]);
    let mut substitution = make();
    substitution.next(&store.owner, &mut OsRng).unwrap();
    assert!(
        substitution
            .take_read(&store.owner, first, &store.pages[&second])
            .is_err(),
        "the same account/tree/generation does not authorize another ciphertext ID"
    );
    assert!(substitution.next(&store.owner, &mut OsRng).is_err());
    assert!(substitution.finish().is_err());
    let mut tampered = store.pages[&first].clone();
    let last = tampered.len() - 1;
    tampered[last] ^= 1;
    let mut damaged = make();
    damaged.next(&store.owner, &mut OsRng).unwrap();
    assert!(damaged.take_read(&store.owner, first, &tampered).is_err());
    assert!(damaged.next(&store.owner, &mut OsRng).is_err());
    assert!(damaged.finish().is_err());
    // All failures are confined to provisional actors. The original immutable root still opens.
    assert_eq!(
        store
            .run(
                tree,
                Some(first),
                Tsp2InventoryCommand::Get { key: key(tree, 1) }
            )
            .cells[0]
            .value(),
        &[11]
    );
}
