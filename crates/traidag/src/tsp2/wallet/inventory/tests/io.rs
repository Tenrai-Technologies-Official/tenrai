use super::*;
use rand_core::OsRng;

fn account(seed: u8) -> Tsp2WalletAccount {
    let root = tenrai_auth::WalletRoot::new(&[seed; 32], "").unwrap();
    Tsp2WalletAccount::new(tenrai_auth::derive_tsp2_account_keys(&root, &[7; 48], 0).unwrap())
        .unwrap()
}
struct Store {
    owner: Tsp2WalletAccount,
    binding: Tsp2InventoryBinding,
    pages: BTreeMap<Hash384, Vec<u8>>,
    reads: usize,
    writes: usize,
}
impl Store {
    fn new() -> Self {
        Self {
            owner: account(5),
            binding: Tsp2InventoryBinding::new(&mut OsRng),
            pages: BTreeMap::new(),
            reads: 0,
            writes: 0,
        }
    }
    fn run(
        &mut self,
        tree: Tsp2InventoryTree,
        root: Option<Hash384>,
        command: Tsp2InventoryCommand,
    ) -> Tsp2InventoryResult {
        let mut operation = Tsp2InventoryOperation::new(self.binding, tree, root, command).unwrap();
        loop {
            let request = operation.next(&self.owner, &mut OsRng).unwrap();
            assert!(operation.cached_pages() <= MAX_CACHED_PAGES);
            match request {
                None => return operation.finish().unwrap(),
                Some(Tsp2InventoryRequest::Read { id }) => {
                    self.reads += 1;
                    operation
                        .take_read(&self.owner, id, &self.pages[&id])
                        .unwrap();
                }
                Some(Tsp2InventoryRequest::Write { id }) => {
                    let sealed = operation.write_bytes(id).unwrap().to_vec();
                    assert_eq!(
                        Some(Tsp2InventoryRequest::Write { id }),
                        operation.next(&self.owner, &mut OsRng).unwrap()
                    );
                    assert_eq!(operation.write_bytes(id).unwrap(), sealed);
                    assert!(sealed.len() <= inventory_pages::TSP2_INVENTORY_MAX_PAGE);
                    if let Some(old) = self.pages.insert(id, sealed.clone()) {
                        assert_eq!(old, sealed);
                    }
                    self.writes += 1;
                    operation.written(id).unwrap();
                }
            }
        }
    }
}
fn key(tree: Tsp2InventoryTree, n: u64) -> Vec<u8> {
    let mut key = vec![0; tree.key_bytes()];
    let start = key.len() - 8;
    key[start..].copy_from_slice(&n.to_be_bytes());
    key
}
fn check_range(
    store: &mut Store,
    tree: Tsp2InventoryTree,
    root: Option<Hash384>,
    expected: &BTreeMap<Vec<u8>, Vec<u8>>,
    after: Option<Vec<u8>>,
    reverse: bool,
) {
    let found = store
        .run(
            tree,
            root,
            Tsp2InventoryCommand::Range {
                after: after.clone(),
                reverse,
                limit: TSP2_INVENTORY_PAGE_ROWS,
            },
        )
        .cells;
    let mut want: Vec<_> = expected
        .iter()
        .filter(|(key, _)| {
            after
                .as_ref()
                .is_none_or(|after| if reverse { *key < after } else { *key > after })
        })
        .map(|(key, value)| (key.clone(), value.clone()))
        .collect();
    if reverse {
        want.reverse();
    }
    want.truncate(TSP2_INVENTORY_PAGE_ROWS);
    assert_eq!(
        found
            .iter()
            .map(|cell| (cell.key.clone(), cell.value.clone()))
            .collect::<Vec<_>>(),
        want
    );
}

#[test]
fn immutable_btrees_match_an_independent_map_through_split_borrow_merge_and_empty_root() {
    for tree in [
        Tsp2InventoryTree::Notes,
        Tsp2InventoryTree::Nullifiers,
        Tsp2InventoryTree::Values,
        Tsp2InventoryTree::Witnesses,
    ] {
        let mut store = Store::new();
        let mut root = None;
        let mut expected = BTreeMap::new();
        let mut old_roots = Vec::new();
        for n in 0_u64..1024 {
            let index = (n * 613) % 1024;
            let encoded_key = key(tree, index);
            let value = index.to_le_bytes().to_vec();
            root = store
                .run(
                    tree,
                    root,
                    Tsp2InventoryCommand::Put {
                        cell: Tsp2InventoryCell::new(encoded_key.clone(), value.clone()),
                    },
                )
                .root;
            expected.insert(encoded_key, value);
            if n % 137 == 0 {
                check_range(&mut store, tree, root, &expected, None, false);
                check_range(
                    &mut store,
                    tree,
                    root,
                    &expected,
                    Some(key(tree, index)),
                    true,
                );
                old_roots.push((root, expected.clone()));
            }
        }
        let writes = store.writes;
        let unchanged = store.run(
            tree,
            root,
            Tsp2InventoryCommand::Put {
                cell: Tsp2InventoryCell::new(key(tree, 777), 777_u64.to_le_bytes().to_vec()),
            },
        );
        assert_eq!(unchanged.root, root);
        assert!(!unchanged.changed);
        let absent = store.run(
            tree,
            root,
            Tsp2InventoryCommand::Delete {
                key: key(tree, 1025),
            },
        );
        assert_eq!(absent.root, root);
        assert!(!absent.changed);
        assert_eq!(writes, store.writes);
        for n in 0_u64..1024 {
            let index = if n % 2 == 0 {
                n / 2
            } else {
                1024 - n.div_ceil(2)
            };
            root = store
                .run(
                    tree,
                    root,
                    Tsp2InventoryCommand::Delete {
                        key: key(tree, index),
                    },
                )
                .root;
            expected.remove(&key(tree, index));
            if n % 79 == 0 {
                check_range(&mut store, tree, root, &expected, None, false);
                check_range(
                    &mut store,
                    tree,
                    root,
                    &expected,
                    Some(key(tree, index)),
                    true,
                );
            }
        }
        assert!(root.is_none());
        assert!(expected.is_empty());
        for (root, old) in old_roots {
            check_range(&mut store, tree, root, &old, None, false);
        }
    }
}

#[test]
fn page_authentication_rejects_tampering_wrong_account_tree_generation_and_truncation() {
    let mut store = Store::new();
    let tree = Tsp2InventoryTree::Notes;
    let root = store
        .run(
            tree,
            None,
            Tsp2InventoryCommand::Put {
                cell: Tsp2InventoryCell::new(key(tree, 1), vec![99; 32]),
            },
        )
        .root
        .unwrap();
    let sealed = store.pages[&root].clone();
    assert!(inventory_pages::open(store.binding, &account(6), tree, root, &sealed).is_err());
    assert!(
        inventory_pages::open(
            Tsp2InventoryBinding::new(&mut OsRng),
            &store.owner,
            tree,
            root,
            &sealed
        )
        .is_err()
    );
    assert!(
        inventory_pages::open(
            store.binding,
            &store.owner,
            Tsp2InventoryTree::Values,
            root,
            &sealed
        )
        .is_err()
    );
    for index in [0, 24, sealed.len() - 1] {
        let mut changed = sealed.clone();
        changed[index] ^= 1;
        let id = inventory_pages::tsp2_inventory_page_id(&changed).unwrap();
        assert!(inventory_pages::open(store.binding, &store.owner, tree, id, &changed).is_err());
    }
    assert!(
        inventory_pages::open(
            store.binding,
            &store.owner,
            tree,
            root,
            &sealed[..sealed.len() - 1]
        )
        .is_err()
    );
}

#[test]
fn no_new_root_is_visible_before_every_durable_page_acknowledgement() {
    let store = Store::new();
    let tree = Tsp2InventoryTree::Notes;
    let mut operation = Tsp2InventoryOperation::new(
        store.binding,
        tree,
        None,
        Tsp2InventoryCommand::Put {
            cell: Tsp2InventoryCell::new(key(tree, 2), vec![4]),
        },
    )
    .unwrap();
    let Some(Tsp2InventoryRequest::Write { id }) =
        operation.next(&store.owner, &mut OsRng).unwrap()
    else {
        panic!("expected write");
    };
    assert!(operation.written(Hash384([88; 48])).is_err());
    assert_eq!(
        Some(Tsp2InventoryRequest::Write { id }),
        operation.next(&store.owner, &mut OsRng).unwrap()
    );
    assert!(operation.finish().is_err());
    assert!(
        Tsp2InventoryOperation::new(
            store.binding,
            tree,
            None,
            Tsp2InventoryCommand::Range {
                after: None,
                reverse: false,
                limit: 129
            }
        )
        .is_err()
    );
}

#[test]
fn unreachable_copy_on_write_pages_can_be_collected_without_invalidating_another_root() {
    let mut store = Store::new();
    let tree = Tsp2InventoryTree::Notes;
    let mut root = None;
    for index in 0..257 {
        root = store
            .run(
                tree,
                root,
                Tsp2InventoryCommand::Put {
                    cell: Tsp2InventoryCell::new(key(tree, index), vec![8; 120]),
                },
            )
            .root;
    }
    let old_root = root;
    for index in 0..200 {
        root = store
            .run(
                tree,
                root,
                Tsp2InventoryCommand::Delete {
                    key: key(tree, index),
                },
            )
            .root;
    }
    let mut marked = std::collections::BTreeSet::new();
    let mut pending: Vec<_> = old_root.into_iter().chain(root).collect();
    while let Some(id) = pending.pop() {
        if !marked.insert(id) {
            continue;
        }
        pending.extend(
            tsp2_inventory_page_children(store.binding, &store.owner, tree, id, &store.pages[&id])
                .unwrap(),
        );
    }
    let original = store.pages.len();
    store.pages.retain(|id, _| marked.contains(id));
    assert!(store.pages.len() < original);
    assert_eq!(
        store
            .run(
                tree,
                old_root,
                Tsp2InventoryCommand::Range {
                    after: None,
                    reverse: false,
                    limit: 128,
                }
            )
            .cells
            .len(),
        128
    );
    assert_eq!(
        store
            .run(
                tree,
                root,
                Tsp2InventoryCommand::Range {
                    after: None,
                    reverse: false,
                    limit: 128,
                }
            )
            .cells
            .len(),
        57
    );
}

#[path = "io_adversarial.rs"]
mod adversarial;
