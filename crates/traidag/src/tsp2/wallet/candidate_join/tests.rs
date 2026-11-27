use super::*;
use rand_core::OsRng;
use std::collections::BTreeMap;

fn owner() -> Tsp2WalletAccount {
    let root = tenrai_auth::WalletRoot::new(&[29; 32], "").unwrap();
    Tsp2WalletAccount::new(tenrai_auth::derive_tsp2_account_keys(&root, &[7; 48], 0).unwrap())
        .unwrap()
}

fn key(index: u64) -> Hash384 {
    let mut key = [0; 48];
    key[40..].copy_from_slice(&index.to_be_bytes());
    Hash384(key)
}

fn binding(keys: &[Hash384]) -> Tsp2LocalScanBinding {
    let mut root = Tsp2NullifierKeyRootCheck::default();
    root.insert_keys(keys).unwrap();
    Tsp2LocalScanBinding {
        anchor: Hash384([1; 48]),
        note_root: Hash384([2; 48]),
        nullifier_root: root.root().unwrap(),
        generation: Hash384([4; 48]),
    }
}

fn address(page: Tsp2LocalScanPage) -> (u8, u16, u64) {
    (page.order as u8, page.pass, page.index)
}

#[test]
fn private_candidates_join_global_keys_with_only_unspent_survivors_and_durable_completion() {
    let owner = owner();
    let candidates: Vec<_> = (0..1_077)
        .map(|index| Row {
            key: key(index * 2),
            leaf: 1_100 - index,
        })
        .collect();
    let public: Vec<_> = (1..2_200).filter(|index| index % 3 == 0).map(key).collect();
    let binding = binding(&public);
    let mut disk = BTreeMap::new();
    for (index, rows) in candidates.chunks(PAGE).enumerate() {
        let page = Tsp2LocalScanPage {
            order: Tsp2LocalScanOrder::Nullifier,
            pass: 0,
            index: index as u64,
        };
        disk.insert(
            address(page),
            local_pages::seal(binding, &owner, page, rows, &mut OsRng).unwrap(),
        );
    }
    let mut joining = Tsp2LocalCandidateJoin::new(binding, 9, 0, candidates.len() as u64);
    let mut sent_empty_page = false;
    while let Some(request) = joining.next().unwrap() {
        assert!(joining.next().unwrap() == Some(request));
        assert!(joining.complete().is_none());
        match request {
            Tsp2LocalJoinRequest::Read(page) => {
                joining
                    .take_read(&owner, disk.get(&address(page)).unwrap())
                    .unwrap();
            }
            Tsp2LocalJoinRequest::Keys { at_height, after } => {
                assert_eq!(at_height, 9);
                // Empty future-filtered pages are allowed to advance, without dropping actual keys.
                if !sent_empty_page {
                    joining.take_keys(9, &[], Some(Hash384::ZERO)).unwrap();
                    sent_empty_page = true;
                    continue;
                }
                let keys: Vec<_> = public
                    .iter()
                    .copied()
                    .filter(|key| after.is_none_or(|after| *key > after))
                    .take(128)
                    .collect();
                let next = (keys.len() == 128).then(|| *keys.last().unwrap());
                joining.take_keys(9, &keys, next).unwrap();
            }
            Tsp2LocalJoinRequest::Write(page) => {
                let sealed = joining.write_bytes(&owner, &mut OsRng).unwrap().to_vec();
                assert_eq!(joining.write_bytes(&owner, &mut OsRng).unwrap(), sealed);
                assert!(joining.complete().is_none());
                disk.insert(address(page), sealed);
                joining.written().unwrap();
            }
        }
    }
    let count = joining.complete().unwrap();
    let expected: Vec<_> = candidates
        .into_iter()
        .filter(|candidate| !public.contains(&candidate.key))
        .collect();
    assert_eq!(count, expected.len() as u64);
    let mut actual = Vec::new();
    for index in 0..count.div_ceil(PAGE as u64) {
        let page = Tsp2LocalScanPage {
            order: Tsp2LocalScanOrder::Leaf,
            pass: 0,
            index,
        };
        let rows = (count - index * PAGE as u64).min(PAGE as u64) as usize;
        actual.extend(
            local_pages::open(
                binding,
                &owner,
                page,
                disk.get(&address(page)).unwrap(),
                rows,
            )
            .unwrap(),
        );
    }
    actual.sort_by_key(|row| row.key);
    assert!(actual == expected);
}

#[test]
fn wrong_root_omission_duplicate_reorder_and_height_never_complete_a_join() {
    let public = [key(1), key(2), key(3)];
    let binding = binding(&public);
    let mut joining = Tsp2LocalCandidateJoin::new(binding, 9, 0, 0);
    assert!(matches!(
        joining.next().unwrap(),
        Some(Tsp2LocalJoinRequest::Keys { .. })
    ));
    assert!(joining.take_keys(10, &public, None).is_err());
    assert!(joining.take_keys(9, &[key(1), key(1)], None).is_err());
    assert!(joining.take_keys(9, &[key(2), key(1)], None).is_err());
    assert!(joining.take_keys(9, &public[..2], None).is_err());
    assert!(joining.complete().is_none());
    joining.take_keys(9, &public[..1], Some(key(1))).unwrap();
    assert!(matches!(
        joining.next().unwrap(),
        Some(Tsp2LocalJoinRequest::Keys { .. })
    ));
    assert!(joining.take_keys(9, &[], Some(key(1))).is_err());
    joining.take_keys(9, &public[1..], None).unwrap();
    assert!(joining.next().unwrap().is_none());
    assert_eq!(joining.complete(), Some(0));
}
