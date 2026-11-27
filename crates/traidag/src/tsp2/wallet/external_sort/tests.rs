use super::*;
use rand_core::OsRng;
use std::collections::BTreeMap;
use tenrai_primitives::Hash384;

fn owner() -> Tsp2WalletAccount {
    let root = tenrai_auth::WalletRoot::new(&[19; 32], "").unwrap();
    Tsp2WalletAccount::new(tenrai_auth::derive_tsp2_account_keys(&root, &[7; 48], 0).unwrap())
        .unwrap()
}

fn binding() -> Tsp2LocalScanBinding {
    Tsp2LocalScanBinding {
        anchor: Hash384([1; 48]),
        note_root: Hash384([2; 48]),
        nullifier_root: Hash384([3; 48]),
        generation: Hash384([4; 48]),
    }
}

fn address(page: Tsp2LocalScanPage) -> (u8, u16, u64) {
    (page.order as u8, page.pass, page.index)
}

#[test]
fn encrypted_external_merge_is_bounded_and_each_write_waits_for_durable_ack() {
    for total in [0, 1, 256, 257, 512, 513, 1_027, 4_101] {
        for order in [Tsp2LocalScanOrder::Nullifier, Tsp2LocalScanOrder::Leaf] {
            let owner = owner();
            let mut disk = BTreeMap::new();
            let mut expected = Vec::new();
            for index in 0..total {
                let mut key = [0; 48];
                key[40..].copy_from_slice(&((index * 1_009) % 10_007u64).to_be_bytes());
                expected.push(Row {
                    key: Hash384(key),
                    leaf: total - index,
                });
            }
            for (index, rows) in expected.chunks(PAGE).enumerate() {
                let mut sorted = rows.to_vec();
                sorted.sort_by(|left, right| left.compare(*right, order));
                let page = Tsp2LocalScanPage {
                    order,
                    pass: 0,
                    index: index as u64,
                };
                disk.insert(
                    address(page),
                    local_pages::seal(binding(), &owner, page, &sorted, &mut OsRng).unwrap(),
                );
            }
            expected.sort_by(|left, right| left.compare(*right, order));
            let mut sorting = Tsp2LocalCandidateSort::new(binding(), order, total);
            while let Some(request) = sorting.next().unwrap() {
                assert!(sorting.held_rows() <= 3 * PAGE);
                assert!(
                    sorting.next().unwrap() == Some(request),
                    "I/O is not skipped without acknowledgement"
                );
                match request {
                    Tsp2LocalSortRequest::Read(page) => {
                        sorting
                            .take_read(&owner, disk.get(&address(page)).unwrap())
                            .unwrap();
                    }
                    Tsp2LocalSortRequest::Write(page) => {
                        let first = sorting.write_bytes(&owner, &mut OsRng).unwrap().to_vec();
                        assert_eq!(sorting.write_bytes(&owner, &mut OsRng).unwrap(), first);
                        assert!(sorting.next().unwrap() == Some(request));
                        disk.insert(address(page), first);
                        sorting.written().unwrap();
                    }
                }
            }
            let pass = sorting.final_pass().unwrap();
            let mut actual = Vec::new();
            for index in 0..total.div_ceil(PAGE as u64) {
                let page = Tsp2LocalScanPage { order, pass, index };
                let count = (total - index * PAGE as u64).min(PAGE as u64) as usize;
                actual.extend(
                    local_pages::open(
                        binding(),
                        &owner,
                        page,
                        disk.get(&address(page)).unwrap(),
                        count,
                    )
                    .unwrap(),
                );
            }
            assert!(actual == expected);
        }
    }
}

#[test]
fn missing_or_wrong_encrypted_input_cannot_advance_the_sort() {
    let owner = owner();
    let mut sorting = Tsp2LocalCandidateSort::new(binding(), Tsp2LocalScanOrder::Nullifier, 513);
    let request = sorting.next().unwrap().unwrap();
    assert!(sorting.take_read(&owner, &[0; 40]).is_err());
    assert!(sorting.next().unwrap() == Some(request));
    assert!(sorting.written().is_err());
}
