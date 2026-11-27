use super::*;
use rand_core::OsRng;

fn account(entropy: u8) -> Tsp2WalletAccount {
    let root = tenrai_auth::WalletRoot::new(&[entropy; 32], "").unwrap();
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

#[test]
fn encrypted_pages_bind_account_anchor_roots_generation_order_pass_and_index() {
    let owner = account(9);
    let page = Tsp2LocalScanPage {
        order: Tsp2LocalScanOrder::Nullifier,
        pass: 0,
        index: 1,
    };
    let rows = [Tsp2LocalScanCandidate {
        key: Hash384([8; 48]),
        leaf: 17,
    }];
    let sealed = seal(binding(), &owner, page, &rows, &mut OsRng).unwrap();
    assert!(sealed.len() <= TSP2_LOCAL_SCAN_MAX_SEALED_PAGE);
    assert!(open(binding(), &owner, page, &sealed, 1).unwrap() == rows);
    assert!(open(binding(), &account(10), page, &sealed, 1).is_err());
    for changed in [
        Tsp2LocalScanBinding {
            anchor: Hash384([99; 48]),
            ..binding()
        },
        Tsp2LocalScanBinding {
            note_root: Hash384([99; 48]),
            ..binding()
        },
        Tsp2LocalScanBinding {
            nullifier_root: Hash384([99; 48]),
            ..binding()
        },
        Tsp2LocalScanBinding {
            generation: Hash384([99; 48]),
            ..binding()
        },
    ] {
        assert!(open(changed, &owner, page, &sealed, 1).is_err());
    }
    for changed in [
        Tsp2LocalScanPage {
            order: Tsp2LocalScanOrder::Leaf,
            ..page
        },
        Tsp2LocalScanPage { pass: 1, ..page },
        Tsp2LocalScanPage { index: 2, ..page },
    ] {
        assert!(open(binding(), &owner, changed, &sealed, 1).is_err());
    }
    for index in [0, 24, sealed.len() - 1] {
        let mut tampered = sealed.clone();
        tampered[index] ^= 1;
        assert!(open(binding(), &owner, page, &tampered, 1).is_err());
    }
    assert!(open(binding(), &owner, page, &sealed, 2).is_err());
    assert!(open(binding(), &owner, page, &sealed[..sealed.len() - 1], 1).is_err());
    assert!(
        open(
            binding(),
            &owner,
            page,
            &vec![0; TSP2_LOCAL_SCAN_MAX_SEALED_PAGE + 1],
            1
        )
        .is_err()
    );
}

#[test]
fn duplicate_unordered_and_oversized_private_candidate_pages_are_rejected() {
    let owner = account(9);
    let page = Tsp2LocalScanPage {
        order: Tsp2LocalScanOrder::Nullifier,
        pass: 0,
        index: 0,
    };
    let first = Tsp2LocalScanCandidate {
        key: Hash384([1; 48]),
        leaf: 5,
    };
    let second = Tsp2LocalScanCandidate {
        key: Hash384([2; 48]),
        leaf: 4,
    };
    assert!(seal(binding(), &owner, page, &[], &mut OsRng).is_err());
    assert!(seal(binding(), &owner, page, &[first, first], &mut OsRng).is_err());
    assert!(seal(binding(), &owner, page, &[second, first], &mut OsRng).is_err());
    assert!(
        seal(
            binding(),
            &owner,
            Tsp2LocalScanPage {
                order: Tsp2LocalScanOrder::Leaf,
                ..page
            },
            &[first, second],
            &mut OsRng
        )
        .is_err()
    );
    assert!(
        seal(
            binding(),
            &owner,
            page,
            &vec![first; TSP2_LOCAL_SCAN_PAGE_ROWS + 1],
            &mut OsRng
        )
        .is_err()
    );
}
