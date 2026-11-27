//! Indexed planner scheduling; physical SQLite plans and certified money proofs have separate suites.
use super::*;
use crate::{AddressBranch, DerivationPath};
use std::cell::Cell;
use tenrai_primitives::Hash384;

struct Indexed {
    count: u64,
    reserved: BTreeSet<OutPoint>,
    reads: Cell<usize>,
    walks: Cell<usize>,
}
fn coin(index: u64) -> Coin {
    let mut id = [7; 48];
    id[..8].copy_from_slice(&index.to_be_bytes());
    Coin {
        outpoint: OutPoint {
            transaction_id: Hash384(id),
            output_index: 0,
        },
        amount: u128::from(index + 1),
        lock: SpendLock::key_mldsa65([7; 40]).unwrap(),
        path: DerivationPath::new(0, AddressBranch::Receive, 0).unwrap(),
    }
}
impl Indexed {
    fn new(count: u64) -> Self {
        Self {
            count,
            reserved: BTreeSet::new(),
            reads: Cell::new(0),
            walks: Cell::new(0),
        }
    }
}
impl CoinSource for Indexed {
    fn indexed(&self) -> bool {
        true
    }
    fn largest(&self, limit: usize) -> Result<Vec<Coin>, SpendError> {
        let mut rows = Vec::with_capacity(limit);
        for index in (0..self.count).rev() {
            self.reads.set(self.reads.get() + 1);
            let row = coin(index);
            if self.reserved.contains(&row.outpoint) {
                continue;
            }
            rows.push(row);
            if rows.len() == limit {
                break;
            }
        }
        Ok(rows)
    }
    fn available(&self) -> Result<u128, SpendError> {
        let count = u128::from(self.count);
        let mut available = count.checked_mul(count + 1).unwrap() / 2;
        for point in &self.reserved {
            let index =
                u64::from_be_bytes(point.transaction_id.as_bytes()[..8].try_into().unwrap());
            if index < self.count {
                available -= u128::from(index + 1);
            }
        }
        Ok(available)
    }
    fn visit(&self, _: &mut dyn FnMut(Coin) -> Result<bool, SpendError>) -> Result<(), SpendError> {
        self.walks.set(self.walks.get() + 1);
        panic!("managed indexed selection must not walk all holdings")
    }
}
#[test]
fn four_million_coin_planning_reads_only_the_indexed_window_and_keeps_original_holds() {
    let mut source = Indexed::new(4_000_000);
    source.reserved.insert(coin(3_999_999).outpoint);
    let chosen = select(&source, 7_999_997, 2, &BTreeSet::new()).unwrap();
    assert_eq!(chosen.len(), 2);
    assert!(
        chosen
            .iter()
            .all(|row| !source.reserved.contains(&row.outpoint))
    );
    assert_eq!(source.reads.get(), 3);
    let before = source.reads.get();
    let filled = fill(
        &source,
        chosen.clone(),
        8,
        &BTreeSet::new(),
        InputFees {
            inline: 1,
            referenced: 1,
        },
    )
    .unwrap();
    assert_eq!(
        filled.iter().map(|row| row.outpoint).collect::<Vec<_>>(),
        chosen.iter().map(|row| row.outpoint).collect::<Vec<_>>()
    );
    assert_eq!(source.reads.get(), before);
    assert_eq!(source.walks.get(), 0);
    assert_eq!(source.reserved.len(), 1);
}
#[test]
fn bounded_indexed_value_coverage_preserves_compound_and_insufficient_errors() {
    let source = Indexed::new(8);
    assert!(matches!(
        select(&source, 35, 2, &BTreeSet::new()),
        Err(SpendError::CompoundNeeded)
    ));
    assert!(matches!(
        select(&source, 37, 2, &BTreeSet::new()),
        Err(SpendError::Insufficient {
            available: 36,
            required: 37
        })
    ));
    assert_eq!(source.reads.get(), 4);
    assert_eq!(source.walks.get(), 0);
    let sweep = first(&source, 3).unwrap();
    assert_eq!(
        sweep.iter().map(|row| row.amount).collect::<Vec<_>>(),
        [8, 7, 6]
    );
    assert_eq!(source.reads.get(), 7);
}
#[test]
fn malicious_indexed_windows_cannot_hide_duplicates_zero_or_unrepresentable_values() {
    struct Invalid(Vec<Coin>);
    impl CoinSource for Invalid {
        fn indexed(&self) -> bool {
            true
        }
        fn largest(&self, _: usize) -> Result<Vec<Coin>, SpendError> {
            Ok(self.0.clone())
        }
        fn available(&self) -> Result<u128, SpendError> {
            Ok(u128::MAX)
        }
        fn visit(
            &self,
            _: &mut dyn FnMut(Coin) -> Result<bool, SpendError>,
        ) -> Result<(), SpendError> {
            panic!("not a fallback")
        }
    }
    let mut zero = coin(0);
    zero.amount = 0;
    for rows in [vec![coin(0), coin(0)], vec![zero], vec![coin(0); 9]] {
        assert!(matches!(
            select(&Invalid(rows), 1, 8, &BTreeSet::new()),
            Err(SpendError::CoinSource)
        ));
    }
    let mut huge = coin(0);
    huge.amount = u128::MAX;
    assert!(matches!(
        select(&Invalid(vec![huge, coin(1)]), 1, 8, &BTreeSet::new()),
        Err(SpendError::Arithmetic)
    ));
}
