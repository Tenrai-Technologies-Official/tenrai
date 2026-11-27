use super::*;
use crate::{AddressBranch, DerivationPath};
use tenrai_primitives::Hash384;
struct Generated {
    count: u64,
    owners: u64,
}
fn coin(index: u64, owners: u64) -> Coin {
    let mut id = [7; 48];
    id[..8].copy_from_slice(&index.to_be_bytes());
    let owner = index % owners + 1;
    let mut lock = [7; 40];
    lock[..8].copy_from_slice(&owner.to_be_bytes());
    Coin {
        outpoint: OutPoint {
            transaction_id: Hash384(id),
            output_index: 0,
        },
        amount: 10_000 + u128::from(index.wrapping_mul(37) % 100_000),
        lock: SpendLock::key_mldsa65(lock).unwrap(),
        path: DerivationPath::new(0, AddressBranch::Receive, owner as u32).unwrap(),
    }
}
impl CoinSource for Generated {
    fn visit(
        &self,
        take: &mut dyn FnMut(Coin) -> Result<bool, SpendError>,
    ) -> Result<(), SpendError> {
        for index in 0..self.count {
            if !take(coin(index, self.owners))? {
                break;
            }
        }
        Ok(())
    }
}
fn points(rows: &[Coin]) -> Vec<OutPoint> {
    let mut points = rows.iter().map(|coin| coin.outpoint).collect::<Vec<_>>();
    points.sort_unstable();
    points
}
#[test]
fn repeatable_pages_match_the_existing_slice_selection_and_fill_rules() {
    let source = Generated {
        count: 1000,
        owners: 17,
    };
    let all = (0..source.count)
        .map(|index| coin(index, source.owners))
        .collect::<Vec<_>>();
    let registered = [all[0].lock, all[3].lock].into_iter().collect();
    for limit in [1, 2, 4, 8] {
        for target in [1, 10_000, 80_000, 140_000, 500_000, 1_000_000, 100_000_000] {
            let expected = crate::spend::selection::select(&all, target, limit, &registered);
            let actual = select(&source, target, limit, &registered);
            match (expected, actual) {
                (Ok(expected), Ok(actual)) => {
                    assert_eq!(points(&actual), points(&expected));
                    for fees in [
                        InputFees {
                            inline: 1,
                            referenced: 1,
                        },
                        InputFees {
                            inline: 50_000,
                            referenced: 30_000,
                        },
                    ] {
                        let expected = crate::spend::selection::fill(
                            expected.clone(),
                            &all,
                            limit,
                            &registered,
                            fees,
                        );
                        let actual =
                            fill(&source, actual.clone(), limit, &registered, fees).unwrap();
                        assert_eq!(points(&actual), points(&expected));
                    }
                }
                (Err(expected), Err(actual)) => assert_eq!(
                    std::mem::discriminant(&actual),
                    std::mem::discriminant(&expected)
                ),
                _ => panic!(
                    "streaming selection differs from the independent existing slice implementation"
                ),
            }
        }
    }
}
#[test]
fn a_million_outputs_are_generated_and_selected_without_a_global_coin_vector() {
    let source = Generated {
        count: 1_000_000,
        owners: 512,
    };
    let chosen = select(&source, 700_000, 8, &BTreeSet::new()).unwrap();
    assert!(chosen.len() <= 8);
    assert!(chosen.iter().map(|coin| coin.amount).sum::<u128>() >= 700_000);
    // The source itself holds only its count and owner count; the planner retains bounded top rows.
    assert_eq!(std::mem::size_of_val(&source), 16);
}
#[test]
fn toxic_duplicate_order_and_unrepresentable_values_fail_closed() {
    struct Invalid(Vec<Coin>);
    impl CoinSource for Invalid {
        fn visit(
            &self,
            take: &mut dyn FnMut(Coin) -> Result<bool, SpendError>,
        ) -> Result<(), SpendError> {
            for coin in &self.0 {
                if !take(*coin)? {
                    break;
                }
            }
            Ok(())
        }
    }
    let first = coin(0, 1);
    let second = coin(1, 1);
    for bad in [vec![first, first], vec![second, first]] {
        assert!(matches!(
            select(&Invalid(bad), 1, 8, &BTreeSet::new()),
            Err(SpendError::CoinSource)
        ));
    }
    let mut large = first;
    large.amount = u128::MAX;
    assert!(matches!(
        select(&Invalid(vec![large, second]), 1, 8, &BTreeSet::new()),
        Err(SpendError::Arithmetic)
    ));
    assert!(matches!(
        select(
            &Generated {
                count: 10_001,
                owners: 10_001
            },
            1,
            8,
            &BTreeSet::new()
        ),
        Err(SpendError::CoinSource)
    ));
}
