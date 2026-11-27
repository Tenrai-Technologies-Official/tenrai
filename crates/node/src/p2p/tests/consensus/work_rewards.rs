//! Check each miner payout after anchor closure, including the destination,
//! allocated subsidy, fees and the cut's matching stake share.

use crate::chain::bootstrap::ChainStore;
use std::collections::BTreeMap;
use tenrai_primitives::{Hash384, SpendLock};
use tenrai_traidag::{OutPoint, UtxoMap};

/// Cuts after its anchor closed by which a block's reward is paid: the ready queue pays more a
/// cut than an anchor can hold.
const PAYMENT_SLACK: u64 = 2;

/// A block the harness mined: where it was registered, the address its reward goes to, and where
/// the harness knows every fee in it, their sum and the work half of it.
#[derive(Clone, Copy, Debug)]
pub(crate) struct Mined {
    pub(crate) registered_at: u64,
    pub(crate) payout: [u8; 40],
    pub(crate) fees: Option<(u128, u128)>,
}

/// The reward address of the `salt`-th block mined: each block one of its own.
pub(crate) fn payout_of(salt: u64) -> [u8; 40] {
    let mut bytes = [0x6d; 40];
    bytes[..8].copy_from_slice(&salt.to_be_bytes());
    bytes
}

#[derive(Debug, Default)]
pub(crate) struct WorkPaid {
    /// Blocks paid, and how many of them the harness mined (each with its own address).
    pub(crate) blocks: usize,
    pub(crate) mined: usize,
    pub(crate) atoms: u128,
    pub(crate) most_in_a_cut: usize,
    /// Anchors whose members were all paid, and cuts whose issuance split was checked.
    pub(crate) anchors: usize,
    pub(crate) split_cuts: usize,
    /// Cuts that paid miners and stakers alike.
    pub(crate) both: usize,
}

impl WorkPaid {
    pub(crate) fn print(&self, name: &str) {
        println!(
            "{name}: {} blocks paid ({} mined here, each to its own address), {} atoms, at most {} in a cut; {} anchors shared alike, {} cuts split half and half, {} cuts paid miners and stakers",
            self.blocks,
            self.mined,
            self.atoms,
            self.most_in_a_cut,
            self.anchors,
            self.split_cuts,
            self.both,
        );
    }
}

/// Checks every work reward the cut summaries up to `through` hold. Where the harness knows the
/// fees of every block a cut executed, the stake half of that cut's issuance is compared with the
/// work half.
pub(crate) fn check_work_rewards(
    chain: &ChainStore,
    mined: &BTreeMap<Hash384, Mined>,
    through: u64,
    payouts_per_cut: usize,
) -> WorkPaid {
    let store = chain.store();
    let view = store
        .finalized_state(chain.genesis(), chain.rules())
        .unwrap();
    let utxos = UtxoMap::from_root(view.state().utxo().root());
    let reader = view.state_nodes();
    let mut checked = WorkPaid::default();
    let mut paid = BTreeMap::new();
    let mut stake = BTreeMap::new();
    for height in 1..=through {
        let Some(summary) = store.cut_summary(height).unwrap() else {
            continue;
        };
        stake.insert(height, summary.stake_rewards());
        let rewards = summary.rewards();
        checked.most_in_a_cut = checked.most_in_a_cut.max(rewards.len());
        if !rewards.is_empty() && !summary.stake_payouts().is_empty() {
            checked.both += 1;
        }
        for reward in rewards {
            assert!(
                paid.insert(reward.block_id, (height, *reward)).is_none(),
                "block {:?} paid twice",
                reward.block_id
            );
        }
    }
    assert!(
        checked.most_in_a_cut <= payouts_per_cut,
        "a cut pays at most {payouts_per_cut} blocks, not {}",
        checked.most_in_a_cut
    );

    let mut anchors = BTreeMap::<u64, Vec<u128>>::new();
    let mut fee_claims = BTreeMap::<u64, u128>::new();
    // The fees each cut executed, where every block it executed was mined here with known fees.
    let mut fees = BTreeMap::<u64, Option<u128>>::new();
    for (block, (height, reward)) in &paid {
        assert!(
            *height >= reward.payable_from_height,
            "block {block:?} paid at {height} before its anchor closed at {}",
            reward.payable_from_height
        );
        assert_eq!(
            reward.amount,
            reward.subsidy_claim + reward.fee_claim,
            "block {block:?} is paid its claims"
        );
        anchors
            .entry(reward.payable_from_height)
            .or_default()
            .push(reward.subsidy_claim);
        *fee_claims.entry(reward.execution_height).or_default() += reward.fee_claim;
        checked.blocks += 1;
        checked.atoms += reward.amount;
        let known = mined.get(block).and_then(|block| block.fees);
        let cut = fees.entry(reward.execution_height).or_insert(Some(0));
        *cut = cut
            .zip(known)
            .map(|(sum, (block_fees, _))| sum + block_fees);
        let Some(block) = mined.get(block) else {
            continue;
        };
        checked.mined += 1;
        if let Some((_, work_fees)) = block.fees {
            assert_eq!(
                reward.fee_claim, work_fees,
                "block {block:?} claims the work half of its fees"
            );
        }
        let outpoint = OutPoint {
            transaction_id: reward.transaction_id,
            output_index: reward.output_index,
        };
        let record = utxos
            .get(&reader, outpoint)
            .unwrap()
            .unwrap_or_else(|| panic!("the reward of block {block:?} is held"));
        assert_eq!(record.amount(), reward.amount);
        assert_eq!(
            record.lock().as_bytes(),
            SpendLock::key_mldsa65(block.payout).unwrap().as_bytes(),
            "the reward of block {block:?} goes to the address it named"
        );
    }
    for (id, block) in mined {
        if block.registered_at
            + tenrai_primitives::params::consensus::REGISTRATION_WINDOW_HEIGHTS
            + PAYMENT_SLACK
            <= through
        {
            assert!(
                paid.contains_key(id),
                "block {id:?} of cut {} is paid",
                block.registered_at
            );
        }
    }

    // Divide the anchor budget evenly and distribute the remainder by rank.
    for claims in anchors.values() {
        let (low, high) = (claims.iter().min().unwrap(), claims.iter().max().unwrap());
        assert!(
            high - low <= 1,
            "the members of an anchor share its budget alike: {low} to {high}"
        );
        checked.anchors += 1;
    }
    // When every executed fee is known, compare the stake and work subsidy shares
    // after subtracting their respective shares of the fees.
    // Count only cuts whose blocks were all paid by `through`.
    let window = tenrai_primitives::params::consensus::REGISTRATION_WINDOW_HEIGHTS;
    for (&height, cut_fees) in &fees {
        let (Some(cut_fees), Some(&income)) = (*cut_fees, stake.get(&height)) else {
            continue;
        };
        if height + window + PAYMENT_SLACK > through {
            continue;
        }
        let work_fees = fee_claims.get(&height).copied().unwrap_or(0);
        let stake_fees = cut_fees
            .checked_sub(work_fees)
            .unwrap_or_else(|| panic!("cut {height}: {work_fees} claimed of {cut_fees} in fees"));
        let stake_subsidy = income.checked_sub(stake_fees).unwrap_or_else(|| {
            panic!("cut {height}: the pool took {income}, less than {stake_fees}")
        });
        assert!(
            work_fees.abs_diff(stake_fees) <= 1,
            "cut {height}: fees split {work_fees} to work and {stake_fees} to stake"
        );
        // The anchor of this cut closed when its registration window did.
        let Some(budget) = [height + window, height + window + 1]
            .iter()
            .filter_map(|closed| anchors.get(closed))
            .map(|claims| claims.iter().sum::<u128>())
            .min_by_key(|budget| budget.abs_diff(stake_subsidy))
        else {
            continue;
        };
        assert!(
            budget.abs_diff(stake_subsidy) <= 1,
            "cut {height}: the work half {budget} against the stake half {stake_subsidy}"
        );
        checked.split_cuts += 1;
    }
    checked
}
