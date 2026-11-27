use super::{Coin, Rules, SpendError, WitnessProfile, checked_add, fee_for_mass, mass, total};
use std::{
    cmp::Ordering,
    collections::{BTreeMap, BTreeSet},
};
use tenrai_primitives::{Hash384, SpendLock};
use tenrai_wire::{OpaquePayload, OutPoint, TransactionBody, TransactionType, TxOutput};

/// Pays from one address when any can, so addresses are not linked; mixes them only when needed.
pub(super) fn select(
    coins: &[Coin],
    target: u128,
    limit: usize,
    registered: &BTreeSet<SpendLock>,
) -> Result<Vec<Coin>, SpendError> {
    let mut by_address = BTreeMap::<SpendLock, Vec<&Coin>>::new();
    for coin in coins {
        by_address.entry(coin.lock).or_default().push(coin);
    }
    let mut alone: Option<Vec<Coin>> = None;
    for group in by_address.into_values() {
        let Some(chosen) = pick(group, target, limit, registered)? else {
            continue;
        };
        if let Some(current) = &alone
            && rank(&chosen, registered)? >= rank(current, registered)?
        {
            continue;
        }
        alone = Some(chosen);
    }
    if let Some(chosen) = alone {
        return Ok(chosen);
    }
    if let Some(chosen) = pick(coins.iter().collect(), target, limit, registered)? {
        return Ok(chosen);
    }
    let available = total(coins)?;
    if available >= target {
        Err(SpendError::CompoundNeeded)
    } else {
        Err(SpendError::Insufficient {
            available,
            required: target,
        })
    }
}

/// The fewest inputs that reach `target`: the largest coins, with the last one swapped for the
/// smallest that still reaches it, so the change is as small as possible.
fn pick(
    mut largest: Vec<&Coin>,
    target: u128,
    limit: usize,
    registered: &BTreeSet<SpendLock>,
) -> Result<Option<Vec<Coin>>, SpendError> {
    let order = |left: &&Coin, right: &&Coin| {
        right
            .amount
            .cmp(&left.amount)
            .then(registered_first(left, right, registered))
            .then(left.outpoint.cmp(&right.outpoint))
    };
    // Only the `limit` largest can come before the swap; the others are scanned, never sorted.
    let head = limit.min(largest.len());
    if head < largest.len() {
        largest.select_nth_unstable_by(head, order);
    }
    largest[..head].sort_by(order);
    let mut sum = 0_u128;
    let mut count = None;
    for (index, coin) in largest.iter().take(limit).enumerate() {
        sum = checked_add(sum, coin.amount)?;
        if sum >= target {
            count = Some(index);
            break;
        }
    }
    let Some(count) = count else {
        return Ok(None);
    };
    let mut chosen = largest[..count]
        .iter()
        .map(|coin| **coin)
        .collect::<Vec<_>>();
    let base = sum
        .checked_sub(largest[count].amount)
        .ok_or(SpendError::Arithmetic)?;
    let mut last = None;
    for &coin in &largest[count..] {
        if checked_add(base, coin.amount)? < target {
            continue;
        }
        let better = last.is_none_or(|current: &Coin| {
            registered_first(coin, current, registered)
                .then(coin.amount.cmp(&current.amount))
                .then(coin.outpoint.cmp(&current.outpoint))
                .is_lt()
        });
        if better {
            last = Some(coin);
        }
    }
    let Some(last) = last else {
        return Ok(None);
    };
    chosen.push(*last);
    Ok(Some(chosen))
}

/// Marginal input fee for inline and referenced keys.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) struct InputFees {
    pub(super) inline: u128,
    pub(super) referenced: u128,
}

pub(super) fn input_fees(
    rules: &Rules,
    lock: SpendLock,
    valid_from: u64,
    rate: u128,
) -> Result<InputFees, SpendError> {
    let rate = rate.max(rules.minimum_fee_per_mass);
    let valid_until = valid_from
        .checked_add(rules.validity_cuts)
        .ok_or(SpendError::Arithmetic)?;
    let weigh = |profiles: &[WitnessProfile]| {
        let points = (0..profiles.len() as u32)
            .map(|output_index| OutPoint {
                transaction_id: Hash384::ZERO,
                output_index,
            })
            .collect();
        let output = TxOutput { amount: 1, lock };
        let body = TransactionBody::with_payload(
            rules.protocol_version,
            rules.chain_id,
            rules.rules_hash,
            TransactionType::Payment,
            valid_from,
            valid_until,
            points,
            vec![output],
            OpaquePayload::empty(),
            None,
            rules.limits,
        )?;
        mass(rules, &body, profiles)
    };
    let one = weigh(&[WitnessProfile::Inline])?;
    let more = |profile| {
        let two = weigh(&[WitnessProfile::Inline, profile])?;
        fee_for_mass(two.checked_sub(one).ok_or(SpendError::Mass)?, rate)
    };
    Ok(InputFees {
        inline: more(WitnessProfile::Inline)?,
        referenced: more(WitnessProfile::Referenced)?,
    })
}

/// An address with more outputs than one transaction spends also gives its smallest ones worth more
/// than their fee, so they leave with the change instead of piling up.
pub(super) fn fill(
    mut chosen: Vec<Coin>,
    coins: &[Coin],
    limit: usize,
    registered: &BTreeSet<SpendLock>,
    fees: InputFees,
) -> Vec<Coin> {
    let free = limit.saturating_sub(chosen.len());
    let locks = chosen.iter().map(|coin| coin.lock).collect::<BTreeSet<_>>();
    let held = coins
        .iter()
        .filter(|coin| locks.contains(&coin.lock))
        .count();
    if free == 0 || held <= limit {
        return chosen;
    }
    let taken = chosen
        .iter()
        .map(|coin| coin.outpoint)
        .collect::<BTreeSet<_>>();
    let mut rest = coins
        .iter()
        .filter(|coin| {
            let fee = if registered.contains(&coin.lock) {
                fees.referenced
            } else {
                fees.inline
            };
            locks.contains(&coin.lock) && !taken.contains(&coin.outpoint) && coin.amount > fee
        })
        .collect::<Vec<_>>();
    let order = |left: &&Coin, right: &&Coin| {
        left.amount
            .cmp(&right.amount)
            .then(left.outpoint.cmp(&right.outpoint))
    };
    if free < rest.len() {
        rest.select_nth_unstable_by(free, order);
        rest.truncate(free);
    }
    rest.sort_by(order);
    chosen.extend(rest.into_iter().copied());
    chosen
}

/// A registered key needs a smaller witness than an inline one.
pub(super) fn registered_first(
    left: &Coin,
    right: &Coin,
    registered: &BTreeSet<SpendLock>,
) -> Ordering {
    registered
        .contains(&right.lock)
        .cmp(&registered.contains(&left.lock))
}

/// Fewer inputs, then fewer inline witnesses, then less change.
pub(super) fn rank(
    coins: &[Coin],
    registered: &BTreeSet<SpendLock>,
) -> Result<(usize, usize, u128, Option<OutPoint>), SpendError> {
    let inline = coins
        .iter()
        .filter(|coin| !registered.contains(&coin.lock))
        .count();
    let sum = coins
        .iter()
        .try_fold(0_u128, |sum, coin| checked_add(sum, coin.amount))?;
    Ok((
        coins.len(),
        inline,
        sum,
        coins.iter().map(|coin| coin.outpoint).min(),
    ))
}
