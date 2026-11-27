//! Repeatable scans over a local snapshot. No production planner needs an owned global coin vector.
use super::selection::{InputFees, rank, registered_first};
use super::{Coin, SpendError};
use std::{
    cmp::Ordering,
    collections::{BTreeMap, BTreeSet},
};
use tenrai_primitives::{SpendLock, params::wallet::MAX_TRACKED_ADDRESSES};
use tenrai_wire::OutPoint;
const MAX_INPUTS: usize = 8;

/// Each visit yields unique outpoints in ascending order from the same immutable local snapshot.
/// Returning false stops the visit without reading the remainder.
pub trait CoinSource {
    fn visit(
        &self,
        take: &mut dyn FnMut(Coin) -> Result<bool, SpendError>,
    ) -> Result<(), SpendError>;
    /// Managed disk inventories use indexed selection and checked thin counters.
    fn indexed(&self) -> bool {
        false
    }
    fn largest(&self, _limit: usize) -> Result<Vec<Coin>, SpendError> {
        Err(SpendError::CoinSource)
    }
    fn available(&self) -> Result<u128, SpendError> {
        Err(SpendError::CoinSource)
    }
}
fn order(left: &Coin, right: &Coin, registered: &BTreeSet<SpendLock>) -> Ordering {
    right
        .amount
        .cmp(&left.amount)
        .then(registered_first(left, right, registered))
        .then(left.outpoint.cmp(&right.outpoint))
}
fn top(rows: &mut Vec<Coin>, coin: Coin, limit: usize, registered: &BTreeSet<SpendLock>) {
    let index = rows.partition_point(|old| order(old, &coin, registered).is_lt());
    if index < limit {
        rows.insert(index, coin);
        if rows.len() > limit {
            rows.pop();
        }
    }
}
fn visit(
    source: &dyn CoinSource,
    take: &mut dyn FnMut(Coin) -> Result<bool, SpendError>,
) -> Result<(), SpendError> {
    let mut previous = None;
    source.visit(&mut |coin| {
        if coin.amount == 0 || previous.is_some_and(|point| coin.outpoint <= point) {
            return Err(SpendError::CoinSource);
        }
        previous = Some(coin.outpoint);
        take(coin)
    })
}
struct Pick {
    prefix: Vec<Coin>,
    last: Coin,
    needed: u128,
}
impl Pick {
    fn new(rows: Vec<Coin>, target: u128) -> Result<Option<Self>, SpendError> {
        let mut sum = 0_u128;
        for (index, coin) in rows.iter().enumerate() {
            sum = sum.checked_add(coin.amount).ok_or(SpendError::Arithmetic)?;
            if sum >= target {
                let base = sum.checked_sub(coin.amount).ok_or(SpendError::Arithmetic)?;
                return Ok(Some(Self {
                    prefix: rows[..index].to_vec(),
                    last: *coin,
                    needed: target.checked_sub(base).ok_or(SpendError::Arithmetic)?,
                }));
            }
        }
        Ok(None)
    }
    fn take(&mut self, coin: Coin, registered: &BTreeSet<SpendLock>) {
        if coin.amount < self.needed || self.prefix.iter().any(|old| old.outpoint == coin.outpoint)
        {
            return;
        }
        if registered_first(&coin, &self.last, registered)
            .then(coin.amount.cmp(&self.last.amount))
            .then(coin.outpoint.cmp(&self.last.outpoint))
            .is_lt()
        {
            self.last = coin;
        }
    }
    fn finish(mut self) -> Vec<Coin> {
        self.prefix.push(self.last);
        self.prefix
    }
}
fn indexed_largest(
    source: &dyn CoinSource,
    limit: usize,
    registered: &BTreeSet<SpendLock>,
) -> Result<Vec<Coin>, SpendError> {
    let mut rows = source.largest(limit)?;
    let mut points = BTreeSet::new();
    if rows.len() > limit
        || rows
            .iter()
            .any(|coin| coin.amount == 0 || !points.insert(coin.outpoint))
    {
        return Err(SpendError::CoinSource);
    }
    rows.iter().try_fold(0_u128, |sum, coin| {
        sum.checked_add(coin.amount).ok_or(SpendError::Arithmetic)
    })?;
    rows.sort_by(|left, right| order(left, right, registered));
    Ok(rows)
}
pub(super) fn select(
    source: &dyn CoinSource,
    target: u128,
    limit: usize,
    registered: &BTreeSet<SpendLock>,
) -> Result<Vec<Coin>, SpendError> {
    if limit == 0 || limit > MAX_INPUTS {
        return Err(SpendError::CoinSource);
    }
    if source.indexed() {
        let rows = indexed_largest(source, limit, registered)?;
        if let Some(chosen) = Pick::new(rows, target)? {
            return Ok(chosen.finish());
        }
        let available = source.available()?;
        return if available >= target {
            Err(SpendError::CompoundNeeded)
        } else {
            Err(SpendError::Insufficient {
                available,
                required: target,
            })
        };
    }
    let mut groups = BTreeMap::<SpendLock, Vec<Coin>>::new();
    let mut global = Vec::new();
    let mut available = 0_u128;
    visit(source, &mut |coin| {
        available = available
            .checked_add(coin.amount)
            .ok_or(SpendError::Arithmetic)?;
        if !groups.contains_key(&coin.lock) && groups.len() == MAX_TRACKED_ADDRESSES {
            return Err(SpendError::CoinSource);
        }
        top(
            groups.entry(coin.lock).or_default(),
            coin,
            limit,
            registered,
        );
        top(&mut global, coin, limit, registered);
        Ok(true)
    })?;
    let mut global = Pick::new(global, target)?;
    let mut groups = groups
        .into_iter()
        .filter_map(|(lock, rows)| match Pick::new(rows, target) {
            Ok(Some(pick)) => Some(Ok((lock, pick))),
            Ok(None) => None,
            Err(error) => Some(Err(error)),
        })
        .collect::<Result<BTreeMap<_, _>, SpendError>>()?;
    visit(source, &mut |coin| {
        if let Some(global) = global.as_mut() {
            global.take(coin, registered);
        }
        if let Some(group) = groups.get_mut(&coin.lock) {
            group.take(coin, registered);
        }
        Ok(true)
    })?;
    let mut alone: Option<Vec<Coin>> = None;
    for pick in groups.into_values() {
        let chosen = pick.finish();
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
    if let Some(chosen) = global {
        return Ok(chosen.finish());
    }
    if available >= target {
        Err(SpendError::CompoundNeeded)
    } else {
        Err(SpendError::Insufficient {
            available,
            required: target,
        })
    }
}
pub(super) fn first(source: &dyn CoinSource, limit: usize) -> Result<Vec<Coin>, SpendError> {
    if limit > MAX_INPUTS {
        return Err(SpendError::CoinSource);
    }
    if source.indexed() {
        return if limit == 0 {
            Ok(Vec::new())
        } else {
            indexed_largest(source, limit, &BTreeSet::new())
        };
    }
    let mut rows = Vec::with_capacity(limit);
    if limit == 0 {
        return Ok(rows);
    }
    visit(source, &mut |coin| {
        rows.push(coin);
        Ok(rows.len() < limit)
    })?;
    Ok(rows)
}
pub(super) fn fill(
    source: &dyn CoinSource,
    mut chosen: Vec<Coin>,
    limit: usize,
    registered: &BTreeSet<SpendLock>,
    fees: InputFees,
) -> Result<Vec<Coin>, SpendError> {
    if limit > MAX_INPUTS {
        return Err(SpendError::CoinSource);
    }
    // Dust co-spending is an explicit indexed consolidation, not a full inventory walk per fee round.
    if source.indexed() {
        return Ok(chosen);
    }
    let free = limit.saturating_sub(chosen.len());
    if free == 0 {
        return Ok(chosen);
    }
    let locks = chosen.iter().map(|coin| coin.lock).collect::<BTreeSet<_>>();
    let taken = chosen
        .iter()
        .map(|coin| coin.outpoint)
        .collect::<BTreeSet<OutPoint>>();
    let mut held = 0_u64;
    let mut extra: Vec<Coin> = Vec::new();
    visit(source, &mut |coin| {
        if !locks.contains(&coin.lock) {
            return Ok(true);
        }
        held = held.checked_add(1).ok_or(SpendError::Arithmetic)?;
        let fee = if registered.contains(&coin.lock) {
            fees.referenced
        } else {
            fees.inline
        };
        if coin.amount <= fee || taken.contains(&coin.outpoint) {
            return Ok(true);
        }
        let at = extra.partition_point(|old| {
            old.amount
                .cmp(&coin.amount)
                .then(old.outpoint.cmp(&coin.outpoint))
                .is_lt()
        });
        if at < free {
            extra.insert(at, coin);
            if extra.len() > free {
                extra.pop();
            }
        }
        Ok(true)
    })?;
    if held > limit as u64 {
        chosen.extend(extra);
    }
    Ok(chosen)
}
#[cfg(test)]
mod indexed_tests;
#[cfg(test)]
mod tests;
