//! Global bounded transaction collection; independent of the number of wallet addresses.
use super::*;
use std::cmp::Reverse;
const MAX_GROUPS: usize = 1000;
const MAX_ROWS: usize = 262144;
type Rank = (Reverse<u64>, bool, Group);
type Point = (bool, OutPoint);
struct Rows {
    seen: BTreeMap<Point, (String, AddressEvent)>,
    received: u128,
    spent: u128,
}
pub(super) struct History {
    limit: usize,
    rows: usize,
    groups: BTreeMap<Rank, Rows>,
    heights: BTreeMap<Group, u64>,
}
impl History {
    pub fn new(limit: usize) -> Result<Self, AccountError> {
        if !(1..=MAX_GROUPS).contains(&limit) {
            return Err(AccountError::HistoryLimit);
        }
        Ok(Self {
            limit,
            rows: 0,
            groups: BTreeMap::new(),
            heights: BTreeMap::new(),
        })
    }
    pub fn older_than_window(&self, height: u64) -> bool {
        self.groups.len() == self.limit
            && self
                .groups
                .last_key_value()
                .is_some_and(|(rank, _)| height < (rank.0).0)
    }
    pub fn take(&mut self, address: &str, event: AddressEvent) -> Result<(), AccountError> {
        let group = group(&event);
        if self
            .heights
            .get(&group)
            .is_some_and(|height| *height != event.finalized_height)
        {
            return Err(AccountError::HistoryOrder);
        }
        let rank = (
            Reverse(event.finalized_height),
            matches!(group, Group::Transaction(_)),
            group,
        );
        if !self.groups.contains_key(&rank) {
            if self.groups.len() == self.limit {
                if self
                    .groups
                    .last_key_value()
                    .is_some_and(|(worst, _)| rank >= *worst)
                {
                    return Ok(());
                }
                let (key, removed) = self.groups.pop_last().ok_or(AccountError::HistoryOrder)?;
                self.rows = self
                    .rows
                    .checked_sub(removed.seen.len())
                    .ok_or(AccountError::Arithmetic)?;
                self.heights.remove(&key.2);
            }
            self.groups.insert(
                rank,
                Rows {
                    seen: BTreeMap::new(),
                    received: 0,
                    spent: 0,
                },
            );
            self.heights.insert(group, event.finalized_height);
        }
        let rows = self
            .groups
            .get_mut(&rank)
            .ok_or(AccountError::HistoryOrder)?;
        let point = (
            event.kind == AddressEventKind::Received,
            OutPoint {
                transaction_id: event.outpoint.transaction_id.hash(),
                output_index: event.outpoint.output_index,
            },
        );
        if let Some((old_address, old)) = rows.seen.get(&point) {
            if old_address != address || old != &event {
                return Err(AccountError::HistoryOrder);
            }
            return Ok(());
        }
        if self.rows == MAX_ROWS {
            return Err(AccountError::HistoryRows);
        }
        let amount = event.amount.atoms();
        let total = if point.0 {
            &mut rows.received
        } else {
            &mut rows.spent
        };
        *total = total.checked_add(amount).ok_or(AccountError::Arithmetic)?;
        rows.seen.insert(point, (address.to_owned(), event));
        self.rows += 1;
        Ok(())
    }
    pub fn finish(self) -> Vec<(String, AddressEvent)> {
        self.groups
            .into_values()
            .flat_map(|rows| rows.seen.into_values())
            .collect()
    }
}
#[cfg(test)]
mod tests;
