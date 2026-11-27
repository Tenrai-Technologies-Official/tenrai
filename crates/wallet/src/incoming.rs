use std::collections::{BTreeMap, BTreeSet};
use tenrai_client_api::{MempoolRemovalReason, MempoolTxRemoved, MempoolTxSeen, PendingPayment};
use tenrai_primitives::Hash384;

pub const FINALIZING_GRACE_MILLIS: u64 = 60_000;
const MAX_INCOMING_PAYMENTS: usize = 4096;
const MAX_INCOMING_OUTPUTS: usize = 16_384;
const MAX_PAYMENT_OUTPUTS: usize = 256;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum IncomingState {
    Pending,
    Finalizing { since_millis: u64 },
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct IncomingPayment {
    pub transaction_id: Hash384,
    pub outputs: BTreeMap<(String, u32), u128>,
    pub seen_at_millis: u64,
    pub state: IncomingState,
}

impl IncomingPayment {
    pub fn amount(&self) -> u128 {
        self.outputs.values().sum()
    }

    fn pays_any(&self, addresses: &BTreeSet<String>) -> bool {
        self.outputs
            .keys()
            .any(|(address, _)| addresses.contains(address))
    }
}

#[derive(Debug, Default)]
pub struct Incoming {
    entries: BTreeMap<Hash384, IncomingPayment>,
    incomplete: bool,
}

impl Incoming {
    pub fn seen(&mut self, event: &MempoolTxSeen) -> bool {
        self.record(
            event.transaction_id.hash(),
            &event.address,
            event
                .outputs
                .iter()
                .map(|output| (output.output_index, output.amount.atoms())),
            event.seen_at_millis,
        )
    }

    pub fn removed(
        &mut self,
        event: &MempoolTxRemoved,
        now_millis: u64,
    ) -> Option<MempoolRemovalReason> {
        let id = event.transaction_id.hash();
        let entry = self.entries.get_mut(&id)?;
        if event.reason == MempoolRemovalReason::Finalized {
            if entry.state == IncomingState::Pending {
                entry.state = IncomingState::Finalizing {
                    since_millis: now_millis,
                };
            }
            return None;
        }
        self.entries.remove(&id);
        Some(event.reason)
    }

    pub fn forget(&mut self, transaction_id: Hash384) {
        self.entries.remove(&transaction_id);
    }

    pub fn settle(&mut self, is_final: impl Fn(Hash384, u32) -> bool, now_millis: u64) {
        self.entries.retain(|id, entry| {
            let lapsed = matches!(
                entry.state,
                IncomingState::Finalizing { since_millis }
                    if now_millis.saturating_sub(since_millis) > FINALIZING_GRACE_MILLIS
            );
            !lapsed && !entry.outputs.keys().any(|(_, index)| is_final(*id, *index))
        });
    }

    pub fn reconcile(
        &mut self,
        snapshot: &[PendingPayment],
        covered: &BTreeSet<String>,
        now_millis: u64,
    ) {
        let present = snapshot
            .iter()
            .map(|entry| entry.transaction_id.hash())
            .collect::<BTreeSet<_>>();
        self.entries.retain(|id, entry| {
            entry.state != IncomingState::Pending
                || present.contains(id)
                || !entry.pays_any(covered)
        });
        for payment in snapshot {
            self.record(
                payment.transaction_id.hash(),
                &payment.address,
                payment
                    .outputs
                    .iter()
                    .map(|output| (output.output_index, output.amount.atoms())),
                now_millis,
            );
        }
    }

    pub fn get(&self, transaction_id: Hash384) -> Option<&IncomingPayment> {
        self.entries.get(&transaction_id)
    }

    pub fn payments(&self) -> impl Iterator<Item = &IncomingPayment> {
        self.entries.values()
    }

    pub fn len(&self) -> usize {
        self.entries.len()
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    pub fn total(&self) -> u128 {
        self.entries.values().map(IncomingPayment::amount).sum()
    }

    /// False means the bounded unconfirmed view omitted or rejected rows; it is never spendable.
    pub fn is_complete(&self) -> bool {
        !self.incomplete
    }

    fn record(
        &mut self,
        id: Hash384,
        address: &str,
        outputs: impl Iterator<Item = (u32, u128)>,
        seen_at_millis: u64,
    ) -> bool {
        if address.is_empty() || address.len() > 128 {
            self.incomplete = true;
            return false;
        }
        let fresh = !self.entries.contains_key(&id);
        if fresh && self.entries.len() >= MAX_INCOMING_PAYMENTS {
            self.incomplete = true;
            return false;
        }
        let mut row = self.entries.get(&id).cloned().unwrap_or(IncomingPayment {
            transaction_id: id,
            outputs: BTreeMap::new(),
            seen_at_millis,
            state: IncomingState::Pending,
        });
        for (index, amount) in outputs {
            let key = (address.to_owned(), index);
            if amount == 0
                || row.outputs.get(&key).is_some_and(|old| *old != amount)
                || (!row.outputs.contains_key(&key) && row.outputs.len() >= MAX_PAYMENT_OUTPUTS)
            {
                self.incomplete = true;
                return false;
            }
            row.outputs.insert(key, amount);
        }
        let mut count = row.outputs.len();
        let mut total = 0_u128;
        for entry in self
            .entries
            .values()
            .filter(|entry| entry.transaction_id != id)
            .chain(std::iter::once(&row))
        {
            if entry.transaction_id != id {
                let Some(next) = count.checked_add(entry.outputs.len()) else {
                    self.incomplete = true;
                    return false;
                };
                count = next;
            }
            for amount in entry.outputs.values() {
                let Some(next) = total.checked_add(*amount) else {
                    self.incomplete = true;
                    return false;
                };
                total = next;
            }
        }
        if count > MAX_INCOMING_OUTPUTS {
            self.incomplete = true;
            return false;
        }
        self.entries.insert(id, row);
        fresh
    }
}

#[cfg(test)]
mod tests;
