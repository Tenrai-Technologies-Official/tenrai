use std::collections::{HashMap, VecDeque};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use tenrai_primitives::Hash384;
use tenrai_traidag::{PaymentAnchor, PaymentFee, PaymentRules};

/// Transactions with their witnesses kept at most. A context is a few hundred bytes, so this
/// stays near 20 MiB.
const CAPACITY: usize = 32_768;

/// Contexts kept per transaction. One transaction meets the anchors of a few cuts at most.
const CONTEXTS_PER_TRANSACTION: usize = 4;

/// Payments that passed `register_payment`, so the same check need not run again.
///
/// The check reads only the transaction with its witnesses, the payment rules and the state the
/// anchor's UTXO and key registry roots name. An entry keyed by the witness ID, which commits to
/// the body and every witness, and holding the exact rules and anchor answers the check exactly.
/// A different rule set or anchor is a different check and runs in full; failures are never kept.
#[derive(Clone, Default)]
pub(crate) struct PaymentChecks(Arc<Mutex<Passed>>);

#[derive(Default)]
struct Passed {
    by_witness: HashMap<Hash384, Vec<PassedCheck>>,
    /// Witness IDs in the order they were first kept, for eviction.
    order: VecDeque<Hash384>,
    hits: u64,
    misses: u64,
}

#[derive(Clone, Copy)]
struct PassedCheck {
    rules: PaymentRules,
    anchor: PaymentAnchor,
    /// The fee of the payment, where the check that passed computed it.
    fee: Option<PaymentFee>,
}

impl PaymentChecks {
    /// Whether this payment passed under exactly these rules and this anchor.
    pub(crate) fn passed(
        &self,
        witness_id: Hash384,
        rules: PaymentRules,
        anchor: PaymentAnchor,
    ) -> bool {
        self.find(witness_id, rules, anchor, |_| true).is_some()
    }

    /// The fee of this payment where it passed under exactly these rules and this anchor.
    pub(crate) fn fee(
        &self,
        witness_id: Hash384,
        rules: PaymentRules,
        anchor: PaymentAnchor,
    ) -> Option<PaymentFee> {
        self.find(witness_id, rules, anchor, |check| check.fee.is_some())?
    }

    fn find(
        &self,
        witness_id: Hash384,
        rules: PaymentRules,
        anchor: PaymentAnchor,
        usable: impl Fn(&PassedCheck) -> bool,
    ) -> Option<Option<PaymentFee>> {
        let mut passed = self.lock();
        let found = passed.by_witness.get(&witness_id).and_then(|checks| {
            checks
                .iter()
                .find(|check| check.rules == rules && check.anchor == anchor && usable(check))
                .map(|check| check.fee)
        });
        if found.is_some() {
            passed.hits = passed.hits.saturating_add(1);
        } else {
            passed.misses = passed.misses.saturating_add(1);
        }
        found
    }

    /// Keeps a check that passed. `fee` is the fee it computed, if it did.
    pub(crate) fn note(
        &self,
        witness_id: Hash384,
        rules: PaymentRules,
        anchor: PaymentAnchor,
        fee: Option<PaymentFee>,
    ) {
        let mut passed = self.lock();
        let check = PassedCheck { rules, anchor, fee };
        if let Some(checks) = passed.by_witness.get_mut(&witness_id) {
            match checks
                .iter_mut()
                .find(|kept| kept.rules == rules && kept.anchor == anchor)
            {
                Some(kept) => kept.fee = kept.fee.or(fee),
                None => {
                    if checks.len() >= CONTEXTS_PER_TRANSACTION {
                        checks.remove(0);
                    }
                    checks.push(check);
                }
            }
            return;
        }
        while passed.order.len() >= CAPACITY {
            let Some(oldest) = passed.order.pop_front() else {
                break;
            };
            passed.by_witness.remove(&oldest);
        }
        passed.by_witness.insert(witness_id, vec![check]);
        passed.order.push_back(witness_id);
    }

    /// Lookups that found a passed check and those that did not, since the start.
    #[cfg(test)]
    pub(crate) fn counts(&self) -> (u64, u64) {
        let passed = self.lock();
        (passed.hits, passed.misses)
    }

    fn lock(&self) -> MutexGuard<'_, Passed> {
        self.0.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

#[cfg(test)]
#[path = "payment_checks_tests.rs"]
mod tests;
