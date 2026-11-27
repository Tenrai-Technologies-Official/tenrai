use tenrai_traidag::{CutStateReceipt, PaymentNoEffect, PaymentOutcome, TransparentWorkReceipt};

/// The transaction entries of the blocks one cut executed, by what each did, for the install
/// log. A copy of a transaction the same cut already ran is a duplicate; a copy of one an
/// earlier cut ran finds its input spent, as does a competing spend of the same coin.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub(crate) struct CutEntries {
    pub(crate) entries: usize,
    pub(crate) applied: usize,
    pub(crate) duplicates: usize,
    pub(crate) spent: usize,
    pub(crate) other: usize,
}

impl CutEntries {
    pub(crate) fn of(receipts: &[TransparentWorkReceipt]) -> Self {
        let mut counts = Self::default();
        for receipt in receipts.iter().flat_map(TransparentWorkReceipt::receipts) {
            counts.entries += 1;
            match receipt {
                CutStateReceipt::Payment(payment) => match payment.outcome() {
                    PaymentOutcome::Applied(_) => counts.applied += 1,
                    PaymentOutcome::NoEffect(PaymentNoEffect::DuplicateCanonical) => {
                        counts.duplicates += 1;
                    }
                    PaymentOutcome::NoEffect(PaymentNoEffect::InputUnavailable) => {
                        counts.spent += 1;
                    }
                    PaymentOutcome::NoEffect(PaymentNoEffect::OutsideValidityInterval) => {
                        counts.other += 1;
                    }
                },
                CutStateReceipt::Stake(_) if receipt.effective_fee().is_some() => {
                    counts.applied += 1;
                }
                CutStateReceipt::Stake(_) => counts.other += 1,
            }
        }
        counts
    }
}
