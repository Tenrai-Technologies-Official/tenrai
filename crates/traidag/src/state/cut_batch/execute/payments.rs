use super::{
    CutStateBatch, CutStateError, CutStateReceipt, is_valid_at, map_payment_utxo_error,
    record_prepared_nodes,
};
use crate::{
    KeyRegistryNodeReader, PaymentError, PaymentNoEffect, PaymentReceipt, PaymentRegistration,
    ResolvedWorkAnchor, UtxoNodeReader,
    ordered_index::OrderedIndexNodeReader,
    patricia::NodeReader,
    state::{burned_output_atoms, regular_output_records},
};
use tenrai_primitives::Hash384;

impl<U, K, V, P, Q> CutStateBatch<'_, '_, '_, U, K, V, P, Q>
where
    U: UtxoNodeReader,
    K: KeyRegistryNodeReader,
    V: NodeReader,
    P: NodeReader,
    Q: OrderedIndexNodeReader,
{
    pub fn execute_payment(
        &mut self,
        registration: &PaymentRegistration,
        expected_anchor: ResolvedWorkAnchor,
    ) -> Result<PaymentReceipt, CutStateError> {
        if self.system_transitions_applied {
            return Err(CutStateError::TransparentWorkSealed);
        }
        if !self.context.rules().runs(registration.rules()) {
            return Err(PaymentError::ContextMismatch.into());
        }
        if registration.anchor().resolved() != expected_anchor {
            return Err(PaymentError::AnchorMismatch.into());
        }

        let transaction = registration.transaction();
        let transaction_id = transaction.transaction_id();
        if self.seen_transaction_ids.contains(&transaction_id) {
            return Ok(
                self.record_payment_no_effect(transaction_id, PaymentNoEffect::DuplicateCanonical)
            );
        }
        if !self.inputs_match(transaction.body().inputs(), registration.anchor_inputs())? {
            return Ok(
                self.record_payment_no_effect(transaction_id, PaymentNoEffect::InputUnavailable)
            );
        }
        if !is_valid_at(
            self.context.finalized_height(),
            transaction.body().valid_from_height(),
            transaction.body().valid_until_height(),
        ) {
            return Ok(self.record_payment_no_effect(
                transaction_id,
                PaymentNoEffect::OutsideValidityInterval,
            ));
        }

        let outputs = regular_output_records(
            transaction_id,
            transaction.body().outputs(),
            self.context.finalized_height(),
        )
        .map_err(map_payment_utxo_error)?;
        let next_burned_outputs = burned_output_atoms(transaction.body().outputs())
            .and_then(|atoms| self.burned_outputs.checked_add(atoms))
            .ok_or(PaymentError::OutputValueOverflow)?;
        let next_totals = self.totals.checked_add(registration.fee())?;
        let spent = self
            .utxos
            .spend(transaction.body().inputs(), &outputs)
            .map_err(map_payment_utxo_error)?;
        let prepared_keys = self.prepare_keys(registration.key_records(), None, spent)?;
        record_prepared_nodes(&mut self.state_nodes, prepared_keys.as_ref(), None);

        if let Some(prepared_keys) = prepared_keys {
            self.key_registry.commit(prepared_keys);
        }
        self.totals = next_totals;
        self.burned_outputs = next_burned_outputs;
        self.seen_transaction_ids.insert(transaction_id);

        let receipt = PaymentReceipt::applied(transaction_id, registration.fee());
        self.receipts.push(CutStateReceipt::Payment(receipt));
        Ok(receipt)
    }

    fn record_payment_no_effect(
        &mut self,
        transaction_id: Hash384,
        reason: PaymentNoEffect,
    ) -> PaymentReceipt {
        self.seen_transaction_ids.insert(transaction_id);
        let receipt = PaymentReceipt::no_effect(transaction_id, reason);
        self.receipts.push(CutStateReceipt::Payment(receipt));
        receipt
    }

    pub(super) fn execute_duplicate_payment(
        &mut self,
        transaction_id: Hash384,
    ) -> Result<PaymentReceipt, CutStateError> {
        if !self.seen_transaction_ids.contains(&transaction_id) {
            return Err(CutStateError::DuplicateWithoutFirst);
        }
        Ok(self.record_payment_no_effect(transaction_id, PaymentNoEffect::DuplicateCanonical))
    }
}
