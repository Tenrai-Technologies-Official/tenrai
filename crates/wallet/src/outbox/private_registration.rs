use super::*;
use tenrai_traidag::tsp2::{Tsp2RegistrationFrame, registration_frame};
use tenrai_wire::{TransactionLimits, TransactionType, WireTransaction};

pub const PRIVATE_REGISTRATION_KIND: &str = "private_register";
pub(super) const MAX_SIGNED_OBJECT_BYTES: usize =
    registration_frame::TSP2_REGISTRATION_MAX_FRAME_BYTES;

pub(super) fn artifact_type(kind: &str) -> &'static str {
    if kind == PRIVATE_REGISTRATION_KIND {
        "funded_registration"
    } else {
        "signed_transaction"
    }
}

fn limits() -> TransactionLimits {
    use tenrai_primitives::params::consensus;
    TransactionLimits {
        max_wire_bytes: MAX_WIRE_BYTES,
        max_inputs: consensus::MAX_INPUTS,
        max_outputs: consensus::MAX_OUTPUTS,
        max_operation_bytes: consensus::MAX_OPERATION_BYTES,
        max_witnesses: consensus::MAX_WITNESSES,
        max_signature_checks: consensus::MAX_SIGNATURE_CHECKS,
    }
}

pub(super) fn frame_id(bytes: &[u8]) -> Hash384 {
    tenrai_primitives::sha384_domain_hash(
        registration_frame::TSP2_FUNDED_REGISTRATION_ID_DOMAIN,
        &[bytes],
    )
}

pub(super) fn transaction_bytes(sent: &Sent, bytes: &[u8]) -> Result<Vec<u8>, OutboxError> {
    if sent.kind == PRIVATE_REGISTRATION_KIND {
        let frame = Tsp2RegistrationFrame::from_canonical_bytes(bytes, limits())
            .map_err(|_| OutboxError::Prepared)?;
        frame
            .authorization()
            .verify_for(sent.chain_id, frame.authorization().rules_hash())
            .map_err(|_| OutboxError::Prepared)?;
        if sent.spends.as_slice() != frame.funding().body().inputs()
            || sent.sent != 0
            || sent.fee == 0
            || sent.change.len() != frame.funding().body().outputs().len()
        {
            return Err(OutboxError::Prepared);
        }
        for (change, output) in sent.change.iter().zip(frame.funding().body().outputs()) {
            let address = tenrai_primitives::Address::parse(&change.address)
                .map_err(|_| OutboxError::Prepared)?;
            if change.amount != output.amount || address.address.lock() != output.lock {
                return Err(OutboxError::Prepared);
            }
        }
        Ok(frame.funding().canonical_bytes())
    } else {
        let transaction =
            WireTransaction::from_bytes(bytes, limits()).map_err(|_| OutboxError::Prepared)?;
        // A private funding transaction can never be sent to the ordinary transaction endpoint.
        if transaction.body().transaction_type() == TransactionType::PrivateRegister {
            return Err(OutboxError::Prepared);
        }
        Ok(bytes.to_vec())
    }
}

pub(super) fn read_signed_wire(file: &Path, kind: &str) -> Result<Vec<u8>, OutboxError> {
    let bytes = read_wire(file)?;
    if kind != PRIVATE_REGISTRATION_KIND && bytes.len() > MAX_WIRE_BYTES {
        return Err(OutboxError::Format(file.to_owned()));
    }
    Ok(bytes)
}

impl Sent {
    /// Stores the reviewed complete frame before publication. Generic wallet reservations and
    /// request recovery use its funding transaction ID while retry dispatch retains the frame.
    pub fn funded_registration(
        plan: &tenrai_traidag::tsp2::wallet::Tsp2RegistrationFundingPlan,
        funding: WireTransaction,
        account: u32,
        network: tenrai_primitives::AddressNetwork,
        change_index: Option<u32>,
        created_at_millis: u64,
    ) -> Result<Self, OutboxError> {
        let frame = plan.finish(funding).map_err(|_| OutboxError::Prepared)?;
        let transaction = frame.funding();
        let sent = Self {
            transaction_id: transaction.transaction_id(),
            chain_id: transaction.body().chain_id(),
            account,
            kind: PRIVATE_REGISTRATION_KIND.to_owned(),
            spends: transaction.body().inputs().to_vec(),
            sent: 0,
            fee: plan.fee_atoms(),
            change: transaction
                .body()
                .outputs()
                .iter()
                .map(|output| ChangeOutput {
                    address: tenrai_primitives::Address::new(output.lock).to_text(network),
                    amount: output.amount,
                    change_index,
                })
                .collect(),
            valid_until: transaction.body().valid_until_height(),
            created_at_millis,
            wire: frame.canonical_bytes(),
        };
        validate_prepared(&sent)?;
        Ok(sent)
    }

    /// Canonical funding frame for a private publication; none for an ordinary transaction.
    pub fn registration_frame(&self) -> Result<Option<Tsp2RegistrationFrame>, OutboxError> {
        if self.kind != PRIVATE_REGISTRATION_KIND {
            return Ok(None);
        }
        validate_prepared(self)?;
        Tsp2RegistrationFrame::from_canonical_bytes(&self.wire, limits())
            .map(Some)
            .map_err(|_| OutboxError::Prepared)
    }
}

impl Outbox {
    /// Consume only the reservation whose original complete frame the genuine cut executed.
    pub fn settle_registration(
        &mut self,
        transaction_id: Hash384,
        verified: tenrai_traidag::tsp2::wallet::Tsp2VerifiedItemExecution,
    ) -> Result<Option<Sent>, OutboxError> {
        let Some(index) = self
            .entries
            .iter()
            .position(|sent| sent.transaction_id == transaction_id)
        else {
            return Ok(None);
        };
        let sent = &self.entries[index];
        let frame = sent.registration_frame()?.ok_or(OutboxError::Prepared)?;
        let head = verified.head();
        if verified.item() != tenrai_traidag::tsp2::cut_items::Tsp2ItemId::Registration(frame.id())
            || head.chain_id() != sent.chain_id
            || !(frame.funding().body().valid_from_height()..=sent.valid_until)
                .contains(&head.height())
        {
            return Err(OutboxError::Prepared);
        }
        Ok(Some(self.entries.remove(index)))
    }
}

#[cfg(test)]
#[path = "private_registration_tests.rs"]
mod tests;
