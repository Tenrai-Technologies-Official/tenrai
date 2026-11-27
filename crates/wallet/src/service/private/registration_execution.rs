//! Registration status is a locator; only genuine quorum evidence can settle its reservation.
use super::super::*;
use tenrai_client_api::TransactionLifecycle;
use tenrai_traidag::TrustedGenesisFinalityBundle;
use tenrai_traidag::tsp2::cut_items::Tsp2ItemId;
use tenrai_traidag::tsp2::wallet::Tsp2VerifiedItemExecution;

#[cfg(test)]
mod tests;
fn refused(error: impl ToString) -> ServiceError {
    ServiceError::Document(error.to_string())
}

pub struct RegistrationExecutionVerifier {
    items: super::item_execution::PrivateItemExecutionVerifier,
}
impl RegistrationExecutionVerifier {
    pub fn new(trust: TrustedGenesisFinalityBundle) -> Result<Self, ServiceError> {
        Ok(Self {
            items: super::item_execution::PrivateItemExecutionVerifier::new(trust)?,
        })
    }
    pub fn from_public(public: &super::super::public_settlement::PublicSendVerifier) -> Self {
        Self {
            items: super::item_execution::PrivateItemExecutionVerifier::from_public(public),
        }
    }
    pub async fn poll(
        &mut self,
        service: &Service,
        sent: &crate::Sent,
    ) -> Result<Option<Tsp2VerifiedItemExecution>, ServiceError> {
        self.poll_with_budget(
            service,
            sent,
            &mut super::super::FinalityPollBudget::default(),
        )
        .await
    }

    /// Returns a closure only after its genuine item head agrees with this public proof context.
    pub async fn poll_public_with_budget(
        &mut self,
        public: &mut super::super::public_settlement::PublicSendVerifier,
        service: &Service,
        sent: &crate::Sent,
        budget: &mut super::super::FinalityPollBudget,
    ) -> Result<Option<super::super::public_settlement::VerifiedPublicClosure>, ServiceError> {
        public.registration_trust(self.items.trust())?;
        let Some(receipt) = self.poll_with_budget(service, sent, budget).await? else {
            return Ok(None);
        };
        public
            .registration_closure(sent, receipt, self.items.trust())
            .map(Some)
    }

    /// Independently authenticates this exact persisted complete frame. An absent history row,
    /// advisory status, response error or wrong quorum returns no settlement capability.
    pub async fn poll_with_budget(
        &mut self,
        service: &Service,
        sent: &crate::Sent,
        budget: &mut super::super::FinalityPollBudget,
    ) -> Result<Option<Tsp2VerifiedItemExecution>, ServiceError> {
        let frame = sent
            .registration_frame()
            .map_err(refused)?
            .ok_or_else(|| refused("the pending object is not a funded registration"))?;
        if self.items.rules().chain_id() != sent.chain_id {
            return Err(refused("the registration trust root is for another chain"));
        }
        let status = budget.run(service.status(sent.transaction_id)).await?;
        if status.transaction_id.hash() != sent.transaction_id {
            return Err(refused(
                "the registration status names another funding transaction",
            ));
        }
        if status.lifecycle != TransactionLifecycle::Finalized {
            return Ok(None);
        }
        let height = status
            .finalized_cut
            .ok_or_else(|| refused("finalized registration has no cut locator"))?
            .height;
        if !(frame.funding().body().valid_from_height()..=sent.valid_until).contains(&height) {
            return Err(refused(
                "the registration locator lies outside its signed validity",
            ));
        }
        let profile = self
            .items
            .rules()
            .at(frame.funding().body().valid_from_height());
        frame
            .authorization()
            .verify_for(sent.chain_id, profile.params_hash())
            .map_err(refused)?;
        self.items
            .poll(
                service,
                Tsp2ItemId::Registration(frame.id()),
                height,
                budget,
            )
            .await
    }
}
