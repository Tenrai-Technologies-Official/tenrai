//! Paid-registration reservations need genuine execution evidence, including during daemon polls.
use super::*;
use tenrai_traidag::TrustedGenesisFinalityBundle;

impl Session {
    pub(crate) fn trust_registrations(
        &mut self,
        trust: TrustedGenesisFinalityBundle,
    ) -> Result<()> {
        anyhow::ensure!(
            trust.rules().chain_id() == self.chain_id(),
            "registration trust root names another chain"
        );
        if let Some(existing) = self.registration_trust {
            anyhow::ensure!(
                existing.descriptor().genesis_id() == trust.descriptor().genesis_id(),
                "the operational wallet is already bound to another trusted genesis"
            );
        }
        self.registration_trust = Some(trust);
        self.public_state = public_settlement::PublicState::default();
        Ok(())
    }
}
