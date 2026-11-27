use super::*;
impl PrivateScan {
    pub(crate) fn attach_shared(
        &mut self,
        shared: crate::wallet_finality::Shared,
    ) -> Result<(), ApiError> {
        shared.observe(self.trust_root, self.state.finality().anchor().head())?;
        self.shared = Some(shared);
        Ok(())
    }
    pub(super) fn observe_shared(
        &self,
        head: tenrai_traidag::FinalizedHead,
    ) -> Result<(), ApiError> {
        if let Some(shared) = &self.shared {
            shared.observe(self.trust_root, head)?;
        }
        Ok(())
    }
    pub(super) fn shared_not_halted(&self) -> Result<(), ApiError> {
        if let Some(shared) = &self.shared {
            shared.bind(self.trust_root)?;
        }
        Ok(())
    }
    pub(super) fn shared_floor(&self) -> u64 {
        self.shared
            .as_ref()
            .map_or(0, |shared| shared.highest(self.trust_root))
    }
    pub(crate) fn money_ready(&self) -> Result<(), ApiError> {
        if let Some(shared) = &self.shared {
            shared.ready(self.trust_root)?;
            let height = if self.head_only {
                self.head_anchor
                    .as_ref()
                    .map_or(0, |anchor| anchor.height())
            } else {
                self.state.checked_height()
            };
            if height < shared.highest(self.trust_root) {
                return Err(ApiError::PrivateScan(
                    "refresh this money context to the already verified wallet head".into(),
                ));
            }
        }
        Ok(())
    }
}
