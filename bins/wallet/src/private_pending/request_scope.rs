use super::*;
impl Journal<'_> {
    pub(crate) fn check_private_scope(
        &self,
        id: Option<&str>,
        scope: Option<&crate::journal::RequestScope>,
    ) -> Result<()> {
        let Some(scope) = scope else {
            return Ok(());
        };
        let id = id.ok_or_else(|| {
            anyhow!("an archive-bound private request requires its original request ID")
        })?;
        let present = self.lookup(id)?.is_some();
        scope.check_sealed(
            &self.public_identity()?,
            self.account,
            tenrai_primitives::Hash384(*self.key.chain_id()),
            present,
        )
    }
}
