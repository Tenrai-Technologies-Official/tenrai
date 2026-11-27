use super::*;
#[derive(Args, Clone, Debug, Default)]
pub(crate) struct ScopeArgs {
    /// Original operational archive identity from wallet session status
    #[arg(long)]
    expected_request_archive_id: Option<String>,
    #[arg(long)]
    expected_account: Option<u32>,
    #[arg(long)]
    expected_chain_id: Option<String>,
    /// Require an authenticated original; never prepare an absent request
    #[arg(long)]
    recovery_only: bool,
}
impl ScopeArgs {
    pub(super) fn check(&self, wallet: &PrivateWallet, id: Option<&str>) -> Result<()> {
        let specified = self.expected_request_archive_id.is_some()
            || self.expected_account.is_some()
            || self.expected_chain_id.is_some()
            || self.recovery_only;
        let scope = crate::journal::RequestScope::from_fields(
            id,
            self.expected_request_archive_id.clone(),
            self.expected_account,
            self.expected_chain_id.clone(),
            specified.then_some(self.recovery_only),
        )?;
        wallet
            .operational_journal()?
            .check_private_scope(id, scope.as_ref())
    }
}
