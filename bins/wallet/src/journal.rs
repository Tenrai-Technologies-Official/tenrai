//! Request syntax and display receipts. Financial authority lives only in the sealed operational journal.
use anyhow::{Result, bail, ensure};
use serde::{Deserialize, Serialize};
const MAX_REQUEST_ID_CHARS: usize = 64;
#[derive(Debug)]
pub(crate) struct RequestNotArchived;
impl std::fmt::Display for RequestNotArchived {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("the original request is absent from this authenticated archive; keep its request ID and reservation")
    }
}
impl std::error::Error for RequestNotArchived {}

#[derive(Debug)]
pub(crate) struct RequestIntentMismatch;
impl std::fmt::Display for RequestIntentMismatch {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("the request ID already belongs to a different payment intent")
    }
}
impl std::error::Error for RequestIntentMismatch {}

pub(crate) struct RequestScope {
    archive_id: String,
    account: u32,
    chain_id: tenrai_primitives::Hash384,
    recovery_only: bool,
}

impl RequestScope {
    pub(crate) fn check_identity(
        &self,
        identity: &str,
        account: u32,
        chain: tenrai_primitives::Hash384,
    ) -> Result<()> {
        ensure!(
            self.archive_id == identity && self.account == account && self.chain_id == chain,
            "the payment scope names another authenticated archive, account or chain"
        );
        Ok(())
    }

    /// Only the account-authenticated sealed store identity/presence can authorize recovery.
    pub(crate) fn check_sealed(
        &self,
        identity: &str,
        account: u32,
        chain: tenrai_primitives::Hash384,
        present: bool,
    ) -> Result<()> {
        self.check_identity(identity, account, chain)?;
        if self.recovery_only && !present {
            return Err(RequestNotArchived.into());
        }
        Ok(())
    }
    pub(crate) fn recovery_only(&self) -> bool {
        self.recovery_only
    }
    pub(crate) fn from_fields(
        request: Option<&str>,
        archive_id: Option<String>,
        account: Option<u32>,
        chain_id: Option<String>,
        recovery_only: Option<bool>,
    ) -> Result<Option<Self>> {
        if archive_id.is_none()
            && account.is_none()
            && chain_id.is_none()
            && recovery_only.is_none()
        {
            return Ok(None);
        }
        check_request_id(
            request
                .ok_or_else(|| anyhow::anyhow!("an archive-bound payment requires a request ID"))?,
        )?;
        let archive_id =
            archive_id.ok_or_else(|| anyhow::anyhow!("expected_request_archive_id is required"))?;
        ensure!(
            archive_id.len() == 64
                && archive_id
                    .bytes()
                    .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte)),
            "invalid request archive identity"
        );
        let account = account.ok_or_else(|| anyhow::anyhow!("expected_account is required"))?;
        let text = chain_id.ok_or_else(|| anyhow::anyhow!("expected_chain_id is required"))?;
        let chain_id = tenrai_primitives::Hash384::from_hex(&text)?;
        ensure!(
            chain_id.to_hex() == text,
            "expected_chain_id must be canonical lowercase hex"
        );
        Ok(Some(Self {
            archive_id,
            account,
            chain_id,
            recovery_only: recovery_only.unwrap_or(false),
        }))
    }
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Receipt {
    pub(crate) transaction: String,
    pub(crate) kind: String,
    pub(crate) amount: String,
    pub(crate) fee: String,
    pub(crate) valid_until: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) artifact: Option<String>,
}

pub(crate) fn check_request_id(value: &str) -> Result<()> {
    if value.is_empty()
        || value.len() > MAX_REQUEST_ID_CHARS
        || !value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b':' | b'-'))
    {
        bail!(
            "a request id is 1 to {MAX_REQUEST_ID_CHARS} characters of A-Z, a-z, 0-9, '.', '_', ':' and '-'"
        );
    }
    Ok(())
}

#[cfg(test)]
mod tests;
