use super::*;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct PrivateRetryParams {
    #[serde(default)]
    pub(super) expected_request_archive_id: Option<String>,
    #[serde(default)]
    pub(super) expected_account: Option<u32>,
    #[serde(default)]
    pub(super) expected_chain_id: Option<String>,
    #[serde(default)]
    pub(super) recovery_only: Option<bool>,
    pub(super) request_id: String,
    #[serde(default)]
    pub(super) wait: bool,
}
pub(super) async fn private_pending(state: &State, _: Nothing) -> Result<Doc, Fault> {
    let _running = state.private_scan.lock().await;
    Ok(crate::private::pending_requests(
        &private_wallet(state).await?,
    )?)
}
pub(super) async fn private_retry(state: &State, p: PrivateRetryParams) -> Result<Doc, Fault> {
    let _running = state.private_scan.lock().await;
    let wallet = private_wallet(state).await?;
    private_scope::check(
        &wallet,
        Some(&p.request_id),
        (
            p.expected_request_archive_id,
            p.expected_account,
            p.expected_chain_id,
            p.recovery_only,
        ),
    )?;
    Ok(crate::private::retry_request(
        &wallet,
        &making(state, p.wait, Some(&p.request_id)),
        &p.request_id,
    )
    .await?)
}
pub(super) async fn private_abort(state: &State, p: PrivateRetryParams) -> Result<Doc, Fault> {
    let _running = state.private_scan.lock().await;
    let wallet = private_wallet(state).await?;
    private_scope::check(
        &wallet,
        Some(&p.request_id),
        (
            p.expected_request_archive_id,
            p.expected_account,
            p.expected_chain_id,
            p.recovery_only,
        ),
    )?;
    Ok(crate::private::abort_request(
        &wallet,
        &state.private_trust,
        &p.request_id,
    )?)
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct PrivateReceiptParams {
    #[serde(default)]
    pub(super) after: Option<String>,
    #[serde(default = "receipt_limit")]
    pub(super) limit: u16,
}
fn receipt_limit() -> u16 {
    32
}
pub(super) async fn private_receipts(state: &State, p: PrivateReceiptParams) -> Result<Doc, Fault> {
    let _running = state.private_scan.lock().await;
    Ok(crate::private::request_receipts(
        &private_wallet(state).await?,
        p.after.as_deref(),
        p.limit,
    )?)
}
