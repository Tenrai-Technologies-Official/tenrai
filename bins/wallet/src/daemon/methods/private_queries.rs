use super::*;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct PrivateBalanceParams {
    /// Forget what was read and read the whole history again.
    #[serde(default)]
    pub(super) rescan: bool,
    #[serde(default)]
    pub(super) after_note: Option<u64>,
    #[serde(default = "default_private_note_limit")]
    pub(super) limit: u16,
}
fn default_private_note_limit() -> u16 {
    128
}

/// This account's private notes, proven from the wallet's trust root by the rules every client
/// shares. A first read can take long, so it holds no lock the other methods need.
pub(super) async fn private_balance(
    state: &State,
    params: PrivateBalanceParams,
) -> Result<Doc, Fault> {
    if !(1..=128).contains(&params.limit) {
        return Err(anyhow::anyhow!("private note page limit must be between 1 and 128").into());
    }
    let _running = state.private_scan.lock().await;
    let (vault_file, chain_id, service, account) = {
        let session = state.session.lock().await;
        let account = crate::private::account_of(&session)?;
        (
            session.vault_file().to_owned(),
            session.chain_id(),
            session.service.clone(),
            account,
        )
    };
    let mut scan = crate::private_scan::Scan::open(
        &vault_file,
        chain_id,
        &account,
        &state.private_trust,
        params.rescan,
    )?;
    let anchored = scan.refresh(&service, &account).await?;
    Ok(crate::private::balance_document(
        &mut scan,
        &account,
        &anchored,
        params.after_note,
        params.limit,
    )
    .await?)
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct PrivateRegisterParams {
    pub(super) max_fee: String,
    #[serde(default)]
    pub(super) owner_authorization: Option<String>,
    #[serde(default)]
    pub(super) dry_run: bool,
    #[serde(default)]
    pub(super) wait: bool,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct PrivateEnterParams {
    #[serde(default)]
    pub(super) expected_request_archive_id: Option<String>,
    #[serde(default)]
    pub(super) expected_account: Option<u32>,
    #[serde(default)]
    pub(super) expected_chain_id: Option<String>,
    #[serde(default)]
    pub(super) recovery_only: Option<bool>,
    #[serde(default)]
    pub(super) request_id: Option<String>,
    pub(super) amount: String,
    #[serde(default)]
    pub(super) to: Option<String>,
    #[serde(default)]
    pub(super) wait: bool,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct PrivateTransferParams {
    #[serde(default)]
    pub(super) expected_request_archive_id: Option<String>,
    #[serde(default)]
    pub(super) expected_account: Option<u32>,
    #[serde(default)]
    pub(super) expected_chain_id: Option<String>,
    #[serde(default)]
    pub(super) recovery_only: Option<bool>,
    #[serde(default)]
    pub(super) request_id: Option<String>,
    pub(super) to: String,
    pub(super) amount: String,
    #[serde(default)]
    pub(super) wait: bool,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct PrivateExitParams {
    #[serde(default)]
    pub(super) expected_request_archive_id: Option<String>,
    #[serde(default)]
    pub(super) expected_account: Option<u32>,
    #[serde(default)]
    pub(super) expected_chain_id: Option<String>,
    #[serde(default)]
    pub(super) recovery_only: Option<bool>,
    #[serde(default)]
    pub(super) request_id: Option<String>,
    pub(super) to: String,
    pub(super) notes: Vec<u64>,
    #[serde(default)]
    pub(super) wait: bool,
}

pub(super) async fn private_wallet(state: &State) -> Result<crate::private::PrivateWallet, Fault> {
    Ok(crate::private::PrivateWallet::of(
        &*state.session.lock().await,
    )?)
}

pub(super) fn making<'a>(
    state: &'a State,
    wait: bool,
    request_id: Option<&'a str>,
) -> crate::private::Making<'a> {
    crate::private::Making {
        trust: &state.private_trust,
        accept_unreviewed: state.private_accept_unreviewed,
        prover: state.private_prover.as_deref(),
        request_id,
        wait,
    }
}

pub(super) async fn private_status(state: &State, _: Nothing) -> Result<Doc, Fault> {
    let service = state.session.lock().await.service.clone();
    Ok(crate::private::status_document(&service).await?)
}

/// Private statements take the lock of the notes for their whole way, not the session's: a proof takes
/// a quarter of a minute, in which the other methods go on.
pub(super) async fn private_authorize(state: &State, _: Nothing) -> Result<Doc, Fault> {
    let _running = state.private_scan.lock().await;
    Ok(crate::private::authorize_account(
        &private_wallet(state).await?,
        &state.private_trust,
        state.private_accept_unreviewed,
    )
    .await?)
}

pub(super) async fn private_register(
    state: &State,
    params: PrivateRegisterParams,
) -> Result<Doc, Fault> {
    let _running = state.private_scan.lock().await;
    let wallet = private_wallet(state).await?;
    let options = crate::private::RegistrationOptions {
        max_fee: params.max_fee,
        owner_authorization: params.owner_authorization,
        dry_run: params.dry_run,
        wait: params.wait,
    };
    let context = crate::private::RegistrationContext::load(
        &wallet,
        &state.private_trust,
        state.private_accept_unreviewed,
        &options,
    )
    .await?;
    let prepared = {
        let mut session = state.session.lock().await;
        context.prepare(&mut session, &options).await?
    };
    Ok(crate::private::publish_registration(&wallet, prepared, options.wait).await?)
}

pub(super) async fn private_enter(state: &State, params: PrivateEnterParams) -> Result<Doc, Fault> {
    let _running = state.private_scan.lock().await;
    let (wallet, coins) = {
        let session = state.session.lock().await;
        (
            crate::private::PrivateWallet::of(&session)?,
            session.spendable()?,
        )
    };
    private_scope::check(
        &wallet,
        params.request_id.as_deref(),
        (
            params.expected_request_archive_id,
            params.expected_account,
            params.expected_chain_id,
            params.recovery_only,
        ),
    )?;
    Ok(crate::private::enter_notes(
        &wallet,
        &making(state, params.wait, params.request_id.as_deref()),
        crate::private::Signer::Shared(&state.session),
        coins,
        &params.amount,
        params.to.as_deref(),
    )
    .await?)
}

pub(super) async fn private_transfer(
    state: &State,
    params: PrivateTransferParams,
) -> Result<Doc, Fault> {
    let _running = state.private_scan.lock().await;
    let wallet = private_wallet(state).await?;
    private_scope::check(
        &wallet,
        params.request_id.as_deref(),
        (
            params.expected_request_archive_id,
            params.expected_account,
            params.expected_chain_id,
            params.recovery_only,
        ),
    )?;
    Ok(crate::private::transfer_notes(
        &wallet,
        &making(state, params.wait, params.request_id.as_deref()),
        &params.to,
        &params.amount,
    )
    .await?)
}

pub(super) async fn private_exit(state: &State, params: PrivateExitParams) -> Result<Doc, Fault> {
    let _running = state.private_scan.lock().await;
    let wallet = private_wallet(state).await?;
    private_scope::check(
        &wallet,
        params.request_id.as_deref(),
        (
            params.expected_request_archive_id,
            params.expected_account,
            params.expected_chain_id,
            params.recovery_only,
        ),
    )?;
    Ok(crate::private::exit_notes(
        &wallet,
        &making(state, params.wait, params.request_id.as_deref()),
        &params.to,
        &params.notes,
    )
    .await?)
}
