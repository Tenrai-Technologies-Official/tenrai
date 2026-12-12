use super::{State, execute, proofs, refunds};
use crate::{
    Submit,
    book::check_label,
    connect::{service_error, transient},
    follow::lookup,
    journal::{RequestScope, check_request_id},
    offline::parse_branch,
    output::{Doc, Format, trai},
    proof,
    ready::NotSynced,
    session::{Busy, PublicCoinIndexBehind, Session},
    staking::{self, Leave, parse_id},
    transfer::{self, OutcomeUnknown, Step},
};
use serde::{Deserialize, de::DeserializeOwned};
use serde_json::{Value, json};
use std::{fmt::Display, sync::atomic::Ordering};
use tenrai_primitives::{
    params::wallet::{MAX_TRACKED_ADDRESSES, RESCAN_DEPTH},
    parse_trai_amount,
};
use tenrai_wallet::{Rules, ServiceError, branch_name, printable};
use tenrai_wire::TxOutput;

mod private_pending;
mod private_queries;
mod private_scope;
use private_queries::*;
mod work_reward;
use work_reward::work_reward_evidence;
pub(crate) mod fee_cap;
mod queries;
pub(crate) mod quote;
use private_pending::*;
use queries::*;
use quote::quote_send_many;

const MAX_MESSAGE_CHARS: usize = 512;
const MAX_HISTORY: usize = 1_000;
const MAX_QUERIED: usize = 1_024;

pub(crate) struct Fault {
    pub(crate) code: i64,
    pub(crate) message: String,
    retryable: bool,
    reason: Option<&'static str>,
}

impl Fault {
    pub(crate) fn new(code: i64, message: &str) -> Self {
        Self {
            code,
            message: printable(message).chars().take(MAX_MESSAGE_CHARS).collect(),
            retryable: false,
            reason: None,
        }
    }

    pub(super) fn invalid(error: impl Display) -> Self {
        Self::new(-32602, &format!("{error:#}"))
    }

    pub(crate) fn to_json(&self) -> Value {
        let mut data = json!({ "retryable": self.retryable });
        if let Some(reason) = self.reason {
            data["reason"] = json!(reason);
        }
        json!({
            "code": self.code,
            "message": self.message,
            "data": data,
        })
    }
}

impl From<anyhow::Error> for Fault {
    fn from(error: anyhow::Error) -> Self {
        let missing = error
            .downcast_ref::<crate::journal::RequestNotArchived>()
            .is_some();
        let conflict = error.is::<crate::journal::RequestIntentMismatch>();
        let coin_index_behind = error.is::<PublicCoinIndexBehind>();
        let (code, retryable) = if conflict {
            (-32602, false)
        } else if missing || error.downcast_ref::<OutcomeUnknown>().is_some() {
            (-32002, false)
        } else if error
            .downcast_ref::<crate::signing::WalletLocked>()
            .is_some()
        {
            (-32005, false)
        } else if error.downcast_ref::<Busy>().is_some() {
            (-32003, true)
        } else if coin_index_behind
            || error.downcast_ref::<NotSynced>().is_some()
            || error
                .downcast_ref::<crate::session::RewardEvidencePending>()
                .is_some()
            || error
                .downcast_ref::<crate::refund_watch::ProofPending>()
                .is_some()
            || transient(&error)
        {
            (-32001, true)
        } else if error
            .downcast_ref::<transfer::RequestExpiredUnused>()
            .is_some()
            || error
                .downcast_ref::<crate::private_pending::PrivateExpiredUnused>()
                .is_some()
            || service_error(&error, ServiceError::is_definite_submission_rejection)
        {
            (-32004, false)
        } else {
            (-32000, false)
        };
        let mut fault = Self::new(code, &crate::output::error_text(&error));
        fault.retryable = retryable;
        if conflict {
            fault.reason = Some("request_intent_mismatch");
        } else if missing {
            fault.reason = Some("request_not_archived");
        } else if code == -32001 && coin_index_behind {
            fault.reason = Some("public_coin_index_behind");
        } else if error
            .downcast_ref::<transfer::RequestExpiredUnused>()
            .is_some()
            || error
                .downcast_ref::<crate::private_pending::PrivateExpiredUnused>()
                .is_some()
        {
            fault.reason = Some("expired_unused");
        }
        fault
    }
}

pub(crate) fn params<T: DeserializeOwned>(value: Value) -> Result<T, Fault> {
    serde_json::from_value(value)
        .map_err(|error| Fault::new(-32602, &format!("invalid params: {error}")))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Nothing {}

#[derive(Deserialize, zeroize::Zeroize, zeroize::ZeroizeOnDrop)]
#[serde(deny_unknown_fields)]
struct UnlockParams {
    password: String,
    #[serde(default)]
    passphrase: String,
    unlock_for_seconds: Option<u64>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct BalanceParams {
    #[serde(default)]
    funded: bool,
    #[serde(default)]
    addresses: Vec<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct AddressesParams {
    #[serde(default)]
    branch: Option<String>,
    #[serde(default)]
    funded: bool,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct LabelParams {
    #[serde(default)]
    label: Option<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct SetLabelParams {
    address: String,
    label: Option<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct AddressParams {
    address: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct OutputsParams {
    #[serde(default)]
    address: Option<String>,
    #[serde(default)]
    largest: Option<usize>,
    #[serde(default)]
    after: Option<String>,
    #[serde(default = "output_page_limit")]
    limit: usize,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct HistoryParams {
    #[serde(default = "default_history")]
    limit: usize,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ReceivedParams {
    #[serde(default)]
    since_height: u64,
    #[serde(default)]
    change: bool,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct TransactionParams {
    transaction: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct SendParams {
    to: String,
    amount: String,
    #[serde(default = "default_fee")]
    fee: String,
    #[serde(default)]
    payload_hex: Option<String>,
    #[serde(default)]
    payload_text: Option<String>,
    #[serde(default)]
    dry_run: bool,
    #[serde(default)]
    request_id: Option<String>,
    #[serde(default)]
    subtract_fee: bool,
    #[serde(default)]
    compound_first: bool,
    #[serde(default)]
    expected_request_archive_id: Option<String>,
    #[serde(default)]
    expected_account: Option<u32>,
    #[serde(default)]
    expected_chain_id: Option<String>,
    #[serde(default)]
    recovery_only: Option<bool>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct BurnParams {
    amount: String,
    #[serde(default = "default_fee")]
    fee: String,
    #[serde(default)]
    dry_run: bool,
    #[serde(default)]
    request_id: Option<String>,
    #[serde(default)]
    expected_request_archive_id: Option<String>,
    #[serde(default)]
    expected_account: Option<u32>,
    #[serde(default)]
    expected_chain_id: Option<String>,
    #[serde(default)]
    recovery_only: Option<bool>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Recipient {
    address: String,
    amount: String,
    /// This recipient's own payload; then the call carries no payload for all.
    #[serde(default)]
    payload_text: Option<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct SendManyParams {
    recipients: Vec<Recipient>,
    #[serde(default = "default_fee")]
    fee: String,
    #[serde(default)]
    max_fee: Option<String>,
    #[serde(default)]
    payload_hex: Option<String>,
    #[serde(default)]
    payload_text: Option<String>,
    #[serde(default)]
    dry_run: bool,
    #[serde(default)]
    request_id: Option<String>,
    #[serde(default)]
    subtract_fee: bool,
    #[serde(default)]
    compound_first: bool,
    #[serde(default)]
    expected_request_archive_id: Option<String>,
    #[serde(default)]
    expected_account: Option<u32>,
    #[serde(default)]
    expected_chain_id: Option<String>,
    #[serde(default)]
    recovery_only: Option<bool>,
    #[serde(default)]
    allow_preflight_deferral: bool,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct SweepParams {
    to: String,
    #[serde(default = "default_fee")]
    fee: String,
    #[serde(default)]
    dry_run: bool,
    #[serde(default)]
    request_id: Option<String>,
    #[serde(default)]
    expected_request_archive_id: Option<String>,
    #[serde(default)]
    expected_account: Option<u32>,
    #[serde(default)]
    expected_chain_id: Option<String>,
    #[serde(default)]
    recovery_only: Option<bool>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct CompoundParams {
    #[serde(default = "default_fee")]
    fee: String,
    #[serde(default)]
    dry_run: bool,
    #[serde(default)]
    max_open_transactions: Option<usize>,
    #[serde(default)]
    payout_amount: Option<String>,
    /// Merge the smallest outputs first, which lowers the output count most; not with `payout_amount`.
    #[serde(default)]
    smallest_first: bool,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct StakeParams {
    validator: String,
    amount: String,
    #[serde(default = "default_fee")]
    fee: String,
    #[serde(default)]
    dry_run: bool,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct PositionParams {
    position: String,
    #[serde(default = "default_fee")]
    fee: String,
    #[serde(default)]
    dry_run: bool,
}

fn default_fee() -> String {
    "normal".to_owned()
}

const fn default_history() -> usize {
    50
}

pub(crate) async fn call(state: &State, method: &str, value: Value) -> Result<Value, Fault> {
    let document = match method {
        "wallet_lock" => {
            let _: Nothing = params(value)?;
            state.signing.lock();
            state.session.lock().await.wallet.lock();
            let document = Doc::new().put("locked", true);
            state.emit("wallet_lock", document.clone());
            document
        }
        "wallet_unlock" => {
            // Never include a malformed credential value in a serde error/audit.
            let mut request: UnlockParams = serde_json::from_value(value)
                .map_err(|_| Fault::new(-32602, "invalid wallet unlock parameters"))?;
            let password = zeroize::Zeroizing::new(std::mem::take(&mut request.password));
            let passphrase = zeroize::Zeroizing::new(std::mem::take(&mut request.passphrase));
            if password.is_empty()
                || password.len() > 4096
                || passphrase.len() > 256
                || request
                    .unlock_for_seconds
                    .is_some_and(|seconds| seconds == 0 || seconds > 86400)
            {
                return Err(Fault::new(
                    -32602,
                    "invalid password/passphrase length or unlock lease",
                ));
            }
            let mut session = state.session.lock().await;
            let wallet = (|| -> anyhow::Result<_> {
                Ok(
                    tenrai_wallet::Wallet::open(session.vault_file(), password.as_bytes())?
                        .unlock(&passphrase)?,
                )
            })()?;
            session.wallet.restore(
                wallet,
                request
                    .unlock_for_seconds
                    .map(std::time::Duration::from_secs),
            )?;
            drop(password);
            drop(passphrase);
            let document = Doc::new()
                .put("locked", false)
                .put("unlock_for_seconds", request.unlock_for_seconds);
            state.emit("wallet_lock", document.clone());
            document
        }
        "wallet_state" => {
            let _: Nothing = params(value)?;
            Doc::new().put("locked", state.signing.is_locked()).put(
                "unlock_remaining_seconds",
                state.signing.remaining_seconds(),
            )
        }
        "refund_watch_register" => {
            let request: crate::refund_watch::RegisterParams = params(value)?;
            let mut session = state.session.lock().await;
            let operation = session.begin(false).await?;
            let document = crate::refund_watch::register(&mut session, &operation, request).await?;
            state.emit(
                "refund_watch",
                Doc::new()
                    .put("job_id", document.text("job_id"))
                    .put("state", document.text("state")),
            );
            document
        }
        "refund_watch_list" => {
            let _: Nothing = params(value)?;
            let session = state.session.lock().await;
            let registry = crate::refund_watch::Store::load(session.vault_file())?;
            Doc::new()
                .list(
                    "jobs",
                    registry
                        .jobs
                        .iter()
                        .map(|job| state.refunds.view(job))
                        .collect(),
                )
                .put("limit", crate::refund_watch::LIMIT)
                .put("auto_refund_enabled", state.refunds.enabled)
                .put("wallet_locked", state.signing.is_locked())
        }
        "refund_watch_status" => {
            let request: crate::refund_watch::JobParams = params(value)?;
            let id = crate::refund_watch::parse_id(&request.job_id)?;
            let session = state.session.lock().await;
            let registry = crate::refund_watch::Store::load(session.vault_file())?;
            state
                .refunds
                .view(registry.find(id)?)
                .put("wallet_locked", state.signing.is_locked())
        }
        "refund_watch_cancel" => {
            let request: crate::refund_watch::JobParams = params(value)?;
            let id = crate::refund_watch::parse_id(&request.job_id)?;
            let mut session = state.session.lock().await;
            let operation = session.begin(false).await?;
            let document = crate::refund_watch::cancel(&session, &operation, id)?;
            state.emit(
                "refund_watch",
                Doc::new()
                    .put("job_id", id.to_hex())
                    .put("state", document.text("state")),
            );
            document
        }
        "refund_watch_forget" => {
            let request: crate::refund_watch::JobParams = params(value)?;
            let id = crate::refund_watch::parse_id(&request.job_id)?;
            let mut session = state.session.lock().await;
            let operation = session.begin(false).await?;
            refunds::forget(&mut session, &operation, id).await?
        }
        "native_lock" => {
            let network = state.session.lock().await.network();
            crate::native::inspect_rpc(params(value)?, network)?
        }
        "native_sweep" => {
            let request: crate::native::SweepParams = params(value)?;
            let dry_run = request.dry_run;
            let to = request.to.clone();
            let mut session = state.session.lock().await;
            let operation = session.begin(false).await?;
            let (document, id) =
                crate::native::sweep(&mut session, &operation, request, None).await?;
            if !dry_run {
                state.emit(
                    "sent",
                    Doc::new()
                        .put("kind", "native_sweep")
                        .put("transaction", id.to_hex())
                        .put("to", to)
                        .put("amount", document.text("amount"))
                        .put("fee", document.text("fee"))
                        .put("submitted", true),
                );
            }
            document
        }
        "work_reward_evidence" => work_reward_evidence(state, params(value)?).await?,
        "status" => status(state, params(value)?).await?,
        "balance" => balance(state, params(value)?).await?,
        "addresses" => addresses(state, params(value)?).await?,
        "new_address" => new_address(state, params(value)?).await?,
        "receive" => receive(state, params(value)?).await?,
        "set_label" => set_label(state, params(value)?).await?,
        "validate_address" => validate_address(state, params(value)?).await,
        "outputs" => outputs(state, params(value)?).await?,
        "history" => history(state, params(value)?).await?,
        "received" => received(state, params(value)?).await?,
        "incoming" => incoming(state, params(value)?).await,
        "pending" => pending(state, params(value)?).await,
        "transaction" => transaction(state, params(value)?).await?,
        "send" => send(state, params(value)?).await?,
        "send_many" => send_many(state, params(value)?).await?,
        "inspect_send_many" => inspect_send_many(state, params(value)?).await?,
        "quote_send_many" => quote_send_many(state, params(value)?).await?,
        "sweep" => sweep(state, params(value)?).await?,
        "burn" => burn(state, params(value)?).await?,
        "compound" => compound(state, params(value)?).await?,
        "positions" => positions(state, params(value)?).await?,
        "validators" => validators(state, params(value)?).await?,
        "stake" => stake(state, params(value)?).await?,
        "unstake" => leave(state, params(value)?, Leave::Unbond).await?,
        "withdraw" => leave(state, params(value)?, Leave::Withdraw).await?,
        "rescan" => rescan(state, params(value)?).await?,
        "private_balance" => private_balance(state, params(value)?).await?,
        "private_status" => private_status(state, params(value)?).await?,
        "private_authorize" => private_authorize(state, params(value)?).await?,
        "private_register" => private_register(state, params(value)?).await?,
        "private_receipts" => private_receipts(state, params(value)?).await?,
        "private_pending" => private_pending(state, params(value)?).await?,
        "private_retry" => private_retry(state, params(value)?).await?,
        "private_abort" => private_abort(state, params(value)?).await?,
        "private_enter" => private_enter(state, params(value)?).await?,
        "private_transfer" => private_transfer(state, params(value)?).await?,
        "private_exit" => private_exit(state, params(value)?).await?,
        "proof_request" => proofs::proof_request(state, params(value)?).await?,
        "prove_address" => proofs::prove_address(state, params(value)?).await?,
        "verify_address_proof" => proofs::verify_address_proof(params(value)?),
        _ => return Err(Fault::new(-32601, &format!("unknown method {method:?}"))),
    };
    Ok(serde_json::to_value(&document).unwrap_or_default())
}

/// Maximum age of a cached status response.
const STATUS_WHILE_BUSY: std::time::Duration = std::time::Duration::from_secs(15);

async fn status(state: &State, _: Nothing) -> Result<Doc, Fault> {
    // Status can use a snapshot. Spending still checks limits under the session lock.
    let mut session = match state.session.try_lock() {
        Ok(session) => session,
        Err(_) => match state
            .status
            .recent(STATUS_WHILE_BUSY, state.live.load(Ordering::Relaxed))
        {
            Some(status) => return Ok(status),
            None => state.session.lock().await,
        },
    };
    let _operation = session.begin(false).await?;
    let archive_id = session.public_archive_identity()?;
    let sync = session.service.sync().await.ok();
    let status = Doc::new()
        .put("version", env!("CARGO_PKG_VERSION"))
        .put("network", session.info.network.as_str())
        .put("chain_id", session.info.chain_id.to_hex())
        .put("service", session.service.key())
        .put(
            "identity",
            session.service.trust().map(|trust| trust.identity_hex()),
        )
        .put("account", session.account.account())
        .put("finalized_height", session.tip())
        .put("node_synced", sync.as_ref().map(|sync| sync.synced))
        .put("node_behind_by", sync.as_ref().map(|sync| sync.behind_by))
        .put("indexed_height", session.account.indexed_height())
        .put("addresses", session.account.addresses().len())
        .put(
            "outputs",
            session.account.outputs().map_err(anyhow::Error::from)?,
        )
        .put("pending_sends", session.waiting().count())
        .put("durable_request_ids", true)
        .put("send_many_preflight_deferral", true)
        .put("send_many_durable_preflight_deferral", true)
        .put("compound_open_limit", true)
        .put("compound_for_payout", true)
        .put("compound_smallest_first", true)
        .put("request_archive_id", archive_id)
        .put(
            "pending_compounds",
            session
                .waiting()
                .filter(|sent| sent.kind == "compound")
                .count(),
        )
        .put(
            "pending_executable_compounds",
            session.pending_executable_compounds(),
        )
        .put("unconfirmed_incoming", session.incoming.len())
        .put("started_at_millis", state.started_at_millis)
        .doc("auto", state.auto.describe());
    state.status.keep(&status);
    Ok(status.put("live", state.live.load(Ordering::Relaxed)))
}

#[cfg(test)]
mod request_scope_tests;

fn output_page_limit() -> usize {
    256
}
