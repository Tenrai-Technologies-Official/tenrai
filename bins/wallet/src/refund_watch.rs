//! Authenticated, opt-in instructions to refund one selected HTLC.
pub(crate) mod authority;
use crate::{
    native,
    offline::parse_branch,
    output::Doc,
    session::{OperationLock, Session},
    store,
};
use anyhow::{Result, anyhow, bail};
use clap::Subcommand;
use rand_core::{OsRng, RngCore};
use serde::{Deserialize, Serialize};
use std::{
    collections::BTreeSet,
    io::Write,
    path::{Path, PathBuf},
};
use tenrai_client_api::{Hash384Hex, OutPointDto};
use tenrai_primitives::{Address, Hash384, NativeLock};
use tenrai_wallet::{
    DerivationPath, RefundWatchIntent, RefundWatchRecord, SignedRefundWatchRecord,
};
use tenrai_wire::OutPoint;

#[derive(Debug)]
pub(crate) struct ProofPending;
impl std::fmt::Display for ProofPending {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("refund proof verification retained progress; retry the bounded poll")
    }
}
impl std::error::Error for ProofPending {}
pub(crate) const LIMIT: usize = 64;
const MAX_FILE_BYTES: u64 = 4 * 1024 * 1024;
const MAX_RECORD_HEX: usize = 24_000;
// The persistent Outbox codec bounds kind labels to sixteen bytes.
pub(crate) const KIND: &str = "refund_watch";

#[derive(Subcommand, Clone, Debug)]
pub(crate) enum Command {
    Register {
        #[command(flatten)]
        online: crate::Online,
        #[arg(long)]
        descriptor: PathBuf,
        #[arg(long, value_name = "TXID:VOUT")]
        outpoint: String,
        /// Absolute maximum TRAI fee, never an automatic fee multiplier
        #[arg(long)]
        max_fee: String,
        #[arg(long, default_value = "receive")]
        key_branch: String,
        #[arg(long, default_value_t = 0)]
        index: u32,
    },
    List {
        #[command(flatten)]
        online: crate::Online,
    },
    Status {
        #[command(flatten)]
        online: crate::Online,
        #[arg(long)]
        job_id: String,
    },
    Cancel {
        #[command(flatten)]
        online: crate::Online,
        #[arg(long)]
        job_id: String,
    },
    Forget {
        #[command(flatten)]
        online: crate::Online,
        #[arg(long)]
        job_id: String,
    },
}

pub(crate) async fn run(command: Command, format: crate::output::Format) -> Result<()> {
    let document = match command {
        Command::Register {
            online,
            descriptor,
            outpoint,
            max_fee,
            key_branch,
            index,
        } => {
            let descriptor = store::read_bounded(
                &descriptor,
                tenrai_primitives::MAX_NATIVE_LOCK_DESCRIPTOR_BYTES,
                "native descriptor",
            )?;
            let mut session = Session::open(&online).await?;
            let operation = session.begin(false).await?;
            let params = RegisterParams {
                descriptor_hex: hex::encode(descriptor),
                outpoint: native::parse_outpoint(&outpoint)?,
                key_branch,
                index,
                max_fee_atoms: tenrai_primitives::parse_trai_amount(&max_fee)?.to_string(),
            };
            loop {
                match register(&mut session, &operation, params.clone()).await {
                    Ok(document) => break document,
                    Err(error) if error.downcast_ref::<ProofPending>().is_some() => {
                        // Reuse the verified bridges in this session to resume the scan.
                        tokio::time::sleep(std::time::Duration::from_secs(2)).await;
                    }
                    Err(error) => return Err(error),
                }
            }
        }
        Command::List { online } => {
            let session = Session::open(&online).await?;
            let registry = Store::load(session.vault_file())?;
            Doc::new()
                .list(
                    "jobs",
                    registry.jobs.iter().map(|job| view(job, None)).collect(),
                )
                .put("limit", LIMIT)
        }
        Command::Status { online, job_id } => {
            let session = Session::open(&online).await?;
            let registry = Store::load(session.vault_file())?;
            view(registry.find(parse_id(&job_id)?)?, None)
        }
        Command::Cancel { online, job_id } => {
            let mut session = Session::open(&online).await?;
            let operation = session.begin(false).await?;
            cancel(&session, &operation, parse_id(&job_id)?)?
        }
        Command::Forget { online, job_id } => {
            let mut session = Session::open(&online).await?;
            let operation = session.begin(false).await?;
            crate::daemon::refunds::forget(&mut session, &operation, parse_id(&job_id)?).await?
        }
    };
    crate::output::print(format, &document);
    Ok(())
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct File {
    format: u8,
    records: Vec<String>,
}

pub(crate) struct Store {
    path: PathBuf,
    pub(crate) jobs: Vec<SignedRefundWatchRecord>,
}

impl Store {
    pub(crate) fn path(vault: &Path) -> PathBuf {
        let mut value = vault.as_os_str().to_owned();
        value.push(".refund-watch.json");
        PathBuf::from(value)
    }

    pub(crate) fn load(vault: &Path) -> Result<Self> {
        let path = Self::path(vault);
        let file: Option<File> =
            store::read(&path, MAX_FILE_BYTES, "signed refund-watch registry")?;
        let Some(file) = file else {
            return Ok(Self {
                path,
                jobs: Vec::new(),
            });
        };
        if file.format != 1 || file.records.len() > LIMIT {
            bail!("unsupported or oversized refund-watch registry");
        }
        let mut jobs = Vec::with_capacity(file.records.len());
        let mut ids = BTreeSet::new();
        let mut points = BTreeSet::new();
        for value in file.records {
            if value.len() > MAX_RECORD_HEX || value != value.to_ascii_lowercase() {
                bail!("invalid signed refund-watch encoding");
            }
            let record = SignedRefundWatchRecord::from_bytes(&hex::decode(value)?)?;
            let intent = record.intent();
            if !ids.insert(record.intent_id())
                || !points.insert((intent.genesis_id, intent.chain_id, intent.outpoint))
            {
                bail!("duplicate refund-watch job or funding output");
            }
            jobs.push(record);
        }
        Ok(Self { path, jobs })
    }

    pub(crate) fn save(&self, _operation: &OperationLock) -> Result<()> {
        if self.jobs.len() > LIMIT {
            bail!("refund-watch registry has reached its64-job limit");
        }
        let file = File {
            format: 1,
            records: self
                .jobs
                .iter()
                .map(|job| hex::encode(job.canonical_bytes()))
                .collect(),
        };
        let bytes = serde_json::to_vec(&file)?;
        if bytes.len() as u64 > MAX_FILE_BYTES {
            bail!("refund-watch registry exceeds its4MiB bound");
        }
        let mut nonce = [0; 16];
        OsRng
            .try_fill_bytes(&mut nonce)
            .map_err(|_| anyhow!("system randomness is unavailable"))?;
        let mut staging = self.path.as_os_str().to_owned();
        staging.push(format!(".{}.tmp", hex::encode(nonce)));
        let staging = PathBuf::from(staging);
        let result = (|| -> Result<()> {
            let mut handle = tenrai_platform::create_private_file(&staging)?;
            handle.write_all(&bytes)?;
            handle.sync_all()?;
            drop(handle);
            tenrai_platform::put_file_atomically(&staging, &self.path)?;
            Ok(())
        })();
        if result.is_err() {
            let _ = std::fs::remove_file(&staging);
        }
        result
    }

    pub(crate) fn find(&self, id: Hash384) -> Result<&SignedRefundWatchRecord> {
        self.jobs
            .iter()
            .find(|job| job.intent_id() == id)
            .ok_or_else(|| anyhow!("refund-watch job was not found"))
    }

    pub(crate) fn replace(&mut self, record: SignedRefundWatchRecord) -> Result<()> {
        record.verify()?;
        if let Some(current) = self
            .jobs
            .iter_mut()
            .find(|job| job.intent_id() == record.intent_id())
        {
            *current = record;
            return Ok(());
        }
        if self.jobs.len() >= LIMIT {
            bail!(
                "refund-watch registry has reached its64-job limit; forget a definitively terminal job first"
            );
        }
        let intent = record.intent();
        if self.jobs.iter().any(|job| {
            job.intent().genesis_id == intent.genesis_id
                && job.intent().chain_id == intent.chain_id
                && job.intent().outpoint == intent.outpoint
        }) {
            bail!("this funding output already has a refund-watch authorization");
        }
        self.jobs.push(record);
        Ok(())
    }
}

#[derive(Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct RegisterParams {
    pub(crate) descriptor_hex: String,
    pub(crate) outpoint: OutPointDto,
    #[serde(default = "receive")]
    pub(crate) key_branch: String,
    #[serde(default)]
    pub(crate) index: u32,
    pub(crate) max_fee_atoms: String,
}
fn receive() -> String {
    "receive".into()
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct JobParams {
    pub(crate) job_id: String,
}

pub(crate) fn parse_id(value: &str) -> Result<Hash384> {
    if value.len() != 96 || value != value.to_ascii_lowercase() {
        bail!("job_id must be96 lower-case hexadecimal characters");
    }
    Ok(Hash384::from_hex(value)?)
}

fn cap(value: &str) -> Result<u128> {
    if value.is_empty()
        || value.len() > 39
        || !value.bytes().all(|byte| byte.is_ascii_digit())
        || (value.len() > 1 && value.starts_with('0'))
    {
        bail!("max_fee_atoms must be a canonical positive integer string");
    }
    let value = value.parse::<u128>()?;
    if value == 0 {
        bail!("max_fee_atoms must be positive");
    }
    Ok(value)
}

pub(crate) fn point(intent: &RefundWatchIntent) -> OutPointDto {
    OutPointDto {
        transaction_id: Hash384Hex::new(intent.outpoint.transaction_id),
        output_index: intent.outpoint.output_index,
    }
}

pub(crate) fn view(record: &SignedRefundWatchRecord, state: Option<(&str, Option<&str>)>) -> Doc {
    let intent = record.intent();
    let default = match record.record() {
        RefundWatchRecord::Enroll { .. } => "waiting_height",
        RefundWatchRecord::Prepared { .. } => "pending",
        RefundWatchRecord::Cancel { wire: Some(_), .. } => "cancelling_pending",
        RefundWatchRecord::Cancel { wire: None, .. } => "cancelled",
    };
    let (state, reason) = state.unwrap_or((default, None));
    let refund_height = match intent.descriptor {
        NativeLock::Htlc { refund_height, .. } => refund_height,
        _ => 0,
    };
    Doc::new()
        .put("job_id", record.intent_id().to_hex())
        .put("state", state)
        .put("reason", reason)
        .put(
            "refund_address",
            Address::new(intent.destination().expect("verified HTLC intent"))
                .to_text(intent.network),
        )
        .put("refund_height", refund_height)
        .put("max_fee_atoms", intent.max_fee.to_string())
        .put("amount_atoms", intent.amount.to_string())
        .put("attempt", record.record().attempt())
        .put("account", intent.path.account())
        .put("outpoint", serde_json::json!({"transaction_id":intent.outpoint.transaction_id.to_hex(),"output_index":intent.outpoint.output_index}))
        .put("genesis_cut_id", intent.genesis_id.to_hex())
}

pub(crate) async fn register(
    session: &mut Session,
    operation: &OperationLock,
    params: RegisterParams,
) -> Result<Doc> {
    let permit = session.wallet.permit()?;
    let descriptor = native::parse_descriptor(&params.descriptor_hex)?;
    let NativeLock::Htlc { refund, .. } = descriptor else {
        bail!("only an HTLC has an automatic refund branch");
    };
    let path = DerivationPath::new(
        session.account.account(),
        parse_branch(&params.key_branch)?,
        params.index,
    )?;
    if session.wallet.get()?.lock_at(path)? != refund {
        bail!("the selected wallet key does not own this HTLC refund branch");
    }
    let max_fee = cap(&params.max_fee_atoms)?;
    let trust = session.operations_trust()?;
    let mut budget = tenrai_wallet::FinalityPollBudget::default();
    let head = session
        .refund_head(&mut budget)
        .await?
        .ok_or(ProofPending)?;
    let records = session
        .refund_presence(head, &[params.outpoint], &mut budget)
        .await?;
    permit.check()?;
    anyhow::ensure!(records.len() == 1, "funding proof coverage changed");
    let record =
        records[0].ok_or_else(|| anyhow!("funding output is not present at the certified head"))?;
    let outpoint = OutPoint {
        transaction_id: params.outpoint.transaction_id.hash(),
        output_index: params.outpoint.output_index,
    };
    if record.outpoint() != outpoint
        || record.lock() != descriptor.lock()
        || record.created_finalized_height() == 0
        || record.created_finalized_height() > head.head().height()
        || record.source() != tenrai_traidag::UtxoSource::Regular
    {
        bail!("funding output does not match the HTLC descriptor");
    }
    if max_fee >= record.amount() {
        bail!("the fee cap must leave a positive refund");
    }
    anyhow::ensure!(
        !session.pending_conflicts(outpoint, None)?,
        "another pending original owns this funding output"
    );
    let genesis = trust.verified_anchor()?.head().cut_id();
    let from = head
        .head()
        .height()
        .checked_add(1)
        .ok_or_else(|| anyhow!("height overflow"))?;
    let profile = trust.rules().at(from);
    let mut registry = Store::load(session.vault_file())?;
    if let Some(existing) = registry.jobs.iter().find(|job| {
        job.intent().genesis_id == genesis
            && job.intent().chain_id == trust.rules().chain_id()
            && job.intent().outpoint == outpoint
    }) {
        let old = existing.intent();
        if matches!(existing.record(), RefundWatchRecord::Enroll { .. })
            && old.descriptor == descriptor
            && old.path == path
            && old.max_fee == max_fee
        {
            return Ok(view(existing, None));
        }
        bail!(
            "this funding output already has a refund-watch job; inspect it instead of registering twice"
        );
    }
    let mut nonce = [0; 32];
    OsRng.fill_bytes(&mut nonce);
    let intent = RefundWatchIntent {
        network: session.network(),
        genesis_id: genesis,
        chain_id: trust.rules().chain_id(),
        params_hash: profile.params_hash(),
        protocol_version: profile.execution_rules().protocol_version(),
        outpoint,
        descriptor,
        path,
        amount: record.amount(),
        created_height: record.created_finalized_height(),
        max_fee,
        nonce,
    };
    permit.check()?;
    let authorized = session
        .wallet
        .get()?
        .authorize_refund_watch(&RefundWatchRecord::Enroll { intent })?;
    session.with_public_account_journal(authorized.intent().path.account(), |journal| {
        authority::reconcile(journal, &authorized, trust, session.wallet.get()?)?;
        Ok(())
    })?;
    let document = view(&authorized, None);
    registry.replace(authorized)?;
    registry.save(operation)?;
    Ok(document)
}

pub(crate) fn cancel(session: &Session, operation: &OperationLock, id: Hash384) -> Result<Doc> {
    let permit = session.wallet.permit()?;
    let mut registry = Store::load(session.vault_file())?;
    let current = registry.find(id)?;
    if matches!(current.record(), RefundWatchRecord::Cancel { .. }) {
        return Ok(view(current, None));
    }
    let record = RefundWatchRecord::Cancel {
        intent: current.intent().clone(),
        attempt: current.record().attempt(),
        wire: current.wire().map(<[u8]>::to_vec),
    };
    permit.check()?;
    let cancelled = session.wallet.get()?.authorize_refund_watch(&record)?;
    session.with_public_account_journal(cancelled.intent().path.account(), |journal| {
        journal.stop_refund_watch(&cancelled)
    })?;
    let document=view(&cancelled,None).put("note","Cancellation stops retries and replacements. A transaction already delivered to a peer may still finalize.");
    registry.replace(cancelled)?;
    registry.save(operation)?;
    Ok(document)
}

#[cfg(test)]
mod tests;
