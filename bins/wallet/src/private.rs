//! CLI private transfers. Derive the account from the recovery phrase and recover
//! notes through `crate::private_scan`. Pass proving inputs to the native child
//! process through a pipe.

use crate::{
    Endpoint, Online, connect, net,
    output::{self, Doc, Format, trai},
    private_scan::{Anchored, Scan, Trust},
    session::{OperationLock, Session},
    transfer,
};
use anyhow::{Context, Result, anyhow, bail, ensure};
use clap::{Args, Subcommand};
use rand_core::{OsRng, RngCore};
use std::{
    path::{Path, PathBuf},
    time::{Duration, Instant},
};
use tenrai_auth::ML_DSA65_SIGNING_RANDOMNESS_BYTES;
use tenrai_client_api::{Network, PrivateSecurityQualification, PrivateTransferStatus};
use tenrai_primitives::{Address, AddressNetwork, Hash384, SpendLock, parse_trai_amount};
use tenrai_traidag::tsp2::profile::{
    TSP2_MINIMUM_NOTE_VALUE_ATOMS, Tsp2Profile, tsp2_verifier_keys_digest,
};
use tenrai_traidag::tsp2::wallet::{
    TSP2_MAX_ENTER_INPUTS, TSP2_STATEMENT_VALIDITY_CUTS, Tsp2EnterPlan, Tsp2ExitPlan,
    Tsp2RecipientPath, Tsp2SelectionProblem, Tsp2TransferPlan, Tsp2WalletAccount,
    tsp2_enter_note_values, tsp2_select_enter_coins,
};
use tenrai_wallet::{Coin, Service, sign_private_enter};
use tenrai_wire::{TransactionBody, TransactionLimits, WireTransaction};

mod notes;
mod prover;
mod records;
mod registration;
mod request_scope;
mod submissions;
pub(crate) use records::read_records;
#[cfg(test)]
pub(crate) use registration::PreparedRegistration;
pub(crate) use registration::{
    RegistrationContext, RegistrationOptions, authorize_account, publish_registration,
};
pub(crate) use submissions::{
    abort as abort_request, pending as pending_requests, receipts as request_receipts,
    retry as retry_request,
};
#[cfg(test)]
#[path = "private/qualification_tests.rs"]
mod qualification_tests;
pub(crate) use notes::*;

const WAIT: Duration = Duration::from_secs(300);
const POLL: Duration = Duration::from_secs(2);

#[derive(Subcommand, Clone, Debug)]
pub(crate) enum Command {
    /// Whether this network runs private transfers, with their fee, capacity and limits
    Status {
        #[command(flatten)]
        endpoint: Endpoint,
    },
    /// This wallet's private address, which senders name once it is registered
    Address {
        #[command(flatten)]
        online: Online,
    },
    /// Export the non-spending owner authorization for a sponsor
    Authorize {
        #[command(flatten)]
        online: Online,
        #[command(flatten)]
        trust: Trust,
        #[command(flatten)]
        review: Review,
    },
    /// Pay to publish this wallet's private account, or sponsor an exported authorization
    Register {
        #[command(flatten)]
        online: Online,
        #[command(flatten)]
        trust: Trust,
        #[command(flatten)]
        review: Review,
        #[command(flatten)]
        registration: RegistrationOptions,
    },
    /// Read what is new in the note log and show this wallet's unspent notes; a restored wallet
    /// finds all of them this way
    Balance {
        #[command(flatten)]
        online: Online,
        #[command(flatten)]
        trust: Trust,
        /// Forget what this wallet read so far and read the whole history again
        #[arg(long)]
        rescan: bool,
        /// Last local private note returned by the preceding page
        #[arg(long)]
        after_note: Option<u64>,
        /// Maximum notes in this local result page
        #[arg(long, default_value_t = 128)]
        limit: u16,
    },
    /// Page permanently closed local request receipts
    Receipts {
        #[command(flatten)]
        online: Online,
        #[arg(long)]
        after: Option<String>,
        #[arg(long, default_value_t = 32)]
        limit: u16,
    },
    /// List the bounded active private request journal
    Pending {
        #[command(flatten)]
        online: Online,
        #[command(flatten)]
        trust: Trust,
    },
    /// Retry the complete original frame, or authenticate its terminal receipt
    Retry {
        #[command(flatten)]
        online: Online,
        #[command(flatten)]
        trust: Trust,
        #[arg(long)]
        request_id: String,
        #[command(flatten)]
        scope: request_scope::ScopeArgs,
        #[arg(long)]
        wait: bool,
    },
    /// Release an interrupted intent only when no complete frame could have been posted
    Abort {
        #[command(flatten)]
        online: Online,
        #[command(flatten)]
        trust: Trust,
        #[arg(long)]
        request_id: String,
        #[command(flatten)]
        scope: request_scope::ScopeArgs,
    },
    /// Move transparent coins into private notes; what the coins hold beyond the amount and the
    /// fee becomes a second note of this wallet
    Enter {
        #[command(flatten)]
        online: Online,
        #[command(flatten)]
        trust: Trust,
        #[command(flatten)]
        proving: Proving,
        /// Value of the note in TRAI
        #[arg(long)]
        amount: String,
        /// Private address the note goes to, default this wallet
        #[arg(long)]
        to: Option<String>,
    },
    /// Send private value to a private address, from two notes of this wallet
    Transfer {
        #[command(flatten)]
        online: Online,
        #[command(flatten)]
        trust: Trust,
        #[command(flatten)]
        proving: Proving,
        /// Private address of the recipient
        #[arg(long)]
        to: String,
        /// Amount in TRAI; the rest of the two notes after the fee comes back as a new note
        #[arg(long)]
        amount: String,
    },
    /// Pay one or two notes out to a transparent address, less the fee
    Exit {
        #[command(flatten)]
        online: Online,
        #[command(flatten)]
        trust: Trust,
        #[command(flatten)]
        proving: Proving,
        /// Transparent address that receives the output
        #[arg(long)]
        to: String,
        /// Leaf index of a note, as `private balance` shows it; once or twice
        #[arg(long = "note", required = true, num_args = 1..=2)]
        notes: Vec<u64>,
    },
}

#[derive(Args, Clone, Debug)]
pub(crate) struct Review {
    /// Use private transfers although their security review is open; refused on mainnet
    #[arg(long)]
    accept_unreviewed: bool,
}

#[derive(Args, Clone, Debug)]
pub(crate) struct Proving {
    #[command(flatten)]
    scope: request_scope::ScopeArgs,
    /// Stable ID for retrying this exact private payment after an uncertain response
    #[arg(long, value_name = "ID")]
    request_id: Option<String>,
    #[command(flatten)]
    review: Review,
    /// The native prover, default TENRAI_TSP2_PROVER or tenrai-tsp2-prove beside this program
    #[arg(long, value_name = "FILE")]
    prover: Option<PathBuf>,
    /// Wait until a final cut ran the statement
    #[arg(long)]
    wait: bool,
}

/// Wallet data copied out of the session so proving cannot hold its lock.
pub(crate) struct PrivateWallet {
    vault_file: PathBuf,
    chain_id: Hash384,
    network: AddressNetwork,
    service: Service,
    account: Tsp2WalletAccount,
    journal_poison: std::sync::Arc<std::sync::atomic::AtomicBool>,
    signing_permit: crate::signing::SigningPermit,
    operations_key: tenrai_auth::WalletOperationsKey,
    trust: tenrai_traidag::TrustedGenesisFinalityBundle,
}

impl PrivateWallet {
    pub(crate) fn operational_journal(&self) -> Result<crate::private_pending::Journal<'_>> {
        submissions::journal(self)
    }

    pub(crate) fn of(session: &Session) -> Result<Self> {
        Ok(Self {
            vault_file: session.vault_file().to_owned(),
            chain_id: session.chain_id(),
            network: session.network(),
            service: session.service.clone(),
            account: account_of(session)?,
            journal_poison: session.private_journal_poison(),
            signing_permit: session.wallet.permit()?,
            operations_key: session.operations_key()?,
            trust: session.operations_trust()?,
        })
    }

    fn scan(&self, trust: &Trust) -> Result<Scan> {
        let chosen = crate::private_scan::trust_root(trust, self.chain_id)?;
        ensure!(
            chosen.descriptor().genesis_id() == self.trust.descriptor().genesis_id(),
            "trusted Genesis changed while this wallet was running"
        );
        Scan::open_trusted(
            &self.vault_file,
            self.chain_id,
            &self.account,
            self.trust,
            false,
        )
    }
}

/// Prover and trust settings for private statements.
pub(crate) struct Making<'a> {
    pub(crate) trust: &'a Trust,
    pub(crate) accept_unreviewed: bool,
    pub(crate) prover: Option<&'a Path>,
    pub(crate) wait: bool,
    pub(crate) request_id: Option<&'a str>,
}

impl Proving {
    fn making<'a>(&'a self, trust: &'a Trust) -> Making<'a> {
        Making {
            trust,
            accept_unreviewed: self.review.accept_unreviewed,
            prover: self.prover.as_deref(),
            wait: self.wait,
            request_id: self.request_id.as_deref(),
        }
    }
}

/// Whose keys sign an ENTER's inputs: a session this operation holds, or the daemon's shared one, locked
/// only while it signs.
pub(crate) enum Signer<'a> {
    Held(&'a mut Session, &'a OperationLock),
    Shared(&'a tokio::sync::Mutex<Session>),
}
impl Signer<'_> {
    async fn reserve_and_sign(
        &mut self,
        entry: crate::private_pending::Entry,
        journal: &crate::private_pending::Journal<'_>,
        body: TransactionBody,
        coins: &[Coin],
        limits: TransactionLimits,
    ) -> Result<WireTransaction> {
        match self {
            Self::Held(session, operation) => {
                session.verify_public_coins(coins).await?;
                session.reserve_private_enter(entry, journal, coins, operation)?;
                Ok(sign_private_enter(
                    body,
                    coins,
                    session.wallet.get()?,
                    limits,
                )?)
            }
            Self::Shared(shared) => {
                let mut session = shared.lock().await;
                let operation = session.begin(false).await?;
                session.verify_public_coins(coins).await?;
                session.reserve_private_enter(entry, journal, coins, &operation)?;
                Ok(sign_private_enter(
                    body,
                    coins,
                    session.wallet.get()?,
                    limits,
                )?)
            }
        }
    }
}

pub(crate) async fn run(command: Command, format: Format) -> Result<()> {
    match command {
        Command::Status { endpoint } => status(&endpoint, format).await,
        Command::Address { online } => address(&online, format).await,
        Command::Authorize {
            online,
            trust,
            review,
        } => registration::authorize(&online, &trust, &review, format).await,
        Command::Register {
            online,
            trust,
            review,
            registration,
        } => registration::register(&online, &trust, &review, &registration, format).await,
        Command::Balance {
            online,
            trust,
            rescan,
            after_note,
            limit,
        } => balance(&online, &trust, rescan, after_note, limit, format).await,
        Command::Receipts {
            online,
            after,
            limit,
        } => submissions::receipt_page(&online, after.as_deref(), limit, format).await,
        Command::Pending { online, trust } => {
            submissions::manage(&online, &trust, None, None, false, false, format).await
        }
        Command::Retry {
            online,
            trust,
            request_id,
            scope,
            wait,
        } => {
            submissions::manage(
                &online,
                &trust,
                Some(&request_id),
                Some(&scope),
                false,
                wait,
                format,
            )
            .await
        }
        Command::Abort {
            online,
            trust,
            request_id,
            scope,
        } => {
            submissions::manage(
                &online,
                &trust,
                Some(&request_id),
                Some(&scope),
                true,
                false,
                format,
            )
            .await
        }
        Command::Enter {
            online,
            trust,
            proving,
            amount,
            to,
        } => enter(&online, &trust, &proving, &amount, to.as_deref(), format).await,
        Command::Transfer {
            online,
            trust,
            proving,
            to,
            amount,
        } => send(&online, &trust, &proving, &to, &amount, format).await,
        Command::Exit {
            online,
            trust,
            proving,
            to,
            notes,
        } => exit(&online, &trust, &proving, &to, &notes, format).await,
    }
}

const fn review_text(qualification: PrivateSecurityQualification) -> &'static str {
    match qualification {
        PrivateSecurityQualification::Incomplete => "open",
        PrivateSecurityQualification::InternallyQualified => "internally qualified",
        PrivateSecurityQualification::Complete => "complete",
    }
}

async fn status(endpoint: &Endpoint, format: Format) -> Result<()> {
    let connected = connect::connect(endpoint, None).await?;
    output::print(format, &status_document(&connected.service).await?);
    Ok(())
}

/// Whether this network runs private transfers, with their fee, capacity and limits.
pub(crate) async fn status_document(service: &Service) -> Result<Doc> {
    let status = service.private_status().await?;
    let mut document = Doc::new()
        .put("active", status.active)
        .put("protocol", status.protocol.name.as_str())
        .put(
            "security_review",
            review_text(status.protocol.security_qualification),
        )
        .put("notes", status.notes.appended)
        .put("records", status.notes.records)
        .put(
            "private_value",
            trai(status.notes.confidential_atoms.atoms()),
        )
        .put("statements_per_cut", status.limits.statements_per_cut)
        .put(
            "statements_per_minute",
            status.capacity.statements_per_minute,
        )
        .put("pooled_statements", status.pool.statements);
    if let Some(fee) = status.fees.transfer_fee {
        document = document.put("fee", trai(fee.atoms()));
    }
    Ok(document)
}

/// The wallet requires active rules it was built for. Incomplete internal qualification needs
/// an explicit test-network override and remains refused on mainnet.
fn require_usable(status: &PrivateTransferStatus, accept_unreviewed: bool) -> Result<Tsp2Profile> {
    require_usable_on(status, accept_unreviewed, net::chosen())
}

fn require_usable_on(
    status: &PrivateTransferStatus,
    accept_unreviewed: bool,
    network: Network,
) -> Result<Tsp2Profile> {
    ensure!(
        status.active,
        "private transfers are not active on this network"
    );
    let profile = Tsp2Profile::release();
    let keys = hex::encode(tsp2_verifier_keys_digest().as_bytes());
    let schedule = hex::encode(profile.schedule_digest().as_bytes());
    if status.protocol.verifier_keys_digest != keys
        || status.fees.schedule_digest.as_deref() != Some(schedule.as_str())
    {
        bail!("the node runs other private rules than this wallet knows; update one of them");
    }
    ensure!(
        status.protocol.fits_consensus_limits,
        "the node reports that proofs do not fit its limits, so private transfers stay off"
    );
    if !matches!(
        status.protocol.security_qualification,
        PrivateSecurityQualification::InternallyQualified | PrivateSecurityQualification::Complete
    ) {
        if network == Network::Mainnet {
            bail!("the security review of private transfers is open, so they stay off on mainnet");
        }
        if !accept_unreviewed {
            bail!(
                "the security review of private transfers is open, so this wallet keeps them off; \
                 on a test network --accept-unreviewed uses them anyway"
            );
        }
    }
    Ok(profile)
}

pub(crate) fn account_of(session: &Session) -> Result<Tsp2WalletAccount> {
    let keys = session
        .wallet
        .get()?
        .private_account_keys(session.chain_id(), session.account.account())?;
    Ok(Tsp2WalletAccount::new(keys)?)
}

fn private_address(lock: SpendLock) -> String {
    Address::new(lock).to_text(net::address())
}

async fn address(online: &Online, format: Format) -> Result<()> {
    let session = Session::open(online).await?;
    let account = account_of(&session)?;
    let document = Doc::new().put("private_address", private_address(account.owner()));
    output::print(format, &document);
    Ok(())
}

async fn balance(
    online: &Online,
    trust: &Trust,
    rescan: bool,
    after: Option<u64>,
    limit: u16,
    format: Format,
) -> Result<()> {
    ensure!(
        (1..=128).contains(&limit),
        "private note page limit must be between 1 and 128"
    );
    let session = Session::open(online).await?;
    let account = account_of(&session)?;
    let mut scan = Scan::open(
        session.vault_file(),
        session.chain_id(),
        &account,
        trust,
        rescan,
    )?;
    let anchored = scan.refresh(&session.service, &account).await?;
    output::print(
        format,
        &balance_document(&mut scan, &account, &anchored, after, limit).await?,
    );
    Ok(())
}

/// The complete balance and one bounded local page at the verified cut.
pub(crate) async fn balance_document(
    scan: &mut Scan,
    account: &Tsp2WalletAccount,
    anchored: &Anchored,
    after: Option<u64>,
    limit: u16,
) -> Result<Doc> {
    let page = scan.note_page(account, after, limit).await?;
    let rows = page
        .notes
        .into_iter()
        .map(|(note, value, commitment)| {
            Doc::new()
                .put("note", note)
                .put("value", trai(value))
                .put("note_commitment", hex::encode(commitment.as_bytes()))
        })
        .collect();
    let document = Doc::new()
        .put("private_balance", trai(scan.balance_atoms()))
        .put("height", anchored.anchor.height())
        .put("note_count", scan.note_count().to_string())
        .put("note_cursor", scan.note_cursor().to_string())
        .put("next_note", serde_json::to_value(page.next_note)?)
        .list("notes", rows);
    Ok(match scan.rolled_back() {
        Some(height) => document.put("state_rolled_back_from", height),
        None => document,
    })
}
