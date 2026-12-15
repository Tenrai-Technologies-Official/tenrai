mod readable;
mod views;

pub(crate) use views::{balance, history, new_address, output_page, outputs, receive, received};

use crate::{
    Endpoint, Online,
    book::{Book, check_label},
    connect::{self, Connected},
    output::{self, Doc},
    secrets,
};
use anyhow::{Context, Result, anyhow, bail};
use std::{
    collections::{BTreeMap, BTreeSet},
    fmt,
    fs::{File, OpenOptions, TryLockError},
    path::{Path, PathBuf},
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};
use tenrai_client_api::{NodeInfo, TransactionStatus};
use tenrai_primitives::{
    Address, AddressNetwork, Hash384, SpendLock, params::wallet::RESEND_UNKNOWN,
};
use tenrai_wallet::{
    Account, AddressBranch, Coin, Incoming, Outbox, Owned, Sent, Service, Settlement, Wallet,
    branch_name,
};
use tenrai_wire::OutPoint;

mod pending;
mod private_pending;
mod public_budget;
mod public_requests;
pub(crate) mod public_settlement;
mod registration;
mod settled;
pub(crate) use pending::*;
pub(crate) use public_settlement::RewardEvidencePending;
pub(crate) use settled::SettledSpends;

const LOCK_WAIT: Duration = Duration::from_secs(15);
const LOCK_POLL: Duration = Duration::from_millis(100);
/// Refreshing the account or settling pending sends this long logs how long it took.
const SLOW_STEP: Duration = Duration::from_secs(1);

pub(crate) struct Session {
    pub(crate) wallet: crate::signing::SigningWallet,
    pub(crate) service: Service,
    pub(crate) info: NodeInfo,
    pub(crate) account: Account,
    pub(crate) incoming: Incoming,
    pub(crate) book: Book,
    /// Payloads are neither read nor shown, from `--ignore-payloads` or the wallet's settings.
    pub(crate) ignore_payloads: bool,
    /// Maximum sync wait before sending. `None` allows unsynchronized sends.
    pub(crate) sync_wait: Option<Duration>,
    tip: u64,
    vault_file: PathBuf,
    outbox: Outbox,
    outbox_path: PathBuf,
    resent: BTreeMap<Hash384, Instant>,
    /// Reserved outputs observed spent; retained for diagnostics, never as a closure authority.
    refund_ids: BTreeSet<Hash384>,
    refund_points: BTreeSet<OutPoint>,
    private_points: BTreeSet<OutPoint>,
    private_journal_poison: std::sync::Arc<std::sync::atomic::AtomicBool>,
    registration_trust: Option<tenrai_traidag::TrustedGenesisFinalityBundle>,
    public_state: public_settlement::PublicState,
    public_spend_floor: u64,
    settled_spends: SettledSpends,
}

/// Outputs that left the account without a send of this wallet: neither reserved by one on its way nor
/// spent by one that settled final before the account saw it; each of those is taken off `settled`.
fn foreign_spends(
    spent: Vec<OutPoint>,
    reserved: &BTreeSet<OutPoint>,
    settled: &mut SettledSpends,
) -> Vec<OutPoint> {
    spent
        .into_iter()
        .filter(|outpoint| !reserved.contains(outpoint) && !settled.take(outpoint))
        .collect()
}

#[derive(Default)]
pub(crate) struct Settled {
    pub(crate) statuses: Vec<TransactionStatus>,
    pub(crate) done: Vec<(Sent, Settlement)>,
}

#[derive(Debug)]
pub(crate) struct Busy;

impl fmt::Display for Busy {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("another wallet operation is already in progress for this vault")
    }
}

impl std::error::Error for Busy {}

#[derive(Debug)]
pub(crate) struct PublicCoinIndexBehind;

impl fmt::Display for PublicCoinIndexBehind {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(
            "public coins are behind a certified spend; refresh from an up-to-date node before planning",
        )
    }
}

impl std::error::Error for PublicCoinIndexBehind {}

pub(crate) struct OperationLock {
    _file: File,
}

impl OperationLock {
    pub(crate) fn acquire(vault_file: &Path) -> Result<Self> {
        Self::try_acquire(vault_file)?.ok_or_else(|| Busy.into())
    }

    pub(crate) async fn wait(vault_file: &Path) -> Result<Self> {
        let started = Instant::now();
        loop {
            if let Some(lock) = Self::try_acquire(vault_file)? {
                return Ok(lock);
            }
            if started.elapsed() > LOCK_WAIT {
                return Err(Busy.into());
            }
            tokio::time::sleep(LOCK_POLL).await;
        }
    }

    fn try_acquire(vault_file: &Path) -> Result<Option<Self>> {
        let path = operation_lock_path(vault_file);
        let file = OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .open(&path)
            .with_context(|| format!("cannot open wallet operation lock {}", path.display()))?;
        match file.try_lock() {
            Ok(()) => Ok(Some(Self { _file: file })),
            Err(TryLockError::WouldBlock) => Ok(None),
            Err(TryLockError::Error(error)) => Err(error)
                .with_context(|| format!("cannot lock wallet operation {}", path.display())),
        }
    }
}

fn operation_lock_path(vault_file: &Path) -> PathBuf {
    let mut path = vault_file.as_os_str().to_owned();
    path.push(".operation.lock");
    PathBuf::from(path)
}

impl Session {
    pub(crate) async fn open(online: &Online) -> Result<Self> {
        let wallet = secrets::open_wallet(&online.vault)?;
        Self::start(
            wallet,
            &online.endpoint,
            &online.vault.file,
            online.account,
            None,
        )
        .await
    }

    pub(crate) async fn open_for_operation(
        online: &Online,
        operation: &OperationLock,
    ) -> Result<Self> {
        let wallet = secrets::open_wallet(&online.vault)?;
        Self::start(
            wallet,
            &online.endpoint,
            &online.vault.file,
            online.account,
            Some(operation),
        )
        .await
    }

    pub(crate) async fn start(
        wallet: Wallet,
        endpoint: &Endpoint,
        vault_file: &Path,
        account: u32,
        operation: Option<&OperationLock>,
    ) -> Result<Self> {
        let connected = connect::connect(endpoint, Some(vault_file)).await?;
        Self::attach(wallet, connected, vault_file, account, operation).await
    }

    /// Resolve the locally selected trusted Genesis before reading any operational journal.
    pub(crate) async fn attach(
        wallet: Wallet,
        connected: Connected,
        vault_file: &Path,
        account: u32,
        operation: Option<&OperationLock>,
    ) -> Result<Self> {
        let trusted = crate::private_scan::trust_root(
            &crate::private_scan::Trust::default(),
            connected.info.chain_id.hash(),
        )?;
        Self::attach_trusted(wallet, connected, vault_file, account, operation, trusted).await
    }

    /// Explicit custom-chain trust must be supplied before any authenticated operational-store read.
    pub(crate) async fn attach_trusted(
        wallet: Wallet,
        connected: Connected,
        vault_file: &Path,
        account: u32,
        operation: Option<&OperationLock>,
        trusted: tenrai_traidag::TrustedGenesisFinalityBundle,
    ) -> Result<Self> {
        anyhow::ensure!(
            trusted.rules().chain_id() == connected.info.chain_id.hash(),
            "trusted genesis belongs to another chain"
        );
        let Connected {
            service,
            info,
            ignore_payloads,
            sync_wait,
        } = connected;
        let book = Book::load(&Book::path(vault_file))?;
        let mut account = Account::discover(
            &wallet,
            &service,
            info.network.address_network(),
            account,
            book.scan(account),
        )
        .await?;
        account
            .retain_cache(&wallet, &service, vault_file, &trusted)
            .await?;
        let outbox_path = Outbox::path(vault_file);
        let outbox = Outbox::default();
        let settled_spends =
            SettledSpends::open(vault_file, account.account(), info.chain_id.hash());
        let mut session = Self {
            wallet: crate::signing::SigningWallet::new(wallet),
            service,
            tip: info.finalized.height,
            info,
            account,
            incoming: Incoming::default(),
            book,
            ignore_payloads,
            sync_wait,
            vault_file: vault_file.to_owned(),
            outbox,
            outbox_path,
            resent: BTreeMap::new(),
            refund_ids: BTreeSet::new(),
            refund_points: BTreeSet::new(),
            private_points: BTreeSet::new(),
            private_journal_poison: std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false)),
            registration_trust: Some(trusted),
            public_state: public_settlement::PublicState::default(),
            public_spend_floor: 0,
            settled_spends,
        };
        session.reload_private_pending()?;
        session.public_archive_identity()?;
        session.reload_public_pending()?;
        session.remember_scan(operation)?;
        let settled = session.refresh_with(operation).await?;
        announce(&settled.done);
        Ok(session)
    }

    /// Keeps the last used indices so later scans reach past them; skipped while another process holds the vault.
    fn remember_scan(&mut self, operation: Option<&OperationLock>) -> Result<()> {
        let _held = match operation {
            Some(_) => None,
            None => match OperationLock::try_acquire(&self.vault_file)? {
                Some(lock) => Some(lock),
                None => return Ok(()),
            },
        };
        self.book.reload()?;
        if self.book.record_scan(
            self.account.account(),
            self.account.last_used(AddressBranch::Receive),
            self.account.last_used(AddressBranch::Change),
        ) {
            self.book.save()?;
        }
        Ok(())
    }

    pub(crate) fn vault_file(&self) -> &Path {
        &self.vault_file
    }

    pub(crate) fn chain_id(&self) -> Hash384 {
        self.info.chain_id.hash()
    }

    pub(crate) fn network(&self) -> AddressNetwork {
        self.account.network()
    }

    pub(crate) const fn tip(&self) -> u64 {
        self.tip
    }

    pub(crate) fn observe(&mut self, height: u64) {
        self.tip = self.tip.max(height);
    }

    /// Also rereads the files other processes on this vault may have changed.
    pub(crate) async fn begin(&mut self, reload_coins: bool) -> Result<OperationLock> {
        let operation = self.begin_local().await?;
        self.refresh_for_operation(&operation, reload_coins).await?;
        Ok(operation)
    }

    pub(crate) async fn begin_local(&mut self) -> Result<OperationLock> {
        let operation = OperationLock::wait(&self.vault_file).await?;
        self.public_state.intent = None;
        self.reload_outbox()?;
        self.book.reload()?;
        Ok(operation)
    }

    pub(crate) async fn refresh_for_operation(
        &mut self,
        operation: &OperationLock,
        reload_coins: bool,
    ) -> Result<()> {
        if reload_coins || self.account.indexed_height() < self.public_spend_floor {
            let settled = self.refresh_with(Some(operation)).await?;
            announce(&settled.done);
        }
        Ok(())
    }

    /// Between two reads only this process changes the list, unless another one works on the vault too.
    fn reload_outbox(&mut self) -> Result<()> {
        self.reload_private_pending()?;
        // While locked, reuse the last authenticated view.
        if !self.wallet.gate().is_locked() {
            self.reload_public_pending()?;
        }
        Ok(())
    }

    pub(crate) async fn refresh(&mut self) -> Result<Settled> {
        self.refresh_with(None).await
    }

    async fn refresh_with(&mut self, operation: Option<&OperationLock>) -> Result<Settled> {
        let started = Instant::now();
        self.account.refresh(&self.service).await?;
        let took = started.elapsed();
        if took >= SLOW_STEP {
            tracing::info!(
                "refreshed the account to height {} in {} ms",
                self.account.indexed_height(),
                took.as_millis()
            );
        }
        self.check_spends();
        self.observe(self.account.indexed_height());
        self.settle_with(operation).await
    }

    /// Every output that leaves the account should be one a pending send of this wallet reserved.
    pub(crate) fn check_spends(&mut self) {
        let spent = self.account.take_spent();
        if spent.is_empty() {
            return;
        }
        let reserved = self.reserved();
        let foreign = foreign_spends(spent, &reserved, &mut self.settled_spends);
        self.settled_spends.save();
        if foreign.is_empty() {
            return;
        }
        tracing::warn!(
            "{} outputs of account {} were spent by a transaction this wallet has no pending send for: {}",
            foreign.len(),
            self.account.account(),
            foreign
                .iter()
                .map(|outpoint| format!(
                    "{}:{}",
                    outpoint.transaction_id.to_hex(),
                    outpoint.output_index
                ))
                .collect::<Vec<_>>()
                .join(", ")
        );
    }

    pub(crate) async fn settle(&mut self) -> Result<Settled> {
        self.settle_with(None).await
    }

    async fn settle_with(&mut self, operation: Option<&OperationLock>) -> Result<Settled> {
        let waiting = self
            .waiting()
            .map(|sent| sent.transaction_id)
            .collect::<Vec<_>>();
        if waiting.is_empty() {
            return Ok(Settled::default());
        }
        let started = Instant::now();
        let done = self.settle_public(operation).await?;
        // A finality proof can arrive before the account index sees the spend.
        // Keep the inputs tagged as this wallet's outgoing payment until then.
        let unseen = done
            .iter()
            .filter(|(_, outcome)| *outcome == Settlement::Finalized)
            .flat_map(|(sent, _)| sent.spends.iter().copied())
            .filter(|point| !matches!(self.account.holding(*point), Ok(None)))
            .collect::<Vec<_>>();
        self.settled_spends.settle(unseen);
        self.settled_spends.save();
        let statuses = match self.service.statuses(&waiting).await {
            Ok(batch) => batch.statuses,
            Err(error) => {
                tracing::debug!("advisory status unavailable: {error}");
                Vec::new()
            }
        };
        let took = started.elapsed();
        if took >= SLOW_STEP {
            tracing::info!(
                "checked {} pending sends and closed {} in {} ms",
                waiting.len(),
                done.len(),
                took.as_millis()
            );
        }
        // Display status cannot release holds.
        Ok(Settled { statuses, done })
    }

    /// Looks `depth` addresses past the last used one on both branches; returns the addresses it added.
    pub(crate) async fn rescan(&mut self, depth: u32) -> Result<Vec<String>> {
        let known = self
            .account
            .addresses()
            .into_iter()
            .collect::<BTreeSet<_>>();
        self.book.reload()?;
        let scan = self.book.scan(self.account.account());
        self.account = Account::discover(
            self.wallet.get()?,
            &self.service,
            self.account.network(),
            self.account.account(),
            tenrai_wallet::Scan { gap: depth, ..scan },
        )
        .await?;
        let trusted = self.operations_trust()?;
        self.account
            .retain_cache(
                self.wallet.get()?,
                &self.service,
                &self.vault_file,
                &trusted,
            )
            .await?;
        self.account.load_coins(&self.service).await?;
        self.remember_scan(None)?;
        let settled = self.refresh().await?;
        announce(&settled.done);
        self.reconcile_incoming().await?;
        Ok(self
            .account
            .addresses()
            .into_iter()
            .filter(|address| !known.contains(address))
            .collect())
    }

    /// Moves to another node or API of the same chain.
    pub(crate) async fn reconnect(&mut self, connected: Connected) -> Result<()> {
        let Connected { service, info, .. } = connected;
        if info.chain_id.hash() != self.chain_id() {
            bail!(
                "{} serves another chain; close the wallet and open it again to use it",
                service.key()
            );
        }
        self.service = service;
        self.info = info;
        let settled = self.refresh().await?;
        announce(&settled.done);
        self.reconcile_incoming().await?;
        Ok(())
    }

    pub(crate) async fn switch(&mut self, account: u32) -> Result<()> {
        self.book.reload()?;
        self.account = Account::discover(
            self.wallet.get()?,
            &self.service,
            self.account.network(),
            account,
            self.book.scan(account),
        )
        .await?;
        let trusted = self.operations_trust()?;
        self.account
            .retain_cache(
                self.wallet.get()?,
                &self.service,
                &self.vault_file,
                &trusted,
            )
            .await?;
        self.remember_scan(None)?;
        self.public_state = public_settlement::PublicState::default();
        self.public_archive_identity()?;
        self.incoming = Incoming::default();
        let settled = self.refresh().await?;
        announce(&settled.done);
        self.reconcile_incoming().await?;
        Ok(())
    }

    /// Returns how many mempool batches the service refused.
    pub(crate) async fn reconcile_incoming(&mut self) -> Result<usize> {
        let own = self
            .waiting()
            .map(|sent| sent.transaction_id)
            .collect::<BTreeSet<_>>();
        Ok(self
            .account
            .reconcile_incoming(&self.service, &mut self.incoming, &own, now_millis())
            .await?)
    }

    pub(crate) fn waiting(&self) -> impl Iterator<Item = &Sent> {
        self.outbox.entries(self.chain_id(), self.account.account())
    }

    pub(crate) fn reserved(&self) -> BTreeSet<OutPoint> {
        let mut reserved = self.outbox.reserved_on_chain(self.chain_id());
        reserved.extend(self.refund_points.iter().copied());
        reserved.extend(self.private_points.iter().copied());
        reserved
    }

    pub(crate) fn ensure_public_coins_current(&self) -> Result<()> {
        self.ensure_private_journal_ready()?;
        anyhow::ensure!(
            self.account.indexed_height() >= self.public_spend_floor,
            PublicCoinIndexBehind
        );
        Ok(())
    }

    pub(crate) fn spendable(&self) -> Result<Vec<Coin>> {
        self.ensure_public_coins_current()?;
        // Bounded consolidation/funding window. Normal payments visit the complete disk inventory.
        Ok(self
            .account
            .largest_coins(512, &self.spending_reservations())?)
    }

    pub(crate) fn consolidation_coins(
        &self,
        above: usize,
        smallest_first: bool,
    ) -> Result<Vec<Coin>> {
        self.ensure_public_coins_current()?;
        Ok(self.account.consolidation_coins(
            above,
            &self.spending_reservations(),
            smallest_first,
        )?)
    }

    pub(crate) fn coin_source(&self) -> Result<tenrai_wallet::AccountCoins<'_>> {
        self.ensure_public_coins_current()?;
        Ok(self.account.coin_source(self.spending_reservations())?)
    }
}

#[cfg(test)]
mod tests;

#[cfg(test)]
#[path = "session/spend_tests.rs"]
mod spend_tests;

#[cfg(test)]
mod request_tests;
