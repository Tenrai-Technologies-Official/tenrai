use crate::{
    AddressBranch, Coin, DerivationPath, Incoming, Service, ServiceError, Wallet, WalletError,
    address_outputs::AddressOutputsError,
};
use std::{
    collections::{BTreeMap, BTreeSet},
    sync::Arc,
};
use tenrai_client_api::{
    AddressEvent, AddressEventKind, MAX_ADDRESS_BATCH, StakePositionView, UtxoSource,
};
use tenrai_primitives::{
    AddressNetwork, Hash384, SpendLock,
    params::wallet::{GAP_LIMIT, MAX_TRACKED_ADDRESSES},
};
use tenrai_wire::OutPoint;
use thiserror::Error;

const MAX_HISTORY_PAGES: usize = 40;
const MAX_STAKE_POSITION_PAGES: usize = 512;
const HISTORY_PAGE: u16 = 256;

#[derive(Debug, Error)]
pub enum AccountError {
    #[error(transparent)]
    Service(#[from] ServiceError),
    #[error(transparent)]
    Wallet(#[from] WalletError),
    #[error(transparent)]
    AddressOutputs(AddressOutputsError),
    #[error("the service identity has not been verified")]
    UntrustedService,
    #[error("the node returned UTXOs for another address network")]
    UtxoNetwork,
    #[error(
        "the node's address index is at height {indexed}, behind height {read} that this wallet already read; wait until it catches up or use another node"
    )]
    IndexBehind { indexed: u64, read: u64 },
    #[error("this wallet uses more addresses than it can track")]
    TooManyAddresses,
    #[error("the node returned an unrepresentable or inconsistent account balance")]
    Arithmetic,
    #[error(transparent)]
    Inventory(#[from] rusqlite::Error),
    #[error(transparent)]
    InventoryCodec(#[from] serde_json::Error),
    #[error("this SQLite build forces public coin storage into memory")]
    InventoryMemory,
    #[error("public coin page limit must be between 1 and 256")]
    InventoryPage,
    #[error("more than4096 public inputs are held; reconcile pending operations before planning")]
    TooManyReservations,
    #[error("the account coin scan is incomplete; refresh it before using the balance or holdings")]
    InventoryIncomplete,
    #[error(
        "wallet coin-cache limits must be canonical positive integers; configure TENRAI_WALLET_MAX_CACHED_OUTPUTS or the byte/headroom limits"
    )]
    InventoryBudget,
    #[error(
        "the public coin cache disk budget or free-space reserve was reached; configure the cache volume/budget and rescan"
    )]
    InventoryDisk,
    #[error(transparent)]
    InventoryIo(#[from] std::io::Error),
    #[error(
        "the public coin cache reached its configured global limit of {0} outputs; the scan is incomplete"
    )]
    InventoryCapacity(u64),
    #[error("history limit must be between 1 and 1000 transactions")]
    HistoryLimit,
    #[error(
        "the retained transaction history exceeds the 262144-row budget; request fewer transactions"
    )]
    HistoryRows,
    #[error("the node returned repeated, foreign or inconsistent history rows")]
    HistoryOrder,
    #[error("history page work budget exhausted; request fewer transactions")]
    HistoryPages,
    #[error("the node returned too many stake position pages")]
    TooManyStakePositionPages,
}

impl AccountError {
    /// The coin cache reached its byte budget or the disk reserve.
    pub fn out_of_room(&self) -> bool {
        match self {
            Self::InventoryDisk | Self::AddressOutputs(AddressOutputsError::CacheFull(_)) => true,
            Self::Inventory(rusqlite::Error::SqliteFailure(error, _)) => {
                error.code == rusqlite::ErrorCode::DiskFull
            }
            _ => false,
        }
    }
}

// Preserve service errors so callers can identify an invalid response signature.
impl From<AddressOutputsError> for AccountError {
    fn from(error: AddressOutputsError) -> Self {
        match error {
            AddressOutputsError::Service(error) => Self::Service(error),
            other => Self::AddressOutputs(other),
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Owned {
    pub address: String,
    pub path: DerivationPath,
    pub lock: SpendLock,
}

#[derive(Clone, Debug)]
pub struct Holding {
    pub coin: Coin,
    pub address: Arc<str>,
    pub source: UtxoSource,
    pub created_height: u64,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Activity {
    pub transaction_id: Option<Hash384>,
    pub height: u64,
    pub received: u128,
    pub spent: u128,
    pub sources: BTreeSet<&'static str>,
}

impl Activity {
    pub fn net(&self) -> i128 {
        i128::try_from(self.received).unwrap_or(i128::MAX)
            - i128::try_from(self.spent).unwrap_or(i128::MAX)
    }
}

/// Starting indexes and gap limit for address discovery.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Scan {
    pub receive: Option<u32>,
    pub change: Option<u32>,
    pub gap: u32,
}

pub struct Account {
    account: u32,
    network: AddressNetwork,
    owned: BTreeMap<String, Owned>,
    active: BTreeSet<String>,
    last_receive: Option<u32>,
    last_change: Option<u32>,
    holdings: inventory::Inventory,
    checkpoint: Option<checkpoint::Retained>,
    ready: bool,
    totals: checked_totals::CheckedTotals,
    crowded: Vec<String>,
    synced: BTreeMap<String, u64>,
    names: BTreeMap<String, Arc<str>>,
    indexed_height: u64,
    /// Outputs that left the account since the last `take_spent`.
    spent: Vec<OutPoint>,
    room: RoomWait,
}

const ROOM_WAIT_FIRST: std::time::Duration = std::time::Duration::from_secs(30);
const ROOM_WAIT_LONGEST: std::time::Duration = std::time::Duration::from_secs(15 * 60);

/// A cache that ran out of room is not written again until its wait ends.
#[derive(Debug, Default)]
struct RoomWait {
    until: Option<std::time::Instant>,
    delay: std::time::Duration,
}

impl RoomWait {
    fn waiting(&self) -> bool {
        self.until
            .is_some_and(|until| std::time::Instant::now() < until)
    }

    fn failed(&mut self) {
        self.delay = if self.delay.is_zero() {
            ROOM_WAIT_FIRST
        } else {
            self.delay.saturating_mul(2).min(ROOM_WAIT_LONGEST)
        };
        self.until = Some(std::time::Instant::now() + self.delay);
    }
}

/// Retained account history and its first available cut.
pub struct AccountHistory {
    pub events: Vec<(String, AddressEvent)>,
    /// The first cut it holds; zero when it holds all of them.
    pub held_from: u64,
}

impl Account {
    pub async fn discover(
        wallet: &Wallet,
        service: &Service,
        network: AddressNetwork,
        account: u32,
        scan: Scan,
    ) -> Result<Self, AccountError> {
        let mut this = Self {
            account,
            network,
            owned: BTreeMap::new(),
            active: BTreeSet::new(),
            last_receive: None,
            last_change: None,
            holdings: inventory::Inventory::temporary()?,
            checkpoint: None,
            ready: false,
            totals: checked_totals::CheckedTotals::default(),
            crowded: Vec::new(),
            synced: BTreeMap::new(),
            names: BTreeMap::new(),
            indexed_height: 0,
            spent: Vec::new(),
            room: RoomWait::default(),
        };
        for branch in [AddressBranch::Receive, AddressBranch::Change] {
            let mut last = None;
            let floor = match branch {
                AddressBranch::Receive => scan.receive,
                AddressBranch::Change => scan.change,
            };
            let gap = scan.gap.max(1);
            let mut index = 0_u32;
            loop {
                let bound = last
                    .max(floor)
                    .map_or(gap - 1, |used: u32| used.saturating_add(gap));
                if index > bound {
                    break;
                }
                let mut window = Vec::new();
                while window.len() < MAX_ADDRESS_BATCH && index <= bound {
                    window.push(this.at(wallet, branch, index)?);
                    index = index.checked_add(1).ok_or(AccountError::TooManyAddresses)?;
                }
                let list = window
                    .iter()
                    .map(|owned| owned.address.clone())
                    .collect::<Vec<_>>();
                let changes = service.changes(&list, 0).await?;
                let balances = service.balances(&list).await?;
                this.indexed_height = this.indexed_height.max(balances.indexed_height);
                let used = changes
                    .changes
                    .iter()
                    .map(|change| change.address.as_str())
                    .chain(changes.resync.iter().map(String::as_str))
                    .chain(
                        balances
                            .balances
                            .iter()
                            .filter(|entry| entry.utxos > 0)
                            .map(|entry| entry.address.as_str()),
                    )
                    .collect::<BTreeSet<_>>();
                for owned in &window {
                    if used.contains(owned.address.as_str()) {
                        last = last.max(Some(owned.path.index()));
                        this.active.insert(owned.address.clone());
                    }
                }
            }
            tracing::debug!(
                "account {account}: scanned {index} {} addresses, last used {last:?}",
                branch_name(branch)
            );
            // Track used and issued addresses plus a 20-address lookahead.
            let keep = last
                .max(floor)
                .map_or(GAP_LIMIT - 1, |used| used.saturating_add(GAP_LIMIT));
            for index in 0..=keep {
                this.derive(wallet, branch, index)?;
            }
            match branch {
                AddressBranch::Receive => this.last_receive = last,
                AddressBranch::Change => this.last_change = last,
            }
        }
        Ok(this)
    }

    pub fn track(
        &mut self,
        wallet: &Wallet,
        branch: AddressBranch,
        index: u32,
    ) -> Result<Owned, AccountError> {
        let owned = self.at(wallet, branch, index)?;
        if self.owned.contains_key(&owned.address) {
            return Ok(owned);
        }
        self.derive(wallet, branch, index)
    }

    /// Marks the address used; returns the addresses derived to keep the gap.
    pub fn extend(&mut self, wallet: &Wallet, address: &str) -> Result<Vec<Owned>, AccountError> {
        let Some(path) = self.owned.get(address).map(|owned| owned.path) else {
            return Ok(Vec::new());
        };
        self.active.insert(address.to_owned());
        let last = match path.branch() {
            AddressBranch::Receive => &mut self.last_receive,
            AddressBranch::Change => &mut self.last_change,
        };
        if last.is_some_and(|used| used >= path.index()) {
            return Ok(Vec::new());
        }
        *last = Some(path.index());
        let mut added = Vec::new();
        for index in path.index().saturating_add(1)..=path.index().saturating_add(GAP_LIMIT) {
            let owned = self.at(wallet, path.branch(), index)?;
            if !self.owned.contains_key(&owned.address) {
                added.push(self.derive(wallet, path.branch(), index)?);
            }
        }
        Ok(added)
    }

    fn derive(
        &mut self,
        wallet: &Wallet,
        branch: AddressBranch,
        index: u32,
    ) -> Result<Owned, AccountError> {
        if self.owned.len() >= MAX_TRACKED_ADDRESSES {
            return Err(AccountError::TooManyAddresses);
        }
        let path = DerivationPath::new(self.account, branch, index)?;
        let address = wallet.address_at(path)?;
        let owned = Owned {
            address: address.to_text(self.network),
            path,
            lock: address.lock(),
        };
        self.owned.insert(owned.address.clone(), owned.clone());
        Ok(owned)
    }

    pub const fn account(&self) -> u32 {
        self.account
    }

    pub const fn network(&self) -> AddressNetwork {
        self.network
    }

    pub const fn indexed_height(&self) -> u64 {
        self.indexed_height
    }

    /// The outputs spent since the last call, so a caller can tell its own spends from others.
    pub fn take_spent(&mut self) -> Vec<OutPoint> {
        std::mem::take(&mut self.spent)
    }

    pub fn addresses(&self) -> Vec<String> {
        self.owned.keys().cloned().collect()
    }

    pub fn owned(&self, address: &str) -> Option<&Owned> {
        self.owned.get(address)
    }

    pub fn is_active(&self, address: &str) -> bool {
        self.active.contains(address)
    }

    pub const fn last_used(&self, branch: AddressBranch) -> Option<u32> {
        match branch {
            AddressBranch::Receive => self.last_receive,
            AddressBranch::Change => self.last_change,
        }
    }

    /// The first receive address that is unused, unpaid and not handed out past `issued`.
    pub fn next_receive(
        &self,
        wallet: &Wallet,
        pending: &Incoming,
        issued: Option<u32>,
    ) -> Result<Owned, AccountError> {
        let paid = pending
            .payments()
            .flat_map(|payment| payment.outputs.keys().map(|(address, _)| address.as_str()))
            .collect::<BTreeSet<_>>();
        let mut index = self
            .last_receive
            .max(issued)
            .map_or(0, |used| used.saturating_add(1));
        loop {
            let candidate = self.at(wallet, AddressBranch::Receive, index)?;
            if !paid.contains(candidate.address.as_str()) {
                return Ok(candidate);
            }
            index = index.checked_add(1).ok_or(AccountError::TooManyAddresses)?;
        }
    }

    pub fn next_change(
        &self,
        wallet: &Wallet,
        waiting: Option<u32>,
    ) -> Result<Owned, AccountError> {
        let index = self
            .last_change
            .max(waiting)
            .map_or(0, |used| used.saturating_add(1));
        self.at(wallet, AddressBranch::Change, index)
    }

    /// Receive index 0, which takes payments and change unless the wallet uses fresh addresses.
    pub fn main(&self, wallet: &Wallet) -> Result<Owned, AccountError> {
        self.at(wallet, AddressBranch::Receive, 0)
    }

    pub fn primary(&self, wallet: &Wallet) -> Result<Owned, AccountError> {
        self.at(
            wallet,
            AddressBranch::Receive,
            self.last_receive.unwrap_or(0),
        )
    }

    fn at(
        &self,
        wallet: &Wallet,
        branch: AddressBranch,
        index: u32,
    ) -> Result<Owned, AccountError> {
        let path = DerivationPath::new(self.account, branch, index)?;
        let address = wallet.address_at(path)?;
        Ok(Owned {
            address: address.to_text(self.network),
            path,
            lock: address.lock(),
        })
    }

    /// Addresses holding more outputs than the wallet reads.
    pub fn crowded(&self) -> &[String] {
        &self.crowded
    }

    /// An address the last scan read to the end: change addresses first, the lowest index first.
    pub fn readable(&self) -> Option<&Owned> {
        self.owned
            .values()
            .filter(|owned| !self.crowded.contains(&owned.address))
            .min_by_key(|owned| {
                (
                    owned.path.branch() == AddressBranch::Receive,
                    owned.path.index(),
                )
            })
    }

    /// Every event of each address's newest `max_transactions` transactions, as far as the node
    /// holds them.
    pub async fn history(
        &self,
        service: &Service,
        max_transactions: usize,
    ) -> Result<AccountHistory, AccountError> {
        let mut collector = history::History::new(max_transactions)?;
        let mut held_from = 0;
        let mut pages_left = 40000usize;
        for address in self
            .owned
            .keys()
            .filter(|address| self.active.contains(*address))
        {
            let mut cursor = None;
            let mut previous_height = None;
            let mut complete = false;
            'pages: for _ in 0..MAX_HISTORY_PAGES {
                pages_left = pages_left
                    .checked_sub(1)
                    .ok_or(AccountError::HistoryPages)?;
                let page = service
                    .history(address, cursor.as_deref(), HISTORY_PAGE)
                    .await?;
                if page.address != *address
                    || page.events.len() > usize::from(HISTORY_PAGE)
                    || page.events.is_empty() && page.next_cursor.is_some()
                {
                    return Err(AccountError::HistoryOrder);
                }
                held_from = held_from.max(page.history_from);
                for event in page.events {
                    if event.finalized_height > page.indexed_height
                        || previous_height.is_some_and(|height| event.finalized_height > height)
                    {
                        return Err(AccountError::HistoryOrder);
                    }
                    previous_height = Some(event.finalized_height);
                    if collector.older_than_window(event.finalized_height) {
                        complete = true;
                        break 'pages;
                    }
                    collector.take(address, event)?;
                }
                match page.next_cursor {
                    Some(next) => {
                        let next = next.into_inner();
                        if cursor.as_ref() == Some(&next) {
                            return Err(AccountError::HistoryOrder);
                        }
                        cursor = Some(next);
                    }
                    None => {
                        complete = true;
                        break;
                    }
                }
            }
            if !complete {
                return Err(AccountError::HistoryPages);
            }
        }
        let events = collector.finish();
        Ok(AccountHistory { events, held_from })
    }

    pub async fn positions(
        &self,
        service: &Service,
    ) -> Result<Vec<StakePositionView>, AccountError> {
        let addresses = self.addresses();
        let mut positions = Vec::new();
        let mut pages_left = MAX_STAKE_POSITION_PAGES;
        let mut ids = BTreeSet::new();
        for group in addresses.chunks(MAX_ADDRESS_BATCH) {
            let mut cursor = None;
            loop {
                if pages_left == 0 {
                    return Err(AccountError::TooManyStakePositionPages);
                }
                pages_left -= 1;
                let page = service.positions_page(group, cursor.as_deref()).await?;
                if page.positions.len()
                    > usize::from(tenrai_client_api::MAX_STAKE_POSITION_PAGE_LIMIT)
                {
                    return Err(AccountError::TooManyStakePositionPages);
                }
                for position in page.positions {
                    if !owns_stake(group, &position.owner_address, &position.reward_address)? {
                        continue;
                    }
                    if !ids.insert(position.position_id)
                        || positions.len()
                            >= tenrai_primitives::params::staking::MAX_STAKE_POSITIONS as usize
                    {
                        return Err(AccountError::TooManyStakePositionPages);
                    }
                    positions.push(position);
                }
                match page.next_cursor {
                    Some(next) => cursor = Some(next.into_inner()),
                    None => break,
                }
            }
        }
        positions.sort_by_key(|position| position.position_id.hash());
        positions.dedup_by_key(|position| position.position_id.hash());
        Ok(positions)
    }

    pub async fn reconcile_incoming(
        &self,
        service: &Service,
        incoming: &mut Incoming,
        own: &BTreeSet<Hash384>,
        now_millis: u64,
    ) -> Result<usize, AccountError> {
        let addresses = self.addresses();
        self.ensure_complete()?;
        let mut refused = 0;
        for group in addresses.chunks(MAX_ADDRESS_BATCH) {
            match service.pending(group).await {
                Ok(payments) => {
                    let covered = group.iter().cloned().collect::<BTreeSet<_>>();
                    if payments
                        .entries
                        .iter()
                        .any(|entry| !covered.contains(&entry.address))
                    {
                        return Err(AccountError::UtxoNetwork);
                    }
                    let snapshot = payments
                        .entries
                        .into_iter()
                        .filter(|entry| !own.contains(&entry.transaction_id.hash()))
                        .collect::<Vec<_>>();
                    incoming.reconcile(&snapshot, &covered, now_millis);
                }
                Err(ServiceError::Refused { .. }) => refused += 1,
                Err(error) => return Err(error.into()),
            }
        }
        incoming.settle(
            |id, index| {
                self.holdings
                    .get(OutPoint {
                        transaction_id: id,
                        output_index: index,
                    })
                    .is_ok_and(|row| row.is_some())
            },
            now_millis,
        );
        Ok(refused)
    }
}

#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
enum Group {
    Transaction(Hash384),
    Output(Hash384, u32),
}

fn owns_stake(group: &[String], owner: &str, reward: &str) -> Result<bool, AccountError> {
    if group.iter().any(|address| address == owner) {
        Ok(true)
    } else if group.iter().any(|address| address == reward) {
        // The owner can be in a later batch.
        Ok(false)
    } else {
        Err(AccountError::TooManyStakePositionPages)
    }
}

fn group(event: &AddressEvent) -> Group {
    let id = event.outpoint.transaction_id.hash();
    match (event.kind, event.transaction_id) {
        (AddressEventKind::Received, _) => Group::Transaction(id),
        (AddressEventKind::Spent, Some(spender)) => Group::Transaction(spender.hash()),
        (AddressEventKind::Spent, None) => Group::Output(id, event.outpoint.output_index),
    }
}

/// Takes one address's events, newest first, until `max` transactions are whole.
#[cfg(test)]
struct Newest {
    max: usize,
    groups: BTreeSet<Group>,
    full_at: Option<u64>,
}

#[cfg(test)]
impl Newest {
    fn new(max: usize) -> Self {
        Self {
            max,
            groups: BTreeSet::new(),
            full_at: None,
        }
    }

    /// All events of a transaction share its height, so the last height read is finished.
    fn take(&mut self, event: &AddressEvent) -> bool {
        if self
            .full_at
            .is_some_and(|height| event.finalized_height < height)
        {
            return false;
        }
        self.groups.insert(group(event));
        if self.full_at.is_none() && self.groups.len() >= self.max {
            self.full_at = Some(event.finalized_height);
        }
        true
    }
}

pub fn activity(events: &[(String, AddressEvent)]) -> Vec<Activity> {
    let mut groups: BTreeMap<Group, Activity> = BTreeMap::new();
    let mut seen = BTreeSet::new();
    for (_, event) in events {
        let outpoint = (
            event.outpoint.transaction_id.hash(),
            event.outpoint.output_index,
        );
        if !seen.insert((event.kind == AddressEventKind::Received, outpoint)) {
            continue;
        }
        let key = group(event);
        let group = groups.entry(key).or_insert_with(|| Activity {
            transaction_id: match key {
                Group::Transaction(id) => Some(id),
                Group::Output(..) => None,
            },
            height: event.finalized_height,
            received: 0,
            spent: 0,
            sources: BTreeSet::new(),
        });
        match event.kind {
            AddressEventKind::Received => {
                group.received = group.received.saturating_add(event.amount.atoms())
            }
            AddressEventKind::Spent => {
                group.spent = group.spent.saturating_add(event.amount.atoms())
            }
        }
        group.height = group.height.max(event.finalized_height);
        group.sources.insert(source_name(event.source));
    }
    let mut rows = groups.into_values().collect::<Vec<_>>();
    rows.sort_by(|left, right| {
        right
            .height
            .cmp(&left.height)
            .then(left.transaction_id.cmp(&right.transaction_id))
    });
    rows
}

pub const fn branch_name(branch: AddressBranch) -> &'static str {
    match branch {
        AddressBranch::Receive => "receive",
        AddressBranch::Change => "change",
    }
}

pub const fn source_name(source: UtxoSource) -> &'static str {
    match source {
        UtxoSource::Regular => "regular",
        UtxoSource::Genesis => "genesis",
        UtxoSource::WorkReward => "work_reward",
        UtxoSource::StakeReward => "stake_reward",
        UtxoSource::PrivateExit => "private_exit",
    }
}

mod checked_totals;
mod checkpoint;
mod coins;
mod history;
mod inventory;
mod inventory_api;
pub use inventory_api::{AccountCoins, HoldingPage};
#[cfg(test)]
mod tests;
