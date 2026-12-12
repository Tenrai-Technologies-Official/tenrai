use super::{Account, AccountError, Holding, RoomWait};
use crate::{
    Coin, Service,
    address_outputs::{self, AddressOutputsError},
};
use std::{
    collections::BTreeSet,
    sync::Arc,
    time::{Duration, Instant},
};
use tenrai_client_api::{AddressChange, MAX_ADDRESS_BATCH, OutPointDto, UtxoRecord};
use tenrai_wire::OutPoint;

/// A refresh this long logs how its time split.
const SLOW_REFRESH: Duration = Duration::from_secs(1);

/// Only a guard: callers take the spent outputs after every refresh.
const MAX_SPENT_SEEN: usize = 65_536;

impl Account {
    /// Reads every output of every address afresh.
    pub async fn load_coins(&mut self, service: &Service) -> Result<(), AccountError> {
        self.begin_cache_update().await?;
        let addresses = self.addresses();
        for address in &addresses {
            self.reset_address(address).await?;
        }
        let addresses = self.addresses();
        if let Some(height) = self.read_coins(service, &addresses).await? {
            self.indexed_height = height;
        }
        self.finish_snapshot(service).await?;
        self.note_gone().await?;
        self.finish_cache_update().await?;
        self.ready = true;
        tracing::debug!(
            "account {}: {} outputs on {} addresses at height {}",
            self.account,
            self.holdings.len()?,
            addresses.len(),
            self.indexed_height
        );
        Ok(())
    }

    /// Brings every address up to the index; only what cannot catch up is read again.
    pub async fn refresh(&mut self, service: &Service) -> Result<(), AccountError> {
        if self.room.waiting() {
            return Err(AccountError::InventoryDisk);
        }
        let addresses = self.addresses();
        let refreshed = self.reload(service, &addresses).await;
        match &refreshed {
            Ok(()) => self.room = RoomWait::default(),
            Err(error) if error.out_of_room() => self.room.failed(),
            Err(_) => {}
        }
        refreshed
    }

    /// True while a cache that ran out of room waits before its next write.
    pub fn waiting_for_room(&self) -> bool {
        self.room.waiting()
    }

    /// Applies what changed since each address was read; one never read or off the index balance is read again.
    /// Only for every address at once: one left behind keeps the retained inventory incomplete.
    async fn reload(
        &mut self,
        service: &Service,
        addresses: &[String],
    ) -> Result<(), AccountError> {
        let started = Instant::now();
        let mut fetching = Duration::ZERO;
        let mut changed = 0_usize;
        self.begin_cache_update().await?;
        self.resume_reads(service, addresses).await?;
        let mut again = BTreeSet::new();
        let mut current = Vec::new();
        for address in addresses {
            if !self.owned.contains_key(address) {
                continue;
            }
            if self.synced.contains_key(address) {
                current.push(address.clone());
            } else {
                again.insert(address.clone());
            }
        }
        for group in current.chunks(MAX_ADDRESS_BATCH) {
            if crate::stop::stopping() {
                return Err(AddressOutputsError::Stopped.into());
            }
            let after = group
                .iter()
                .filter_map(|address| self.synced.get(address))
                .min()
                .copied()
                .unwrap_or_default();
            let asked = Instant::now();
            let answer = service.changes(group, after).await?;
            fetching += asked.elapsed();
            changed += answer.changes.len();
            let expected = group.iter().map(String::as_str).collect::<BTreeSet<_>>();
            let mut seen = BTreeSet::new();
            // A paused or slower index is no wrong answer; say so instead of blaming the network.
            if answer.after_height == after && answer.indexed_height < after {
                return Err(AccountError::IndexBehind {
                    indexed: answer.indexed_height,
                    read: after,
                });
            }
            if answer.after_height != after
                || answer.resync.len() > group.len()
                || answer
                    .resync
                    .iter()
                    .any(|address| !expected.contains(address.as_str()))
            {
                return Err(AccountError::UtxoNetwork);
            }
            for change in &answer.changes {
                // A stop between changes leaves the open chunk to go back to its last commit.
                if crate::stop::stopping() {
                    return Err(AddressOutputsError::Stopped.into());
                }
                if !expected.contains(change.address.as_str())
                    || change.finalized_height <= after
                    || change.finalized_height > answer.indexed_height
                    || change
                        .received
                        .len()
                        .checked_add(change.spent.len())
                        .is_none_or(|n| n > tenrai_client_api::MAX_CHANGE_EVENTS_PER_ADDRESS)
                    || !seen.insert((&change.address, change.finalized_height))
                {
                    return Err(AccountError::UtxoNetwork);
                }
                if !again.contains(&change.address) && !self.apply(change)? {
                    tracing::warn!(
                        "{}: the changes up to height {} do not match the index; reading it again",
                        change.address,
                        change.finalized_height
                    );
                    again.insert(change.address.clone());
                    self.invalidate_address(&change.address);
                }
                if !again.contains(&change.address) {
                    self.save_progress(&change.address, None, Some(change.finalized_height))
                        .await?;
                }
            }
            for address in &answer.resync {
                if !again.contains(address)
                    && self.synced.contains_key(address)
                    && !self
                        .catch_up(service, address, answer.indexed_height)
                        .await?
                {
                    again.insert(address.clone());
                }
            }
            // Advance an address to the index height when it has no intervening events.
            for address in group {
                if let Some(height) = self.synced.get_mut(address) {
                    *height = (*height).max(answer.indexed_height);
                }
            }
            self.indexed_height = self.indexed_height.max(answer.indexed_height);
            self.cache_tick().await?;
        }
        if again.is_empty() {
            let applied = started.elapsed();
            self.finish_snapshot(service).await?;
            let checked = started.elapsed();
            self.finish_cache_update().await?;
            if started.elapsed() >= SLOW_REFRESH {
                tracing::info!(
                    "{changed} address changes: read in {} ms, applied in {} ms, snapshot checked in {} ms, cache sealed in {} ms",
                    fetching.as_millis(),
                    applied.saturating_sub(fetching).as_millis(),
                    checked.saturating_sub(applied).as_millis(),
                    started.elapsed().saturating_sub(checked).as_millis()
                );
            }
            self.ready = true;
            return Ok(());
        }
        for address in &again {
            self.reset_address(address).await?;
        }
        let again = again.into_iter().collect::<Vec<_>>();
        if let Some(height) = self.read_coins(service, &again).await? {
            self.indexed_height = self.indexed_height.max(height);
        }
        self.finish_snapshot(service).await?;
        self.note_gone().await?;
        self.finish_cache_update().await?;
        self.ready = true;
        Ok(())
    }

    async fn note_gone(&mut self) -> Result<(), AccountError> {
        let mut after = None;
        loop {
            let gone = self.holdings.gone_page(after)?;
            if gone.is_empty() {
                break;
            }
            for point in gone {
                after = Some(point);
                self.note_spent(point);
            }
            self.cache_tick().await?;
            tokio::task::yield_now().await;
        }
        while !self.holdings.clear_previous_page()? {
            self.cache_tick().await?;
            tokio::task::yield_now().await;
        }
        while !self.holdings.reclaim_step()? {
            self.cache_tick().await?;
            tokio::task::yield_now().await;
        }
        Ok(())
    }

    fn note_spent(&mut self, outpoint: OutPoint) {
        if self.spent.len() < MAX_SPENT_SEEN {
            self.spent.push(outpoint);
        }
    }

    /// False when the change leaves the address with another balance than the index reports.
    /// A cache that cannot store the change fails the update; reading the address again would not help.
    pub(super) fn apply(&mut self, change: &AddressChange) -> Result<bool, AccountError> {
        let Some(&at) = self.synced.get(&change.address) else {
            return Ok(true);
        };
        if change.finalized_height <= at {
            return Ok(true);
        }
        for record in &change.received {
            if let Err(error) = self.hold(&change.address, record) {
                return unstored(error);
            }
        }
        for outpoint in &change.spent {
            if let Err(error) = self.release(&change.address, outpoint) {
                return unstored(error);
            }
        }
        self.synced
            .insert(change.address.clone(), change.finalized_height);
        Ok(self.address_total(&change.address) == (change.balance.atoms(), change.utxos))
    }

    async fn catch_up(
        &mut self,
        service: &Service,
        address: &str,
        target: u64,
    ) -> Result<bool, AccountError> {
        let Some(&after) = self.synced.get(address) else {
            return Ok(false);
        };
        let mut budget = cohort::cohort_budget()?;
        let mut sink = AddressSink {
            account: self,
            address,
        };
        match address_outputs::advance_into(service, address, after, target, &mut sink, &mut budget)
            .await
        {
            Ok(()) => {
                self.synced.insert(address.to_owned(), target);
                Ok(true)
            }
            Err(AddressOutputsError::HistoryGap) => Ok(false),
            Err(error) => Err(error.into()),
        }
    }

    async fn read_coins(
        &mut self,
        service: &Service,
        addresses: &[String],
    ) -> Result<Option<u64>, AccountError> {
        let mut lowest = u64::MAX;
        let mut events = match std::env::var("TENRAI_WALLET_COIN_CACHE_MAX_EVENTS") {
            Ok(text) => {
                let value = text
                    .parse::<u64>()
                    .ok()
                    .filter(|value| *value > 0)
                    .ok_or(AccountError::InventoryBudget)?;
                if value.to_string() != text {
                    return Err(AccountError::InventoryBudget);
                }
                value
            }
            Err(std::env::VarError::NotPresent) => 200_065_536,
            Err(_) => return Err(AccountError::InventoryBudget),
        };
        for group in addresses.chunks(MAX_ADDRESS_BATCH) {
            let balances = service.balances(group).await?;
            lowest = lowest.min(balances.indexed_height);
            let mut funded = Vec::new();
            if balances.balances.len() != group.len() {
                return Err(AccountError::UtxoNetwork);
            }
            let expected = group.iter().map(String::as_str).collect::<BTreeSet<_>>();
            let mut seen = BTreeSet::new();
            for entry in balances.balances {
                if !expected.contains(entry.address.as_str())
                    || !seen.insert(entry.address.clone())
                    || (entry.utxos == 0) != (entry.balance.atoms() == 0)
                    || u128::from(entry.utxos) > entry.balance.atoms()
                {
                    return Err(AccountError::UtxoNetwork);
                }
                if entry.utxos == 0 {
                    self.totals.insert(entry.address.clone(), (0, 0))?;
                    self.save_progress(&entry.address, None, Some(balances.indexed_height))
                        .await?;
                    continue;
                }
                funded.push(entry.address);
            }
            if funded.is_empty() {
                continue;
            }
            let batch = service.utxos(&funded).await?;
            if batch.indexed_height < balances.indexed_height {
                return Err(AccountError::IndexBehind {
                    indexed: batch.indexed_height,
                    read: balances.indexed_height,
                });
            }
            if batch.addresses.len() != funded.len() {
                return Err(AccountError::UtxoNetwork);
            }
            lowest = lowest.min(batch.indexed_height);
            let expected = funded.iter().map(String::as_str).collect::<BTreeSet<_>>();
            let mut seen = BTreeSet::new();
            for entry in batch.addresses {
                if !expected.contains(entry.address.as_str())
                    || !seen.insert(entry.address.clone())
                    || entry.utxos.len() > tenrai_client_api::MAX_BATCH_UTXOS_PER_ADDRESS
                {
                    return Err(AccountError::UtxoNetwork);
                }
                if entry
                    .utxos
                    .iter()
                    .any(|row| row.created_finalized_height > batch.indexed_height)
                {
                    return Err(AccountError::UtxoNetwork);
                }
                self.totals.insert(entry.address.clone(), (0, 0))?;
                if !entry.truncated {
                    for record in &entry.utxos {
                        self.hold(&entry.address, record)?;
                    }
                    self.save_progress(&entry.address, None, Some(batch.indexed_height))
                        .await?;
                    continue;
                }
                let started = Instant::now();
                let height = self
                    .read_address(service, &entry.address, &mut events)
                    .await?;
                tracing::info!(
                    "{}: read {} outputs up to height {} in {:.1} s",
                    entry.address,
                    self.address_total(&entry.address).1,
                    height,
                    started.elapsed().as_secs_f64()
                );
                self.synced.insert(entry.address, height);
            }
            self.maintain_snapshot(service, batch.indexed_height, &mut events)
                .await?;
        }
        Ok((lowest != u64::MAX).then_some(lowest))
    }

    async fn read_address(
        &mut self,
        service: &Service,
        address: &str,
        events: &mut u64,
    ) -> Result<u64, AccountError> {
        let network = service
            .trust()
            .ok_or(AccountError::UntrustedService)?
            .network;
        if network.address_network() != self.network {
            return Err(AccountError::UtxoNetwork);
        }
        let lock = self
            .owned
            .get(address)
            .map(|owned| owned.lock)
            .ok_or(AccountError::TooManyAddresses)?;
        let mut sink = AddressSink {
            account: self,
            address,
        };
        Ok(address_outputs::read_into(service, address, lock, network, &mut sink, events).await?)
    }

    pub(super) fn hold(&mut self, address: &str, record: &UtxoRecord) -> Result<(), AccountError> {
        let Some(owned) = self.owned.get(address) else {
            return Err(AccountError::UtxoNetwork);
        };
        if record.amount.atoms() == 0 {
            return Err(AccountError::Arithmetic);
        }
        let outpoint = outpoint(&record.outpoint);
        let coin = Coin {
            outpoint,
            amount: record.amount.atoms(),
            lock: owned.lock,
            path: owned.path,
        };
        let name = Arc::clone(
            self.names
                .entry(address.to_owned())
                .or_insert_with(|| Arc::from(address)),
        );
        if let Some(old) = self.holdings.get(outpoint)? {
            if old.coin.amount != coin.amount
                || old.coin.lock != coin.lock
                || old.created_height != record.created_finalized_height
                || old.source != record.source
                || old.address.as_ref() != address
            {
                return Err(AccountError::UtxoNetwork);
            }
            return Ok(());
        }
        let old = self.address_total(address);
        let amount = old
            .0
            .checked_add(coin.amount)
            .ok_or(AccountError::Arithmetic)?;
        let count = old.1.checked_add(1).ok_or(AccountError::Arithmetic)?;
        self.totals.validate(address, (amount, count))?;
        self.holdings.insert(&Holding {
            coin,
            address: name,
            source: record.source,
            created_height: record.created_finalized_height,
        })?;
        self.totals.insert(address.to_owned(), (amount, count))?;
        Ok(())
    }

    pub(in crate::account) fn release(
        &mut self,
        address: &str,
        spent: &OutPointDto,
    ) -> Result<(), AccountError> {
        let point = outpoint(spent);
        let Some(holding) = self.holdings.get(point)? else {
            return Ok(());
        };
        if holding.address.as_ref() != address {
            return Err(AccountError::UtxoNetwork);
        }
        let old = self.address_total(&holding.address);
        let amount = old
            .0
            .checked_sub(holding.coin.amount)
            .ok_or(AccountError::Arithmetic)?;
        let count = old.1.checked_sub(1).ok_or(AccountError::Arithmetic)?;
        self.totals.validate(&holding.address, (amount, count))?;
        self.holdings.remove(point)?;
        self.totals
            .insert(holding.address.to_string(), (amount, count))?;
        self.note_spent(point);
        Ok(())
    }
}

fn outpoint(outpoint: &OutPointDto) -> OutPoint {
    OutPoint {
        transaction_id: outpoint.transaction_id.hash(),
        output_index: outpoint.output_index,
    }
}

fn unstored(error: AccountError) -> Result<bool, AccountError> {
    match error {
        AccountError::Inventory(_)
        | AccountError::InventoryIo(_)
        | AccountError::InventoryCodec(_)
        | AccountError::InventoryDisk
        | AccountError::InventoryIncomplete
        | AccountError::InventoryCapacity(_)
        | AccountError::InventoryBudget
        | AccountError::InventoryMemory => Err(error),
        _ => Ok(false),
    }
}

fn cache_error(error: AccountError) -> AddressOutputsError {
    if error.out_of_room() {
        AddressOutputsError::CacheFull(error.to_string())
    } else {
        AddressOutputsError::Cache(error.to_string())
    }
}

pub(in crate::account) struct AddressSink<'a> {
    pub(in crate::account) account: &'a mut Account,
    pub(in crate::account) address: &'a str,
}
impl address_outputs::OutputSink for AddressSink<'_> {
    fn reset(&mut self) -> Result<(), AddressOutputsError> {
        // One statement over every row of an address has no journal bound; `reset_walk` pages it.
        Err(AddressOutputsError::Cache(
            "an address walk restarts only through its paged reset".into(),
        ))
    }
    fn progress(&self) -> Option<address_outputs::ReadProgress> {
        self.account.read_progress(self.address)
    }
    async fn reset_walk(&mut self) -> Result<(), AddressOutputsError> {
        self.account
            .reset_address(self.address)
            .await
            .map_err(cache_error)
    }
    async fn checkpoint(
        &mut self,
        phase: Option<address_outputs::ReadProgress>,
        head: Option<u64>,
    ) -> Result<(), AddressOutputsError> {
        self.account
            .save_progress(self.address, phase, head)
            .await
            .map_err(cache_error)
    }
    async fn maintain(
        &mut self,
        source: &impl address_outputs::OutputSource,
        target: u64,
        budget: &mut u64,
    ) -> Result<(), AddressOutputsError> {
        self.account
            .maintain_snapshot(source, target, budget)
            .await
            .map_err(cache_error)
    }
    fn put(&mut self, row: &UtxoRecord) -> Result<(), AddressOutputsError> {
        self.account.hold(self.address, row).map_err(cache_error)
    }
    fn remove(&mut self, point: &OutPointDto) -> Result<(), AddressOutputsError> {
        self.account
            .release(self.address, point)
            .map_err(cache_error)
    }
}

mod cohort;
mod resume;
