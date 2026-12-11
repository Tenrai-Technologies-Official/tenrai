//! Reconstructible inventory on a privately owned, explicitly located disposable disk file.
use super::{AccountError, Holding};
use rusqlite::{Connection, OptionalExtension, params};
use std::{
    cell::Cell,
    collections::BTreeSet,
    sync::{Arc, Mutex, MutexGuard},
};
use tenrai_wire::OutPoint;
mod backing;
mod budget;
use budget::Budget;

pub(super) mod checkpoint;
mod codec;
mod hash_index;
#[cfg(test)]
pub(super) use hash_index::ROW_STREAMS;
mod queries;
use codec::{decode, key};
pub const PAGE: usize = 256;

pub(super) struct Inventory {
    state: Mutex<State>,
}
struct State {
    connection: Connection,
    count: Cell<u64>,
    maximum: u64,
    budget: Budget,
    retained: bool,
    bucket_key: Option<Arc<tenrai_auth::WalletCoinCacheKey>>,
    dirty: BTreeSet<u16>,
    // Declaration order closes SQLite before releasing and removing its backing directory.
    _backing: backing::OwnedCache,
}
impl Inventory {
    pub fn temporary() -> Result<Self, AccountError> {
        let maximum = match std::env::var("TENRAI_WALLET_MAX_CACHED_OUTPUTS") {
            Ok(text) => text
                .parse::<u64>()
                .ok()
                .filter(|value| *value > 0)
                .ok_or(AccountError::InventoryBudget)?,
            Err(std::env::VarError::NotPresent) => u64::MAX,
            Err(_) => return Err(AccountError::InventoryBudget),
        };
        let backing = backing::OwnedCache::create()?;
        let connection = Connection::open(backing.database())?;
        // A build that forces all temporary databases into RAM cannot meet this cache contract.
        let mut options = connection.prepare("PRAGMA compile_options")?;
        for option in options.query_map([], |row| row.get::<_, String>(0))? {
            if option? == "TEMP_STORE=3" {
                return Err(AccountError::InventoryMemory);
            }
        }
        drop(options);
        connection.execute_batch(
            "PRAGMA temp_store=FILE;
             PRAGMA main.cache_size=-4096;PRAGMA main.mmap_size=0;
             PRAGMA main.journal_mode=OFF;PRAGMA main.synchronous=OFF;PRAGMA main.auto_vacuum=INCREMENTAL;
             CREATE TABLE main.holdings(
               point BLOB PRIMARY KEY CHECK(length(point)=52),
               amount BLOB NOT NULL CHECK(length(amount)=16),
               address TEXT NOT NULL CHECK(length(address) BETWEEN 1 AND 128),
               lock BLOB NOT NULL,
               path BLOB NOT NULL CHECK(length(path)=9),
               height BLOB NOT NULL CHECK(length(height)=8),
               source TEXT NOT NULL CHECK(length(source) BETWEEN 1 AND 64),
               bucket INTEGER NOT NULL DEFAULT 0 CHECK(bucket BETWEEN 0 AND 65535)
             ) STRICT,WITHOUT ROWID;
             CREATE INDEX main.holdings_amount ON holdings(amount DESC,point);
             CREATE INDEX main.holdings_address ON holdings(address,point);
             CREATE INDEX main.holdings_address_amount ON holdings(address,amount DESC,point);
             CREATE TABLE main.previous(point BLOB PRIMARY KEY CHECK(length(point)=52),address TEXT NOT NULL) STRICT,WITHOUT ROWID;")?;
        let budget = Budget::new(&connection, backing.directory())?;
        Ok(Self {
            state: Mutex::new(State {
                connection,
                count: Cell::new(0),
                maximum,
                budget,
                retained: false,
                bucket_key: None,
                dirty: BTreeSet::new(),
                _backing: backing,
            }),
        })
    }
    pub fn get(&self, point: OutPoint) -> Result<Option<Holding>, AccountError> {
        let state = self.lock()?;
        let mut query = state.connection.prepare(
            "SELECT point,amount,address,lock,path,height,source FROM holdings WHERE point=?1",
        )?;
        Ok(query
            .query_row([key(point).as_slice()], decode)
            .optional()?)
    }
    pub fn insert(&self, holding: &Holding) -> Result<(), AccountError> {
        let mut state = self.lock()?;
        checkpoint::require_update(&state)?;
        if state.count.get() % 256 == 0 {
            state.budget.check()?;
        }
        if state.count.get() >= state.maximum {
            return Err(AccountError::InventoryCapacity(state.maximum));
        }
        let path = holding.coin.path;
        let mut encoded = [0; 9];
        encoded[..4].copy_from_slice(&path.account().to_be_bytes());
        encoded[4] = u8::from(path.branch() == crate::AddressBranch::Change);
        encoded[5..].copy_from_slice(&path.index().to_be_bytes());
        let bucket = hash_index::bucket_for(&state, holding.coin.outpoint)?;
        state.connection.execute(
            "INSERT INTO holdings VALUES(?1,?2,?3,?4,?5,?6,?7,?8)",
            params![
                key(holding.coin.outpoint).as_slice(),
                holding.coin.amount.to_be_bytes().as_slice(),
                holding.address.as_ref(),
                holding.coin.lock.as_bytes().as_slice(),
                encoded.as_slice(),
                holding.created_height.to_be_bytes().as_slice(),
                serde_json::to_string(&holding.source)?,
                u32::from(bucket)
            ],
        )?;
        if state.retained {
            state.dirty.insert(bucket);
        }
        state.count.set(
            state
                .count
                .get()
                .checked_add(1)
                .ok_or(AccountError::Arithmetic)?,
        );
        Ok(())
    }
    pub fn remove(&self, point: OutPoint) -> Result<(), AccountError> {
        let mut state = self.lock()?;
        checkpoint::require_update(&state)?;
        let removed = state.connection.execute(
            "DELETE FROM holdings WHERE point=?1",
            [key(point).as_slice()],
        )?;
        if state.retained && removed > 0 {
            let prefix = hash_index::bucket_for(&state, point)?;
            state.dirty.insert(prefix);
        }
        state.count.set(
            state
                .count
                .get()
                .checked_sub(removed as u64)
                .ok_or(AccountError::Arithmetic)?,
        );
        Ok(())
    }
    #[cfg(test)]
    pub fn clear(&self) -> Result<(), AccountError> {
        let mut state = self.lock()?;
        checkpoint::require_update(&state)?;
        if state.retained {
            hash_index::dirty_all(&mut state)?;
        }
        state.connection.execute("DELETE FROM holdings", [])?;
        state.count.set(0);
        Ok(())
    }
    pub fn remove_address(&self, address: &str) -> Result<(), AccountError> {
        let mut state = self.lock()?;
        checkpoint::require_update(&state)?;
        if state.retained {
            hash_index::dirty_address(&mut state, address)?;
        }
        let removed = state
            .connection
            .execute("DELETE FROM holdings WHERE address=?1", [address])?;
        state.count.set(
            state
                .count
                .get()
                .checked_sub(removed as u64)
                .ok_or(AccountError::Arithmetic)?,
        );
        Ok(())
    }
    pub fn len(&self) -> Result<u64, AccountError> {
        Ok(self.lock()?.count.get())
    }
    fn lock(&self) -> Result<MutexGuard<'_, State>, AccountError> {
        self.state
            .lock()
            .map_err(|_| AccountError::InventoryIncomplete)
    }
    pub fn page(
        &self,
        after: Option<OutPoint>,
        limit: usize,
        address: Option<&str>,
    ) -> Result<Vec<Holding>, AccountError> {
        let state = self.lock()?;
        if limit == 0 || limit > PAGE {
            return Err(AccountError::InventoryPage);
        }
        queries::page(after, address, limit).holdings(&state.connection)
    }
    pub fn largest_page(
        &self,
        after: Option<(u128, OutPoint)>,
        limit: usize,
        address: Option<&str>,
    ) -> Result<Vec<Holding>, AccountError> {
        let state = self.lock()?;
        if limit == 0 || limit > PAGE {
            return Err(AccountError::InventoryPage);
        }
        let Some((amount, point)) = after else {
            return queries::largest(queries::AmountRange::All, address, limit)
                .holdings(&state.connection);
        };
        // Separate queries let both ranges seek the same composite index.
        let mut rows = queries::largest(
            queries::AmountRange::Tie {
                amount,
                after: point,
            },
            address,
            limit,
        )
        .holdings(&state.connection)?;
        if rows.len() < limit {
            let more = queries::largest(
                queries::AmountRange::Lower(amount),
                address,
                limit - rows.len(),
            )
            .holdings(&state.connection)?;
            rows.extend(more);
        }
        Ok(rows)
    }
    /// As `largest_page` from the other end: smallest amounts first.
    pub fn smallest_page(
        &self,
        after: Option<(u128, OutPoint)>,
        limit: usize,
        address: Option<&str>,
    ) -> Result<Vec<Holding>, AccountError> {
        let state = self.lock()?;
        if limit == 0 || limit > PAGE {
            return Err(AccountError::InventoryPage);
        }
        let Some((amount, point)) = after else {
            return queries::smallest(queries::AmountRange::All, address, limit)
                .holdings(&state.connection);
        };
        let mut rows = queries::smallest(
            queries::AmountRange::Tie {
                amount,
                after: point,
            },
            address,
            limit,
        )
        .holdings(&state.connection)?;
        if rows.len() < limit {
            let more = queries::smallest(
                queries::AmountRange::Higher(amount),
                address,
                limit - rows.len(),
            )
            .holdings(&state.connection)?;
            rows.extend(more);
        }
        Ok(rows)
    }
    pub fn remember_previous_point(
        &self,
        point: OutPoint,
        address: &str,
    ) -> Result<(), AccountError> {
        let state = self.lock()?;
        checkpoint::require_update(&state)?;
        state.connection.execute(
            "INSERT OR IGNORE INTO previous VALUES(?1,?2)",
            params![key(point).as_slice(), address],
        )?;
        Ok(())
    }
    /// Old point snapshots, copied on disk in bounded batches before a rebuild.
    pub fn clear_previous_page(&self) -> Result<bool, AccountError> {
        let state = self.lock()?;
        Ok(state.connection.execute(
            "DELETE FROM previous WHERE point IN(SELECT point FROM previous LIMIT 256)",
            [],
        )? == 0)
    }
    #[cfg(test)]
    pub fn copy_previous_page(
        &self,
        after: Option<OutPoint>,
        address: Option<&str>,
    ) -> Result<Option<OutPoint>, AccountError> {
        let state = self.lock()?;
        state.budget.check()?;
        let range = queries::previous(after, address);
        let rows: Vec<(Vec<u8>, String)> = {
            let mut query = state.connection.prepare(&range.sql)?;
            let rows = query.query_map(rusqlite::params_from_iter(range.values.iter()), |row| {
                Ok((row.get(0)?, row.get(1)?))
            })?;
            rows.collect::<rusqlite::Result<_>>()?
        };
        for (point, address) in &rows {
            state.connection.execute(
                "INSERT OR IGNORE INTO previous VALUES(?1,?2)",
                params![point, address],
            )?;
        }
        rows.last()
            .map(|(point, _)| codec::point(point))
            .transpose()
            .map_err(AccountError::from)
    }
    pub fn gone_page(&self, after: Option<OutPoint>) -> Result<Vec<OutPoint>, AccountError> {
        let state = self.lock()?;
        let range = queries::gone(after);
        let mut query = state.connection.prepare(&range.sql)?;
        let rows = query.query_map(rusqlite::params_from_iter(range.values.iter()), |row| {
            let bytes = row
                .get_ref(0)?
                .as_blob()
                .map_err(|_| rusqlite::Error::InvalidQuery)?;
            codec::point(bytes)
        })?;
        rows.collect::<rusqlite::Result<Vec<_>>>()
            .map_err(AccountError::from)
    }
    pub fn reclaim_step(&self) -> Result<bool, AccountError> {
        let state = self.lock()?;
        state
            .connection
            .execute_batch("PRAGMA main.incremental_vacuum(256)")?;
        let free: i64 = state
            .connection
            .query_row("PRAGMA main.freelist_count", [], |row| row.get(0))?;
        if free < 0 {
            return Err(AccountError::Arithmetic);
        }
        Ok(free == 0)
    }
}
#[cfg(test)]
mod tests;
