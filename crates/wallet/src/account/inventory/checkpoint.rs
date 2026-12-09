//! Completed advisory snapshots use one durable transaction, with an independently durable dirty bit.
use super::*;
use tenrai_primitives::Hash384;

pub(in crate::account) const MAX_SEALED: usize = 8 * 1024 * 1024;
// Keep index pages for large inventories in memory. SQLite allocates the cache on demand.
pub(in crate::account) const RETAINED_PAGE_CACHE_KIB: i64 = 256 * 1024;
const APPLICATION_ID: i64 = 0x54524343;
const SCHEMA:&str = "CREATE TABLE IF NOT EXISTS holdings(
 point BLOB PRIMARY KEY CHECK(length(point)=52),amount BLOB NOT NULL CHECK(length(amount)=16),
 address TEXT NOT NULL CHECK(length(address) BETWEEN 1 AND 128),lock BLOB NOT NULL CHECK(length(lock)=41),
 path BLOB NOT NULL CHECK(length(path)=9),height BLOB NOT NULL CHECK(length(height)=8),
 source TEXT NOT NULL CHECK(length(source) BETWEEN 1 AND 64),bucket INTEGER NOT NULL CHECK(bucket BETWEEN 0 AND 65535)) STRICT,WITHOUT ROWID;
 CREATE INDEX IF NOT EXISTS holdings_amount ON holdings(amount DESC,point);
 CREATE INDEX IF NOT EXISTS holdings_address ON holdings(address,point);
 CREATE INDEX IF NOT EXISTS holdings_address_amount ON holdings(address,amount DESC,point);
 CREATE INDEX IF NOT EXISTS holdings_bucket ON holdings(bucket,point);
 CREATE TABLE IF NOT EXISTS previous(point BLOB PRIMARY KEY CHECK(length(point)=52),address TEXT NOT NULL) STRICT,WITHOUT ROWID;
 CREATE TABLE IF NOT EXISTS checkpoint(id INTEGER PRIMARY KEY CHECK(id=1),ready INTEGER NOT NULL CHECK(ready IN(0,1)),sealed BLOB);
 INSERT OR IGNORE INTO checkpoint VALUES(1,0,NULL);";

fn connection(backing: &backing::OwnedCache) -> Result<Connection, AccountError> {
    use rusqlite::{OpenFlags, limits::Limit};
    let empty = std::fs::metadata(backing.database())?.len() == 0;
    if !empty {
        use std::io::Read;
        // Check the header before SQLite can write during journal recovery.
        let mut file = tenrai_platform::open_private_read_file(backing.database())?;
        tenrai_platform::validate_private_file(&file)?;
        tenrai_platform::validate_single_link_file(&file)?;
        let mut header = [0u8; 100];
        if let Err(error) = file.read_exact(&mut header) {
            if error.kind() == std::io::ErrorKind::UnexpectedEof {
                return Err(AccountError::InventoryIncomplete);
            }
            return Err(error.into());
        }
        if &header[..16] != b"SQLite format 3\0"
            || header[60..64] != 1u32.to_be_bytes()
            || header[68..72] != (APPLICATION_ID as u32).to_be_bytes()
        {
            return Err(AccountError::InventoryIncomplete);
        }
    }
    let db = Connection::open_with_flags(
        backing.database(),
        OpenFlags::SQLITE_OPEN_READ_WRITE
            | OpenFlags::SQLITE_OPEN_NO_MUTEX
            | OpenFlags::SQLITE_OPEN_NOFOLLOW,
    )?;
    db.set_limit(Limit::SQLITE_LIMIT_LENGTH, (MAX_SEALED + 1024) as i32)?;
    db.set_limit(Limit::SQLITE_LIMIT_SQL_LENGTH, 16384)?;
    if !empty {
        let id: i64 = db.query_row("PRAGMA application_id", [], |r| r.get(0))?;
        let version: i64 = db.query_row("PRAGMA user_version", [], |r| r.get(0))?;
        if id != APPLICATION_ID || version != 1 {
            return Err(AccountError::InventoryIncomplete);
        }
    }
    let mut options = db.prepare("PRAGMA compile_options")?;
    for option in options.query_map([], |row| row.get::<_, String>(0))? {
        if option? == "TEMP_STORE=3" {
            return Err(AccountError::InventoryMemory);
        }
    }
    drop(options);
    db.execute_batch("PRAGMA trusted_schema=OFF;PRAGMA temp_store=FILE;PRAGMA main.cache_size=-4096;PRAGMA main.mmap_size=0;PRAGMA main.synchronous=FULL;")?;
    if empty {
        backing.prepare_retained_journal()?;
        db.execute_batch("PRAGMA main.journal_mode=DELETE;PRAGMA main.auto_vacuum=INCREMENTAL;")?;
    }
    let mode: String = db.query_row("PRAGMA journal_mode", [], |r| r.get(0))?;
    if mode != "delete" {
        return Err(AccountError::InventoryIncomplete);
    }
    if empty {
        db.execute_batch("BEGIN IMMEDIATE")?;
        db.execute_batch(SCHEMA)?;
        db.execute_batch(hash_index::SCHEMA)?;
        hash_index::initialize(&db)?;
        db.execute_batch(&format!(
            "PRAGMA application_id={APPLICATION_ID};PRAGMA user_version=1;COMMIT"
        ))?;
    }
    db.prepare("SELECT point,amount,address,lock,path,height,source FROM holdings LIMIT 0")?;
    db.prepare("SELECT ready,sealed FROM checkpoint LIMIT 0")?;
    db.prepare("SELECT bucket FROM holdings LIMIT 0")?;
    hash_index::current(&db)?;
    Ok(db)
}

fn rebuildable(error: &AccountError) -> bool {
    match error {
        AccountError::Inventory(rusqlite::Error::SqliteFailure(error, _)) => !matches!(
            error.code,
            rusqlite::ErrorCode::DiskFull
                | rusqlite::ErrorCode::SystemIoFailure
                | rusqlite::ErrorCode::DatabaseBusy
                | rusqlite::ErrorCode::DatabaseLocked
                | rusqlite::ErrorCode::ReadOnly
                | rusqlite::ErrorCode::CannotOpen
                | rusqlite::ErrorCode::OutOfMemory
        ),
        AccountError::InventoryIncomplete => true,
        AccountError::Inventory(_) => true,
        _ => false,
    }
}

impl Inventory {
    pub(in crate::account) fn retained(
        scope: Hash384,
        key: Arc<tenrai_auth::WalletCoinCacheKey>,
    ) -> Result<Self, AccountError> {
        Self::retained_backing(backing::OwnedCache::retained(scope)?, key)
    }
    #[cfg(test)]
    pub(in crate::account) fn retained_in(
        base: &std::path::Path,
        scope: Hash384,
        key: Arc<tenrai_auth::WalletCoinCacheKey>,
    ) -> Result<Self, AccountError> {
        Self::retained_backing(backing::OwnedCache::retained_in(base, scope)?, key)
    }
    fn retained_backing(
        backing: backing::OwnedCache,
        key: Arc<tenrai_auth::WalletCoinCacheKey>,
    ) -> Result<Self, AccountError> {
        let connection = match connection(&backing) {
            Ok(db) => db,
            Err(error) if rebuildable(&error) => {
                backing.reset_retained()?;
                connection(&backing)?
            }
            Err(error) => return Err(error),
        };
        connection.execute_batch(&format!(
            "PRAGMA main.cache_size=-{RETAINED_PAGE_CACHE_KIB}"
        ))?;
        let maximum = match std::env::var("TENRAI_WALLET_MAX_CACHED_OUTPUTS") {
            Ok(text) => text
                .parse::<u64>()
                .ok()
                .filter(|n| *n > 0 && n.to_string() == text)
                .ok_or(AccountError::InventoryBudget)?,
            Err(std::env::VarError::NotPresent) => u64::MAX,
            Err(_) => return Err(AccountError::InventoryBudget),
        };
        let count: u64 = connection.query_row("SELECT COUNT(*) FROM holdings", [], |r| r.get(0))?;
        if count > maximum {
            return Err(AccountError::InventoryCapacity(maximum));
        }
        let budget = Budget::retained(&connection, backing.directory())?;
        Ok(Self {
            state: Mutex::new(State {
                connection,
                count: Cell::new(count),
                maximum,
                budget,
                retained: true,
                bucket_key: Some(key),
                dirty: BTreeSet::new(),
                _backing: backing,
            }),
        })
    }
    #[cfg(test)]
    pub(in crate::account) fn page_cache_kib(&self) -> Result<i64, AccountError> {
        let size: i64 = self
            .lock()?
            .connection
            .query_row("PRAGMA main.cache_size", [], |row| row.get(0))?;
        Ok(-size)
    }
    #[cfg(test)]
    pub(in crate::account) fn checkpoint_bytes(&self) -> Result<Option<Vec<u8>>, AccountError> {
        self.read_checkpoint_bytes(true)
    }
    pub(in crate::account) fn saved_checkpoint_bytes(
        &self,
    ) -> Result<Option<Vec<u8>>, AccountError> {
        self.read_checkpoint_bytes(false)
    }
    fn read_checkpoint_bytes(&self, complete_only: bool) -> Result<Option<Vec<u8>>, AccountError> {
        let state = self.lock()?;
        let row:(i64,Option<u64>,Option<Vec<u8>>)=state.connection.query_row(
            "SELECT ready,length(sealed),CASE WHEN length(sealed)<=?1 THEN sealed ELSE NULL END FROM checkpoint WHERE id=1",
            [MAX_SEALED as i64],|r|Ok((r.get(0)?,r.get(1)?,r.get(2)?)))?;
        match row {
            (ready, Some(length), Some(bytes))
                if (ready == 1 || ready == 0 && !complete_only)
                    && length == bytes.len() as u64
                    && length > 0 =>
            {
                Ok(Some(bytes))
            }
            _ => Ok(None),
        }
    }
    pub(in crate::account) fn begin_checkpoint(&self) -> Result<bool, AccountError> {
        let mut state = self.lock()?;
        if !state.retained {
            return Ok(false);
        }
        let interrupted = !state.connection.is_autocommit();
        if interrupted {
            state.connection.execute_batch("ROLLBACK")?
        }
        if interrupted {
            let count: u64 =
                state
                    .connection
                    .query_row("SELECT COUNT(*) FROM holdings", [], |r| r.get(0))?;
            state.count.set(count);
            state.dirty.clear();
        }
        // This autocommit FULL write precedes every large transaction, including on error/retry.
        state._backing.prepare_retained_journal()?;
        state
            .connection
            .execute("UPDATE checkpoint SET ready=0 WHERE id=1", [])?;
        state.budget.rollback_headroom(&state.connection)?;
        state._backing.prepare_retained_journal()?;
        state.connection.execute_batch("BEGIN IMMEDIATE")?;
        Ok(interrupted)
    }
    #[cfg(test)]
    pub(in crate::account) fn commit_checkpoint(&self, bytes: &[u8]) -> Result<(), AccountError> {
        self.commit_progress(bytes, true)
    }
    pub(in crate::account) fn commit_progress(
        &self,
        bytes: &[u8],
        complete: bool,
    ) -> Result<(), AccountError> {
        let state = self.lock()?;
        if !state.retained {
            return Ok(());
        }
        require_update(&state)?;
        if bytes.is_empty() || bytes.len() > MAX_SEALED {
            return Err(AccountError::InventoryIncomplete);
        }
        state.budget.check()?;
        state.connection.execute(
            "UPDATE checkpoint SET ready=?2,sealed=?1 WHERE id=1",
            params![bytes, i64::from(complete)],
        )?;
        state.connection.execute_batch("COMMIT")?;
        Ok(())
    }
    /// Invalid advisory bytes are discarded in bounded durable chunks, never published as a balance.
    pub(in crate::account) async fn discard_checkpoint(&self) -> Result<(), AccountError> {
        self.begin_checkpoint()?;
        let mut pages = 0u32;
        for table in ["holdings", "previous", "coin_buckets", "coin_groups"] {
            loop {
                let removed = {
                    let mut state = self.lock()?;
                    state
                        .connection
                        .execute("UPDATE checkpoint SET ready=0,sealed=NULL WHERE id=1", [])?;
                    let primary = if table == "holdings" || table == "previous" {
                        "point"
                    } else {
                        "prefix"
                    };
                    let sql = format!(
                        "DELETE FROM {table} WHERE {primary} IN(SELECT {primary} FROM {table} LIMIT 256)"
                    );
                    let removed = state.connection.execute(&sql, [])?;
                    if table == "holdings" {
                        state.count.set(
                            state
                                .count
                                .get()
                                .checked_sub(removed as u64)
                                .ok_or(AccountError::Arithmetic)?,
                        );
                    }
                    state.dirty.clear();
                    removed
                };
                if removed == 0 {
                    break;
                }
                pages += 1;
                if pages == 64 {
                    self.lock()?.connection.execute_batch("COMMIT")?;
                    self.begin_checkpoint()?;
                    pages = 0;
                }
                tokio::task::yield_now().await;
            }
        }
        let state = self.lock()?;
        hash_index::initialize(&state.connection)?;
        state.connection.execute_batch("COMMIT")?;
        state.count.set(0);
        Ok(())
    }
}

pub(super) fn require_update(state: &State) -> Result<(), AccountError> {
    if state.retained && state.connection.is_autocommit() {
        Err(AccountError::InventoryIncomplete)
    } else {
        Ok(())
    }
}

#[cfg(test)]
mod tests;
