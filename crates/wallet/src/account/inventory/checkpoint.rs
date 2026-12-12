//! Completed advisory snapshots use one durable transaction, with an independently durable dirty bit.
use super::*;
use tenrai_primitives::Hash384;

pub(in crate::account) const MAX_SEALED: usize = 8 * 1024 * 1024;
// Keep index pages for large inventories in memory. SQLite allocates the cache on demand.
pub(in crate::account) const RETAINED_PAGE_CACHE_KIB: i64 = 256 * 1024;
/// The retained cache's page cache in KiB: `TENRAI_WALLET_COIN_CACHE_MIB` from 256 to 8,192 MiB for a
/// cache whose inner index pages outgrow the default, otherwise `RETAINED_PAGE_CACHE_KIB`.
fn retained_page_cache_kib() -> i64 {
    page_cache_kib_from(
        std::env::var("TENRAI_WALLET_COIN_CACHE_MIB")
            .ok()
            .as_deref(),
    )
}
fn page_cache_kib_from(mib: Option<&str>) -> i64 {
    mib.and_then(|text| text.trim().parse::<i64>().ok())
        .filter(|mib| (256..=8_192).contains(mib))
        .map_or(RETAINED_PAGE_CACHE_KIB, |mib| mib * 1_024)
}
const APPLICATION_ID: i64 = 0x54524343;
const SCHEMA:&str = "CREATE TABLE IF NOT EXISTS holdings(
 point BLOB PRIMARY KEY CHECK(length(point)=52),amount BLOB NOT NULL CHECK(length(amount)=16),
 address TEXT NOT NULL CHECK(length(address) BETWEEN 1 AND 128),lock BLOB NOT NULL CHECK(length(lock)=41),
 path BLOB NOT NULL CHECK(length(path)=9),height BLOB NOT NULL CHECK(length(height)=8),
 source TEXT NOT NULL CHECK(length(source) BETWEEN 1 AND 64),bucket INTEGER NOT NULL CHECK(bucket BETWEEN 0 AND 65535)) STRICT,WITHOUT ROWID;
 CREATE INDEX IF NOT EXISTS holdings_amount ON holdings(amount DESC,point);
 CREATE INDEX IF NOT EXISTS holdings_address ON holdings(address,point);
 CREATE INDEX IF NOT EXISTS holdings_address_amount ON holdings(address,amount DESC,point);
 CREATE TABLE IF NOT EXISTS previous(point BLOB PRIMARY KEY CHECK(length(point)=52),address TEXT NOT NULL) STRICT,WITHOUT ROWID;
 CREATE TABLE IF NOT EXISTS checkpoint(id INTEGER PRIMARY KEY CHECK(id=1),ready INTEGER NOT NULL CHECK(ready IN(0,1)),sealed BLOB);
 INSERT OR IGNORE INTO checkpoint VALUES(1,0,NULL);";

/// The bucket index of a row-content cache, whose buckets read their rows through it.
const BUCKET_INDEX: &str = "CREATE INDEX IF NOT EXISTS holdings_bucket ON holdings(bucket,point);";
#[cfg(test)]
thread_local! {
    /// Tests of the move to row hashes create caches in the row-content layout of earlier releases.
    pub(in crate::account) static ROW_CONTENT_FOR_TEST: std::cell::Cell<bool> =
        const { std::cell::Cell::new(false) };
}
/// The layout a new cache starts in.
fn new_version() -> i64 {
    #[cfg(test)]
    if ROW_CONTENT_FOR_TEST.with(std::cell::Cell::get) {
        return hash_index::ROW_CONTENT;
    }
    hash_index::ROW_HASHES
}

/// The randomly ordered indexes a fill builds once at its end, with the bytes per output they and
/// their sort take at most; the last is only in a row-content cache.
const ORDERED_INDEXES: [(&str, &str, u64); 3] = [
    (
        "holdings_amount",
        "CREATE INDEX holdings_amount ON holdings(amount DESC,point)",
        112,
    ),
    (
        "holdings_address_amount",
        "CREATE INDEX holdings_address_amount ON holdings(address,amount DESC,point)",
        256,
    ),
    (
        "holdings_bucket",
        "CREATE INDEX holdings_bucket ON holdings(bucket,point)",
        96,
    ),
];
/// The ordered indexes of a cache with row hashes or with row contents.
fn ordered_indexes(row_hashes: bool) -> &'static [(&'static str, &'static str, u64)] {
    if row_hashes {
        &ORDERED_INDEXES[..2]
    } else {
        &ORDERED_INDEXES
    }
}
const FILL_UNDO: &str = "CREATE TABLE IF NOT EXISTS fill_undo(seq INTEGER PRIMARY KEY,point BLOB NOT NULL CHECK(length(point)=52),amount BLOB,address TEXT,lock BLOB,path BLOB,height BLOB,source TEXT,bucket INTEGER)";
/// Undo records applied per transaction, so undoing never needs a large journal.
const UNDO_CHUNK: i64 = 4096;

/// A cache missing any ordered index of its layout is in a fill.
fn filling(db: &Connection) -> Result<bool, AccountError> {
    let version: i64 = db.query_row("PRAGMA user_version", [], |row| row.get(0))?;
    for (name, _, _) in ordered_indexes(version == hash_index::ROW_HASHES) {
        let present: i64 = db.query_row(
            "SELECT COUNT(*) FROM sqlite_schema WHERE type='index' AND tbl_name='holdings' AND name=?1",
            [name],
            |row| row.get(0),
        )?;
        if present == 0 {
            return Ok(true);
        }
    }
    Ok(false)
}

fn undo_records(db: &Connection) -> Result<u64, AccountError> {
    let table: i64 = db.query_row(
        "SELECT COUNT(*) FROM sqlite_schema WHERE type='table' AND name='fill_undo'",
        [],
        |row| row.get(0),
    )?;
    if table == 0 {
        return Ok(0);
    }
    Ok(db.query_row("SELECT COUNT(*) FROM fill_undo", [], |row| row.get(0))?)
}

/// Undoes the newest records of a fill in the open transaction; how many it undid.
fn undo_step(state: &State) -> Result<u64, AccountError> {
    let records = {
        let mut query = state
            .connection
            .prepare("SELECT seq,point,amount IS NULL FROM fill_undo ORDER BY seq DESC LIMIT ?1")?;
        query
            .query_map([UNDO_CHUNK], |row| {
                Ok((
                    row.get::<_, i64>(0)?,
                    row.get::<_, Vec<u8>>(1)?,
                    row.get::<_, bool>(2)?,
                ))
            })?
            .collect::<rusqlite::Result<Vec<_>>>()?
    };
    let Some(oldest) = records.last().map(|record| record.0) else {
        return Ok(0);
    };
    let hashes = state.rows == hash_index::RowHashes::All;
    for (seq, point, received) in &records {
        if *received {
            state
                .connection
                .execute("DELETE FROM holdings WHERE point=?1", [point.as_slice()])?;
            if hashes {
                let point: [u8; 52] = point
                    .as_slice()
                    .try_into()
                    .map_err(|_| AccountError::InventoryIncomplete)?;
                let prefix = hash_index::bucket_for(state, codec::point(&point)?)?;
                hash_index::drop_row(&state.connection, prefix, &point)?;
            }
        } else {
            state.connection.execute(
                "INSERT OR REPLACE INTO holdings SELECT point,amount,address,lock,path,height,source,bucket FROM fill_undo WHERE seq=?1",
                [seq],
            )?;
            if hashes {
                let (row, prefix) = state.connection.query_row(
                    "SELECT point,amount,address,lock,path,height,source,bucket FROM fill_undo WHERE seq=?1",
                    [seq],
                    |row| Ok((decode(row)?, row.get::<_, u16>(7)?)),
                )?;
                let point = key(row.coin.outpoint);
                hash_index::drop_row(&state.connection, prefix, &point)?;
                hash_index::put_row(&state.connection, prefix, &row)?;
            }
        }
    }
    state
        .connection
        .execute("DELETE FROM fill_undo WHERE seq>=?1", [oldest])?;
    state.budget.check(&state.connection)?;
    Ok(records.len() as u64)
}

/// How every long cache step ends at a process stop: as an interrupted statement, which never
/// condemns the cache; the open transaction goes back to its last commit.
pub(in crate::account) fn stop_error() -> AccountError {
    rusqlite::Error::SqliteFailure(
        rusqlite::ffi::Error::new(rusqlite::ffi::SQLITE_INTERRUPT),
        Some("the wallet stops".into()),
    )
    .into()
}

/// Runs one long statement while a watcher interrupts it at a process stop or once its journal
/// passes the stop, so neither waits for the statement to finish.
fn watched(
    state: &State,
    work: impl FnOnce(&Connection) -> rusqlite::Result<()>,
) -> Result<(), AccountError> {
    use std::sync::atomic::{AtomicBool, Ordering};
    let handle = state.connection.get_interrupt_handle();
    let journal = state._backing.journal_path();
    let limit = budget::journal_stop();
    // SQLite drops an interrupt that comes before the statement starts, so a stop already seen ends it here.
    if crate::stop::stopping() {
        return Err(stop_error());
    }
    let done = Arc::new(AtomicBool::new(false));
    let watcher = {
        let done = Arc::clone(&done);
        std::thread::spawn(move || {
            while !done.load(Ordering::Acquire) {
                let full = std::fs::metadata(&journal).is_ok_and(|file| file.len() > limit);
                if crate::stop::requested() || full {
                    handle.interrupt();
                }
                std::thread::sleep(std::time::Duration::from_millis(50));
            }
        })
    };
    let result = work(&state.connection);
    done.store(true, Ordering::Release);
    let _ = watcher.join();
    Ok(result?)
}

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
            || ![1u32, 2]
                .map(u32::to_be_bytes)
                .contains(&[header[60], header[61], header[62], header[63]])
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
        if id != APPLICATION_ID
            || ![hash_index::ROW_CONTENT, hash_index::ROW_HASHES].contains(&version)
        {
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
        let version = new_version();
        db.execute_batch("BEGIN IMMEDIATE")?;
        db.execute_batch(SCHEMA)?;
        db.execute_batch(if version == hash_index::ROW_HASHES {
            hash_index::ROWS_SCHEMA
        } else {
            BUCKET_INDEX
        })?;
        db.execute_batch(hash_index::SCHEMA)?;
        hash_index::initialize(&db)?;
        db.execute_batch(&format!(
            "PRAGMA application_id={APPLICATION_ID};PRAGMA user_version={version};COMMIT"
        ))?;
    }
    db.prepare("SELECT point,amount,address,lock,path,height,source FROM holdings LIMIT 0")?;
    db.prepare("SELECT ready,sealed FROM checkpoint LIMIT 0")?;
    db.prepare("SELECT bucket FROM holdings LIMIT 0")?;
    let version: i64 = db.query_row("PRAGMA user_version", [], |row| row.get(0))?;
    if version == hash_index::ROW_HASHES {
        db.prepare("SELECT prefix,point,amount,hash FROM coin_rows LIMIT 0")?;
    }
    hash_index::current(&db)?;
    Ok(db)
}

fn rebuildable(error: &AccountError) -> bool {
    match error {
        AccountError::Inventory(rusqlite::Error::SqliteFailure(error, _)) => !matches!(
            error.code,
            rusqlite::ErrorCode::DiskFull
                | rusqlite::ErrorCode::OperationInterrupted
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
            "PRAGMA main.cache_size=-{}",
            retained_page_cache_kib()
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
        let budget = Budget::retained(&connection, backing.directory(), backing.journal_path())?;
        let filling = filling(&connection)?;
        let undo = undo_records(&connection)?;
        let rows = hash_index::stored_rows(&connection, filling)?;
        Ok(Self {
            state: Mutex::new(State {
                connection,
                count: Cell::new(count),
                writes: Cell::new(0),
                maximum,
                budget,
                retained: true,
                replacing: false,
                filling,
                undo: Cell::new(undo),
                bucket_key: Some(key),
                dirty: BTreeSet::new(),
                rows,
                collect_matches: true,
                row_matches: None,
                activation: None,
                switched: None,
                _backing: backing,
            }),
        })
    }
    /// Swaps an unusable cache for an empty one under this process's owner lease, never row by row.
    /// Only the cache's own database and journal go; the vault and the operation journal stay untouched.
    /// Until the new database is open every other use fails, so a failure here leaves nothing to spend
    /// and a later call finishes the replacement.
    pub(in crate::account) fn replace_retained(&self) -> Result<(), AccountError> {
        let mut state = self.lock_any()?;
        if !state.retained {
            return Err(AccountError::InventoryIncomplete);
        }
        state.replacing = true;
        state.count.set(0);
        state.writes.set(0);
        state.dirty.clear();
        let placeholder = Connection::open_in_memory()?;
        let unusable = std::mem::replace(&mut state.connection, placeholder);
        // Closing first lets SQLite roll an open transaction back before its files go.
        unusable.close().map_err(|(_, error)| error)?;
        state._backing.reset_retained()?;
        let connection = connection(&state._backing)?;
        connection.execute_batch(&format!(
            "PRAGMA main.cache_size=-{}",
            retained_page_cache_kib()
        ))?;
        let budget = Budget::retained(
            &connection,
            state._backing.directory(),
            state._backing.journal_path(),
        )?;
        state.rows = hash_index::stored_rows(&connection, false)?;
        state.budget = budget;
        state.connection = connection;
        state.filling = false;
        state.undo.set(0);
        state.row_matches = None;
        state.activation = None;
        state.switched = None;
        state.replacing = false;
        Ok(())
    }
    /// No output, no root and no fill yet: a new cache, with nothing to replace.
    pub(in crate::account) fn is_new(&self) -> Result<bool, AccountError> {
        let state = self.lock()?;
        Ok(state.count.get() == 0
            && !state.filling
            && hash_index::current(&state.connection)?.count == 0)
    }
    pub(in crate::account) fn filling(&self) -> Result<bool, AccountError> {
        Ok(self.lock()?.filling)
    }
    /// Changes since the last seal of a fill.
    pub(in crate::account) fn unsealed_changes(&self) -> Result<u64, AccountError> {
        Ok(self.lock()?.undo.get())
    }
    /// Starts a fill right after a sealed commit: the randomly ordered indexes go, and every later
    /// change keeps an undo record until the next seal.
    pub(in crate::account) fn enter_fill(&self) -> Result<(), AccountError> {
        let mut state = self.lock()?;
        if !state.retained || state.filling || !state.dirty.is_empty() {
            return Ok(());
        }
        if !state.connection.is_autocommit() {
            return Err(AccountError::InventoryIncomplete);
        }
        state._backing.prepare_retained_journal()?;
        // A row-hash cache keeps its row table through the fill; a row-content cache builds its
        // table again once the fill is over.
        let hashes = state.rows == hash_index::RowHashes::All;
        let entered = state.connection.execute_batch(&format!(
            "BEGIN IMMEDIATE;DROP INDEX IF EXISTS holdings_amount;DROP INDEX IF EXISTS holdings_address_amount;DROP INDEX IF EXISTS holdings_bucket;{}{FILL_UNDO};DELETE FROM fill_undo;COMMIT",
            if hashes { "" } else { "DROP TABLE IF EXISTS coin_rows;" }
        ));
        if let Err(error) = entered {
            if !state.connection.is_autocommit() {
                state.connection.execute_batch("ROLLBACK")?;
            }
            return Err(error.into());
        }
        if !hashes {
            state.rows = hash_index::RowHashes::Off;
        }
        state.filling = true;
        state.undo.set(0);
        state.row_matches = None;
        state.activation = None;
        Ok(())
    }
    /// Commits a chunk of a fill between seals; its undo records commit with it and the seal stays.
    pub(in crate::account) fn commit_fill_chunk(&self) -> Result<(), AccountError> {
        let mut state = self.lock()?;
        require_update(&state)?;
        if !state.filling {
            return Err(AccountError::InventoryIncomplete);
        }
        state.budget.check(&state.connection)?;
        state.connection.execute_batch("COMMIT")?;
        state.switched = None;
        Ok(())
    }
    /// A seal inside a fill: every bucket, group and the root from the rows; the undo records end here.
    pub(in crate::account) async fn seal_fill_point(&self) -> Result<(), AccountError> {
        if !self.lock()?.filling {
            return Ok(());
        }
        self.rebuild_hash_index().await?;
        let state = self.lock()?;
        state.connection.execute("DELETE FROM fill_undo", [])?;
        state.undo.set(0);
        Ok(())
    }
    /// Builds each missing ordered index in its own transaction, once there is room for it and its
    /// sort and for its journal; a stop or a journal past its stop ends the statement, the finished
    /// indexes stay and only the interrupted one is built again.
    pub(in crate::account) async fn build_ordered_indexes(&self) -> Result<(), AccountError> {
        let hashes = self.lock()?.rows == hash_index::RowHashes::All;
        for &(name, create, bytes_per_row) in ordered_indexes(hashes) {
            {
                let state = self.lock()?;
                if !state.filling {
                    return Ok(());
                }
                if !state.connection.is_autocommit() {
                    return Err(AccountError::InventoryIncomplete);
                }
                let present: i64 = state.connection.query_row(
                    "SELECT COUNT(*) FROM sqlite_schema WHERE type='index' AND name=?1",
                    [name],
                    |row| row.get(0),
                )?;
                if present > 0 {
                    continue;
                }
                let needed = state
                    .count
                    .get()
                    .saturating_mul(bytes_per_row)
                    .saturating_mul(2);
                for place in [
                    state._backing.directory().to_path_buf(),
                    std::env::temp_dir(),
                ] {
                    if tenrai_platform::available_disk_bytes(&place)? < needed {
                        return Err(AccountError::InventoryDisk);
                    }
                }
                state.budget.check(&state.connection)?;
                state.budget.rollback_headroom(&state.connection)?;
                state._backing.prepare_retained_journal()?;
                state.connection.execute_batch("BEGIN IMMEDIATE")?;
                let built = watched(&state, |db| db.execute_batch(create))
                    .and_then(|()| state.budget.check(&state.connection));
                if let Err(error) = built {
                    if !state.connection.is_autocommit() {
                        state.connection.execute_batch("ROLLBACK")?;
                    }
                    return Err(error);
                }
                state.connection.execute_batch("COMMIT")?;
            }
            tokio::task::yield_now().await;
        }
        Ok(())
    }
    /// Ends a fill once every ordered index stands; its undo table goes.
    pub(in crate::account) fn end_fill(&self) -> Result<(), AccountError> {
        let mut state = self.lock()?;
        if !state.filling {
            return Ok(());
        }
        if filling(&state.connection)? || !state.connection.is_autocommit() {
            return Err(AccountError::InventoryIncomplete);
        }
        state._backing.prepare_retained_journal()?;
        state
            .connection
            .execute_batch("BEGIN IMMEDIATE;DROP TABLE IF EXISTS fill_undo;COMMIT")?;
        state.undo.set(0);
        state.filling = false;
        Ok(())
    }
    /// Returns a fill to its last seal, newest change first, in small transactions within the budget;
    /// a stop or crash midway leaves the remaining records to finish the same way.
    pub(in crate::account) async fn undo_fill(&self) -> Result<u64, AccountError> {
        let reopen = {
            let state = self.lock()?;
            if !state.filling || undo_records(&state.connection)? == 0 {
                return Ok(0);
            }
            // The caller's fresh update has made no change yet; it reopens after the undo.
            let reopen = !state.connection.is_autocommit();
            if reopen {
                state.connection.execute_batch("ROLLBACK")?;
            }
            reopen
        };
        let mut undone = 0u64;
        loop {
            let applied = {
                let state = self.lock()?;
                state.budget.check(&state.connection)?;
                state.budget.rollback_headroom(&state.connection)?;
                state._backing.prepare_retained_journal()?;
                state.connection.execute_batch("BEGIN IMMEDIATE")?;
                let applied = undo_step(&state);
                match applied {
                    Ok(applied) => {
                        state.connection.execute_batch("COMMIT")?;
                        applied
                    }
                    Err(error) => {
                        if !state.connection.is_autocommit() {
                            state.connection.execute_batch("ROLLBACK")?;
                        }
                        return Err(error);
                    }
                }
            };
            if applied == 0 {
                break;
            }
            undone = undone.saturating_add(applied);
            tokio::task::yield_now().await;
        }
        let state = self.lock()?;
        let count: u64 =
            state
                .connection
                .query_row("SELECT COUNT(*) FROM holdings", [], |row| row.get(0))?;
        state.count.set(count);
        state.undo.set(0);
        if reopen {
            state._backing.prepare_retained_journal()?;
            state.connection.execute_batch("BEGIN IMMEDIATE")?;
        }
        Ok(undone)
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
    pub(in crate::account) fn journal_bytes(&self) -> Result<u64, AccountError> {
        self.lock()?.budget.journal_bytes()
    }
    pub(in crate::account) fn begin_checkpoint(&self) -> Result<bool, AccountError> {
        let mut state = self.lock()?;
        if !state.retained {
            return Ok(false);
        }
        let open = !state.connection.is_autocommit();
        if open {
            state.connection.execute_batch("ROLLBACK")?
        }
        // SQLite may roll a failed transaction back itself; writes it held are left only in `dirty`,
        // and a switch to row hashes in `switched`.
        let interrupted = open || !state.dirty.is_empty() || state.switched.is_some();
        if interrupted {
            let count: u64 =
                state
                    .connection
                    .query_row("SELECT COUNT(*) FROM holdings", [], |r| r.get(0))?;
            state.count.set(count);
            state.dirty.clear();
            // The rolled back update may have entered or finished a fill, or switched to row hashes.
            state.filling = filling(&state.connection)?;
            state.undo.set(undo_records(&state.connection)?);
            state.rows = hash_index::stored_rows(&state.connection, state.filling)?;
            state.row_matches = None;
            // A rolled back switch left the store as it was checked, so the next update may switch again.
            let ready = matches!(state.rows, hash_index::RowHashes::Through(Some(_)));
            state.activation = state.switched.take().filter(|_| ready);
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
        let mut state = self.lock()?;
        if !state.retained {
            return Ok(());
        }
        require_update(&state)?;
        if bytes.is_empty() || bytes.len() > MAX_SEALED {
            return Err(AccountError::InventoryIncomplete);
        }
        state.budget.check(&state.connection)?;
        state.connection.execute(
            "UPDATE checkpoint SET ready=?2,sealed=?1 WHERE id=1",
            params![bytes, i64::from(complete)],
        )?;
        state.connection.execute_batch("COMMIT")?;
        state.switched = None;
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

/// Drops the row table of a row-content cache in a transaction of its own, so a later start builds
/// it again from the first row.
pub(super) fn drop_row_table(state: &mut State) -> Result<(), AccountError> {
    if state.rows == hash_index::RowHashes::All || !state.connection.is_autocommit() {
        return Err(AccountError::InventoryIncomplete);
    }
    state.budget.rollback_headroom(&state.connection)?;
    state._backing.prepare_retained_journal()?;
    state.connection.execute_batch("BEGIN IMMEDIATE")?;
    let dropped = watched(state, |db| {
        db.execute_batch("DROP TABLE IF EXISTS coin_rows")
    });
    if let Err(error) = dropped {
        if !state.connection.is_autocommit() {
            state.connection.execute_batch("ROLLBACK")?;
        }
        return Err(error);
    }
    state.connection.execute_batch("COMMIT")?;
    state.rows = hash_index::RowHashes::Off;
    Ok(())
}

/// Drops the bucket index in the open transaction; a stop ends the statement.
pub(super) fn drop_bucket_index(state: &State) -> Result<(), AccountError> {
    require_update(state)?;
    watched(state, |db| {
        db.execute_batch("DROP INDEX IF EXISTS holdings_bucket")
    })
}

#[cfg(test)]
mod tests;
