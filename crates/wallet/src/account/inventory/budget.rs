//! A disposable cache has an explicit byte ceiling and preserves free space on its explicitly selected backing volume.
use super::*;
use std::path::{Path, PathBuf};
const MIB: u64 = 1 << 20;
const GIB: u64 = 1 << 30;
const CEILING: u64 = 128 * GIB;
/// Disk one retained transaction's rollback journal may take.
const JOURNAL_ROOM: u64 = GIB;
/// A chunk commits once its journal passes the limit; a write past the stop is refused.
const JOURNAL_LIMIT: u64 = 256 * MIB;
const JOURNAL_STOP: u64 = JOURNAL_ROOM - 64 * MIB;
const _: () = assert!(JOURNAL_LIMIT < JOURNAL_STOP && JOURNAL_STOP < JOURNAL_ROOM);
#[cfg(test)]
thread_local! {
    /// (limit, stop, room) for tests that need a small journal budget.
    pub(in crate::account) static JOURNAL_FOR_TEST: std::cell::Cell<Option<(u64, u64, u64)>> =
        const { std::cell::Cell::new(None) };
    /// A page ceiling that replaces the computed one.
    pub(in crate::account) static PAGES_FOR_TEST: std::cell::Cell<Option<u64>> =
        const { std::cell::Cell::new(None) };
    /// The largest rollback journal any budget query saw.
    pub(in crate::account) static JOURNAL_SEEN: std::cell::Cell<u64> =
        const { std::cell::Cell::new(0) };
}
fn journal() -> (u64, u64, u64) {
    #[cfg(test)]
    if let Some(journal) = JOURNAL_FOR_TEST.with(std::cell::Cell::get) {
        return journal;
    }
    (JOURNAL_LIMIT, JOURNAL_STOP, JOURNAL_ROOM)
}
pub(in crate::account) fn journal_limit() -> u64 {
    journal().0
}
pub(in crate::account) fn journal_stop() -> u64 {
    journal().1
}
pub(super) struct Budget {
    directory: PathBuf,
    journal: Option<PathBuf>,
    reserve: u64,
    maximum: Option<u64>,
    sector: Option<u64>,
    page_size: u64,
}
impl Budget {
    pub fn new(connection: &Connection, directory: &Path) -> Result<Self, AccountError> {
        Self::open(connection, directory, None)
    }
    pub fn retained(
        connection: &Connection,
        directory: &Path,
        journal: PathBuf,
    ) -> Result<Self, AccountError> {
        Self::open(connection, directory, Some(journal))
    }
    /// A cache larger than the space left still opens; it is not written until the space returns.
    fn open(
        connection: &Connection,
        directory: &Path,
        journal: Option<PathBuf>,
    ) -> Result<Self, AccountError> {
        let directory = directory.to_path_buf();
        let reserve = setting(
            "TENRAI_WALLET_COIN_CACHE_RESERVE_BYTES",
            default_reserve(tenrai_platform::total_disk_bytes(&directory)?),
            16 * MIB,
        )?;
        let maximum = explicit("TENRAI_WALLET_COIN_CACHE_MAX_BYTES", 16 * MIB)?;
        let size: i64 = connection.query_row("PRAGMA main.page_size", [], |row| row.get(0))?;
        let size = u64::try_from(size).map_err(|_| AccountError::Arithmetic)?;
        if size == 0 {
            return Err(AccountError::Arithmetic);
        }
        let sector = journal
            .is_some()
            .then(|| tenrai_platform::sqlite_sector_size(connection))
            .transpose()?;
        if sector
            .is_some_and(|sector| !(512..=65536).contains(&sector) || !sector.is_power_of_two())
        {
            return Err(AccountError::InventoryDisk);
        }
        let budget = Self {
            directory,
            journal,
            reserve,
            maximum,
            sector,
            page_size: size,
        };
        budget.fit(connection, true)?;
        Ok(budget)
    }
    /// Before each bounded write batch: the reserve stays free, the journal stays in its room and
    /// the page ceiling only comes down as other processes take space.
    pub fn check(&self, connection: &Connection) -> Result<(), AccountError> {
        if tenrai_platform::available_disk_bytes(&self.directory)?
            < self.reserve.saturating_add(8 * MIB)
            || self.journal_bytes()? > journal().1
        {
            return Err(AccountError::InventoryDisk);
        }
        self.fit(connection, false)
    }
    /// Before a retained transaction: the reserve plus room for its whole journal.
    pub fn rollback_headroom(&self, connection: &Connection) -> Result<(), AccountError> {
        let page: u64 = connection.query_row("PRAGMA main.page_size", [], |row| row.get(0))?;
        let sector = tenrai_platform::sqlite_sector_size(connection)?;
        if Some(sector) != self.sector || page != self.page_size {
            return Err(AccountError::InventoryDisk);
        }
        if tenrai_platform::available_disk_bytes(&self.directory)?
            < transaction_room(self.reserve, sector)?
        {
            return Err(AccountError::InventoryDisk);
        }
        self.fit(connection, true)
    }
    pub fn journal_bytes(&self) -> Result<u64, AccountError> {
        let Some(path) = &self.journal else {
            return Ok(0);
        };
        let bytes = match std::fs::metadata(path) {
            Ok(metadata) => metadata.len(),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => 0,
            Err(error) => return Err(error.into()),
        };
        #[cfg(test)]
        JOURNAL_SEEN.with(|seen| seen.set(seen.get().max(bytes)));
        Ok(bytes)
    }
    /// Sets the page ceiling to the space left now; it rises only where a transaction begins, and SQLite
    /// never sets it below the file.
    fn fit(&self, connection: &Connection, rise: bool) -> Result<(), AccountError> {
        let held = held_bytes(connection, self.page_size)?;
        let free = tenrai_platform::available_disk_bytes(&self.directory)?;
        let journal = self.journal_bytes()?;
        let mut maximum = room(held.saturating_add(journal), free, self.reserve);
        if let Some(explicit) = self.maximum {
            maximum = maximum.min(explicit);
        }
        let pages = page_budget(maximum, self.page_size, self.sector);
        #[cfg(test)]
        let pages = PAGES_FOR_TEST.with(std::cell::Cell::get).unwrap_or(pages);
        if !rise {
            let current: u64 =
                connection.query_row("PRAGMA main.max_page_count", [], |row| row.get(0))?;
            if pages >= current {
                return Ok(());
            }
        }
        connection.execute_batch(&format!("PRAGMA main.max_page_count={}", pages.max(1)))?;
        Ok(())
    }
}
fn default_reserve(total: u64) -> u64 {
    (total / 32).clamp(512 * MIB, 32 * GIB)
}
fn held_bytes(connection: &Connection, page: u64) -> Result<u64, AccountError> {
    let pages: u64 = connection.query_row("PRAGMA main.page_count", [], |row| row.get(0))?;
    pages.checked_mul(page).ok_or(AccountError::Arithmetic)
}
/// The cache may use its own files plus the free space above the reserve.
fn room(held: u64, free: u64, reserve: u64) -> u64 {
    held.saturating_add(free.saturating_sub(reserve))
        .min(CEILING)
}
fn transaction_room(reserve: u64, sector: u64) -> Result<u64, AccountError> {
    reserve
        .checked_add(journal().2)
        .and_then(|bytes| bytes.checked_add(sector + 8 * MIB))
        .ok_or(AccountError::Arithmetic)
}
/// Pages the main file may hold within `maximum`, leaving a retained cache room for one journal.
fn page_budget(maximum: u64, size: u64, sector: Option<u64>) -> u64 {
    let usable = match sector {
        Some(sector) => maximum.saturating_sub(sector + 8 * MIB + journal().2),
        None => maximum,
    };
    (usable / size).min(u64::from(u32::MAX - 1))
}
fn setting(name: &str, default: u64, minimum: u64) -> Result<u64, AccountError> {
    Ok(explicit(name, minimum)?.unwrap_or(default))
}
fn explicit(name: &str, minimum: u64) -> Result<Option<u64>, AccountError> {
    match std::env::var(name) {
        Ok(text) => {
            let value = text
                .parse::<u64>()
                .ok()
                .filter(|value| *value >= minimum)
                .ok_or(AccountError::InventoryBudget)?;
            if value.to_string() != text {
                return Err(AccountError::InventoryBudget);
            }
            Ok(Some(value))
        }
        Err(std::env::VarError::NotPresent) => Ok(None),
        Err(_) => Err(AccountError::InventoryBudget),
    }
}

#[cfg(test)]
mod tests;
