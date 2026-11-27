//! A disposable cache has an explicit byte ceiling and preserves free space on its explicitly selected backing volume.
use super::*;
use std::path::{Path, PathBuf};
const GIB: u64 = 1 << 30;
pub(super) struct Budget {
    directory: PathBuf,
    reserve: u64,
    sector: Option<u64>,
    page_size: u64,
}
impl Budget {
    pub fn new(connection: &Connection, directory: &Path) -> Result<Self, AccountError> {
        Self::open(connection, directory, false)
    }
    pub fn retained(connection: &Connection, directory: &Path) -> Result<Self, AccountError> {
        Self::open(connection, directory, true)
    }
    fn open(
        connection: &Connection,
        directory: &Path,
        journaled: bool,
    ) -> Result<Self, AccountError> {
        let directory = directory.to_path_buf();
        let free = tenrai_platform::available_disk_bytes(&directory)?;
        let default_reserve = (free / 4).clamp(16 << 20, 32 * GIB);
        let reserve = setting(
            "TENRAI_WALLET_COIN_CACHE_RESERVE_BYTES",
            default_reserve,
            16 << 20,
        )?;
        let default_maximum = free.saturating_sub(reserve).min(128 * GIB);
        if default_maximum < 16 << 20 {
            return Err(AccountError::InventoryDisk);
        }
        let maximum = setting(
            "TENRAI_WALLET_COIN_CACHE_MAX_BYTES",
            default_maximum,
            16 << 20,
        )?;
        let size: i64 = connection.query_row("PRAGMA main.page_size", [], |row| row.get(0))?;
        let size = u64::try_from(size).map_err(|_| AccountError::Arithmetic)?;
        if size == 0 {
            return Err(AccountError::Arithmetic);
        }
        let sector = journaled
            .then(|| tenrai_platform::sqlite_sector_size(connection))
            .transpose()?;
        let pages = page_budget(maximum, size, sector)?;
        if pages == 0 {
            return Err(AccountError::InventoryDisk);
        }
        connection.execute_batch(&format!("PRAGMA main.max_page_count={pages}"))?;
        let actual: i64 =
            connection.query_row("PRAGMA main.max_page_count", [], |row| row.get(0))?;
        if u64::try_from(actual).map_err(|_| AccountError::Arithmetic)? > pages {
            return Err(AccountError::InventoryDisk);
        }
        let budget = Self {
            directory,
            reserve,
            sector,
            page_size: size,
        };
        budget.check()?;
        Ok(budget)
    }
    pub fn check(&self) -> Result<(), AccountError> {
        // The next bounded batch and the dirty SQLite pager can consume at most this reserve margin.
        let required = self
            .reserve
            .checked_add(8 << 20)
            .ok_or(AccountError::Arithmetic)?;
        if tenrai_platform::available_disk_bytes(&self.directory)? < required {
            return Err(AccountError::InventoryDisk);
        }
        Ok(())
    }
    pub fn rollback_headroom(&self, connection: &Connection) -> Result<(), AccountError> {
        let pages: u64 = connection.query_row("PRAGMA main.page_count", [], |row| row.get(0))?;
        let page: u64 = connection.query_row("PRAGMA main.page_size", [], |row| row.get(0))?;
        let sector = tenrai_platform::sqlite_sector_size(connection)?;
        if Some(sector) != self.sector || page != self.page_size {
            return Err(AccountError::InventoryDisk);
        }
        let required = page
            .checked_add(8 + sector)
            .and_then(|bytes| bytes.checked_mul(pages))
            .and_then(|bytes| bytes.checked_add(self.reserve))
            .and_then(|bytes| bytes.checked_add(sector + 8 * 1024 * 1024))
            .ok_or(AccountError::Arithmetic)?;
        if tenrai_platform::available_disk_bytes(&self.directory)? < required {
            return Err(AccountError::InventoryDisk);
        }
        Ok(())
    }
}
fn page_budget(maximum: u64, size: u64, sector: Option<u64>) -> Result<u64, AccountError> {
    if size == 0 {
        return Err(AccountError::Arithmetic);
    }
    let (usable, per_page) = match sector {
        Some(sector) => {
            if !(512..=65536).contains(&sector) || !sector.is_power_of_two() {
                return Err(AccountError::InventoryDisk);
            }
            // At most one original-page image and one VFS-sector header per database page.
            (
                maximum
                    .checked_sub(sector + 8 * 1024 * 1024)
                    .ok_or(AccountError::InventoryDisk)?,
                size.checked_mul(2)
                    .and_then(|size| size.checked_add(8 + sector))
                    .ok_or(AccountError::Arithmetic)?,
            )
        }
        None => (maximum, size),
    };
    let pages = (usable / per_page).min(u64::from(u32::MAX - 1));
    if pages == 0 {
        return Err(AccountError::InventoryDisk);
    }
    Ok(pages)
}
fn setting(name: &str, default: u64, minimum: u64) -> Result<u64, AccountError> {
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
            Ok(value)
        }
        Err(std::env::VarError::NotPresent) => Ok(default),
        Err(_) => Err(AccountError::InventoryBudget),
    }
}

#[cfg(test)]
mod tests;
