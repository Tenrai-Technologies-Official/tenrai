//! Private SQLite files and account-authenticated crash/rollback fences.
use super::{
    Journal, Metadata,
    model::{MAX_FRAME, MAX_GLOBAL, ROLE},
    request_index,
};
use anyhow::{Context, Result, anyhow, ensure};
use rand_core::{OsRng, RngCore};
use rusqlite::{Connection, OpenFlags, limits::Limit};
use serde::{Serialize, de::DeserializeOwned};
use std::{
    fs,
    io::{self, Read, Write},
    path::{Path, PathBuf},
    sync::atomic::Ordering,
};

pub(super) fn beside(path: &Path, suffix: &str) -> PathBuf {
    crate::home::beside(path, suffix)
}
fn present(path: &Path) -> Result<bool> {
    match fs::symlink_metadata(path) {
        Ok(m) => {
            ensure!(
                m.file_type().is_file(),
                "private journal path is not a regular file"
            );
            Ok(true)
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(false),
        Err(e) => Err(e.into()),
    }
}
fn private(path: &Path) -> Result<()> {
    let f = tenrai_platform::open_private_read_file(path)?;
    tenrai_platform::validate_private_file(&f)?;
    Ok(())
}
fn wait_for_lease<T>(acquire: impl Fn() -> io::Result<T>) -> Result<T> {
    let started = std::time::Instant::now();
    loop {
        match acquire() {
            Ok(lease) => return Ok(lease),
            Err(error)
                if error.kind() == io::ErrorKind::WouldBlock
                    || cfg!(windows) && matches!(error.raw_os_error(), Some(32 | 33)) =>
            {
                if started.elapsed() >= std::time::Duration::from_secs(2) {
                    return Err(crate::session::Busy.into());
                }
                std::thread::sleep(std::time::Duration::from_millis(2));
            }
            Err(error) => return Err(error.into()),
        }
    }
}
pub(super) fn atomic(path: &Path, bytes: &[u8]) -> Result<()> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
    }
    let mut nonce = [0u8; 16];
    OsRng
        .try_fill_bytes(&mut nonce)
        .map_err(|_| anyhow!("system randomness is unavailable"))?;
    let staging = beside(path, &format!(".{}.new", hex::encode(nonce)));
    let result = (|| -> Result<()> {
        let mut file = tenrai_platform::create_private_file(&staging)?;
        file.write_all(bytes)?;
        file.sync_all()?;
        drop(file);
        tenrai_platform::put_private_file_atomically(&staging, path)?;
        Ok(())
    })();
    if result.is_err() {
        let _ = fs::remove_file(staging);
    }
    result
}
impl Journal<'_> {
    pub(super) fn seal<T: Serialize>(&self, value: &T, maximum: usize) -> Result<Vec<u8>> {
        let bytes = serde_json::to_vec(value)?;
        ensure!(
            bytes.len() <= maximum,
            "private journal metadata is oversized"
        );
        Ok(self.key.seal(&bytes, &mut OsRng)?)
    }
    pub(super) fn unseal<T: DeserializeOwned>(&self, bytes: &[u8], maximum: usize) -> Result<T> {
        ensure!(
            bytes.len() <= maximum + 256,
            "private journal ciphertext is oversized"
        );
        let plain = self.key.open(bytes)?;
        ensure!(
            plain.len() <= maximum,
            "private journal plaintext is oversized"
        );
        Ok(serde_json::from_slice(&plain)?)
    }
    fn marker(&self) -> Result<Option<Metadata>> {
        if !present(&self.mark)? {
            return Ok(None);
        }
        let file = tenrai_platform::open_private_read_file(&self.mark)?;
        tenrai_platform::validate_private_file(&file)?;
        ensure!(
            file.metadata()?.len() <= MAX_GLOBAL as u64 + 256,
            "private journal marker is oversized"
        );
        let mut bytes = Vec::new();
        file.take((MAX_GLOBAL + 257) as u64)
            .read_to_end(&mut bytes)?;
        ensure!(
            bytes.len() <= MAX_GLOBAL + 256,
            "private journal marker grew beyond its bound"
        );
        Ok(Some(self.unseal(&bytes, MAX_GLOBAL)?))
    }
    pub(super) fn write_headroom(&self, additional: usize) -> Result<()> {
        let reserve = std::env::var("TENRAI_PRIVATE_JOURNAL_RESERVE_BYTES")
            .ok()
            .map(|s| s.parse::<u64>())
            .transpose()?
            .unwrap_or(64 << 20);
        ensure!(
            reserve >= 16 << 20,
            "private journal free-space reserve must be at least 16 MiB"
        );
        let needed = reserve
            .checked_add(u64::try_from(additional)?)
            .and_then(|n| n.checked_add(16 << 20))
            .ok_or_else(|| anyhow!("private journal space calculation overflow"))?;
        let parent = self
            .path
            .parent()
            .ok_or_else(|| anyhow!("private journal has no parent"))?;
        ensure!(
            tenrai_platform::available_disk_bytes(parent)? >= needed,
            "private journal volume lacks its free-space reserve; free space or move the complete archive before spending"
        );
        Ok(())
    }
    pub(super) fn prepare_journal(&self) -> Result<()> {
        let path = beside(&self.path, "-journal");
        if present(&path)? {
            private(&path)?;
        } else {
            tenrai_platform::create_private_file(&path)?.sync_all()?;
        }
        Ok(())
    }
    fn connection(&self, read_only: bool) -> Result<Connection> {
        ensure!(
            rusqlite::version_number() >= 3_054_000,
            "private journal requires SQLite 3.54.0 or later"
        );
        private(&self.path)?;
        for suffix in ["-wal", "-shm"] {
            ensure!(
                !present(&beside(&self.path, suffix))?,
                "private journal has an unexpected WAL sidecar"
            );
        }
        if present(&beside(&self.path, "-journal"))? {
            private(&beside(&self.path, "-journal"))?;
        }
        let access = if read_only {
            OpenFlags::SQLITE_OPEN_READ_ONLY
        } else {
            OpenFlags::SQLITE_OPEN_READ_WRITE
        };
        let db = Connection::open_with_flags(
            &self.path,
            access | OpenFlags::SQLITE_OPEN_NO_MUTEX | OpenFlags::SQLITE_OPEN_NOFOLLOW,
        )?;
        db.set_limit(
            Limit::SQLITE_LIMIT_LENGTH,
            (MAX_FRAME + MAX_GLOBAL + 1024) as i32,
        )?;
        db.set_limit(Limit::SQLITE_LIMIT_SQL_LENGTH, 8192)?;
        db.execute_batch("PRAGMA trusted_schema=OFF; PRAGMA synchronous=EXTRA; PRAGMA cache_size=-2048; PRAGMA mmap_size=0; PRAGMA temp_store=MEMORY;")?;
        let mode: String = db.query_row("PRAGMA journal_mode", [], |r| r.get(0))?;
        ensure!(
            mode == "delete",
            "private journal requires DELETE journal mode"
        );
        let configured_budget = match std::env::var("TENRAI_PRIVATE_JOURNAL_MAX_BYTES") {
            Ok(value) => Some(value.parse::<u64>()?),
            Err(std::env::VarError::NotPresent) => None,
            Err(error) => return Err(error.into()),
        };
        apply_disk_budget(&db, read_only, configured_budget)?;
        Ok(db)
    }
    pub(super) fn with_db<T>(
        &self,
        action: impl FnOnce(&mut Connection, Metadata) -> Result<T>,
    ) -> Result<T> {
        self.with_db_mode(false, action)
    }
    pub(super) fn with_db_mode<T>(
        &self,
        allow_halt: bool,
        action: impl FnOnce(&mut Connection, Metadata) -> Result<T>,
    ) -> Result<T> {
        self.with_database(allow_halt, false, action)
    }
    pub(super) fn inspect_db<T>(
        &self,
        action: impl FnOnce(&mut Connection, Metadata) -> Result<T>,
    ) -> Result<T> {
        self.with_database(false, true, action)
    }
    fn with_database<T>(
        &self,
        allow_halt: bool,
        read_only: bool,
        action: impl FnOnce(&mut Connection, Metadata) -> Result<T>,
    ) -> Result<T> {
        ensure!(
            !self.poison.load(Ordering::Acquire),
            "private submission journal is uncertain; stop and reopen the wallet before any further spending"
        );
        // Hold the lease for one database operation. Release it before proving or HTTP waits.
        let lock_path = beside(&self.path, ".lock");
        let (_read_lease, _write_lease) = if read_only {
            let lease = wait_for_lease(|| {
                if !fs::symlink_metadata(&lock_path)?.file_type().is_file() {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidInput,
                        "journal lock is not a regular file",
                    ));
                }
                let file = tenrai_platform::open_private_read_file(&lock_path)?;
                if !file.metadata()?.is_file() {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidInput,
                        "journal lock is not a regular file",
                    ));
                }
                file.try_lock().map_err(io::Error::from)?;
                Ok(file)
            })?;
            (Some(lease), None)
        } else {
            let lease = wait_for_lease(|| tenrai_platform::lock_exclusive_file(&lock_path))?;
            (None, Some(lease))
        };
        let result = (|| -> Result<T> {
            let marker = self.marker()?;
            if !present(&self.path)? {
                ensure!(!read_only, "no existing operational journal to inspect");
                ensure!(
                    marker.is_none(),
                    "private request archive is missing; restore it with this wallet"
                );
                self.write_headroom(0)?;
                let file = tenrai_platform::create_private_file(&self.path)?;
                file.sync_all()?;
                drop(file);
                let db = self.connection(false)?;
                self.prepare_journal()?;
                db.execute_batch("BEGIN IMMEDIATE; CREATE TABLE private_journal_meta(id INTEGER PRIMARY KEY CHECK(id=1),sealed BLOB NOT NULL); CREATE TABLE private_requests(key TEXT PRIMARY KEY,sealed BLOB NOT NULL,frame BLOB) WITHOUT ROWID; CREATE TABLE private_request_index(key TEXT PRIMARY KEY,node BLOB NOT NULL) WITHOUT ROWID; CREATE TABLE private_artifacts(hash TEXT PRIMARY KEY,sealed BLOB NOT NULL) WITHOUT ROWID; COMMIT;")?;
                let mut random = [0; 32];
                OsRng
                    .try_fill_bytes(&mut random)
                    .map_err(|_| anyhow!("system randomness is unavailable"))?;
                let meta = Metadata {
                    role: ROLE.to_owned(),
                    id: hex::encode(random),
                    generation: 0,
                    root: None,
                    active: Vec::new(),
                    public_active: Vec::new(),
                    unknown_public: Vec::new(),
                    unknown_private: Vec::new(),
                    halt: None,
                    public_spend_floor: 0,
                };
                self.prepare_journal()?;
                db.execute(
                    "INSERT INTO private_journal_meta VALUES(1,?1)",
                    [self.seal(&meta, MAX_GLOBAL)?],
                )?;
            }
            let mut db = self.connection(read_only)?;
            let sealed: Vec<u8> = db.query_row(
                "SELECT sealed FROM private_journal_meta WHERE id=1",
                [],
                |r| r.get(0),
            )?;
            let actual: Metadata = self.unseal(&sealed, MAX_GLOBAL)?;
            actual.validate()?;
            let needs_ack = marker.as_ref() != Some(&actual);
            if let Some(marker) = marker {
                marker.validate()?;
                ensure!(
                    actual.id == marker.id && actual.generation >= marker.generation,
                    "private journal was replaced or rolled back"
                );
                ensure!(
                    actual.generation != marker.generation || actual == marker,
                    "private journal disagrees with its acknowledged marker"
                );
            } else {
                ensure!(
                    actual.generation == 0 && actual.active.is_empty() && actual.root.is_none(),
                    "private journal has lost its restore fence"
                );
            }
            // A prior DB-commit/marker-ACK crash is recovered before any new request is considered.
            if needs_ack {
                ensure!(
                    !read_only,
                    "reopen the wallet to acknowledge the operational journal"
                );
                atomic(&self.mark, &self.seal(&actual, MAX_GLOBAL)?)?;
            }
            for key in &actual.active {
                let hash = request_index::lookup(&db, &actual.root, key)?.ok_or_else(|| {
                    anyhow!("active private intent is missing from its authenticated index")
                })?;
                self.decode_entry_any(key, &request_index::row(&db, key, &hash)?, &actual)?;
            }
            ensure!(
                allow_halt || actual.halt.is_none(),
                "genuine conflicting quorum evidence permanently halted this operational journal; operator review is required"
            );
            action(&mut db, actual)
        })();
        if result.is_err() && !read_only {
            self.poison.store(true, Ordering::Release);
        }
        result.context(
            "private submission journal is unavailable; retain original request IDs and frames",
        )
    }
    pub(super) fn expect_metadata(&self, db: &Connection, expected: &Metadata) -> Result<()> {
        let sealed: Vec<u8> = db.query_row(
            "SELECT sealed FROM private_journal_meta WHERE id=1",
            [],
            |r| r.get(0),
        )?;
        let actual: Metadata = self.unseal(&sealed, MAX_GLOBAL)?;
        actual.validate()?;
        ensure!(
            actual == *expected,
            "operational journal changed before the physical transaction; reload the original request"
        );
        Ok(())
    }
    pub(super) fn acknowledge(&self, metadata: &Metadata) -> Result<()> {
        #[cfg(test)]
        ensure!(
            !self.marker_failure.swap(false, Ordering::AcqRel),
            "injected post-commit marker failure"
        );
        atomic(&self.mark, &self.seal(metadata, MAX_GLOBAL)?)
    }
}

fn apply_disk_budget(db: &Connection, read_only: bool, bytes: Option<u64>) -> Result<()> {
    let Some(bytes) = bytes else { return Ok(()) };
    ensure!(
        bytes >= 16 * 1024 * 1024 && bytes <= i64::MAX as u64,
        "private journal disk budget must be between 16 MiB and i64::MAX bytes"
    );
    let page: u64 = db.query_row("PRAGMA page_size", [], |row| row.get(0))?;
    let pages = bytes / page;
    let actual: u64 = if read_only {
        db.query_row("PRAGMA page_count", [], |row| row.get(0))?
    } else {
        db.query_row(&format!("PRAGMA max_page_count={pages}"), [], |row| {
            row.get(0)
        })?
    };
    ensure!(
        actual <= pages,
        "private request archive exceeds its configured disk budget; increase TENRAI_PRIVATE_JOURNAL_MAX_BYTES or move the complete archive"
    );
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn archive_uses_sqlite_capacity_unless_the_operator_sets_a_budget() {
        let db = Connection::open_in_memory().unwrap();
        let maximum_pages = || {
            db.query_row("PRAGMA max_page_count", [], |row| row.get::<_, u64>(0))
                .unwrap()
        };
        let page_size: u64 = db
            .query_row("PRAGMA page_size", [], |row| row.get(0))
            .unwrap();

        apply_disk_budget(&db, false, None).unwrap();
        assert!(maximum_pages() * page_size > 4_u64 << 30);

        let budget = 32_u64 << 20;
        apply_disk_budget(&db, true, Some(budget)).unwrap();
        assert!(maximum_pages() * page_size > budget);
        apply_disk_budget(&db, false, Some(budget)).unwrap();
        assert_eq!(maximum_pages() * page_size, budget);
        assert!(apply_disk_budget(&db, false, Some(15 << 20)).is_err());
    }
}
