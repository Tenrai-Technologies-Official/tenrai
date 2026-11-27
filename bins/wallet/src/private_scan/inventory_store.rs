//! Durable encrypted inventory objects and disk-backed bounded mark/sweep.
use anyhow::{Context, Result, ensure};
use rusqlite::{Connection, OpenFlags, OptionalExtension, params};
use std::{fs, path::Path, time::Duration};
use tenrai_primitives::{Hash384, sha384_domain_hash};
use tenrai_traidag::tsp2::wallet::{TSP2_INVENTORY_MAX_PAGE, tsp2_inventory_page_id};

const GC_BATCH: i64 = 64;
pub(super) struct InventoryStore {
    connection: Connection,
}
impl InventoryStore {
    /// The caller holds the account operation lease before opening either manifest or pages.
    pub fn open(path: &Path) -> Result<Self> {
        match fs::symlink_metadata(path) {
            Ok(metadata) => ensure!(
                metadata.is_file() && !is_reparse(&metadata),
                "private inventory is not a regular file"
            ),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                let mut staged = path.as_os_str().to_owned();
                staged.push(".create");
                let staged = std::path::PathBuf::from(staged);
                if let Ok(metadata) = fs::symlink_metadata(&staged) {
                    ensure!(
                        metadata.is_file() && !is_reparse(&metadata) && metadata.len() == 0,
                        "private inventory creation was interrupted by another file"
                    );
                    let file = tenrai_platform::open_private_read_file(&staged)?;
                    tenrai_platform::validate_private_file(&file)?;
                } else {
                    let file = tenrai_platform::create_private_file(&staged)?;
                    file.sync_all()?;
                }
                tenrai_platform::put_private_file_atomically(&staged, path)?;
            }
            Err(error) => return Err(error.into()),
        }
        let file = tenrai_platform::open_private_read_file(path)?;
        tenrai_platform::validate_private_file(&file)?;
        let connection = Connection::open_with_flags(
            path,
            OpenFlags::SQLITE_OPEN_READ_WRITE | OpenFlags::SQLITE_OPEN_NO_MUTEX,
        )?;
        connection.busy_timeout(Duration::ZERO)?;
        let _ = connection.set_limit(rusqlite::limits::Limit::SQLITE_LIMIT_LENGTH, 1 << 20);
        connection.execute_batch(
            "PRAGMA auto_vacuum=INCREMENTAL;
             PRAGMA journal_mode=DELETE;
             PRAGMA synchronous=EXTRA;
             PRAGMA cache_size=-4096;
             PRAGMA mmap_size=0;
             PRAGMA temp_store=FILE;",
        )?;
        let vacuum: i64 = connection.query_row("PRAGMA auto_vacuum", [], |row| row.get(0))?;
        let sync: i64 = connection.query_row("PRAGMA synchronous", [], |row| row.get(0))?;
        let journal: String = connection.query_row("PRAGMA journal_mode", [], |row| row.get(0))?;
        ensure!(
            vacuum == 2 && sync == 3 && journal.eq_ignore_ascii_case("delete"),
            "private inventory requires durable disk transactions and incremental reclamation"
        );
        connection.execute_batch(
            "CREATE TABLE IF NOT EXISTS inventory_objects(
                 id BLOB PRIMARY KEY CHECK(length(id)=48),
                 body BLOB NOT NULL CHECK(length(body) BETWEEN 40 AND 16424)
             ) STRICT, WITHOUT ROWID;
             CREATE TABLE IF NOT EXISTS inventory_gc(
                 id BLOB PRIMARY KEY CHECK(length(id)=48), tree INTEGER NOT NULL CHECK(tree BETWEEN 1 AND 4),
                 generation BLOB NOT NULL CHECK(length(generation)=48),
                 epoch BLOB NOT NULL CHECK(length(epoch)=48),
                 visited INTEGER NOT NULL DEFAULT 0 CHECK(visited IN(0,1))
             ) STRICT, WITHOUT ROWID;
             CREATE INDEX IF NOT EXISTS inventory_gc_pending ON inventory_gc(epoch,visited,id);
             CREATE TABLE IF NOT EXISTS inventory_stats(
                 singleton INTEGER PRIMARY KEY CHECK(singleton=1),
                 objects INTEGER NOT NULL CHECK(objects>=0),
                 sealed_bytes INTEGER NOT NULL CHECK(sealed_bytes>=0)
             ) STRICT;
             INSERT OR IGNORE INTO inventory_stats VALUES(1,0,0);
             CREATE TABLE IF NOT EXISTS inventory_meta(
                 key TEXT PRIMARY KEY, value BLOB NOT NULL
             ) STRICT, WITHOUT ROWID;")?;
        Ok(Self { connection })
    }
    pub fn read(&self, id: Hash384) -> Result<Vec<u8>> {
        let bytes: Vec<u8> = self
            .connection
            .query_row(
                "SELECT body FROM inventory_objects WHERE id=?1 AND length(body)<=?2",
                params![id.as_bytes().as_slice(), TSP2_INVENTORY_MAX_PAGE as i64],
                |row| row.get(0),
            )
            .context("private inventory object is unavailable")?;
        ensure!(
            tsp2_inventory_page_id(&bytes)? == id,
            "private inventory object was changed"
        );
        Ok(bytes)
    }
    pub fn write(&mut self, id: Hash384, bytes: &[u8]) -> Result<()> {
        ensure!(
            tsp2_inventory_page_id(bytes)? == id,
            "private inventory object has the wrong identity"
        );
        let transaction = self.connection.transaction()?;
        let active: bool = transaction.query_row(
            "SELECT EXISTS(SELECT 1 FROM inventory_meta WHERE key='gc')",
            [],
            |row| row.get(0),
        )?;
        ensure!(
            !active,
            "finish inventory collection before writing another generation"
        );
        let added = transaction.execute(
            "INSERT OR IGNORE INTO inventory_objects(id,body) VALUES(?1,?2)",
            params![id.as_bytes().as_slice(), bytes],
        )?;
        if added == 1 {
            transaction.execute("UPDATE inventory_stats SET objects=objects+1,sealed_bytes=sealed_bytes+?1 WHERE singleton=1",
                [bytes.len() as i64])?;
        }
        let same: bool = transaction.query_row(
            "SELECT body=?2 FROM inventory_objects WHERE id=?1",
            params![id.as_bytes().as_slice(), bytes],
            |row| row.get(0),
        )?;
        ensure!(same, "an immutable private inventory object was replaced");
        transaction.commit()?;
        Ok(())
    }
    pub fn gc_active(&self) -> Result<bool> {
        Ok(self.connection.query_row(
            "SELECT EXISTS(SELECT 1 FROM inventory_meta WHERE key='gc')",
            [],
            |row| row.get(0),
        )?)
    }
    pub fn usage(&self) -> Result<(u64, u64)> {
        let (objects, bytes): (i64, i64) = self.connection.query_row(
            "SELECT objects,sealed_bytes FROM inventory_stats WHERE singleton=1",
            [],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )?;
        Ok((u64::try_from(objects)?, u64::try_from(bytes)?))
    }
    /// Roots cover the committed manifest and every durable provisional checkpoint.
    pub fn begin_gc(&mut self, token: Hash384, roots: &[(u8, Hash384, Hash384)]) -> Result<()> {
        ensure!(
            roots.len() <= 16 && roots.iter().all(|(tree, _, _)| (1..=4).contains(tree)),
            "invalid inventory collection roots"
        );
        let mut sorted = roots.to_vec();
        sorted.sort_unstable();
        let mut encoded = Vec::new();
        for (tree, generation, id) in &sorted {
            encoded.push(*tree);
            encoded.extend_from_slice(generation.as_bytes());
            encoded.extend_from_slice(id.as_bytes());
        }
        let digest = sha384_domain_hash(b"TRAI/WALLET-INVENTORY/GC-ROOTS/V1", &[&encoded]);
        let transaction = self.connection.transaction()?;
        let old: Option<Vec<u8>> = transaction
            .query_row(
                "SELECT value FROM inventory_meta WHERE key='gc'",
                [],
                |row| row.get(0),
            )
            .optional()?;
        if old.as_deref() == Some(token.as_bytes().as_slice()) {
            let expected: Vec<u8> = transaction.query_row(
                "SELECT value FROM inventory_meta WHERE key='gc_roots'",
                [],
                |row| row.get(0),
            )?;
            ensure!(
                expected.as_slice() == digest.as_bytes(),
                "inventory collection roots changed"
            );
            return Ok(());
        }
        for (name, value) in [
            ("gc", token.as_bytes().as_slice()),
            ("gc_roots", digest.as_bytes().as_slice()),
            ("gc_after", b"".as_slice()),
            ("gc_phase", b"objects".as_slice()),
        ] {
            transaction.execute(
                "INSERT OR REPLACE INTO inventory_meta(key,value) VALUES(?1,?2)",
                params![name, value],
            )?;
        }
        for (tree, generation, id) in roots {
            transaction.execute(
                "INSERT INTO inventory_gc(id,tree,generation,epoch) VALUES(?1,?2,?3,?4)
                 ON CONFLICT(id) DO UPDATE SET epoch=excluded.epoch,visited=0
                 WHERE tree=excluded.tree AND generation=excluded.generation",
                params![
                    id.as_bytes().as_slice(),
                    tree,
                    generation.as_bytes().as_slice(),
                    token.as_bytes().as_slice()
                ],
            )?;
            let actual: (u8, Vec<u8>) = transaction.query_row(
                "SELECT tree,generation FROM inventory_gc WHERE id=?1",
                [id.as_bytes().as_slice()],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )?;
            ensure!(
                actual.0 == *tree && actual.1.as_slice() == generation.as_bytes(),
                "inventory root has conflicting tree bindings"
            );
        }
        transaction.commit()?;
        Ok(())
    }
    pub fn pending_gc(&self) -> Result<Vec<(u8, Hash384, Hash384)>> {
        let mut query = self.connection.prepare(
            "SELECT tree,generation,id FROM inventory_gc WHERE visited=0
             AND epoch=(SELECT value FROM inventory_meta WHERE key='gc') ORDER BY id LIMIT ?1",
        )?;
        let rows = query.query_map([GC_BATCH], |row| {
            Ok((
                row.get::<_, u8>(0)?,
                row.get::<_, Vec<u8>>(1)?,
                row.get::<_, Vec<u8>>(2)?,
            ))
        })?;
        rows.map(|row| {
            let (tree, generation, bytes) = row?;
            let generation = Hash384(
                generation
                    .try_into()
                    .map_err(|_| anyhow::anyhow!("invalid inventory generation"))?,
            );
            let id = Hash384(
                bytes
                    .try_into()
                    .map_err(|_| anyhow::anyhow!("invalid inventory collection identity"))?,
            );
            Ok((tree, generation, id))
        })
        .collect()
    }
    /// The core has authenticated this object's ciphertext and returned its exact child IDs.
    pub fn mark_gc(
        &mut self,
        tree: u8,
        generation: Hash384,
        id: Hash384,
        children: &[Hash384],
    ) -> Result<()> {
        ensure!(
            (1..=4).contains(&tree) && children.len() <= 32,
            "invalid inventory collection edges"
        );
        let transaction = self.connection.transaction()?;
        let token: Vec<u8> = transaction.query_row(
            "SELECT value FROM inventory_meta WHERE key='gc'",
            [],
            |row| row.get(0),
        )?;
        let phase: Vec<u8> = transaction.query_row(
            "SELECT value FROM inventory_meta WHERE key='gc_phase'",
            [],
            |row| row.get(0),
        )?;
        ensure!(
            phase == b"objects",
            "inventory collection is not marking objects"
        );
        let expected: Option<(u8, Vec<u8>)> = transaction
            .query_row(
                "SELECT tree,generation FROM inventory_gc WHERE id=?1 AND visited=0 AND epoch=?2",
                params![id.as_bytes().as_slice(), &token],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )
            .optional()?;
        ensure!(
            expected
                .as_ref()
                .is_some_and(|(actual, binding)| *actual == tree
                    && binding.as_slice() == generation.as_bytes()),
            "inventory collection is out of order"
        );
        for child in children {
            transaction.execute(
                "INSERT INTO inventory_gc(id,tree,generation,epoch) VALUES(?1,?2,?3,?4)
                 ON CONFLICT(id) DO UPDATE SET epoch=excluded.epoch,visited=0
                 WHERE tree=excluded.tree AND generation=excluded.generation AND epoch<>excluded.epoch",
                params![child.as_bytes().as_slice(),tree,generation.as_bytes().as_slice(),&token])?;
            let actual: (u8, Vec<u8>) = transaction.query_row(
                "SELECT tree,generation FROM inventory_gc WHERE id=?1",
                [child.as_bytes().as_slice()],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )?;
            ensure!(
                actual.0 == tree && actual.1.as_slice() == generation.as_bytes(),
                "inventory child has conflicting tree bindings"
            );
        }
        transaction.execute(
            "UPDATE inventory_gc SET visited=1 WHERE id=?1",
            [id.as_bytes().as_slice()],
        )?;
        transaction.commit()?;
        Ok(())
    }
    pub fn sweep_gc(&mut self, token: Hash384) -> Result<bool> {
        let transaction = self.connection.transaction()?;
        let expected: Vec<u8> = transaction.query_row(
            "SELECT value FROM inventory_meta WHERE key='gc'",
            [],
            |row| row.get(0),
        )?;
        ensure!(
            expected.as_slice() == token.as_bytes(),
            "inventory collection roots changed"
        );
        let pending: bool = transaction.query_row(
            "SELECT EXISTS(SELECT 1 FROM inventory_gc WHERE visited=0 AND epoch=?1)",
            [token.as_bytes().as_slice()],
            |row| row.get(0),
        )?;
        ensure!(!pending, "inventory collection has unverified branches");
        let phase: Vec<u8> = transaction.query_row(
            "SELECT value FROM inventory_meta WHERE key='gc_phase'",
            [],
            |row| row.get(0),
        )?;
        if phase == b"vacuum" {
            transaction.commit()?;
            self.connection
                .execute_batch("PRAGMA incremental_vacuum(256)")?;
            let free: i64 = self
                .connection
                .query_row("PRAGMA freelist_count", [], |row| row.get(0))?;
            ensure!(free >= 0, "inventory freelist count is invalid");
            if free == 0 {
                self.connection.execute("DELETE FROM inventory_meta WHERE key IN('gc','gc_roots','gc_after','gc_phase')",[])?;
                return Ok(true);
            }
            return Ok(false);
        }
        let after: Vec<u8> = transaction.query_row(
            "SELECT value FROM inventory_meta WHERE key='gc_after'",
            [],
            |row| row.get(0),
        )?;
        let marks = phase == b"marks";
        ensure!(
            marks || phase == b"objects",
            "invalid inventory collection phase"
        );
        let ids: Vec<Vec<u8>> = {
            let sql = if marks {
                "SELECT id FROM inventory_gc WHERE id>?1 ORDER BY id LIMIT 256"
            } else {
                "SELECT id FROM inventory_objects WHERE id>?1 ORDER BY id LIMIT 256"
            };
            let mut query = transaction.prepare(sql)?;
            let rows = query.query_map([&after], |row| row.get(0))?;
            rows.collect::<rusqlite::Result<_>>()?
        };
        for id in &ids {
            ensure!(id.len() == 48, "invalid inventory collection identity");
            let live: bool = transaction.query_row(
                "SELECT EXISTS(SELECT 1 FROM inventory_gc WHERE id=?1 AND epoch=?2)",
                params![id, token.as_bytes().as_slice()],
                |row| row.get(0),
            )?;
            if !live {
                if !marks {
                    let size: i64 = transaction.query_row(
                        "SELECT length(body) FROM inventory_objects WHERE id=?1",
                        [id],
                        |row| row.get(0),
                    )?;
                    ensure!(
                        (40..=TSP2_INVENTORY_MAX_PAGE as i64).contains(&size),
                        "invalid inventory object size"
                    );
                    transaction.execute("UPDATE inventory_stats SET objects=objects-1,sealed_bytes=sealed_bytes-?1 WHERE singleton=1",[size])?;
                }
                transaction.execute(
                    if marks {
                        "DELETE FROM inventory_gc WHERE id=?1"
                    } else {
                        "DELETE FROM inventory_objects WHERE id=?1"
                    },
                    [id],
                )?;
            }
        }
        let complete = ids.len() < 256 && marks;
        if ids.len() < 256 && !marks {
            transaction.execute(
                "UPDATE inventory_meta SET value=?1 WHERE key='gc_phase'",
                [b"marks".as_slice()],
            )?;
            transaction.execute(
                "UPDATE inventory_meta SET value=?1 WHERE key='gc_after'",
                [b"".as_slice()],
            )?;
        } else if complete {
            transaction.execute(
                "UPDATE inventory_meta SET value=?1 WHERE key='gc_phase'",
                [b"vacuum".as_slice()],
            )?;
        } else if let Some(id) = ids.last() {
            transaction.execute(
                "UPDATE inventory_meta SET value=?1 WHERE key='gc_after'",
                [id],
            )?;
        }
        transaction.commit()?;
        self.connection
            .execute_batch("PRAGMA incremental_vacuum(256)")?;
        Ok(false)
    }
}
#[cfg(windows)]
fn is_reparse(metadata: &fs::Metadata) -> bool {
    use std::os::windows::fs::MetadataExt;
    metadata.file_attributes() & 0x400 != 0
}
#[cfg(not(windows))]
fn is_reparse(metadata: &fs::Metadata) -> bool {
    metadata.file_type().is_symlink()
}

#[cfg(test)]
mod tests;
