//! Strong ordered bucket commitments bound hot work to changed prefixes, without an XOR accumulator.
use super::*;
use std::collections::BTreeSet;
use tenrai_primitives::{Hash384, sha384_domain_hash};

pub(super) const SCHEMA:&str="CREATE TABLE coin_buckets(prefix INTEGER PRIMARY KEY CHECK(prefix BETWEEN 0 AND 65535),hash BLOB NOT NULL CHECK(length(hash)=48),count BLOB NOT NULL CHECK(length(count)=8),atoms BLOB NOT NULL CHECK(length(atoms)=16)) STRICT;
 CREATE TABLE coin_groups(prefix INTEGER PRIMARY KEY CHECK(prefix BETWEEN 0 AND 255),hash BLOB NOT NULL CHECK(length(hash)=48),count BLOB NOT NULL CHECK(length(count)=8),atoms BLOB NOT NULL CHECK(length(atoms)=16)) STRICT;
 CREATE TABLE coin_root(id INTEGER PRIMARY KEY CHECK(id=1),hash BLOB NOT NULL CHECK(length(hash)=48),count BLOB NOT NULL CHECK(length(count)=8),atoms BLOB NOT NULL CHECK(length(atoms)=16)) STRICT;";

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(in crate::account) struct Commitment {
    pub digest: Hash384,
    pub count: u64,
    pub atoms: u128,
}
#[derive(Default, Debug)]
pub(in crate::account) struct Work {
    pub buckets: u64,
    pub groups: u64,
    pub rows: u64,
}
#[derive(Clone, Copy)]
struct Rows {
    digest: Hash384,
    count: u64,
    atoms: u128,
}
impl Rows {
    fn empty() -> Self {
        Self {
            digest: sha384_domain_hash(b"TRAI/CACHE/BUCKET-ROWS/1", &[]),
            count: 0,
            atoms: 0,
        }
    }
    fn put(&mut self, row: &Holding) -> Result<(), AccountError> {
        let path = row.coin.path;
        let source = serde_json::to_vec(&row.source)?;
        self.digest = sha384_domain_hash(
            b"TRAI/CACHE/BUCKET-ROW/1",
            &[
                self.digest.as_bytes(),
                &key(row.coin.outpoint),
                &row.coin.amount.to_be_bytes(),
                row.address.as_bytes(),
                row.coin.lock.as_bytes(),
                &path.account().to_be_bytes(),
                &[u8::from(path.branch() == crate::AddressBranch::Change)],
                &path.index().to_be_bytes(),
                &row.created_height.to_be_bytes(),
                &source,
            ],
        );
        self.count = self.count.checked_add(1).ok_or(AccountError::Arithmetic)?;
        self.atoms = self
            .atoms
            .checked_add(row.coin.amount)
            .ok_or(AccountError::Arithmetic)?;
        Ok(())
    }
    fn finish(self, prefix: u16) -> Commitment {
        let digest = if self.count == 0 {
            empty_bucket()
        } else {
            sha384_domain_hash(
                b"TRAI/CACHE/BUCKET/1",
                &[
                    &prefix.to_be_bytes(),
                    self.digest.as_bytes(),
                    &self.count.to_be_bytes(),
                    &self.atoms.to_be_bytes(),
                ],
            )
        };
        Commitment {
            digest,
            count: self.count,
            atoms: self.atoms,
        }
    }
}
fn empty_bucket() -> Hash384 {
    sha384_domain_hash(b"TRAI/CACHE/BUCKET-EMPTY/1", &[])
}
fn empty_group() -> Hash384 {
    sha384_domain_hash(b"TRAI/CACHE/GROUP-EMPTY/1", &[])
}
pub(super) fn bucket_for(state: &State, point: OutPoint) -> Result<u16, AccountError> {
    match &state.bucket_key {
        Some(secret) => {
            let bytes = secret.bucket(&key(point));
            Ok(u16::from_be_bytes([bytes[0], bytes[1]]))
        }
        None if !state.retained => Ok(0),
        None => Err(AccountError::InventoryIncomplete),
    }
}
fn decode_commitment(row: &rusqlite::Row<'_>, column: usize) -> rusqlite::Result<Commitment> {
    let hash = row
        .get_ref(column)?
        .as_blob()
        .map_err(|_| rusqlite::Error::InvalidQuery)?;
    let count = row
        .get_ref(column + 1)?
        .as_blob()
        .map_err(|_| rusqlite::Error::InvalidQuery)?;
    let atoms = row
        .get_ref(column + 2)?
        .as_blob()
        .map_err(|_| rusqlite::Error::InvalidQuery)?;
    if hash.len() != 48 || count.len() != 8 || atoms.len() != 16 {
        return Err(rusqlite::Error::InvalidQuery);
    }
    let count = u64::from_be_bytes(
        count
            .try_into()
            .map_err(|_| rusqlite::Error::InvalidQuery)?,
    );
    let atoms = u128::from_be_bytes(
        atoms
            .try_into()
            .map_err(|_| rusqlite::Error::InvalidQuery)?,
    );
    if (count == 0) != (atoms == 0) || atoms < u128::from(count) {
        return Err(rusqlite::Error::InvalidQuery);
    }
    Ok(Commitment {
        digest: Hash384(hash.try_into().map_err(|_| rusqlite::Error::InvalidQuery)?),
        count,
        atoms,
    })
}
fn bucket(db: &Connection, prefix: u16) -> Result<Commitment, AccountError> {
    let value = db
        .query_row(
            "SELECT hash,count,atoms FROM coin_buckets WHERE prefix=?1",
            [u32::from(prefix)],
            |row| decode_commitment(row, 0),
        )
        .optional()?;
    match value {
        Some(value) if value.count > 0 => Ok(value),
        None => Ok(Rows::empty().finish(prefix)),
        _ => Err(AccountError::InventoryIncomplete),
    }
}
fn store(db: &Connection, table: &str, index: u32, value: Commitment) -> Result<(), AccountError> {
    if value.count == 0 && table != "coin_root" {
        db.execute(&format!("DELETE FROM {table} WHERE prefix=?1"), [index])?;
        return Ok(());
    }
    let key = if table == "coin_root" { "id" } else { "prefix" };
    db.execute(&format!("INSERT INTO {table}({key},hash,count,atoms)VALUES(?1,?2,?3,?4) ON CONFLICT({key})DO UPDATE SET hash=excluded.hash,count=excluded.count,atoms=excluded.atoms"),
        params![index,value.digest.as_bytes().as_slice(),value.count.to_be_bytes().as_slice(),value.atoms.to_be_bytes().as_slice()])?;
    Ok(())
}
fn group(db: &Connection, index: u8) -> Result<Commitment, AccountError> {
    let mut slots = [empty_bucket().0; 256];
    let mut count = 0u64;
    let mut atoms = 0u128;
    let mut query=db.prepare("SELECT prefix,hash,count,atoms FROM coin_buckets WHERE prefix>=?1 AND prefix<?2 ORDER BY prefix")?;
    let start = u32::from(index) * 256;
    let mut rows = query.query(params![start, start + 256])?;
    while let Some(row) = rows.next()? {
        let prefix: u32 = row.get(0)?;
        if prefix < start || prefix >= start + 256 {
            return Err(AccountError::InventoryIncomplete);
        }
        let value = decode_commitment(row, 1)?;
        if value.count == 0 {
            return Err(AccountError::InventoryIncomplete);
        }
        slots[(prefix - start) as usize] = value.digest.0;
        count = count
            .checked_add(value.count)
            .ok_or(AccountError::Arithmetic)?;
        atoms = atoms
            .checked_add(value.atoms)
            .ok_or(AccountError::Arithmetic)?;
    }
    let digest = if count == 0 {
        empty_group()
    } else {
        sha384_domain_hash(
            b"TRAI/CACHE/GROUP/1",
            &[
                &[index],
                slots.as_flattened(),
                &count.to_be_bytes(),
                &atoms.to_be_bytes(),
            ],
        )
    };
    Ok(Commitment {
        digest,
        count,
        atoms,
    })
}
fn root(db: &Connection) -> Result<Commitment, AccountError> {
    let mut slots = [empty_group().0; 256];
    let mut count = 0u64;
    let mut atoms = 0u128;
    let mut query =
        db.prepare("SELECT prefix,hash,count,atoms FROM coin_groups ORDER BY prefix")?;
    let mut rows = query.query([])?;
    while let Some(row) = rows.next()? {
        let index: u32 = row.get(0)?;
        if index >= 256 {
            return Err(AccountError::InventoryIncomplete);
        }
        let value = decode_commitment(row, 1)?;
        if value.count == 0 {
            return Err(AccountError::InventoryIncomplete);
        }
        slots[index as usize] = value.digest.0;
        count = count
            .checked_add(value.count)
            .ok_or(AccountError::Arithmetic)?;
        atoms = atoms
            .checked_add(value.atoms)
            .ok_or(AccountError::Arithmetic)?;
    }
    Ok(Commitment {
        digest: sha384_domain_hash(
            b"TRAI/CACHE/ROOT/1",
            &[
                slots.as_flattened(),
                &count.to_be_bytes(),
                &atoms.to_be_bytes(),
            ],
        ),
        count,
        atoms,
    })
}
pub(super) fn initialize(db: &Connection) -> Result<(), AccountError> {
    store(db, "coin_root", 1, root(db)?)
}
pub(super) fn current(db: &Connection) -> Result<Commitment, AccountError> {
    db.query_row(
        "SELECT hash,count,atoms FROM coin_root WHERE id=1",
        [],
        |row| decode_commitment(row, 0),
    )
    .optional()?
    .ok_or(AccountError::InventoryIncomplete)
}
#[cfg(test)]
pub(super) fn dirty_all(state: &mut State) -> Result<(), AccountError> {
    let mut query = state
        .connection
        .prepare("SELECT prefix FROM coin_buckets ORDER BY prefix")?;
    for prefix in query.query_map([], |row| row.get::<_, u16>(0))? {
        state.dirty.insert(prefix?);
    }
    Ok(())
}
pub(super) fn dirty_address(state: &mut State, address: &str) -> Result<(), AccountError> {
    let mut query = state
        .connection
        .prepare("SELECT DISTINCT bucket FROM holdings WHERE address=?1")?;
    for prefix in query.query_map([address], |row| row.get::<_, u16>(0))? {
        state.dirty.insert(prefix?);
    }
    Ok(())
}
impl Inventory {
    async fn prefix_rows(
        &self,
        prefix: u16,
        mut take: impl FnMut(&Holding) -> Result<(), AccountError>,
    ) -> Result<(), AccountError> {
        let mut after = None;
        loop {
            let rows = {
                let state = self.lock()?;
                let mut values = vec![rusqlite::types::Value::Integer(i64::from(prefix))];
                let mut sql="SELECT point,amount,address,lock,path,height,source FROM holdings WHERE bucket=?1".to_owned();
                if let Some(point) = after {
                    values.push(rusqlite::types::Value::Blob(key(point).to_vec()));
                    sql.push_str(" AND point>?2");
                }
                sql.push_str(" ORDER BY point LIMIT 256");
                let mut query = state.connection.prepare(&sql)?;
                query
                    .query_map(rusqlite::params_from_iter(values.iter()), decode)?
                    .collect::<rusqlite::Result<Vec<_>>>()?
            };
            if rows.is_empty() {
                return Ok(());
            }
            for row in rows {
                if bucket_for(&*self.lock()?, row.coin.outpoint)? != prefix {
                    return Err(AccountError::InventoryIncomplete);
                }
                after = Some(row.coin.outpoint);
                take(&row)?;
            }
            tokio::task::yield_now().await;
        }
    }
    /// Only dirty prefix ranges are read on the hot path. Work counters are local diagnostics.
    pub(in crate::account) async fn flush_hash_index(
        &self,
    ) -> Result<(Commitment, Work), AccountError> {
        let dirty = {
            let state = self.lock()?;
            checkpoint::require_update(&state)?;
            state.dirty.iter().copied().collect::<Vec<_>>()
        };
        let mut groups = BTreeSet::new();
        let mut work = Work::default();
        for prefix in &dirty {
            let mut rows = Rows::empty();
            self.prefix_rows(*prefix, |row| {
                rows.put(row)?;
                work.rows = work.rows.checked_add(1).ok_or(AccountError::Arithmetic)?;
                Ok(())
            })
            .await?;
            {
                let state = self.lock()?;
                store(
                    &state.connection,
                    "coin_buckets",
                    u32::from(*prefix),
                    rows.finish(*prefix),
                )?;
            }
            groups.insert((*prefix >> 8) as u8);
            work.buckets += 1;
        }
        let mut state = self.lock()?;
        for index in groups {
            let value = group(&state.connection, index)?;
            store(&state.connection, "coin_groups", u32::from(index), value)?;
            work.groups += 1;
        }
        let value = if dirty.is_empty() {
            current(&state.connection)?
        } else {
            let value = root(&state.connection)?;
            store(&state.connection, "coin_root", 1, value)?;
            value
        };
        if value.count != state.count.get() {
            return Err(AccountError::InventoryIncomplete);
        }
        for prefix in dirty {
            state.dirty.remove(&prefix);
        }
        Ok((value, work))
    }
    /// The root commitment the store holds as of its last commit or the open transaction.
    pub(in crate::account) fn root_commitment(&self) -> Result<Commitment, AccountError> {
        current(&self.lock()?.connection)
    }
    /// Reopen alone streams all rows. Per-bucket row order remains the canonical outpoint order.
    pub(in crate::account) async fn verify_hash_rows(
        &self,
        mut take: impl FnMut(&Holding) -> Result<(), AccountError>,
    ) -> Result<Commitment, AccountError> {
        #[cfg(test)]
        ROW_STREAMS.with(|count| count.set(count.get() + 1));
        let mut after = None;
        let mut buckets = std::collections::BTreeMap::<u16, Rows>::new();
        loop {
            let page = {
                let state = self.lock()?;
                let (sql, values) = match after {
                    None => (
                        "SELECT point,amount,address,lock,path,height,source,bucket FROM holdings ORDER BY point LIMIT 256",
                        Vec::new(),
                    ),
                    Some(point) => (
                        "SELECT point,amount,address,lock,path,height,source,bucket FROM holdings WHERE point>?1 ORDER BY point LIMIT 256",
                        vec![rusqlite::types::Value::Blob(key(point).to_vec())],
                    ),
                };
                let mut query = state.connection.prepare(sql)?;
                query
                    .query_map(rusqlite::params_from_iter(values.iter()), |row| {
                        Ok((decode(row)?, row.get::<_, u16>(7)?))
                    })?
                    .collect::<rusqlite::Result<Vec<_>>>()?
            };
            if page.is_empty() {
                break;
            }
            for (row, prefix) in page {
                if bucket_for(&*self.lock()?, row.coin.outpoint)? != prefix {
                    return Err(AccountError::InventoryIncomplete);
                }
                take(&row)?;
                buckets
                    .entry(prefix)
                    .or_insert_with(Rows::empty)
                    .put(&row)?;
                after = Some(row.coin.outpoint);
            }
            tokio::task::yield_now().await;
        }
        let state = self.lock()?;
        let count: u64 =
            state
                .connection
                .query_row("SELECT COUNT(*) FROM coin_buckets", [], |r| r.get(0))?;
        if count != buckets.len() as u64 {
            return Err(AccountError::InventoryIncomplete);
        }
        for (prefix, rows) in buckets {
            if bucket(&state.connection, prefix)? != rows.finish(prefix) {
                return Err(AccountError::InventoryIncomplete);
            }
        }
        for index in 0..=255u8 {
            let computed = group(&state.connection, index)?;
            let stored = state
                .connection
                .query_row(
                    "SELECT hash,count,atoms FROM coin_groups WHERE prefix=?1",
                    [u32::from(index)],
                    |row| decode_commitment(row, 0),
                )
                .optional()?;
            if stored != ((computed.count > 0).then_some(computed)) {
                return Err(AccountError::InventoryIncomplete);
            }
        }
        let value = root(&state.connection)?;
        if current(&state.connection)? != value || value.count != state.count.get() {
            return Err(AccountError::InventoryIncomplete);
        }
        Ok(value)
    }
}

#[cfg(test)]
thread_local! {
    /// How often this thread streamed every row of a store.
    pub(in crate::account) static ROW_STREAMS: std::cell::Cell<usize> =
        const { std::cell::Cell::new(0) };
}

#[cfg(test)]
mod tests;
