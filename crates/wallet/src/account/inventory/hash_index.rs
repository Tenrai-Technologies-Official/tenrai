//! Strong ordered bucket commitments bound hot work to changed prefixes, without an XOR accumulator.
//!
//! Version 1 hashes row contents in bucket order. Version 2 uses the stored row hashes in
//! `coin_rows` so a changed bucket only reads its own range.
use super::*;
use std::collections::{BTreeMap, BTreeSet};
use tenrai_primitives::{Hash384, sha384_domain_hash};

pub(super) const SCHEMA:&str="CREATE TABLE coin_buckets(prefix INTEGER PRIMARY KEY CHECK(prefix BETWEEN 0 AND 65535),hash BLOB NOT NULL CHECK(length(hash)=48),count BLOB NOT NULL CHECK(length(count)=8),atoms BLOB NOT NULL CHECK(length(atoms)=16)) STRICT;
 CREATE TABLE coin_groups(prefix INTEGER PRIMARY KEY CHECK(prefix BETWEEN 0 AND 255),hash BLOB NOT NULL CHECK(length(hash)=48),count BLOB NOT NULL CHECK(length(count)=8),atoms BLOB NOT NULL CHECK(length(atoms)=16)) STRICT;
 CREATE TABLE coin_root(id INTEGER PRIMARY KEY CHECK(id=1),hash BLOB NOT NULL CHECK(length(hash)=48),count BLOB NOT NULL CHECK(length(count)=8),atoms BLOB NOT NULL CHECK(length(atoms)=16)) STRICT;";

/// Row hashes indexed by bucket.
pub(super) const ROWS_SCHEMA: &str = "CREATE TABLE IF NOT EXISTS coin_rows(prefix INTEGER NOT NULL CHECK(prefix BETWEEN 0 AND 65535),point BLOB NOT NULL CHECK(length(point)=52),amount BLOB NOT NULL CHECK(length(amount)=16),hash BLOB NOT NULL CHECK(length(hash)=48),PRIMARY KEY(prefix,point)) STRICT,WITHOUT ROWID;";
/// A cache whose buckets commit to the fields of their rows one after another.
pub(super) const ROW_CONTENT: i64 = 1;
/// A cache whose buckets commit to the row hashes in `coin_rows`.
pub(super) const ROW_HASHES: i64 = 2;
/// Rows a row-content cache copies into `coin_rows` per transaction.
#[cfg(not(test))]
fn row_hash_chunk() -> usize {
    16_384
}
#[cfg(test)]
fn row_hash_chunk() -> usize {
    ROW_HASH_CHUNK_FOR_TEST.with(std::cell::Cell::get)
}
/// Rows `build_row_hashes` copies between two progress lines.
const ROW_HASH_REPORT: u64 = 1 << 20;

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

/// Which rows `coin_rows` holds beside `holdings`.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum RowHashes {
    /// No table is kept: the buckets commit to the row fields.
    Off,
    /// A row-content cache building the table holds exactly the rows up to this bucket and point.
    Through(Option<(u16, [u8; 52])>),
    /// The buckets commit to the table, which holds every row.
    All,
}
impl RowHashes {
    /// Whether a row of this bucket and point belongs in the table.
    pub(super) fn holds(&self, prefix: u16, point: &[u8; 52]) -> bool {
        match self {
            Self::Off | Self::Through(None) => false,
            Self::Through(Some((last, through))) => {
                (prefix, point.as_slice()) <= (*last, through.as_slice())
            }
            Self::All => true,
        }
    }
}

/// What the table holds in a cache of this version and fill state, as its schema and rows say.
pub(super) fn stored_rows(db: &Connection, filling: bool) -> Result<RowHashes, AccountError> {
    let version: i64 = db.query_row("PRAGMA user_version", [], |row| row.get(0))?;
    if version == ROW_HASHES {
        return Ok(RowHashes::All);
    }
    let table: i64 = db.query_row(
        "SELECT COUNT(*) FROM sqlite_schema WHERE type='table' AND name='coin_rows'",
        [],
        |row| row.get(0),
    )?;
    // A fill of a row-content cache drops the table; one left by another build is built again.
    if table == 0 || filling {
        return Ok(RowHashes::Off);
    }
    let last = db
        .query_row(
            "SELECT prefix,point FROM coin_rows ORDER BY prefix DESC,point DESC LIMIT 1",
            [],
            |row| Ok((row.get::<_, u16>(0)?, blob::<52>(row, 1)?)),
        )
        .optional()?;
    Ok(RowHashes::Through(last))
}

fn blob<const N: usize>(row: &rusqlite::Row<'_>, column: usize) -> rusqlite::Result<[u8; N]> {
    row.get_ref(column)?
        .as_blob()
        .map_err(|_| rusqlite::Error::InvalidQuery)?
        .try_into()
        .map_err(|_| rusqlite::Error::InvalidQuery)
}

/// One row of `coin_rows` from `first`: point, amount and row hash.
fn table_row(row: &rusqlite::Row<'_>, first: usize) -> rusqlite::Result<([u8; 52], u128, Hash384)> {
    let point = blob::<52>(row, first)?;
    let amount = u128::from_be_bytes(blob::<16>(row, first + 1)?);
    if amount == 0 {
        return Err(rusqlite::Error::InvalidQuery);
    }
    Ok((point, amount, Hash384(blob::<48>(row, first + 2)?)))
}

pub(super) fn put_row(db: &Connection, prefix: u16, row: &Holding) -> Result<(), AccountError> {
    db.execute(
        "INSERT INTO coin_rows VALUES(?1,?2,?3,?4)",
        params![
            u32::from(prefix),
            key(row.coin.outpoint).as_slice(),
            row.coin.amount.to_be_bytes().as_slice(),
            row_hash(row)?.as_bytes().as_slice()
        ],
    )?;
    Ok(())
}

pub(super) fn drop_row(db: &Connection, prefix: u16, point: &[u8; 52]) -> Result<(), AccountError> {
    db.execute(
        "DELETE FROM coin_rows WHERE prefix=?1 AND point=?2",
        params![u32::from(prefix), point.as_slice()],
    )?;
    Ok(())
}

#[derive(Clone, Copy)]
struct Rows {
    version: i64,
    digest: Hash384,
    count: u64,
    atoms: u128,
}
impl Rows {
    fn empty(version: i64) -> Self {
        Self {
            version,
            digest: sha384_domain_hash(
                if version == ROW_HASHES {
                    b"TRAI/CACHE/BUCKET-ROWS/2"
                } else {
                    b"TRAI/CACHE/BUCKET-ROWS/1"
                },
                &[],
            ),
            count: 0,
            atoms: 0,
        }
    }
    /// The next row of a row-content bucket.
    fn put(&mut self, row: &Holding) -> Result<(), AccountError> {
        if self.version != ROW_CONTENT {
            return Err(AccountError::InventoryIncomplete);
        }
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
        self.add(row.coin.amount)
    }
    /// The next row of a row-hash bucket.
    fn put_hash(&mut self, amount: u128, hash: &Hash384) -> Result<(), AccountError> {
        if self.version != ROW_HASHES {
            return Err(AccountError::InventoryIncomplete);
        }
        self.digest = sha384_domain_hash(
            b"TRAI/CACHE/BUCKET-ROW/2",
            &[self.digest.as_bytes(), hash.as_bytes()],
        );
        self.add(amount)
    }
    fn add(&mut self, amount: u128) -> Result<(), AccountError> {
        self.count = self.count.checked_add(1).ok_or(AccountError::Arithmetic)?;
        self.atoms = self
            .atoms
            .checked_add(amount)
            .ok_or(AccountError::Arithmetic)?;
        Ok(())
    }
    fn finish(self, prefix: u16) -> Commitment {
        let digest = if self.count == 0 {
            empty_bucket()
        } else {
            sha384_domain_hash(
                if self.version == ROW_HASHES {
                    b"TRAI/CACHE/BUCKET/2"
                } else {
                    b"TRAI/CACHE/BUCKET/1"
                },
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
/// What a row-hash bucket commits to for one row: the same fields the row-content chain hashes.
pub(super) fn row_hash(row: &Holding) -> Result<Hash384, AccountError> {
    let path = row.coin.path;
    let source = serde_json::to_vec(&row.source)?;
    Ok(sha384_domain_hash(
        b"TRAI/CACHE/ROW/2",
        &[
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
    ))
}
/// What both tables must agree on for every row of a bucket: its outpoint, amount and row hash, in
/// outpoint order.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) struct RowMatch {
    digest: Hash384,
    count: u64,
}
impl RowMatch {
    fn empty() -> Self {
        Self {
            digest: sha384_domain_hash(b"TRAI/CACHE/ROW-MATCH/2", &[]),
            count: 0,
        }
    }
    fn put(&mut self, point: &[u8], amount: u128, hash: &Hash384) -> Result<(), AccountError> {
        self.digest = sha384_domain_hash(
            b"TRAI/CACHE/ROW-MATCH/2",
            &[
                self.digest.as_bytes(),
                point,
                &amount.to_be_bytes(),
                hash.as_bytes(),
            ],
        );
        self.count = self.count.checked_add(1).ok_or(AccountError::Arithmetic)?;
        Ok(())
    }
}
/// Every bucket's match digest and row-hash chain, as one pass over `coin_rows` finds them.
struct Table {
    matches: BTreeMap<u16, RowMatch>,
    buckets: BTreeMap<u16, Rows>,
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
        None => Ok(Rows::empty(ROW_CONTENT).finish(prefix)),
        _ => Err(AccountError::InventoryIncomplete),
    }
}
/// One bucket's chain over its row hashes in `coin_rows`.
fn table_bucket(db: &Connection, prefix: u16) -> Result<Rows, AccountError> {
    let mut rows = Rows::empty(ROW_HASHES);
    let mut query =
        db.prepare("SELECT point,amount,hash FROM coin_rows WHERE prefix=?1 ORDER BY point")?;
    let mut found = query.query([u32::from(prefix)])?;
    while let Some(row) = found.next()? {
        let (_, amount, hash) = table_row(row, 0)?;
        rows.put_hash(amount, &hash)?;
    }
    Ok(rows)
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
/// Replaces every bucket commitment with `buckets`, then the groups and the root over them.
fn store_all(
    state: &State,
    buckets: impl IntoIterator<Item = (u16, Commitment)>,
) -> Result<Commitment, AccountError> {
    state
        .connection
        .execute_batch("DELETE FROM coin_buckets;DELETE FROM coin_groups;")?;
    let mut groups = BTreeSet::new();
    for (prefix, value) in buckets {
        store(&state.connection, "coin_buckets", u32::from(prefix), value)?;
        groups.insert((prefix >> 8) as u8);
    }
    for index in groups {
        let value = group(&state.connection, index)?;
        store(&state.connection, "coin_groups", u32::from(index), value)?;
    }
    let value = root(&state.connection)?;
    store(&state.connection, "coin_root", 1, value)?;
    if value.count != state.count.get() {
        return Err(AccountError::InventoryIncomplete);
    }
    Ok(value)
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
/// One step of `build_row_hashes` in the open transaction: the rows it copied, and whether none is
/// left to copy.
fn copy_row_hashes(state: &mut State) -> Result<(usize, bool), AccountError> {
    let after = match state.rows {
        RowHashes::Off => {
            state
                .connection
                .execute_batch(&format!("DROP TABLE IF EXISTS coin_rows;{ROWS_SCHEMA}"))?;
            state.rows = RowHashes::Through(None);
            None
        }
        RowHashes::Through(after) => after,
        RowHashes::All => return Ok((0, true)),
    };
    let chunk = row_hash_chunk();
    let mut rows = Vec::with_capacity(chunk);
    {
        let mut take = |sql: &str, values: &[rusqlite::types::Value], limit: usize| {
            let mut query = state.connection.prepare(sql)?;
            let mut values = values.to_vec();
            values.push(rusqlite::types::Value::Integer(limit as i64));
            let found = query
                .query_map(rusqlite::params_from_iter(values.iter()), |row| {
                    Ok((decode(row)?, row.get::<_, u16>(7)?))
                })?
                .collect::<rusqlite::Result<Vec<_>>>()?;
            rows.extend(found);
            Ok::<_, AccountError>(())
        };
        const COLUMNS: &str = "SELECT point,amount,address,lock,path,height,source,bucket FROM holdings INDEXED BY holdings_bucket";
        // Separate queries let both ranges seek the bucket index.
        match after {
            Some((prefix, point)) => {
                take(
                    &format!("{COLUMNS} WHERE bucket=?1 AND point>?2 ORDER BY point LIMIT ?3"),
                    &[
                        rusqlite::types::Value::Integer(i64::from(prefix)),
                        rusqlite::types::Value::Blob(point.to_vec()),
                    ],
                    chunk,
                )?;
                take(
                    &format!("{COLUMNS} WHERE bucket>?1 ORDER BY bucket,point LIMIT ?2"),
                    &[rusqlite::types::Value::Integer(i64::from(prefix))],
                    chunk,
                )?;
            }
            None => take(
                &format!("{COLUMNS} ORDER BY bucket,point LIMIT ?1"),
                &[],
                chunk,
            )?,
        }
    }
    rows.truncate(chunk);
    let copied = rows.len();
    for (row, prefix) in rows {
        if bucket_for(state, row.coin.outpoint)? != prefix {
            return Err(AccountError::InventoryIncomplete);
        }
        put_row(&state.connection, prefix, &row)?;
        state.rows = RowHashes::Through(Some((prefix, key(row.coin.outpoint))));
    }
    Ok((copied, copied < chunk))
}
/// What switching a checked cache to row hashes did.
pub(in crate::account) enum Switch {
    /// Nothing was ready to switch.
    Nothing,
    Switched,
    /// The switch failed and was undone; the update goes on with the old commitments.
    Kept(AccountError),
}
impl Inventory {
    async fn prefix_rows(
        &self,
        prefix: u16,
        mut take: impl FnMut(&Holding) -> Result<(), AccountError>,
    ) -> Result<(), AccountError> {
        let mut after = None;
        loop {
            if crate::stop::stopping() {
                return Err(checkpoint::stop_error());
            }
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
    /// Every row in point order, each with the bucket it is stored under.
    async fn all_rows(
        &self,
        updating: bool,
        mut take: impl FnMut(&Holding, u16) -> Result<(), AccountError>,
    ) -> Result<(), AccountError> {
        let mut after = None;
        loop {
            if crate::stop::stopping() {
                return Err(checkpoint::stop_error());
            }
            let page = {
                let state = self.lock()?;
                if updating {
                    checkpoint::require_update(&state)?;
                }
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
                return Ok(());
            }
            for (row, prefix) in page {
                if bucket_for(&*self.lock()?, row.coin.outpoint)? != prefix {
                    return Err(AccountError::InventoryIncomplete);
                }
                take(&row, prefix)?;
                after = Some(row.coin.outpoint);
            }
            tokio::task::yield_now().await;
        }
    }
    /// One pass over `coin_rows` in key order, a group of buckets per read; every row must sit in
    /// the bucket its point belongs to.
    async fn row_table(&self) -> Result<Table, AccountError> {
        let mut table = Table {
            matches: BTreeMap::new(),
            buckets: BTreeMap::new(),
        };
        for index in 0..=255u8 {
            if crate::stop::stopping() {
                return Err(checkpoint::stop_error());
            }
            {
                let state = self.lock()?;
                let mut query = state.connection.prepare(
                    "SELECT prefix,point,amount,hash FROM coin_rows WHERE prefix>=?1 AND prefix<?2 ORDER BY prefix,point",
                )?;
                let start = u32::from(index) * 256;
                let mut rows = query.query(params![start, start + 256])?;
                while let Some(row) = rows.next()? {
                    let prefix: u16 = row.get(0)?;
                    let (point, amount, hash) = table_row(row, 1)?;
                    if (prefix >> 8) as u8 != index
                        || bucket_for(&state, codec::point(&point)?)? != prefix
                    {
                        return Err(AccountError::InventoryIncomplete);
                    }
                    table
                        .matches
                        .entry(prefix)
                        .or_insert_with(RowMatch::empty)
                        .put(&point, amount, &hash)?;
                    table
                        .buckets
                        .entry(prefix)
                        .or_insert_with(|| Rows::empty(ROW_HASHES))
                        .put_hash(amount, &hash)?;
                }
            }
            tokio::task::yield_now().await;
        }
        Ok(table)
    }
    /// Only dirty prefix ranges are read on the hot path. Work counters are local diagnostics.
    pub(in crate::account) async fn flush_hash_index(
        &self,
    ) -> Result<(Commitment, Work), AccountError> {
        let (dirty, hashes) = {
            let state = self.lock()?;
            checkpoint::require_update(&state)?;
            (
                state.dirty.iter().copied().collect::<Vec<_>>(),
                state.rows == RowHashes::All,
            )
        };
        // Scan once when more than an eighth of buckets changed.
        if dirty.len() * 8 > usize::from(u16::MAX) + 1 {
            let value = self.rebuild_hash_index().await?;
            let work = Work {
                buckets: dirty.len() as u64,
                groups: 256,
                rows: value.count,
            };
            return Ok((value, work));
        }
        let mut groups = BTreeSet::new();
        let mut work = Work::default();
        for prefix in &dirty {
            let rows = if hashes {
                if crate::stop::stopping() {
                    return Err(checkpoint::stop_error());
                }
                table_bucket(&self.lock()?.connection, *prefix)?
            } else {
                let mut rows = Rows::empty(ROW_CONTENT);
                self.prefix_rows(*prefix, |row| rows.put(row)).await?;
                rows
            };
            work.rows = work
                .rows
                .checked_add(rows.count)
                .ok_or(AccountError::Arithmetic)?;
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
            // A row-content bucket yields between its pages; a row-hash bucket is read at once.
            if hashes {
                tokio::task::yield_now().await;
            }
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
    /// Every bucket, group and the root in one pass in key order: the seal of a fill.
    pub(in crate::account) async fn rebuild_hash_index(&self) -> Result<Commitment, AccountError> {
        let hashes = {
            let state = self.lock()?;
            checkpoint::require_update(&state)?;
            state.rows == RowHashes::All
        };
        let buckets = if hashes {
            self.row_table().await?.buckets
        } else {
            let mut buckets = BTreeMap::<u16, Rows>::new();
            self.all_rows(true, |row, prefix| {
                buckets
                    .entry(prefix)
                    .or_insert_with(|| Rows::empty(ROW_CONTENT))
                    .put(row)
            })
            .await?;
            buckets
        };
        let mut state = self.lock()?;
        checkpoint::require_update(&state)?;
        let value = store_all(
            &state,
            buckets
                .into_iter()
                .map(|(prefix, rows)| (prefix, rows.finish(prefix))),
        )?;
        state.dirty.clear();
        Ok(value)
    }
    /// The root commitment the store holds as of its last commit or the open transaction.
    pub(in crate::account) fn root_commitment(&self) -> Result<Commitment, AccountError> {
        current(&self.lock()?.connection)
    }
    /// Reopen alone streams all rows. Per-bucket row order remains the canonical outpoint order. A
    /// row-hash cache also reads `coin_rows`, which must hold exactly the outpoints, amounts and row
    /// hashes of the rows; the first verification of a row-content cache after it opens keeps what
    /// its rows say for that comparison while the cache is moved to row hashes.
    pub(in crate::account) async fn verify_hash_rows(
        &self,
        mut take: impl FnMut(&Holding) -> Result<(), AccountError>,
    ) -> Result<Commitment, AccountError> {
        #[cfg(test)]
        ROW_STREAMS.with(|count| count.set(count.get() + 1));
        let (hashes, collect) = {
            let mut state = self.lock()?;
            let collect = std::mem::take(&mut state.collect_matches);
            (
                state.rows == RowHashes::All,
                collect && state.retained && !state.filling,
            )
        };
        let mut contents = BTreeMap::<u16, Rows>::new();
        let mut matches = BTreeMap::<u16, RowMatch>::new();
        self.all_rows(false, |row, prefix| {
            take(row)?;
            if hashes || collect {
                matches.entry(prefix).or_insert_with(RowMatch::empty).put(
                    &key(row.coin.outpoint),
                    row.coin.amount,
                    &row_hash(row)?,
                )?;
            }
            if !hashes {
                contents
                    .entry(prefix)
                    .or_insert_with(|| Rows::empty(ROW_CONTENT))
                    .put(row)?;
            }
            Ok(())
        })
        .await?;
        let buckets = if hashes {
            let table = self.row_table().await?;
            if table.matches != matches {
                return Err(AccountError::InventoryIncomplete);
            }
            table.buckets
        } else {
            contents
        };
        let mut state = self.lock()?;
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
        if collect && !hashes {
            state.row_matches = Some(matches);
        }
        Ok(value)
    }
    /// Resumes the row-hash backfill in bounded transactions. Returns true when it is complete.
    pub(in crate::account) async fn build_row_hashes(&self) -> Result<bool, AccountError> {
        let mut copied = 0u64;
        let mut reported = 0u64;
        loop {
            if crate::stop::stopping() {
                return Err(checkpoint::stop_error());
            }
            let (step, done) = {
                let mut state = self.lock()?;
                if !state.retained || state.filling || state.rows == RowHashes::All {
                    return Ok(false);
                }
                if !state.connection.is_autocommit() {
                    return Err(AccountError::InventoryIncomplete);
                }
                state.budget.check(&state.connection)?;
                state.budget.rollback_headroom(&state.connection)?;
                state._backing.prepare_retained_journal()?;
                state.connection.execute_batch("BEGIN IMMEDIATE")?;
                let step = copy_row_hashes(&mut state).and_then(|step| {
                    state.connection.execute_batch("COMMIT")?;
                    Ok(step)
                });
                match step {
                    Ok(step) => step,
                    Err(error) => {
                        if !state.connection.is_autocommit() {
                            state.connection.execute_batch("ROLLBACK")?;
                        }
                        state.rows = stored_rows(&state.connection, state.filling)?;
                        return Err(error);
                    }
                }
            };
            copied = copied.saturating_add(step as u64);
            if copied >= reported.saturating_add(ROW_HASH_REPORT) {
                reported = copied;
                tracing::info!("copied {copied} coin cache rows into the row-hash table so far");
            }
            if done {
                return Ok(true);
            }
            tokio::task::yield_now().await;
        }
    }
    /// Verifies the backfill against the authenticated rows. Deletes a mismatched backfill for retry.
    pub(in crate::account) async fn check_row_hashes(&self) -> Result<Option<bool>, AccountError> {
        let matches = {
            let mut state = self.lock()?;
            if !matches!(state.rows, RowHashes::Through(_)) || state.filling {
                return Ok(None);
            }
            match state.row_matches.take() {
                Some(matches) => matches,
                None => return Ok(None),
            }
        };
        let table = self.row_table().await?;
        let mut state = self.lock()?;
        let rows = table
            .matches
            .values()
            .try_fold(0u64, |sum, value| sum.checked_add(value.count))
            .ok_or(AccountError::Arithmetic)?;
        if table.matches != matches || rows != state.count.get() {
            checkpoint::drop_row_table(&mut state)?;
            return Ok(Some(false));
        }
        state.activation = Some(
            table
                .buckets
                .into_iter()
                .map(|(prefix, rows)| (prefix, rows.finish(prefix)))
                .collect(),
        );
        Ok(Some(true))
    }
    /// Switches a checked cache to row hashes in the open update before its first change: the new
    /// bucket commitments, their groups and root, the end of the bucket index and version 2, all or
    /// nothing. The update's seal commits them with the new root; until then the old ones stand.
    pub(in crate::account) fn activate_row_hashes(&self) -> Result<Switch, AccountError> {
        let mut state = self.lock()?;
        let Some(buckets) = state.activation.take() else {
            return Ok(Switch::Nothing);
        };
        checkpoint::require_update(&state)?;
        if !matches!(state.rows, RowHashes::Through(_)) || state.filling || !state.dirty.is_empty()
        {
            return Ok(Switch::Nothing);
        }
        state.connection.execute_batch("SAVEPOINT row_hashes")?;
        let switched = store_all(
            &state,
            buckets.iter().map(|(prefix, value)| (*prefix, *value)),
        )
        .and_then(|_| checkpoint::drop_bucket_index(&state))
        .and_then(|()| {
            Ok(state
                .connection
                .execute_batch(&format!("PRAGMA main.user_version={ROW_HASHES}"))?)
        });
        match switched {
            Ok(()) => {
                state.connection.execute_batch("RELEASE row_hashes")?;
                state.rows = RowHashes::All;
                state.switched = Some(buckets);
                Ok(Switch::Switched)
            }
            // SQLite ended the whole update: it starts again from its last commit.
            Err(error) if state.connection.is_autocommit() => Err(error),
            Err(error) => {
                state
                    .connection
                    .execute_batch("ROLLBACK TO row_hashes;RELEASE row_hashes")?;
                Ok(Switch::Kept(error))
            }
        }
    }
}

#[cfg(test)]
thread_local! {
    /// How often this thread streamed every row of a store.
    pub(in crate::account) static ROW_STREAMS: std::cell::Cell<usize> =
        const { std::cell::Cell::new(0) };
    /// Rows per step while a row-content cache builds its row-hash table.
    pub(in crate::account) static ROW_HASH_CHUNK_FOR_TEST: std::cell::Cell<usize> =
        const { std::cell::Cell::new(16_384) };
}

#[cfg(test)]
mod tests;
