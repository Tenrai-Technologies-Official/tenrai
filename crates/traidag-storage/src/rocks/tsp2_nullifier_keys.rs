//! A derived, permanent key index for bounded private-wallet scans.

use super::{ApplicationColumn, ApplicationRecord, StoreError, TraiDagStore, schema};
use rocksdb::{Direction, IteratorMode, ReadOptions, WriteBatch};
use tenrai_primitives::Hash384;
use tenrai_traidag::tsp2::{Tsp2NoteNullifier, Tsp2NullifierKeyRootCheck};
use thiserror::Error;

mod backfill;
mod checkpoint;

pub(crate) const TSP2_NULLIFIER_KEYS_PREFIX: &[u8] = b"\0TRAI/TSP2/NFKEY/V1/";
pub(crate) const TSP2_NULLIFIER_KEYS_META_PREFIX: &[u8] = b"private/nullifier-keys/v1/";
pub(crate) const TSP2_NULLIFIER_KEYS_READY_KEY: &[u8] = b"private/nullifier-keys/v1/ready";
const BUILD_KEY: &[u8] = b"private/nullifier-keys/v1/build";
pub(crate) const TSP2_NULLIFIER_KEY_RECORD_BYTES: usize = TSP2_NULLIFIER_KEYS_PREFIX.len() + 48 + 8;
pub(crate) const TSP2_NULLIFIER_KEYS_READY_RECORD_BYTES: usize =
    TSP2_NULLIFIER_KEYS_READY_KEY.len() + 18;
pub const MAX_NULLIFIER_KEYS_PAGE: usize = 512;
const MAX_SCANNED_KEYS: usize = 4_096;

/// A page of public hashed keys. The cursor can advance across future keys even on an empty page.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct NullifierKeyPage {
    pub at_height: u64,
    pub keys: Vec<Hash384>,
    pub next: Option<Hash384>,
}

#[derive(Debug, Error)]
pub enum NullifierKeyIndexError {
    #[error(transparent)]
    Store(#[from] StoreError),
    #[error("the complete private nullifier key index is being built or is unavailable")]
    Unavailable,
    #[error("the private nullifier key index does not cover this finalized height")]
    HistoryNotHeld,
    #[error("the private nullifier key index is malformed")]
    Malformed,
    #[error("the private nullifier key index does not rebuild the certified set")]
    RootMismatch,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum NullifierKeyMaintenance {
    Ready,
    Building,
    Unavailable,
}

#[derive(Clone, Copy)]
struct Ready {
    floor: u64,
    through: u64,
}

impl Ready {
    fn encode(self) -> [u8; 18] {
        let mut bytes = [0; 18];
        bytes[..2].copy_from_slice(&1u16.to_be_bytes());
        bytes[2..10].copy_from_slice(&self.floor.to_be_bytes());
        bytes[10..].copy_from_slice(&self.through.to_be_bytes());
        bytes
    }

    fn decode(bytes: &[u8]) -> Result<Self, StoreError> {
        let bytes: &[u8; 18] = bytes.try_into().map_err(|_| StoreError::Corrupt)?;
        if bytes[..2] != 1u16.to_be_bytes() {
            return Err(StoreError::Corrupt);
        }
        let floor = u64::from_be_bytes(bytes[2..10].try_into().map_err(|_| StoreError::Corrupt)?);
        let through = u64::from_be_bytes(bytes[10..].try_into().map_err(|_| StoreError::Corrupt)?);
        if floor > through {
            return Err(StoreError::Corrupt);
        }
        Ok(Self { floor, through })
    }
}

pub(crate) fn snapshot_ready(height: u64) -> [u8; 18] {
    Ready {
        floor: height,
        through: height,
    }
    .encode()
}

pub(crate) fn index_key(key: Hash384) -> Vec<u8> {
    let mut bytes = TSP2_NULLIFIER_KEYS_PREFIX.to_vec();
    bytes.extend_from_slice(key.as_bytes());
    bytes
}

fn decode_key(bytes: &[u8]) -> Result<Hash384, StoreError> {
    if !bytes.starts_with(TSP2_NULLIFIER_KEYS_PREFIX) {
        return Err(StoreError::Corrupt);
    }
    let key = bytes[TSP2_NULLIFIER_KEYS_PREFIX.len()..]
        .try_into()
        .map_err(|_| StoreError::Corrupt)?;
    Ok(Hash384(key))
}

impl TraiDagStore {
    /// Called only after the certified transition and its application rows have been verified.
    /// A replay repairs missing derived records without producing unnecessary WAL writes.
    pub(super) fn stage_finalized_nullifier_keys(
        &self,
        batch: &mut WriteBatch,
        height: u64,
        records: &[ApplicationRecord],
    ) -> Result<usize, StoreError> {
        let column = self.cf(schema::CF_TSP2_NULLIFIER_KEYS)?;
        let mut writes = 0;
        for row in records
            .iter()
            .filter(|row| row.column() == ApplicationColumn::Tsp2Nullifier)
        {
            if row.key().len() != 9 || row.key()[..8] != height.to_be_bytes() {
                return Err(StoreError::Corrupt);
            }
            let raw = row.value().try_into().map_err(|_| StoreError::Corrupt)?;
            let nullifier =
                Tsp2NoteNullifier::from_hash384(Hash384(raw)).map_err(|_| StoreError::Corrupt)?;
            let key = index_key(Tsp2NullifierKeyRootCheck::key_of(nullifier));
            let old = self.db.get_cf(&column, &key)?;
            let mut valid_from = height;
            if let Some(old) = old {
                let old: [u8; 8] = old.as_slice().try_into().map_err(|_| StoreError::Corrupt)?;
                let old = u64::from_be_bytes(old);
                if old <= height {
                    continue;
                }
                valid_from = valid_from.min(old);
            }
            batch.put_cf(&column, key, valid_from.to_be_bytes());
            writes += 1;
        }
        let old = self.get_value(schema::CF_RETENTION, TSP2_NULLIFIER_KEYS_READY_KEY)?;
        let ready = old.as_deref().map(Ready::decode).transpose()?;
        let next = match ready {
            Some(ready) if ready.through >= height => Some(ready),
            Some(ready) if ready.through.checked_add(1) == Some(height) => Some(Ready {
                floor: ready.floor,
                through: height,
            }),
            None if height == 1 => Some(Ready {
                floor: 0,
                through: height,
            }),
            _ => None,
        };
        let next = next.map(Ready::encode);
        if old.as_deref() != next.as_ref().map(|bytes| bytes.as_slice()) {
            let meta = self.cf(schema::CF_RETENTION)?;
            match next {
                Some(bytes) => batch.put_cf(&meta, TSP2_NULLIFIER_KEYS_READY_KEY, bytes),
                None => batch.delete_cf(&meta, TSP2_NULLIFIER_KEYS_READY_KEY),
            }
            writes += 1;
        }
        Ok(writes)
    }

    pub fn private_nullifier_key_page(
        &self,
        at_height: u64,
        after: Option<Hash384>,
        limit: usize,
    ) -> Result<NullifierKeyPage, NullifierKeyIndexError> {
        if limit == 0 || limit > MAX_NULLIFIER_KEYS_PAGE {
            return Err(NullifierKeyIndexError::Malformed);
        }
        let view = self.read_view();
        let ready = self
            .get_value_uncached(
                schema::CF_RETENTION,
                TSP2_NULLIFIER_KEYS_READY_KEY,
                Some(&view),
            )?
            .ok_or(NullifierKeyIndexError::Unavailable)?;
        if self
            .get_value_uncached(schema::CF_RETENTION, BUILD_KEY, Some(&view))?
            .is_some()
        {
            return Err(NullifierKeyIndexError::Unavailable);
        }
        let ready = Ready::decode(&ready)?;
        if at_height < ready.floor || at_height > ready.through {
            return Err(NullifierKeyIndexError::HistoryNotHeld);
        }
        let start = index_key(after.unwrap_or(Hash384::ZERO));
        let column = self.cf(schema::CF_TSP2_NULLIFIER_KEYS)?;
        let mut reads = ReadOptions::default();
        reads.fill_cache(false);
        view.apply(&mut reads);
        let mut keys = Vec::with_capacity(limit);
        let mut scanned = 0;
        for entry in self.db.iterator_cf_opt(
            &column,
            reads,
            IteratorMode::From(&start, Direction::Forward),
        ) {
            let (key, value) = entry.map_err(StoreError::from)?;
            if !key.starts_with(TSP2_NULLIFIER_KEYS_PREFIX) {
                break;
            }
            let key = decode_key(&key)?;
            if after == Some(key) {
                continue;
            }
            let from: [u8; 8] = value.as_ref().try_into().map_err(|_| StoreError::Corrupt)?;
            scanned += 1;
            if u64::from_be_bytes(from) <= at_height {
                keys.push(key);
            }
            if scanned == MAX_SCANNED_KEYS || keys.len() == limit {
                return Ok(NullifierKeyPage {
                    at_height,
                    keys,
                    next: Some(key),
                });
            }
        }
        Ok(NullifierKeyPage {
            at_height,
            keys,
            next: None,
        })
    }
}

#[cfg(test)]
mod tests;
