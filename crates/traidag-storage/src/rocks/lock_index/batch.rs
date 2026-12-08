use super::*;

type Snapshot<'a> = rocksdb::SnapshotWithThreadMode<'a, rocksdb::DB>;
/// These are current-index reads, bounded independently of the history retained.
const MAX_LOCK_BATCH: usize = 64;

impl TraiDagStore {
    /// Every balance, including zero balances, is read at one common index head.
    pub fn lock_balance_batch(
        &self,
        locks: &[SpendLock],
    ) -> Result<(Option<LockIndexHead>, Vec<LockBalance>), LockIndexError> {
        self.require_address_index()?;
        check_batch(locks)?;
        self.lock_balances_at(&self.db.snapshot(), locks)
    }

    /// Bounded initial UTXO pages for all locks at one common index head.
    pub fn lock_utxo_batch(
        &self,
        locks: &[SpendLock],
        limit: usize,
    ) -> Result<(Option<LockIndexHead>, Vec<LockPage<UtxoRecord>>), LockIndexError> {
        self.require_address_index()?;
        check_batch(locks)?;
        if limit == 0 || limit > MAX_LOCK_INDEX_PAGE {
            return Err(LockIndexError::PageLimit);
        }
        self.lock_utxo_batch_at(&self.db.snapshot(), locks, limit)
    }

    fn lock_balances_at(
        &self,
        snapshot: &Snapshot<'_>,
        locks: &[SpendLock],
    ) -> Result<(Option<LockIndexHead>, Vec<LockBalance>), LockIndexError> {
        let meta = self.cf(schema::CF_INDEX_META)?;
        let head = snapshot
            .get_cf(&meta, HEAD_KEY)?
            .map(|bytes| decode_head(&bytes))
            .transpose()?;
        let mut balances = Vec::with_capacity(locks.len());
        for lock in locks {
            balances.push(
                snapshot
                    .get_cf(&meta, balance_key(*lock))?
                    .map(|bytes| decode_balance(&bytes))
                    .transpose()?
                    .unwrap_or_default(),
            );
        }
        Ok((head, balances))
    }

    fn lock_utxo_batch_at(
        &self,
        snapshot: &Snapshot<'_>,
        locks: &[SpendLock],
        limit: usize,
    ) -> Result<(Option<LockIndexHead>, Vec<LockPage<UtxoRecord>>), LockIndexError> {
        let head = snapshot
            .get_cf(&self.cf(schema::CF_INDEX_META)?, HEAD_KEY)?
            .map(|bytes| decode_head(&bytes))
            .transpose()?;
        let column = self.cf(schema::CF_UTXO_BY_LOCK)?;
        let mut pages = Vec::with_capacity(locks.len());
        for lock in locks {
            let mut page = LockPage {
                head,
                items: Vec::with_capacity(limit),
                more: false,
            };
            for entry in snapshot.iterator_cf(
                &column,
                IteratorMode::From(lock.as_bytes(), Direction::Forward),
            ) {
                let (key, value) = entry?;
                if !key.starts_with(lock.as_bytes()) {
                    break;
                }
                let record = decode_utxo(*lock, &key, &value)?;
                if page.items.len() == limit {
                    page.more = true;
                    break;
                }
                page.items.push(record);
            }
            pages.push(page);
        }
        Ok((head, pages))
    }
}

fn check_batch(locks: &[SpendLock]) -> Result<(), LockIndexError> {
    if locks.is_empty() || locks.len() > MAX_LOCK_BATCH {
        Err(LockIndexError::PageLimit)
    } else {
        Ok(())
    }
}

#[cfg(test)]
#[path = "../tests/state/lock_index/batch.rs"]
mod tests;
