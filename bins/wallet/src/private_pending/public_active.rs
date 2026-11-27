//! One global public/ENTER reservation authority across every HD account in this vault.
use super::*;
use rusqlite::{Connection, OptionalExtension};
use std::collections::BTreeMap;
use tenrai_wallet::Sent;
impl Journal<'_> {
    pub(super) fn store_public_blobs(
        &self,
        db: &Connection,
        meta: &Metadata,
        blobs: &[(String, Vec<u8>)],
    ) -> Result<()> {
        for (hash, sealed) in blobs {
            if !meta.public_active.contains(hash) && !meta.unknown_public.contains(hash) {
                continue;
            }
            let old: Option<Vec<u8>> = db
                .query_row(
                    "SELECT sealed FROM private_artifacts WHERE hash=?1",
                    [hash],
                    |r| r.get(0),
                )
                .optional()?;
            if let Some(old) = old {
                self.decode_public_blob(hash, &old)?;
            } else {
                db.execute(
                    "INSERT INTO private_artifacts(hash,sealed) VALUES(?1,?2)",
                    params![hash, sealed],
                )?;
            }
        }
        Ok(())
    }
    /// The active artifact set is global: scoped accounts may share a conditional spend lock.
    pub(crate) fn public_pending(&self) -> Result<Vec<Sent>> {
        self.with_db(|db, meta| {
            let mut rows = Vec::with_capacity(meta.public_active.len());
            for key in &meta.public_active {
                rows.push(Sent::from_request_artifact(
                    &self.load_public_blob(db, key)?,
                )?);
            }
            self.validate_global_public(db, &meta, &rows)?;
            Ok(rows)
        })
    }
    fn private_public_points(
        &self,
        db: &Connection,
        meta: &Metadata,
    ) -> Result<BTreeSet<OutPoint>> {
        let mut points = BTreeSet::new();
        for key in &meta.active {
            let value = request_index::lookup(db, &meta.root, key)?
                .ok_or_else(|| anyhow!("private owner intent is absent"))?;
            let entry = self.decode_entry_any(key, &request_index::row(db, key, &value)?, meta)?;
            for input in &entry.public {
                ensure!(
                    points.insert(input.point()?),
                    "two private owners reserve one transparent output"
                );
            }
        }
        Ok(points)
    }
    fn validate_global_public(
        &self,
        db: &Connection,
        meta: &Metadata,
        sent: &[Sent],
    ) -> Result<()> {
        let private = self.private_public_points(db, meta)?;
        let mut points = BTreeSet::new();
        let mut ids = BTreeSet::new();
        for original in sent {
            ensure!(
                ids.insert(original.transaction_id)
                    && self.closed_public_outcome(db, meta, original)?.is_none(),
                "global public active set repeats or reactivates a closed transaction"
            );
            for point in &original.spends {
                ensure!(
                    points.insert(*point) && !private.contains(point),
                    "global active owners reserve one output twice"
                );
            }
        }
        Ok(())
    }
    pub(super) fn activate_public(
        &self,
        db: &Connection,
        meta: &mut Metadata,
        sent: &[Sent],
        allow_closed_prefix: bool,
    ) -> Result<()> {
        ensure!(
            sent.len() <= 64,
            "one public reservation batch exceeds 64 canonical artifacts"
        );
        let private = self.private_public_points(db, meta)?;
        let mut points = BTreeMap::new();
        let mut owners = BTreeMap::new();
        for hash in &meta.public_active {
            let original = Sent::from_request_artifact(&self.load_public_blob(db, hash)?)?;
            ensure!(
                self.closed_public_outcome(db, meta, &original)?.is_none()
                    && owners
                        .insert(original.transaction_id, hash.clone())
                        .is_none(),
                "invalid global public owner identity"
            );
            for point in original.spends {
                ensure!(
                    !private.contains(&point) && points.insert(point, hash.clone()).is_none(),
                    "conflicting stored public/private source owners"
                );
            }
        }
        let mut failed_prefix = false;
        let mut executable = false;
        for original in sent {
            ensure!(
                original.chain_id == tenrai_primitives::Hash384(*self.key.chain_id())
                    && original.account == self.account,
                "public reservation belongs to another scoped account or chain"
            );
            let hash = digest(
                b"TRAI/WALLET/PUBLIC-ARTIFACT",
                &original.request_artifact()?,
            );
            if let Some(outcome) = self.closed_public_outcome(db, meta, original)? {
                ensure!(
                    allow_closed_prefix,
                    "closed original public artifact cannot be resubmitted"
                );
                failed_prefix |= !matches!(outcome, ClosedOutcome::Finalized { .. });
                continue;
            }
            executable = true;
            ensure!(
                owners
                    .get(&original.transaction_id)
                    .is_none_or(|owner| *owner == hash),
                "another account/artifact already owns this transaction identity"
            );
            let mut unique = BTreeSet::new();
            for point in &original.spends {
                ensure!(
                    unique.insert(*point)
                        && !private.contains(point)
                        && points.get(point).is_none_or(|owner| *owner == hash),
                    "another public/private intent owns this transparent input"
                );
                points.insert(*point, hash.clone());
            }
            owners.insert(original.transaction_id, hash.clone());
            if meta.public_active.binary_search(&hash).is_err() {
                meta.public_active.push(hash);
                meta.public_active.sort_unstable();
            }
        }
        ensure!(
            !(failed_prefix && executable),
            "a failed or unknown original request prefix cannot prepare another payment"
        );
        ensure!(
            meta.public_active.len() <= 1024,
            "1024 public artifacts remain unresolved; resolve original requests before preparing more"
        );
        Ok(())
    }
    /// No-RID originals reserve here. RID callers use bind_public_request, which performs this
    /// same reservation and ordered fingerprint/artifact append in one physical transaction.
    pub(crate) fn reserve_public(&self, sent: &[Sent]) -> Result<()> {
        ensure!(
            sent.len() <= 64,
            "one public reservation batch exceeds 64 artifacts"
        );
        let mut blobs = Vec::with_capacity(sent.len());
        for original in sent {
            let raw = original.request_artifact()?;
            ensure!(raw.len() <= MAX_FRAME, "public artifact is oversized");
            blobs.push((
                digest(b"TRAI/WALLET/PUBLIC-ARTIFACT", &raw),
                self.key.seal(&raw, &mut OsRng)?,
            ));
        }
        self.with_db(|db, mut meta| {
            let before = meta.clone();
            self.activate_public(db, &mut meta, sent, false)?;
            meta.validate()?;
            let bytes = blobs
                .iter()
                .try_fold(0usize, |sum, (_, b)| sum.checked_add(b.len()))
                .ok_or_else(|| anyhow!("public artifact byte budget overflow"))?;
            self.write_headroom(bytes)?;
            self.prepare_journal()?;
            let tx = db.transaction_with_behavior(TransactionBehavior::Immediate)?;
            self.expect_metadata(&tx, &before)?;
            self.store_public_blobs(&tx, &meta, &blobs)?;
            meta.generation = meta
                .generation
                .checked_add(1)
                .ok_or_else(|| anyhow!("operational journal generation exhausted"))?;
            tx.execute(
                "UPDATE private_journal_meta SET sealed=?1 WHERE id=1",
                [self.seal(&meta, MAX_GLOBAL)?],
            )?;
            tx.commit()?;
            self.acknowledge(&meta)
        })
    }
}
