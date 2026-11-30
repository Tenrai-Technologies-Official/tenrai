//! Scoped immutable request IDs recover either exact active originals or thin closed summaries.
use super::*;
use tenrai_wallet::Sent;
impl Journal<'_> {
    fn validate_stored_public_fence(
        &self,
        f: &PublicRequestFence,
        meta: &Metadata,
        id: &str,
    ) -> Result<()> {
        ensure!(
            f.role == "tenrai-native-public-request-v1"
                && f.archive == meta.id
                && f.account == self.account
                && f.request_id == id,
            "public request role/archive/account/ID changed"
        );
        hash(&f.fingerprint)?;
        ensure!(
            f.transactions.len() <= 64
                && f.transactions.len() == f.artifacts.len()
                && f.transactions.iter().collect::<BTreeSet<_>>().len() == f.transactions.len(),
            "invalid public request artifact count/order"
        );
        if let Some(rejected) = &f.budget_rejection {
            ensure!(
                f.transactions.is_empty()
                    && f.artifacts.is_empty()
                    && rejected.planned_fee_atoms > rejected.maximum_fee_atoms,
                "a terminal budget rejection cannot own a signed artifact"
            );
        }
        for h in f.transactions.iter().chain(&f.artifacts) {
            hash(h)?;
        }
        Ok(())
    }
    pub(super) fn validate_public_fence(
        &self,
        f: &PublicRequestFence,
        meta: &Metadata,
        id: &str,
        fingerprint: &str,
    ) -> Result<()> {
        self.validate_stored_public_fence(f, meta, id)?;
        ensure!(
            f.fingerprint == fingerprint,
            "public request fingerprint changed"
        );
        Ok(())
    }
    pub(crate) fn public_request(
        &self,
        id: &str,
        fingerprint: &str,
    ) -> Result<Option<PublicRequestFence>> {
        hash(fingerprint)?;
        let key = request_key(self.account, id)?;
        self.aux(&key, &[], &[], |_, meta, old| {
            let fence = old
                .map(|b| self.unseal::<PublicRequestFence>(&b, MAX_META))
                .transpose()?;
            if let Some(f) = &fence {
                self.validate_stored_public_fence(f, meta, id)?;
                if f.fingerprint != fingerprint {
                    return Ok((Err(crate::journal::RequestIntentMismatch.into()), None));
                }
            }
            Ok((Ok(fence), None))
        })?
    }
    pub(crate) fn inspect_public_request(
        &self,
        id: &str,
        fingerprint: &str,
        scope: &crate::journal::RequestScope,
    ) -> Result<(&'static str, usize)> {
        hash(fingerprint)?;
        let key = request_key(self.account, id)?;
        self.inspect_db(|db, meta| {
            if let Err(error) = scope.check_identity(
                &meta.id,
                self.account,
                tenrai_primitives::Hash384(*self.key.chain_id()),
            ) {
                return Ok(Err(error));
            }
            let Some(row) = request_index::lookup(db, &meta.root, &key)? else {
                return Ok(Ok(("missing", 0)));
            };
            let fence: PublicRequestFence =
                self.unseal(&request_index::row(db, &key, &row)?, MAX_META)?;
            self.validate_stored_public_fence(&fence, &meta, id)?;
            if fence.fingerprint != fingerprint {
                return Ok(Err(crate::journal::RequestIntentMismatch.into()));
            }
            let status = if fence.budget_rejection.is_some() {
                ("budget_rejected", 0)
            } else if fence.transactions.is_empty() {
                ("empty", 0)
            } else {
                let rows = self.read_public_records(db, &meta, &fence)?;
                ("archived", rows.len())
            };
            Ok(Ok(status))
        })?
    }
    pub(crate) fn public_request_recovery(
        &self,
        id: &str,
        fingerprint: &str,
    ) -> Result<Option<Vec<PublicRecovery>>> {
        hash(fingerprint)?;
        let key = request_key(self.account, id)?;
        self.aux(&key, &[], &[], |db, meta, old| {
            let Some(bytes) = old else {
                return Ok((None, None));
            };
            let fence: PublicRequestFence = self.unseal(&bytes, MAX_META)?;
            self.validate_public_fence(&fence, meta, id, fingerprint)?;
            ensure!(
                fence.budget_rejection.is_none(),
                "this request is permanently closed without signing"
            );
            Ok((Some(self.read_public_records(db, meta, &fence)?), None))
        })
    }
    fn read_public_records(
        &self,
        db: &rusqlite::Connection,
        meta: &Metadata,
        fence: &PublicRequestFence,
    ) -> Result<Vec<PublicRecovery>> {
        let mut rows = Vec::with_capacity(fence.transactions.len());
        for (txid, artifact) in fence.transactions.iter().zip(&fence.artifacts) {
            if let Some(receipt) = self.closed_public_record(db, meta, txid, artifact)? {
                ensure!(
                    receipt.account == self.account,
                    "closed request belongs to another account"
                );
                if receipt.outcome == ClosedOutcome::Unknown {
                    let original =
                        Sent::from_request_artifact(&self.load_public_blob(db, artifact)?)?;
                    receipt.matches(&original)?;
                }
                rows.push(PublicRecovery::Closed(receipt));
            } else {
                ensure!(
                    meta.public_active.binary_search(artifact).is_ok(),
                    "original request lost its authenticated active owner"
                );
                let original = Sent::from_request_artifact(&self.load_public_blob(db, artifact)?)?;
                ensure!(
                    original.account == self.account && original.transaction_id.to_hex() == *txid,
                    "request original identity changed"
                );
                rows.push(PublicRecovery::Active(original));
            }
        }
        Ok(rows)
    }
    /// Bind the semantic intent before planning. Existing nonempty prefixes can never be erased.
    pub(crate) fn bind_public_request(
        &self,
        id: &str,
        fingerprint: &str,
        empty: &[Sent],
    ) -> Result<PublicRequestFence> {
        ensure!(
            empty.is_empty(),
            "bind the intent empty; append canonical originals atomically afterward"
        );
        hash(fingerprint)?;
        let key = request_key(self.account, id)?;
        self.aux(&key, &[], &[], |_, meta, old| {
            if let Some(bytes) = old {
                let previous: PublicRequestFence = self.unseal(&bytes, MAX_META)?;
                self.validate_public_fence(&previous, meta, id, fingerprint)?;
                return Ok((previous, None));
            }
            let fence = PublicRequestFence {
                role: "tenrai-native-public-request-v1".into(),
                archive: meta.id.clone(),
                request_id: id.into(),
                account: self.account,
                fingerprint: fingerprint.into(),
                transactions: Vec::new(),
                artifacts: Vec::new(),
                budget_rejection: None,
            };
            Ok((fence.clone(), Some(self.seal(&fence, MAX_META)?)))
        })
    }
    /// Only new originals are supplied. An exact already-committed contiguous batch is idempotent;
    /// a reordered/changed artifact or a failed prefix can never become another payment.
    pub(crate) fn append_public_request(
        &self,
        id: &str,
        fingerprint: &str,
        sent: &[Sent],
    ) -> Result<PublicRequestFence> {
        ensure!(
            !sent.is_empty() && sent.len() <= 64,
            "append 1..64 canonical originals"
        );
        hash(fingerprint)?;
        let key = request_key(self.account, id)?;
        let mut transactions = Vec::new();
        let mut artifacts = Vec::new();
        let mut blobs = Vec::new();
        for original in sent {
            ensure!(
                original.account == self.account
                    && original.chain_id == tenrai_primitives::Hash384(*self.key.chain_id()),
                "appended artifact belongs to another account/chain"
            );
            let raw = original.request_artifact()?;
            ensure!(raw.len() <= MAX_FRAME, "public artifact is oversized");
            let hash = digest(b"TRAI/WALLET/PUBLIC-ARTIFACT", &raw);
            transactions.push(original.transaction_id.to_hex());
            artifacts.push(hash.clone());
            blobs.push((hash, self.key.seal(&raw, &mut OsRng)?));
        }
        ensure!(
            transactions.iter().collect::<BTreeSet<_>>().len() == transactions.len(),
            "duplicate appended transaction identity"
        );
        self.aux(&key, &blobs, &[], |db, meta, old| {
            let mut fence: PublicRequestFence = self.unseal(
                &old.ok_or_else(|| {
                    anyhow!("bind the immutable request intent before appending originals")
                })?,
                MAX_META,
            )?;
            self.validate_public_fence(&fence, meta, id, fingerprint)?;
            ensure!(
                fence.budget_rejection.is_none(),
                "a never-signed terminal request cannot append an original"
            );
            let start = fence
                .artifacts
                .iter()
                .position(|h| *h == artifacts[0])
                .unwrap_or(fence.artifacts.len());
            let matched = (fence.artifacts.len() - start).min(artifacts.len());
            ensure!(
                fence.artifacts[start..start + matched] == artifacts[..matched]
                    && fence.transactions[start..start + matched] == transactions[..matched],
                "appended original batch reorders or replaces its committed prefix"
            );
            if matched == artifacts.len() {
                return Ok((fence, None));
            }
            ensure!(
                start + matched == fence.artifacts.len()
                    && fence.artifacts.len() + artifacts.len() - matched <= 64,
                "new originals are not a bounded suffix"
            );
            for (txid, artifact) in fence.transactions.iter().zip(&fence.artifacts) {
                if let Some(closed) = self.closed_public_record(db, meta, txid, artifact)? {
                    ensure!(
                        matches!(closed.outcome, ClosedOutcome::Finalized { .. }),
                        "unknown/failed original prefix cannot prepare another payment"
                    );
                }
            }
            for (txid, artifact) in transactions[matched..].iter().zip(&artifacts[matched..]) {
                ensure!(
                    !fence.transactions.contains(txid) && !fence.artifacts.contains(artifact),
                    "new suffix aliases an already committed original"
                );
            }
            self.activate_public(db, meta, sent, true)?;
            fence
                .transactions
                .extend_from_slice(&transactions[matched..]);
            fence.artifacts.extend_from_slice(&artifacts[matched..]);
            Ok((fence.clone(), Some(self.seal(&fence, MAX_META)?)))
        })
    }
}
