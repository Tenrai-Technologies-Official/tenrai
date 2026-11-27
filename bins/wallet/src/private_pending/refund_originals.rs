//! Refund-only replacement authority. Ordinary compound requests remain Finalized-only.
use super::*;
use tenrai_wallet::{Sent, SignedRefundWatchRecord, Wallet};

impl Journal<'_> {
    pub(crate) fn check_refund_owner(
        &self,
        job: &SignedRefundWatchRecord,
        trust: TrustedGenesisFinalityBundle,
        wallet: &Wallet,
    ) -> Result<()> {
        job.verify()?;
        crate::refund_watch::authority::rules(job, trust)?;
        let intent = job.intent();
        ensure!(
            intent.chain_id.as_bytes() == self.key.chain_id()
                && trust.descriptor().genesis_id().as_bytes() == self.key.genesis_id()
                && intent.path.account() == self.account
                && wallet.lock_at(intent.path)? == intent.destination()?,
            "refund owner/trusted Genesis differs from the operational journal scope"
        );
        // Authenticate the operational key to authorize the refund journal.
        // A caller's signature cannot establish ownership of another wallet's journal.
        let owned = wallet.operations_key(intent.chain_id, trust.descriptor().genesis_id())?;
        let challenge = b"TRAI/WALLET/REFUND-OWNED-JOURNAL/V1";
        let sealed = owned.seal(challenge, &mut OsRng)?;
        ensure!(
            self.key.open(&sealed)?.as_slice() == challenge,
            "refund wallet does not own this operational journal"
        );
        Ok(())
    }

    /// Capture exactly one owner-signed original. All mutable authority checks and the new
    /// active claim share one SQLite transaction, root and external durable acknowledgement.
    pub(crate) fn append_refund_original(
        &self,
        job: &SignedRefundWatchRecord,
        trust: TrustedGenesisFinalityBundle,
        wallet: &Wallet,
    ) -> Result<()> {
        self.check_refund_owner(job, trust, wallet)?;
        let intent = job.intent();
        let actual = usize::from(job.record().attempt());
        ensure!(
            actual > 0 && actual <= usize::from(tenrai_wallet::MAX_REFUND_WATCH_ATTEMPTS),
            "refund original exceeds its signed attempt budget"
        );
        let sent = crate::refund_watch::authority::prepared(job)?;
        let from = job
            .pending_transaction()?
            .expect("verified prepared original")
            .body()
            .valid_from_height();
        let bytes = sent.request_artifact()?;
        ensure!(bytes.len() <= MAX_FRAME, "refund artifact is oversized");
        let artifact = digest(b"TRAI/WALLET/PUBLIC-ARTIFACT", &bytes);
        let sealed_original = self.key.seal(&bytes, &mut OsRng)?;
        let transaction = sent.transaction_id.to_hex();
        let id = crate::refund_watch::authority::request(intent);
        let fingerprint = job.intent_id().to_hex();
        let key = request_key(self.account, &id)?;
        self.with_db(|db, mut meta| {
            let before = meta.clone();
            self.write_headroom(sealed_original.len())?;
            self.prepare_journal()?;
            let tx = db.transaction_with_behavior(TransactionBehavior::Immediate)?;
            self.expect_metadata(&tx, &before)?;
            let commitment = request_index::lookup(&tx, &meta.root, &key)?
                .ok_or_else(|| anyhow!("refund intent has no bound immutable request"))?;
            let mut fence: PublicRequestFence =
                self.unseal(&request_index::row(&tx, &key, &commitment)?, MAX_META)?;
            self.validate_public_fence(&fence, &meta, &id, &fingerprint)?;
            ensure!(
                fence.budget_rejection.is_none()
                    && fence.transactions.len()
                        <= usize::from(tenrai_wallet::MAX_REFUND_WATCH_ATTEMPTS),
                "refund request is terminal or exceeds its immutable attempt budget"
            );
            if actual <= fence.transactions.len() {
                ensure!(
                    fence.transactions[actual - 1] == transaction
                        && fence.artifacts[actual - 1] == artifact,
                    "refund attempt aliases another immutable original"
                );
                if let Some(closed) =
                    self.closed_public_record(&tx, &meta, &transaction, &artifact)?
                {
                    closed.matches(&sent)?;
                } else {
                    ensure!(
                        meta.public_active.binary_search(&artifact).is_ok()
                            && Sent::from_request_artifact(
                                &self.load_public_blob(&tx, &artifact)?
                            )? == sent,
                        "refund original lost its exact active reservation"
                    );
                }
                return Ok(());
            }
            ensure!(
                actual == fence.transactions.len() + 1
                    && !fence.transactions.contains(&transaction)
                    && !fence.artifacts.contains(&artifact),
                "refund checkpoint skips or aliases its immutable original sequence"
            );
            if let Some(stop) = self.refund_stop_at(&tx, &meta, job.intent_id())? {
                ensure!(
                    usize::from(stop.attempt) == actual
                        && stop.transaction.as_deref() == Some(transaction.as_str()),
                    "owner cancellation forbids a new automatic refund original"
                );
            }
            for (txid, hash) in fence.transactions.iter().zip(&fence.artifacts) {
                let previous = self
                    .closed_public_record(&tx, &meta, txid, hash)?
                    .ok_or_else(|| anyhow!("previous refund original remains active"))?;
                ensure!(
                    previous.outcome == ClosedOutcome::ExpiredUnused
                        && previous.kind == crate::refund_watch::KIND
                        && previous.account == self.account
                        && previous.chain_id == intent.chain_id.to_hex()
                        && previous.frame_id.is_none()
                        && previous.change.is_empty()
                        && previous.spends.len() == 1
                        && previous.spends[0].transaction_id
                            == intent.outpoint.transaction_id.to_hex()
                        && previous.spends[0].output_index == intent.outpoint.output_index
                        && previous.sent.checked_add(previous.fee) == Some(intent.amount)
                        && previous.fee <= intent.max_fee
                        && from > previous.valid_until,
                    "replacement requires exact QC-unused, nonoverlapping originals of this refund"
                );
            }
            // Only the new original is activated. Thin closed predecessors never regain claims.
            self.activate_public(&tx, &mut meta, std::slice::from_ref(&sent), false)?;
            fence.transactions.push(transaction.clone());
            fence.artifacts.push(artifact.clone());
            let sealed = self.seal(&fence, MAX_META)?;
            self.store_public_blobs(&tx, &meta, &[(artifact.clone(), sealed_original)])?;
            tx.execute(
                "UPDATE private_requests SET sealed=?1 WHERE key=?2",
                params![sealed, key],
            )?;
            meta.root = Some(request_index::insert(
                &tx,
                &meta.root,
                &key,
                &digest(b"TRAI/WALLET/PRIVATE-RECEIPT", &sealed),
            )?);
            meta.generation = meta
                .generation
                .checked_add(1)
                .ok_or_else(|| anyhow!("operational journal generation exhausted"))?;
            meta.validate()?;
            tx.execute(
                "UPDATE private_journal_meta SET sealed=?1 WHERE id=1",
                [self.seal(&meta, MAX_GLOBAL)?],
            )?;
            tx.commit()?;
            self.acknowledge(&meta)?;
            Ok(())
        })
    }

    #[cfg(test)]
    pub(crate) fn fail_next_refund_ack(&self) {
        self.marker_failure
            .store(true, std::sync::atomic::Ordering::Release);
    }
}
