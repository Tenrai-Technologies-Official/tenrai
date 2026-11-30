//! Thin authenticated terminal receipts; only unresolved UNKNOWN keeps its original wire.
use super::*;
use tenrai_wallet::{PublicClosureOutcome, Sent};

#[derive(Debug)]
pub(crate) struct UnknownPublicArchiveFull;

impl std::fmt::Display for UnknownPublicArchiveFull {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("the unknown public artifact archive is full")
    }
}

impl std::error::Error for UnknownPublicArchiveFull {}

fn closure(txid: &str) -> Result<String> {
    Ok(digest(
        b"TRAI/WALLET/PUBLIC-CLOSED-KEY",
        hash(txid)?.as_bytes(),
    ))
}
impl Journal<'_> {
    pub(super) fn aux<T>(
        &self,
        key: &str,
        blobs: &[(String, Vec<u8>)],
        retire: &[String],
        action: impl FnOnce(
            &mut rusqlite::Connection,
            &mut Metadata,
            Option<Vec<u8>>,
        ) -> Result<(T, Option<Vec<u8>>)>,
    ) -> Result<T> {
        self.with_db(|db,mut meta|{
            let before=meta.clone();
            let previous=request_index::lookup(db,&meta.root,key)?.map(|h|request_index::row(db,key,&h)).transpose()?;
            let(answer,write)=action(db,&mut meta,previous)?;
            if let Some(sealed)=write {
                meta.generation=meta.generation.checked_add(1).ok_or_else(||anyhow!("operational journal generation exhausted"))?;meta.validate()?;
                let bytes=blobs.iter().try_fold(0usize,|n,(_,b)|n.checked_add(b.len())).ok_or_else(||anyhow!("artifact byte budget overflow"))?;
                self.write_headroom(bytes)?;self.prepare_journal()?;
                let tx=db.transaction_with_behavior(TransactionBehavior::Immediate)?;
                self.expect_metadata(&tx,&before)?;
                self.store_public_blobs(&tx,&meta,blobs)?;
                tx.execute("INSERT INTO private_requests(key,sealed,frame) VALUES(?1,?2,NULL) ON CONFLICT(key) DO UPDATE SET sealed=excluded.sealed",params![key,sealed])?;
                meta.root=Some(request_index::insert(&tx,&meta.root,key,&digest(b"TRAI/WALLET/PRIVATE-RECEIPT",&sealed))?);
                for hash in retire {if !meta.public_active.contains(hash)&&!meta.unknown_public.contains(hash){tx.execute("DELETE FROM private_artifacts WHERE hash=?1",[hash])?;}}
                tx.execute("UPDATE private_journal_meta SET sealed=?1 WHERE id=1",[self.seal(&meta,MAX_GLOBAL)?])?;
                tx.commit()?;self.acknowledge(&meta)?;
            }Ok(answer)
        })
    }
    pub(super) fn decode_public_blob(&self, hash: &str, sealed: &[u8]) -> Result<Vec<u8>> {
        ensure!(
            sealed.len() <= MAX_FRAME + 256,
            "public artifact ciphertext is oversized"
        );
        let raw = self.key.open(sealed)?.to_vec();
        ensure!(
            raw.len() <= MAX_FRAME && digest(b"TRAI/WALLET/PUBLIC-ARTIFACT", &raw) == hash,
            "public artifact differs from its authenticated commitment"
        );
        let sent = Sent::from_request_artifact(&raw)?;
        ensure!(
            sent.chain_id == tenrai_primitives::Hash384(*self.key.chain_id())
                && sent.account < 1 << 31,
            "public artifact belongs to another chain or invalid account"
        );
        Ok(raw)
    }
    pub(super) fn load_public_blob(
        &self,
        db: &rusqlite::Connection,
        hash: &str,
    ) -> Result<Vec<u8>> {
        let sealed: Vec<u8> = db.query_row(
            "SELECT sealed FROM private_artifacts WHERE hash=?1",
            [hash],
            |r| r.get(0),
        )?;
        self.decode_public_blob(hash, &sealed)
    }
    fn validate_closed(
        &self,
        meta: &Metadata,
        row: &PublicClosedReceipt,
        txid: &str,
        artifact: &str,
    ) -> Result<()> {
        ensure!(
            row.role == "tenrai-native-public-closed-v1"
                && row.archive == meta.id
                && row.transaction_id == txid
                && row.artifact_hash == artifact
                && row.chain_id == tenrai_primitives::Hash384(*self.key.chain_id()).to_hex()
                && row.account < 1 << 31,
            "closed public summary identity differs from its authenticated original"
        );
        hash(&row.artifact_hash)?;
        hash(&row.transaction_id)?;
        let head = tenrai_traidag::FinalizedHead::decode_record(&row.head)?;
        ensure!(
            head.chain_id().to_hex() == row.chain_id
                && row.spends.len() <= 8
                && row.change.len() <= 8,
            "invalid public closed summary bounds"
        );
        match row.outcome {
            ClosedOutcome::Finalized { height } => ensure!(
                height > 0 && height <= head.height() && height <= row.valid_until,
                "invalid finalized summary height"
            ),
            _ => ensure!(
                head.height() > row.valid_until,
                "unknown/unused summary does not cover signed expiry"
            ),
        }
        Ok(())
    }
    pub(super) fn closed_public_record(
        &self,
        db: &rusqlite::Connection,
        meta: &Metadata,
        txid: &str,
        artifact: &str,
    ) -> Result<Option<PublicClosedReceipt>> {
        let key = closure(txid)?;
        let Some(value) = request_index::lookup(db, &meta.root, &key)? else {
            return Ok(None);
        };
        let row: PublicClosedReceipt =
            self.unseal(&request_index::row(db, &key, &value)?, MAX_META)?;
        self.validate_closed(meta, &row, txid, artifact)?;
        Ok(Some(row))
    }
    pub(super) fn closed_public_outcome(
        &self,
        db: &rusqlite::Connection,
        meta: &Metadata,
        sent: &Sent,
    ) -> Result<Option<ClosedOutcome>> {
        let row = self.closed_public_record(
            db,
            meta,
            &sent.transaction_id.to_hex(),
            &digest(b"TRAI/WALLET/PUBLIC-ARTIFACT", &sent.request_artifact()?),
        )?;
        if let Some(row) = &row {
            row.matches(sent)?;
        }
        Ok(row.map(|r| r.outcome))
    }
    pub(crate) fn public_closed(&self, sent: &Sent) -> Result<Option<PublicClosedReceipt>> {
        ensure!(
            sent.account == self.account,
            "public closure belongs to another account scope"
        );
        let artifact = digest(b"TRAI/WALLET/PUBLIC-ARTIFACT", &sent.request_artifact()?);
        self.with_db(|db, meta| {
            let row =
                self.closed_public_record(db, &meta, &sent.transaction_id.to_hex(), &artifact)?;
            if let Some(row) = &row {
                row.matches(sent)?;
            }
            Ok(row)
        })
    }
    #[cfg(test)]
    pub(crate) fn public_original(&self, receipt: &PublicClosedReceipt) -> Result<Option<Sent>> {
        self.with_db(|db, meta| {
            let row = self
                .closed_public_record(db, &meta, &receipt.transaction_id, &receipt.artifact_hash)?
                .ok_or_else(|| anyhow!("original closed receipt is absent"))?;
            ensure!(
                row == *receipt && row.account == self.account,
                "closed receipt changed before forensic lookup"
            );
            if row.outcome != ClosedOutcome::Unknown {
                return Ok(None);
            }
            let sent =
                Sent::from_request_artifact(&self.load_public_blob(db, &row.artifact_hash)?)?;
            row.matches(&sent)?;
            Ok(Some(sent))
        })
    }
    pub(crate) fn close_public(
        &self,
        sent: &Sent,
        proof: &tenrai_wallet::VerifiedPublicClosure,
    ) -> Result<PublicClosedReceipt> {
        ensure!(
            proof.sent() == sent
                && sent.account == self.account
                && sent.chain_id == tenrai_primitives::Hash384(*self.key.chain_id()),
            "public closure capability belongs to another exact artifact/account/chain"
        );
        let outcome = match proof.outcome() {
            PublicClosureOutcome::Finalized { height } => ClosedOutcome::Finalized { height },
            PublicClosureOutcome::ExpiredUnused => ClosedOutcome::ExpiredUnused,
            PublicClosureOutcome::Unknown => ClosedOutcome::Unknown,
        };
        let artifact = sent.request_artifact()?;
        let hash = digest(b"TRAI/WALLET/PUBLIC-ARTIFACT", &artifact);
        let key = closure(&sent.transaction_id.to_hex())?;
        self.aux(
            &key,
            &[],
            std::slice::from_ref(&hash),
            |_, meta, previous| {
                if let Some(previous) = previous {
                    let old: PublicClosedReceipt = self.unseal(&previous, MAX_META)?;
                    self.validate_closed(meta, &old, &sent.transaction_id.to_hex(), &hash)?;
                    old.matches(sent)?;
                    if old.outcome != ClosedOutcome::Unknown || outcome == ClosedOutcome::Unknown {
                        return Ok((Ok(old), None));
                    }
                } else {
                    ensure!(
                        meta.public_active.binary_search(&hash).is_ok(),
                        "public artifact has no durable active reservation"
                    );
                }
                if outcome == ClosedOutcome::Unknown {
                    if let Err(index) = meta.unknown_public.binary_search(&hash) {
                        if meta.unknown_public.len() >= MAX_UNKNOWN_PUBLIC {
                            return Ok((Err(UnknownPublicArchiveFull), None));
                        }
                        meta.unknown_public.insert(index, hash.clone());
                    }
                } else {
                    meta.unknown_public.retain(|key| *key != hash);
                }
                meta.public_active.retain(|key| *key != hash);
                let floor = match outcome {
                    ClosedOutcome::Finalized { height } => height,
                    ClosedOutcome::Unknown => proof.head().height(),
                    ClosedOutcome::ExpiredUnused => 0,
                };
                meta.public_spend_floor = meta.public_spend_floor.max(floor);
                let row = PublicClosedReceipt::from_original(
                    meta.id.clone(),
                    sent,
                    proof.head().encode().to_vec(),
                    outcome,
                )?;
                self.validate_closed(meta, &row, &row.transaction_id, &hash)?;
                let sealed = self.seal(&row, MAX_META)?;
                Ok((Ok(row), Some(sealed)))
            },
        )?
        .map_err(Into::into)
    }
}
