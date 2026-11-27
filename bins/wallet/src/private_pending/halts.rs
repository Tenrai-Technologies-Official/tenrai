//! Only a genuine authenticated QC contradiction may permanently halt wallet operations.
use super::*;
impl Journal<'_> {
    pub(crate) fn record_public_conflict(
        &self,
        proof: &tenrai_wallet::VerifiedPublicConflict,
    ) -> Result<()> {
        ensure!(
            proof.chain_id() == tenrai_primitives::Hash384(*self.key.chain_id())
                && proof.genesis_id() == tenrai_primitives::Hash384(*self.key.genesis_id()),
            "conflict evidence belongs to another trusted chain/Genesis"
        );
        let halt = PublicHalt {
            chain_id: proof.chain_id().to_hex(),
            genesis_id: proof.genesis_id().to_hex(),
            accepted: proof.accepted().encode().to_vec(),
            conflicting: proof.conflicting().encode().to_vec(),
        };
        self.with_db_mode(true, |db, mut meta| {
            let before = meta.clone();
            if let Some(previous) = &meta.halt {
                ensure!(
                    previous == &halt,
                    "this journal is already halted by another genuine contradiction"
                );
                return Ok(());
            }
            meta.halt = Some(halt);
            meta.generation = meta
                .generation
                .checked_add(1)
                .ok_or_else(|| anyhow!("operational generation exhausted"))?;
            self.prepare_journal()?;
            let tx = db.transaction_with_behavior(TransactionBehavior::Immediate)?;
            self.expect_metadata(&tx, &before)?;
            tx.execute(
                "UPDATE private_journal_meta SET sealed=?1 WHERE id=1",
                [self.seal(&meta, MAX_GLOBAL)?],
            )?;
            tx.commit()?;
            self.acknowledge(&meta)
        })?;
        self.poison
            .store(true, std::sync::atomic::Ordering::Release);
        Ok(())
    }
}
