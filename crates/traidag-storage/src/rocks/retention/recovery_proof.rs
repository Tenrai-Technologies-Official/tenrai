use super::{RetentionMetadata, StoreError, TraiDagStore, schema::CF_RETENTION};
use rocksdb::WriteBatch;

pub(super) const RETENTION_RECOVERY_PROOF_KEY: &[u8] = b"retention/recovery-proof/v1";
const RETENTION_RECOVERY_PROOF_VERSION: u16 = 1;
const RETENTION_RECOVERY_PROOF_BYTES: usize = 2 + 48 + 48;

impl TraiDagStore {
    #[cfg(test)]
    pub(super) fn record_retention_recovery_proof(
        &self,
        metadata: &RetentionMetadata,
    ) -> Result<(), StoreError> {
        let mut batch = WriteBatch::default();
        self.stage_retention_recovery_proof(&mut batch, metadata)?;
        self.write_sync(batch)
    }

    pub(super) fn stage_retention_recovery_proof(
        &self,
        batch: &mut WriteBatch,
        metadata: &RetentionMetadata,
    ) -> Result<(), StoreError> {
        let retention = self.cf(CF_RETENTION)?;
        batch.put_cf(
            &retention,
            RETENTION_RECOVERY_PROOF_KEY,
            encode_recovery_proof(metadata),
        );
        Ok(())
    }

    pub(super) fn forget_retention_recovery_proof(&self) -> Result<(), StoreError> {
        let retention = self.cf(CF_RETENTION)?;
        let mut batch = WriteBatch::default();
        batch.delete_cf(&retention, RETENTION_RECOVERY_PROOF_KEY);
        self.write_sync(batch)
    }

    pub(super) fn has_retention_recovery_proof(
        &self,
        metadata: &RetentionMetadata,
    ) -> Result<bool, StoreError> {
        let retention = self.cf(CF_RETENTION)?;
        let proof = self.db.get_cf(&retention, RETENTION_RECOVERY_PROOF_KEY)?;
        Ok(proof
            .as_deref()
            .is_some_and(|proof| proof == encode_recovery_proof(metadata)))
    }
}

fn encode_recovery_proof(metadata: &RetentionMetadata) -> [u8; RETENTION_RECOVERY_PROOF_BYTES] {
    let mut proof = [0_u8; RETENTION_RECOVERY_PROOF_BYTES];
    proof[..2].copy_from_slice(&RETENTION_RECOVERY_PROOF_VERSION.to_be_bytes());
    proof[2..50].copy_from_slice(metadata.checkpoint().commitment().as_bytes());
    proof[50..].copy_from_slice(
        metadata
            .checkpoint()
            .snapshot()
            .manifest_commitment()
            .as_bytes(),
    );
    proof
}
