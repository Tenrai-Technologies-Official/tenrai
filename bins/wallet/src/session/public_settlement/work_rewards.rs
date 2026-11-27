//! Old body history is unnecessary for a positive unspent settled work-reward proof.
use super::*;
use crate::private_pending::Journal;
use tenrai_client_api::{FinalizedCut, Hash384Hex, OutPointDto};
#[derive(Debug)]
pub(crate) struct RewardEvidencePending;
impl std::fmt::Display for RewardEvidencePending {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(
            "certified work reward evidence is incomplete; retry after retained proof progress",
        )
    }
}
impl std::error::Error for RewardEvidencePending {}
fn pending() -> anyhow::Error {
    RewardEvidencePending.into()
}
fn canonical_block(text: &str) -> Result<Hash384> {
    let block = Hash384::from_hex(text)?;
    anyhow::ensure!(
        block.to_hex() == text,
        "block ID must be canonical lowercase hex"
    );
    Ok(block)
}
fn expected_lock(
    hex_lock: Option<&str>,
    address: Option<&str>,
    network: AddressNetwork,
) -> Result<SpendLock> {
    let from_hex = hex_lock
        .map(|text| {
            anyhow::ensure!(
                text.len() == 2 * tenrai_primitives::SPEND_LOCK_BYTES
                    && text
                        .bytes()
                        .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte)),
                "reward lock must be canonical Lock41 hex"
            );
            let bytes = hex::decode(text)?;
            let bytes = bytes
                .try_into()
                .map_err(|_| anyhow!("reward lock has wrong width"))?;
            Ok::<_, anyhow::Error>(SpendLock::from_bytes(bytes)?)
        })
        .transpose()?;
    let from_address = address
        .map(|text| crate::transfer::recipient(text, network).map(|address| address.lock()))
        .transpose()?;
    anyhow::ensure!(
        from_hex.is_some() || from_address.is_some(),
        "supply the original block's reward lock or address"
    );
    if let (Some(a), Some(b)) = (from_hex, from_address) {
        anyhow::ensure!(a == b, "reward lock/address disagree");
    }
    let lock = from_hex.or(from_address).expect("checked nonempty lock");
    anyhow::ensure!(
        matches!(lock.profile(), 1 | 2) && lock != SpendLock::BURN,
        "mining reward lock must be direct or threshold and non-burn"
    );
    Ok(lock)
}
fn checked_reward(
    record: tenrai_traidag::UtxoRecord,
    point: OutPoint,
    lock: SpendLock,
    head: tenrai_traidag::FinalizedHead,
) -> Result<Doc> {
    anyhow::ensure!(
        record.outpoint() == point
            && record.lock() == lock
            && record.source() == tenrai_traidag::UtxoSource::WorkReward,
        "certified work reward has another point, reward lock or source"
    );
    let created = record.created_finalized_height();
    anyhow::ensure!(
        created > 0 && created <= head.height(),
        "certified work reward has an invalid settlement height"
    );
    let amount = u64::try_from(record.amount())
        .map_err(|_| anyhow!("work reward exceeds the supported pool amount range"))?;
    anyhow::ensure!(amount > 0, "work reward must be positive");
    let confirmations = head
        .height()
        .checked_sub(created)
        .and_then(|value| value.checked_add(1))
        .ok_or_else(|| anyhow!("work reward confirmation arithmetic overflow"))?;
    // Work rewards enter the UTXO set once the settlement claim is ready.
    // A reward UTXO therefore records maturity at settlement.
    Ok(Doc::new()
        .put(
            "outpoint",
            serde_json::to_value(OutPointDto {
                transaction_id: Hash384Hex::new(point.transaction_id),
                output_index: point.output_index,
            })?,
        )
        .put("amount_atoms", amount.to_string())
        .put("source", "work_reward")
        .put("created_finalized_height", created)
        .put("mature_at_height", created)
        .put("mature", true)
        .put("confirmations", confirmations))
}
impl Session {
    pub(crate) fn validate_work_reward_request(
        block: &str,
        hex_lock: Option<&str>,
        address: Option<&str>,
        network: AddressNetwork,
    ) -> Result<()> {
        canonical_block(block)?;
        expected_lock(hex_lock, address, network)?;
        Ok(())
    }

    pub(crate) async fn work_reward_evidence(
        &mut self,
        block: &str,
        hex_lock: Option<&str>,
        address: Option<&str>,
        minimum_height: u64,
    ) -> Result<Doc> {
        let block = canonical_block(block)?;
        let lock = expected_lock(hex_lock, address, self.network())?;
        // Get metadata-only journal access before fetching proofs.
        // A contradiction must be recordable without signing or renewing the unlock lease.
        let key = self.operations_key()?;
        self.ensure_private_journal_ready()?;
        Journal::new(
            &self.vault_file,
            self.account.account(),
            &key,
            self.private_journal_poison(),
        )?
        .public_identity()?;
        let _operation = OperationLock::wait(&self.vault_file).await?;
        if !self.public_verifier()? {
            return Err(pending());
        }
        let mut budget = FinalityPollBudget::default();
        let info = tokio::time::timeout(budget.remaining(), self.service.info())
            .await
            .map_err(|_| pending())??;
        anyhow::ensure!(
            info.chain_id.hash() == self.chain_id() && info.network == self.info.network,
            "the service changed the work reward evidence chain"
        );
        let known = self
            .public_state
            .verifier
            .as_ref()
            .and_then(|verifier| verifier.verified_height())
            .unwrap_or(0);
        let target = info.finalized.height.max(minimum_height).max(known);
        if target > info.finalized.height {
            return Err(pending());
        }
        let head = match self
            .public_state
            .verifier
            .as_mut()
            .expect("initialized verifier")
            .head_with_budget(&self.service, target, &mut budget)
            .await
        {
            Ok(Some(head)) => head,
            Ok(None) => return Err(pending()),
            Err(error) => {
                if let Some(conflict) = self
                    .public_state
                    .verifier
                    .as_ref()
                    .and_then(|verifier| verifier.conflict())
                {
                    Journal::new(
                        &self.vault_file,
                        self.account.account(),
                        &key,
                        self.private_journal_poison(),
                    )?
                    .record_public_conflict(conflict)?;
                    self.poison_public();
                }
                if budget.expired() {
                    return Err(pending());
                }
                return Err(error.into());
            }
        };
        let point = tenrai_traidag::work_reward_outpoint(self.chain_id(), block);
        let result = self
            .public_state
            .verifier
            .as_ref()
            .expect("initialized verifier")
            .presence_at_with_budget(
                &self.service,
                head,
                &[OutPointDto {
                    transaction_id: Hash384Hex::new(point.transaction_id),
                    output_index: 0,
                }],
                &mut budget,
            )
            .await;
        let rows = match result {
            Ok(rows) => rows,
            Err(_) if budget.expired() => return Err(pending()),
            Err(error) => return Err(error.into()),
        };
        anyhow::ensure!(rows.len() == 1, "work reward proof coverage changed");
        let header = head.head();
        let reward = rows[0]
            .map(|record| checked_reward(record, point, lock, header))
            .transpose()?;
        let anchor = FinalizedCut {
            height: header.height(),
            cut_id: Hash384Hex::new(header.cut_id()),
            state_root: Hash384Hex::new(header.state_root()),
            validator_set_id: Hash384Hex::new(header.validator_set_id()),
        };
        Ok(Doc::new()
            .put("block", block.to_hex())
            .put("chain_id", self.chain_id().to_hex())
            .put("reward_lock", hex::encode(lock.as_bytes()))
            .put("reward_address", Address::new(lock).to_text(self.network()))
            .put("anchor", serde_json::to_value(anchor)?)
            .put(
                "evidence",
                if reward.is_some() {
                    "unspent"
                } else {
                    "unknown"
                },
            )
            .put("reward", serde_json::to_value(reward)?))
    }
}
#[cfg(test)]
mod tests;
