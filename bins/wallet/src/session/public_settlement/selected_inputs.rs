//! Selected inputs are proved at one genuine current quorum root before exported authorization.
use super::*;
use tenrai_client_api::{Hash384Hex, OutPointDto, UtxoSource};
use tenrai_traidag::UtxoSource as CoreSource;
impl Session {
    pub(crate) async fn verify_public_coins(&mut self, coins: &[Coin]) -> Result<()> {
        self.ensure_private_journal_ready()?;
        self.ensure_public_coins_current()?;
        anyhow::ensure!(
            coins.len() <= 512,
            "selected input batch exceeds the bounded public work limit"
        );
        if coins.is_empty() {
            return Ok(());
        }
        let mut selected = BTreeMap::new();
        for coin in coins {
            if let Some(previous) = selected.insert(coin.outpoint, *coin) {
                anyhow::ensure!(
                    previous.amount == coin.amount
                        && previous.lock == coin.lock
                        && previous.path == coin.path,
                    "selected outpoint has inconsistent cached facts"
                );
            }
        }
        anyhow::ensure!(
            !self
                .outbox
                .pending_compound_outputs(self.chain_id())
                .any(|point| selected.contains_key(&point)),
            "a selected input belongs to a compound still awaiting receipt closure"
        );
        let selected = selected.into_values().collect::<Vec<_>>();
        let mut budget = FinalityPollBudget::default();
        let head = self.refund_head(&mut budget).await?.ok_or_else(|| {
            anyhow!("selected inputs need a completed current finality proof; retry")
        })?;
        for rows in selected.chunks(8) {
            let points = rows
                .iter()
                .map(|coin| OutPointDto {
                    transaction_id: Hash384Hex::new(coin.outpoint.transaction_id),
                    output_index: coin.outpoint.output_index,
                })
                .collect::<Vec<_>>();
            let proofs = self.refund_presence(head, &points, &mut budget).await?;
            anyhow::ensure!(
                proofs.len() == rows.len(),
                "selected input proof coverage changed"
            );
            for (coin, record) in rows.iter().zip(proofs) {
                let record = record.ok_or_else(|| {
                    anyhow!("a selected input is already spent at the certified current head")
                })?;
                anyhow::ensure!(
                    record.outpoint() == coin.outpoint
                        && record.amount() == coin.amount
                        && record.lock() == coin.lock,
                    "selected cached input amount or lock differs from its certified record"
                );
                if let Some(cached) = self.account.holding(coin.outpoint)? {
                    let source = match record.source() {
                        CoreSource::Regular => UtxoSource::Regular,
                        CoreSource::Genesis => UtxoSource::Genesis,
                        CoreSource::WorkReward => UtxoSource::WorkReward,
                        CoreSource::StakeReward => UtxoSource::StakeReward,
                        CoreSource::PrivateExit => UtxoSource::PrivateExit,
                    };
                    anyhow::ensure!(
                        cached.source == source
                            && cached.created_height == record.created_finalized_height(),
                        "selected cache source or creation height differs from its certified record"
                    );
                }
            }
        }
        // Private ENTER closure may finish while the proof request is in flight.
        self.reload_private_pending()?;
        self.ensure_public_coins_current()?;
        anyhow::ensure!(
            head.head().height() >= self.public_spend_floor,
            "selected proof predates authenticated spend closure; refresh"
        );
        Ok(())
    }
}
