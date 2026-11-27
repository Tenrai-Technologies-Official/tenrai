//! Closure requires certified source coverage after signed expiry, or genuine item execution.
use super::*;
use crate::private_scan::Scan;
use tenrai_client_api::{ApiVersion, FinalizedCut, FinalizedUtxoProofRequest, OutPointDto};
impl Journal<'_> {
    pub(crate) async fn expire(
        &self,
        entry: &Entry,
        scan: &mut Scan,
        service: &tenrai_wallet::Service,
        account: &tenrai_traidag::tsp2::wallet::Tsp2WalletAccount,
    ) -> Result<Option<Entry>> {
        ensure!(
            account.account() == self.account
                && account.chain_id() == tenrai_primitives::Hash384(*self.key.chain_id())
                && scan.genesis_id() == tenrai_primitives::Hash384(*self.key.genesis_id()),
            "private closure account does not match its journal scope"
        );
        if !matches!(entry.phase, Phase::Prepared { .. }) {
            return Ok(None);
        }
        let mut anchored = scan.anchor(service, account).await?;
        if anchored.anchor.height() <= entry.valid_until {
            return Ok(None);
        }
        let present = if entry.kind == Kind::Enter {
            let head = anchored.anchor.finalized_head();
            let request = FinalizedUtxoProofRequest {
                api_version: ApiVersion::V1,
                anchor: FinalizedCut {
                    height: head.height(),
                    cut_id: head.cut_id().into(),
                    state_root: head.state_root().into(),
                    validator_set_id: head.validator_set_id().into(),
                },
                outpoints: entry
                    .public
                    .iter()
                    .map(|p| {
                        Ok(OutPointDto {
                            transaction_id: hash(&p.transaction)?.into(),
                            output_index: p.index,
                        })
                    })
                    .collect::<Result<Vec<_>>>()?,
            };
            let rows = service.finalized_utxo_presence(&request).await?;
            ensure!(
                rows.len() == entry.public.len(),
                "expired ENTER source proof is incomplete"
            );
            rows.iter()
                .zip(&entry.public)
                .map(|(row, input)| {
                    if let Some(row) = row {
                        ensure!(
                            row.outpoint() == input.point()? && row.amount() == input.amount,
                            "expired ENTER source proof differs from its signed funding"
                        );
                    }
                    Ok(row.is_some())
                })
                .collect::<Result<Vec<_>>>()?
        } else {
            anchored = scan.refresh(service, account).await?;
            ensure!(
                anchored.anchor.height() > entry.valid_until,
                "private source snapshot does not cover signed expiry"
            );
            scan.private_sources_present(account, &anchored.anchor, &entry.leaves)
                .await?
        };
        let head = anchored.anchor.finalized_head();
        ensure!(
            head.chain_id() == tenrai_primitives::Hash384(*self.key.chain_id())
                && head.height() > entry.valid_until,
            "private closure anchor is not current for this account/chain"
        );
        let all_unspent = present.iter().all(|v| *v);
        self.save(&entry.request_id, |old, _| {
            let mut actual =
                old.ok_or_else(|| anyhow!("private request is missing during expiry closure"))?;
            ensure!(
                actual.fingerprint == entry.fingerprint
                    && actual.digest == entry.digest
                    && actual.phase == entry.phase,
                "private request changed during source verification"
            );
            let frame_hash = match &actual.phase {
                Phase::Prepared { frame_hash } => frame_hash.clone(),
                _ => return Err(anyhow!("private original frame hash is absent")),
            };
            actual.phase = if all_unspent {
                Phase::ExpiredUnused {
                    head: hex::encode(head.encode()),
                    frame_hash,
                }
            } else {
                Phase::Unknown {
                    head: hex::encode(head.encode()),
                    frame_hash,
                }
            };
            Ok((actual, None))
        })
        .map(Some)
    }
}
