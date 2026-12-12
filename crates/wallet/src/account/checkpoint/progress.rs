//! Chunk boundaries atomically bind rows, hash-tree root and every interrupted address walk.
use super::*;
use crate::address_outputs::ReadProgress;
const MAX_CHUNK_PAGES: u32 = 64;
impl Account {
    pub(in crate::account) fn invalidate_address(&mut self, address: &str) {
        self.synced.remove(address);
        if let Some(retained) = self.checkpoint.as_mut() {
            retained
                .phases
                .insert(address.to_owned(), ReadProgress::Reset { after: None });
        }
    }
    pub(in crate::account) fn pending_reads(&self) -> Vec<(String, ReadProgress)> {
        self.checkpoint
            .as_ref()
            .map(|c| {
                c.phases
                    .iter()
                    .map(|(address, phase)| (address.clone(), phase.clone()))
                    .collect()
            })
            .unwrap_or_default()
    }
    pub(in crate::account) fn read_progress(&self, address: &str) -> Option<ReadProgress> {
        self.checkpoint
            .as_ref()
            .and_then(|retained| retained.phases.get(address).cloned())
    }
    pub(in crate::account) async fn save_progress(
        &mut self,
        address: &str,
        phase: Option<ReadProgress>,
        head: Option<u64>,
    ) -> Result<(), AccountError> {
        if let Some(head) = head {
            self.synced
                .entry(address.to_owned())
                .and_modify(|old| *old = (*old).max(head))
                .or_insert(head);
            self.indexed_height = self.indexed_height.max(head);
        }
        let Some(retained) = self.checkpoint.as_mut() else {
            return Ok(());
        };
        match phase {
            Some(phase) => {
                phase.validate()?;
                retained.phases.insert(address.to_owned(), phase);
            }
            None => {
                retained.phases.remove(address);
            }
        }
        retained.pages = retained
            .pages
            .checked_add(1)
            .ok_or(AccountError::Arithmetic)?;
        if retained.pages >= MAX_CHUNK_PAGES
            || self.holdings.journal_bytes()? >= inventory::journal_limit()
        {
            self.persist_checkpoint(false).await?;
            self.holdings.begin_checkpoint()?;
            let retained = self
                .checkpoint
                .as_mut()
                .ok_or(AccountError::InventoryIncomplete)?;
            retained.pages = 0;
            retained.updating = true;
        }
        Ok(())
    }
    pub(in crate::account) async fn cache_tick(&mut self) -> Result<(), AccountError> {
        let Some(address) = self.owned.keys().next().cloned() else {
            return Ok(());
        };
        let phase = self.read_progress(&address);
        self.save_progress(&address, phase, None).await
    }
    pub(in crate::account) async fn reset_address(
        &mut self,
        address: &str,
    ) -> Result<(), AccountError> {
        let mut after = match self.read_progress(address) {
            Some(ReadProgress::Reset { after }) => after.map(|p| tenrai_wire::OutPoint {
                transaction_id: p.transaction_id.hash(),
                output_index: p.output_index,
            }),
            _ => None,
        };
        self.synced.remove(address);
        loop {
            if crate::stop::stopping() {
                return Err(inventory::checkpoint::stop_error());
            }
            let rows = self.holdings.page(after, inventory::PAGE, Some(address))?;
            if rows.is_empty() {
                self.totals.insert(address.to_owned(), (0, 0))?;
                self.save_progress(address, None, None).await?;
                return Ok(());
            }
            for row in rows {
                after = Some(row.coin.outpoint);
                // These are diagnostic previous points, never authenticated spend evidence.
                self.holdings
                    .remember_previous_point(row.coin.outpoint, address)?;
                let count = self.spent.len();
                let point = tenrai_client_api::OutPointDto {
                    transaction_id: row.coin.outpoint.transaction_id.into(),
                    output_index: row.coin.outpoint.output_index,
                };
                self.release(address, &point)?;
                self.spent.truncate(count);
            }
            let point = after.map(|point| tenrai_client_api::OutPointDto {
                transaction_id: point.transaction_id.into(),
                output_index: point.output_index,
            });
            self.save_progress(address, Some(ReadProgress::Reset { after: point }), None)
                .await?;
            tokio::task::yield_now().await;
        }
    }
}
