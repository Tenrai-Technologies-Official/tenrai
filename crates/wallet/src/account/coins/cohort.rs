use super::*;
impl Account {
    // Keep completed addresses inside the retained history while another address walks its base.
    pub(in crate::account) async fn maintain_snapshot(
        &mut self,
        source: &impl address_outputs::OutputSource,
        target: u64,
        budget: &mut u64,
    ) -> Result<(), AccountError> {
        // Paused prefixes need the same finite forward maintenance as finished addresses.
        let partial = self
            .pending_reads()
            .into_iter()
            .filter_map(|(address, phase)| {
                let base = phase.base()?;
                (target.saturating_sub(base.watermark) >= 4096).then_some((address, phase, base))
            })
            .collect::<Vec<_>>();
        for (address, phase, mut base) in partial {
            if let address_outputs::ReadProgress::Tail(tail) = phase {
                let mut sink = AddressSink {
                    account: self,
                    address: &address,
                };
                address_outputs::advance_into(
                    source,
                    &address,
                    tail.after,
                    tail.target,
                    &mut sink,
                    budget,
                )
                .await?;
                base.watermark = tail.target;
            }
            if base.watermark < target {
                let mut sink = AddressSink {
                    account: self,
                    address: &address,
                };
                address_outputs::advance_into(
                    source,
                    &address,
                    base.watermark,
                    target,
                    &mut sink,
                    budget,
                )
                .await?;
            }
            tokio::task::yield_now().await;
        }
        let older = self
            .synced
            .iter()
            .filter(|(_, height)| target.saturating_sub(**height) >= 4096)
            .map(|(address, height)| (address.clone(), *height))
            .collect::<Vec<_>>();
        for (address, after) in older {
            let mut sink = AddressSink {
                account: self,
                address: &address,
            };
            address_outputs::advance_into(source, &address, after, target, &mut sink, budget)
                .await?;
            self.synced.insert(address, target);
            tokio::task::yield_now().await;
        }
        Ok(())
    }
    /// Per-address reads may finish at different heads. Completion names exactly one common head.
    pub(in crate::account) async fn finish_snapshot(
        &mut self,
        service: &impl address_outputs::OutputSource,
    ) -> Result<(), AccountError> {
        self.ready = false;
        let addresses = self.addresses();
        if addresses
            .iter()
            .any(|address| !self.synced.contains_key(address))
        {
            return Err(AccountError::InventoryIncomplete);
        }
        let target = addresses
            .iter()
            .filter_map(|address| self.synced.get(address))
            .copied()
            .max()
            .unwrap_or(self.indexed_height);
        let mut budget = cohort_budget()?;
        for address in addresses {
            let after = *self
                .synced
                .get(&address)
                .ok_or(AccountError::InventoryIncomplete)?;
            if after < target {
                let mut sink = AddressSink {
                    account: self,
                    address: &address,
                };
                address_outputs::advance_into(
                    service,
                    &address,
                    after,
                    target,
                    &mut sink,
                    &mut budget,
                )
                .await?;
                self.synced.insert(address, target);
            }
            tokio::task::yield_now().await;
        }
        // CheckedTotals has validated every row and global update before this publication.
        self.indexed_height = target;
        Ok(())
    }
}
pub(super) fn cohort_budget() -> Result<u64, AccountError> {
    match std::env::var("TENRAI_WALLET_COIN_CACHE_MAX_EVENTS") {
        Ok(text) => {
            let value = text
                .parse::<u64>()
                .ok()
                .filter(|value| *value > 0)
                .ok_or(AccountError::InventoryBudget)?;
            if value.to_string() != text {
                return Err(AccountError::InventoryBudget);
            }
            Ok(value)
        }
        Err(std::env::VarError::NotPresent) => Ok(200065536),
        Err(_) => Err(AccountError::InventoryBudget),
    }
}
