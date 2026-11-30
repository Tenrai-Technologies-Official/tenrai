//! ENTER intents reserve public coins before signatures/prover work, under the operation lock.
use super::*;
use crate::private_pending::{Entry, Journal};
impl Session {
    pub(crate) fn operations_trust(&self) -> Result<tenrai_traidag::TrustedGenesisFinalityBundle> {
        self.registration_trust.ok_or_else(|| {
            anyhow!("select a locally trusted Genesis before opening the operational journal")
        })
    }
    pub(crate) fn operations_key(&self) -> Result<tenrai_auth::WalletOperationsKey> {
        let trust = self.operations_trust()?;
        anyhow::ensure!(
            trust.rules().chain_id() == self.chain_id(),
            "operational trust belongs to another chain"
        );
        Ok(self
            .wallet
            .get()?
            .operations_key(self.chain_id(), trust.descriptor().genesis_id())?)
    }
    pub(crate) fn private_journal_poison(&self) -> std::sync::Arc<std::sync::atomic::AtomicBool> {
        self.private_journal_poison.clone()
    }
    pub(crate) fn ensure_private_journal_ready(&self) -> Result<()> {
        anyhow::ensure!(
            !self
                .private_journal_poison
                .load(std::sync::atomic::Ordering::Acquire),
            "private submission durability is uncertain; reopen the wallet before spending"
        );
        Ok(())
    }
    pub(crate) fn reload_private_pending(&mut self) -> Result<()> {
        self.ensure_private_journal_ready()?;
        // While locked, retain the last known reservations.
        // After unlock, signing reloads them under the operation lock.
        if self.wallet.gate().is_locked() {
            return Ok(());
        }
        let key = self.operations_key()?;
        let journal = Journal::new(
            &self.vault_file,
            self.account.account(),
            &key,
            self.private_journal_poison.clone(),
        )?;
        let (points, floor) = journal.public_reservation_state()?;
        self.private_points = points;
        self.public_spend_floor = floor;
        Ok(())
    }
    pub(crate) fn reserve_private_enter(
        &mut self,
        entry: Entry,
        journal: &Journal<'_>,
        coins: &[Coin],
        _operation: &OperationLock,
    ) -> Result<Entry> {
        self.reload_outbox()?;
        let held = self.spending_reservations();
        for coin in coins {
            anyhow::ensure!(
                !held.contains(&coin.outpoint),
                "a pending request already reserves this ENTER input"
            );
            let current = self
                .account
                .holding(coin.outpoint)?
                .ok_or_else(|| anyhow!("ENTER input is no longer held"))?;
            anyhow::ensure!(
                current.coin.outpoint == coin.outpoint
                    && current.coin.amount == coin.amount
                    && current.coin.lock == coin.lock
                    && current.coin.path == coin.path,
                "ENTER input changed since selection"
            );
        }
        let prepared = journal.prepare(entry)?;
        self.private_points.extend(coins.iter().map(|c| c.outpoint));
        Ok(prepared)
    }
}
