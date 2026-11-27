use super::Live;
use crate::{
    output::{Doc, trai},
    session::{Session, now_millis},
};
use anyhow::Result;
use std::collections::BTreeSet;
use tenrai_client_api::{AddressChange, MAX_ADDRESS_BATCH};

impl Live {
    pub(super) async fn catch_up(
        &mut self,
        session: &mut Session,
        addresses: &[String],
    ) -> Result<()> {
        let mut reload_all = false;
        let mut changes = Vec::new();
        for group in addresses.chunks(MAX_ADDRESS_BATCH) {
            let after = group
                .iter()
                .map(|address| self.height_of(address))
                .min()
                .unwrap_or(self.baseline);
            let signed = session.service.changes(group, after).await?;
            reload_all |= !signed.resync.is_empty();
            changes.extend(signed.changes);
        }
        changes.sort_by_key(|change| change.finalized_height);
        self.apply(session, &changes, reload_all).await
    }

    fn height_of(&self, address: &str) -> u64 {
        self.heights.get(address).copied().unwrap_or(self.baseline)
    }

    pub(super) async fn apply(
        &mut self,
        session: &mut Session,
        changes: &[AddressChange],
        reload_all: bool,
    ) -> Result<()> {
        let mut touched = Vec::new();
        let mut finals = BTreeSet::new();
        for change in changes {
            if change.finalized_height <= self.height_of(&change.address) {
                continue;
            }
            self.heights
                .insert(change.address.clone(), change.finalized_height);
            self.synced = self.synced.max(change.finalized_height);
            session.observe(change.finalized_height);
            touched.push(change.address.clone());
            if let Ok(wallet) = session.wallet.get() {
                let added = session.account.extend(wallet, &change.address)?;
                self.added
                    .extend(added.into_iter().map(|owned| owned.address));
            }
            finals.extend(change.received.iter().map(|record| {
                (
                    record.outpoint.transaction_id.hash(),
                    record.outpoint.output_index,
                )
            }));
            let payments = self.payment_rows(session, change).await;
            self.emit(
                "finalized",
                Doc::new()
                    .put("address", change.address.clone())
                    .put(
                        "label",
                        session.address_label(&change.address).map(str::to_owned),
                    )
                    .put("height", change.finalized_height)
                    .put(
                        "received",
                        trai(
                            change
                                .received
                                .iter()
                                .map(|record| record.amount.atoms())
                                .sum(),
                        ),
                    )
                    .list("payments", payments)
                    .put("spent_outputs", change.spent.len())
                    .put("balance", trai(change.balance.atoms()))
                    .put("outputs", change.utxos),
            );
        }
        // Update every address to the same index before marking the
        // retained coin inventory complete.
        if reload_all || !touched.is_empty() {
            let settled = session.refresh().await?;
            self.report(settled);
        }
        let before = session
            .incoming
            .payments()
            .map(|payment| payment.transaction_id)
            .collect::<BTreeSet<_>>();
        session
            .incoming
            .settle(|id, index| finals.contains(&(id, index)), now_millis());
        for id in before {
            if session.incoming.get(id).is_none() {
                self.announced.retain(|(announced, _)| *announced != id);
                self.emit("confirmed", Doc::new().put("transaction", id.to_hex()));
            }
        }
        Ok(())
    }

    pub(super) async fn resync(
        &mut self,
        session: &mut Session,
        reason: &'static str,
    ) -> Result<()> {
        self.emit("resync", Doc::new().put("reason", reason));
        let addresses = session.account.addresses();
        self.catch_up(session, &addresses).await?;
        // A partial read leaves the inventory incomplete.
        // Refresh every address before marking it complete.
        let settled = session.refresh().await?;
        self.report(settled);
        self.reconcile(session).await
    }
}
