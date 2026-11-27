use super::{Live, reason_name};
use crate::{
    details::{self, Details},
    output::{self, Doc, trai},
    session::{Session, now_millis},
};
use anyhow::Result;
use std::collections::{BTreeMap, BTreeSet};
use tenrai_client_api::{AddressChange, MempoolTxRemoved, MempoolTxSeen, UtxoSource};
use tenrai_primitives::Hash384;
use tenrai_wallet::{IncomingState, source_name};

const MAX_DETAILS: usize = 4_096;
const MAX_MATURING: usize = 100_000;

impl Live {
    pub(super) async fn payment_rows(
        &mut self,
        session: &Session,
        change: &AddressChange,
    ) -> Vec<Doc> {
        let label = session.address_label(&change.address).map(str::to_owned);
        let mut rows = Vec::with_capacity(change.received.len());
        for record in &change.received {
            let id = record.outpoint.transaction_id.hash();
            let own = session.waiting().any(|sent| sent.transaction_id == id);
            let details = if record.source == UtxoSource::Regular && !own {
                self.details(session, id).await
            } else {
                Some(Details::default())
            };
            let row = details::put(
                Doc::new()
                    .put("transaction", id.to_hex())
                    .put("output", record.outpoint.output_index)
                    .put("amount", trai(record.amount.atoms()))
                    .put("source", source_name(record.source))
                    .put("own", own),
                details.as_ref(),
                session.ignore_payloads,
            );
            if !own && self.confirmations.is_some() {
                self.maturing(
                    change.finalized_height,
                    Doc::new()
                        .put("address", change.address.clone())
                        .put("label", label.clone())
                        .put("height", change.finalized_height)
                        .merge(row.clone()),
                );
            }
            rows.push(row);
        }
        rows
    }

    /// Only successful reads are kept, so a transaction that could not be read is asked for again.
    async fn details(&mut self, session: &Session, id: Hash384) -> Option<Details> {
        if let Some(known) = self.details.get(&id) {
            return Some(known.clone());
        }
        let details = Details::of(
            &details::read(&session.service, id).await?,
            session.ignore_payloads,
        )?;
        if self.details.len() >= MAX_DETAILS {
            self.details.clear();
        }
        self.details.insert(id, details.clone());
        Some(details)
    }

    fn maturing(&mut self, height: u64, payment: Doc) {
        if self.maturing.len() >= MAX_MATURING {
            output::note(
                "NOTE: too many payments wait for their confirmations; read received for the rest",
            );
            return;
        }
        self.maturing.push((height, payment));
    }

    pub(super) fn matured(&mut self, tip: u64) {
        let Some(wanted) = self.confirmations else {
            return;
        };
        for (confirmations, payment) in ripe(&mut self.maturing, tip, wanted) {
            self.emit("confirmations", payment.put("confirmations", confirmations));
        }
    }

    pub(super) async fn pending_seen(
        &mut self,
        session: &mut Session,
        seen: &MempoolTxSeen,
    ) -> Result<()> {
        let id = seen.transaction_id.hash();
        let key = (id, seen.address.clone());
        if session.account.owned(&seen.address).is_none()
            || session.waiting().any(|sent| sent.transaction_id == id)
            || self.announced.contains(&key)
        {
            return Ok(());
        }
        let snapshot = session
            .service
            .pending(std::slice::from_ref(&seen.address))
            .await?;
        let Some(entry) = snapshot
            .entries
            .iter()
            .find(|entry| entry.transaction_id.hash() == id)
        else {
            return Ok(());
        };
        session.incoming.seen(&MempoolTxSeen {
            address: entry.address.clone(),
            transaction_id: entry.transaction_id,
            outputs: entry.outputs.clone(),
            seen_at_millis: seen.seen_at_millis,
        });
        let amount = entry
            .outputs
            .iter()
            .map(|output| output.amount.atoms())
            .sum();
        self.announce(session, id, &entry.address, amount).await;
        Ok(())
    }

    async fn announce(&mut self, session: &Session, id: Hash384, address: &str, amount: u128) {
        if !self.announced.insert((id, address.to_owned())) {
            return;
        }
        let details = self.details(session, id).await;
        self.emit(
            "unconfirmed",
            details::put(
                Doc::new()
                    .put("transaction", id.to_hex())
                    .put("address", address.to_owned())
                    .put("label", session.address_label(address).map(str::to_owned))
                    .put("amount", trai(amount)),
                details.as_ref(),
                session.ignore_payloads,
            ),
        );
    }

    pub(super) fn pending_removed(&mut self, session: &mut Session, removed: &MempoolTxRemoved) {
        let id = removed.transaction_id.hash();
        if let Some(reason) = session.incoming.removed(removed, now_millis()) {
            self.announced.retain(|(announced, _)| *announced != id);
            self.emit(
                "removed",
                Doc::new()
                    .put("transaction", id.to_hex())
                    .put("reason", reason_name(reason)),
            );
        }
    }

    pub(super) async fn reconcile(&mut self, session: &mut Session) -> Result<()> {
        let before = session
            .incoming
            .payments()
            .map(|payment| payment.transaction_id)
            .collect::<BTreeSet<_>>();
        session.reconcile_incoming().await?;
        for id in before {
            if session.incoming.get(id).is_none() {
                self.announced.retain(|(announced, _)| *announced != id);
                self.emit(
                    "removed",
                    Doc::new()
                        .put("transaction", id.to_hex())
                        .put("reason", "unknown"),
                );
            }
        }
        let fresh = session
            .incoming
            .payments()
            .filter(|payment| payment.state == IncomingState::Pending)
            .flat_map(|payment| {
                let mut by_address = BTreeMap::<String, u128>::new();
                for ((address, _), amount) in &payment.outputs {
                    *by_address.entry(address.clone()).or_default() += amount;
                }
                by_address
                    .into_iter()
                    .map(move |(address, amount)| (payment.transaction_id, address, amount))
            })
            .collect::<Vec<_>>();
        for (id, address, amount) in fresh {
            self.announce(session, id, &address, amount).await;
        }
        Ok(())
    }
}

/// Takes out the payments that have `wanted` cut confirmations at `tip`, with their count.
pub(super) fn ripe(maturing: &mut Vec<(u64, Doc)>, tip: u64, wanted: u64) -> Vec<(u64, Doc)> {
    let depth = |height: u64| tip.saturating_sub(height).saturating_add(1);
    let (ready, waiting): (Vec<_>, Vec<_>) = std::mem::take(maturing)
        .into_iter()
        .partition(|(height, _)| depth(*height) >= wanted);
    *maturing = waiting;
    ready
        .into_iter()
        .map(|(height, payment)| (depth(height), payment))
        .collect()
}
