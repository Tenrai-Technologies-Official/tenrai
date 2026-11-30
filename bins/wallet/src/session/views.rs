use super::{OperationLock, Session};
use crate::{
    details::{self, Details},
    output::{self, Doc, Format, signed_trai, trai},
    transfer,
};
use anyhow::{Result, bail};
use std::collections::{BTreeMap, btree_map::Entry};
use tenrai_client_api::{AddressEventKind, MAX_ADDRESS_BATCH, UtxoRecord, UtxoSource};
use tenrai_primitives::Hash384;
use tenrai_wallet::{AddressBranch, IncomingState, activity, branch_name, source_name};

const MAX_RECEIVED_PAGES: usize = 40;
const MAX_LARGEST_OUTPUTS: usize = 10_000;
const RECEIVED_PAGE: u16 = 256;

impl Session {
    pub(crate) fn balance_doc(&self, funded: bool) -> Result<Doc> {
        let total = self.account.total()?;
        let available = self.available()?;
        let returning = self
            .waiting()
            .flat_map(|sent| sent.change.iter().map(|change| change.amount))
            .try_fold(0_u128, |total, amount| total.checked_add(amount))
            .ok_or_else(|| anyhow::anyhow!("pending change balance overflow"))?;
        let document = Doc::new()
            .put("network", self.info.network.as_str())
            .put("account", self.account.account())
            .put("finalized_height", self.account.indexed_height())
            .put("balance", trai(total))
            .put("available", trai(available))
            .put("reserved_by_pending_sends", trai(total - available))
            .put("returning_change", trai(returning))
            .put("unconfirmed_incoming", trai(self.incoming.total()))
            .put("unconfirmed_complete", self.incoming.is_complete())
            .put("outputs", self.account.outputs()?)
            .put("pending_sends", self.waiting().count())
            .list("unconfirmed", self.incoming_rows());
        Ok(if funded {
            document.list("addresses", self.address_rows(None, true))
        } else {
            document
        })
    }

    pub(crate) fn incoming_rows(&self) -> Vec<Doc> {
        self.incoming
            .payments()
            .map(|payment| incoming_row(payment.transaction_id, payment.amount(), payment.state))
            .collect()
    }

    pub(crate) fn pending_rows(&self) -> Vec<Doc> {
        self.waiting()
            .map(|sent| {
                Doc::new()
                    .put("transaction", sent.transaction_id.to_hex())
                    .put("kind", sent.kind.clone())
                    .put("amount", trai(sent.sent))
                    .put("fee", trai(sent.fee))
                    .put("valid_until", sent.valid_until)
                    .put("created_at_millis", sent.created_at_millis)
            })
            .collect()
    }

    pub(crate) fn address_rows(&self, branch: Option<AddressBranch>, funded: bool) -> Vec<Doc> {
        let mut owned = self
            .account
            .addresses()
            .into_iter()
            .filter_map(|address| self.account.owned(&address).cloned())
            .filter(|owned| branch.is_none_or(|branch| owned.path.branch() == branch))
            .collect::<Vec<_>>();
        owned.sort_by_key(|owned| {
            (
                owned.path.branch() == AddressBranch::Change,
                owned.path.index(),
            )
        });
        owned
            .iter()
            .filter_map(|owned| {
                let (balance, outputs) = self.account.address_total(&owned.address);
                (!funded || outputs > 0).then(|| {
                    Doc::new()
                        .put("address", owned.address.clone())
                        .put("branch", branch_name(owned.path.branch()))
                        .put("index", owned.path.index())
                        .put("label", self.label(owned).map(str::to_owned))
                        .put("balance", trai(balance))
                        .put("outputs", outputs)
                        .put("used", self.account.is_active(&owned.address))
                })
            })
            .collect()
    }

    pub(crate) async fn queried_balances(&self, addresses: &[String]) -> Result<Vec<Doc>> {
        let mut texts = Vec::with_capacity(addresses.len());
        for text in addresses {
            let address = transfer::recipient(text, self.network())?;
            texts.push(address.to_text(self.network()));
        }
        let mut rows = Vec::new();
        for group in texts.chunks(MAX_ADDRESS_BATCH) {
            for entry in self.service.balances(group).await?.balances {
                rows.push(
                    Doc::new()
                        .put("mine", self.account.owned(&entry.address).is_some())
                        .put(
                            "label",
                            self.address_label(&entry.address).map(str::to_owned),
                        )
                        .put("balance", trai(entry.balance.atoms()))
                        .put("outputs", entry.utxos)
                        .put("address", entry.address),
                );
            }
        }
        Ok(rows)
    }

    pub(crate) fn outputs_doc(&self, address: Option<&str>, largest: Option<usize>) -> Result<Doc> {
        self.outputs_page_doc(address, largest, None, 256)
    }

    pub(crate) fn outputs_page_doc(
        &self,
        address: Option<&str>,
        largest: Option<usize>,
        after: Option<&str>,
        limit: usize,
    ) -> Result<Doc> {
        if !(1..=256).contains(&limit)
            || largest.is_some_and(|count| count == 0 || count > MAX_LARGEST_OUTPUTS)
        {
            bail!("limit must be 1..256; largest must be 1..{MAX_LARGEST_OUTPUTS}");
        }
        if largest.is_some() && after.is_some() {
            bail!("largest and after are mutually exclusive");
        }
        let address = address
            .map(|text| transfer::recipient(text, self.network()))
            .transpose()?
            .map(|address| address.to_text(self.network()));
        let reserved = self.spending_reservations();
        let (holdings, next) = if let Some(count) = largest {
            (
                self.account
                    .largest_holdings(count, address.as_deref(), &reserved)?,
                None,
            )
        } else {
            let point = after.map(output_cursor).transpose()?;
            let page = self
                .account
                .holding_page(point, limit, address.as_deref())?;
            (
                page.rows,
                page.next.map(|point| {
                    format!(
                        "{}{:08x}",
                        point.transaction_id.to_hex(),
                        point.output_index
                    )
                }),
            )
        };
        let rows = holdings
            .iter()
            .map(|holding| {
                Doc::new()
                    .put("transaction", holding.coin.outpoint.transaction_id.to_hex())
                    .put("index", holding.coin.outpoint.output_index)
                    .put("amount", trai(holding.coin.amount))
                    .put("address", holding.address.to_string())
                    .put("source", source_name(holding.source))
                    .put("height", holding.created_height)
                    .put("reserved", reserved.contains(&holding.coin.outpoint))
            })
            .collect::<Vec<_>>();
        Ok(Doc::new()
            .put("finalized_height", self.account.indexed_height())
            .put("count", rows.len())
            .put("total_count", self.account.outputs()?)
            .put("complete", next.is_none())
            .put("snapshot_complete", true)
            .put("next", next)
            .list("outputs", rows))
    }

    pub(crate) async fn history_doc(&self, limit: usize) -> Result<Doc> {
        let history = self.account.history(&self.service, limit).await?;
        let (events, held_from) = (history.events, history.held_from);
        let tip = self.tip();
        let mut read = BTreeMap::new();
        let mut rows = Vec::new();
        for payment in self.incoming.payments() {
            let row = incoming_row(payment.transaction_id, payment.amount(), payment.state)
                .put("kind", "incoming")
                .put("height", serde_json::Value::Null);
            rows.push(
                self.with_details(&mut read, row, payment.transaction_id, true)
                    .await,
            );
        }
        for sent in self.waiting() {
            let lost = sent.sent.saturating_add(sent.fee);
            rows.push(
                Doc::new()
                    .put("transaction", sent.transaction_id.to_hex())
                    .put("status", "pending")
                    .put(
                        "amount",
                        signed_trai(-i128::try_from(lost).unwrap_or(i128::MAX)),
                    )
                    .put("kind", sent.kind.clone())
                    .put("fee", trai(sent.fee))
                    .put("valid_until", sent.valid_until),
            );
        }
        for row in activity(&events).into_iter().take(limit) {
            let kind = match row.net() {
                net if net > 0 => "received",
                net if net < 0 => "sent",
                _ => "self",
            };
            let listed = Doc::new()
                .put("transaction", row.transaction_id.map(Hash384::to_hex))
                .put("status", "final")
                .put("amount", signed_trai(row.net()))
                .put("kind", kind)
                .put("height", row.height)
                .put(
                    "confirmations",
                    tip.saturating_sub(row.height).saturating_add(1),
                )
                .put(
                    "sources",
                    row.sources.iter().copied().collect::<Vec<_>>().join(","),
                );
            let paid = kind == "received" && row.sources.contains("regular");
            rows.push(match row.transaction_id {
                Some(id) if paid => self.with_details(&mut read, listed, id, true).await,
                _ => listed,
            });
        }
        Ok(Doc::new()
            .put("network", self.info.network.as_str())
            .put("finalized_height", tip)
            .put("history_from", held_from)
            .list("transactions", rows))
    }

    pub(crate) async fn received_doc(&self, since: u64, change: bool) -> Result<Doc> {
        let addresses = self
            .account
            .addresses()
            .into_iter()
            .filter(|address| {
                change
                    || self
                        .account
                        .owned(address)
                        .is_some_and(|owned| owned.path.branch() == AddressBranch::Receive)
            })
            .collect::<Vec<_>>();
        let mut records = Vec::new();
        let mut indexed_height = None::<u64>;
        let mut complete = true;
        for group in addresses.chunks(MAX_ADDRESS_BATCH) {
            let answer = self.service.changes(group, since).await?;
            indexed_height = Some(indexed_height.map_or(answer.indexed_height, |height| {
                height.min(answer.indexed_height)
            }));
            for change in &answer.changes {
                for record in &change.received {
                    records.push((change.address.clone(), record.clone()));
                }
            }
            for address in &answer.resync {
                complete &= self.received_by_pages(address, since, &mut records).await?;
            }
        }
        records.sort_by_key(|(_, record)| record.created_finalized_height);
        let tip = self.tip();
        let mut read = BTreeMap::new();
        let mut rows = Vec::with_capacity(records.len());
        for (address, record) in &records {
            let height = record.created_finalized_height;
            let row = self
                .received_row(address, record)
                .put("height", height)
                .put(
                    "confirmations",
                    tip.saturating_sub(height).saturating_add(1),
                );
            let worth = record.source == UtxoSource::Regular
                && self
                    .account
                    .owned(address)
                    .is_some_and(|owned| owned.path.branch() == AddressBranch::Receive);
            let id = record.outpoint.transaction_id.hash();
            rows.push(self.with_details(&mut read, row, id, worth).await);
        }
        Ok(Doc::new()
            .put("since_height", since)
            .put("indexed_height", indexed_height.unwrap_or(since))
            .put("complete", complete)
            .list("received", rows))
    }

    /// Payload, senders and work confirmations of a payment, read once per transaction.
    async fn with_details(
        &self,
        read: &mut BTreeMap<Hash384, Option<(Details, Option<u64>)>>,
        row: Doc,
        id: Hash384,
        worth: bool,
    ) -> Doc {
        if !worth {
            return details::put(row, Some(&Details::default()), self.ignore_payloads)
                .put("work_confirmations", serde_json::Value::Null);
        }
        let known = match read.entry(id) {
            Entry::Occupied(known) => known.get().clone(),
            Entry::Vacant(slot) => {
                let view = details::read(&self.service, id).await;
                slot.insert(view.and_then(|view| {
                    Some((
                        Details::of(&view, self.ignore_payloads)?,
                        view.work_confirmations,
                    ))
                }))
                .clone()
            }
        };
        details::put(
            row,
            known.as_ref().map(|(details, _)| details),
            self.ignore_payloads,
        )
        .put("work_confirmations", known.and_then(|(_, work)| work))
    }

    async fn received_by_pages(
        &self,
        address: &str,
        since: u64,
        records: &mut Vec<(String, UtxoRecord)>,
    ) -> Result<bool> {
        let mut cursor = None;
        for _ in 0..MAX_RECEIVED_PAGES {
            let page = self
                .service
                .history(address, cursor.as_deref(), RECEIVED_PAGE)
                .await?;
            for event in &page.events {
                if event.finalized_height <= since {
                    return Ok(true);
                }
                if event.kind == AddressEventKind::Received {
                    let record = UtxoRecord {
                        outpoint: event.outpoint,
                        amount: event.amount,
                        created_finalized_height: event.finalized_height,
                        source: event.source,
                    };
                    records.push((address.to_owned(), record));
                }
            }
            match page.next_cursor {
                Some(next) => cursor = Some(next.into_inner()),
                // A pruned history floor leaves older activity unknown.
                None => return Ok(page.history_from <= since.saturating_add(1)),
            }
        }
        Ok(false)
    }

    fn received_row(&self, address: &str, record: &UtxoRecord) -> Doc {
        let owned = self.account.owned(address);
        Doc::new()
            .put("address", address.to_owned())
            .put("label", self.address_label(address).map(str::to_owned))
            .put(
                "branch",
                owned.map(|owned| branch_name(owned.path.branch())),
            )
            .put("index", owned.map(|owned| owned.path.index()))
            .put("transaction", record.outpoint.transaction_id.to_hex())
            .put("output", record.outpoint.output_index)
            .put("amount", trai(record.amount.atoms()))
            .put("source", source_name(record.source))
    }
}

pub(crate) fn incoming_row(transaction_id: Hash384, amount: u128, state: IncomingState) -> Doc {
    let status = match state {
        IncomingState::Pending => "unconfirmed",
        IncomingState::Finalizing { .. } => "finalizing",
    };
    Doc::new()
        .put("transaction", transaction_id.to_hex())
        .put("status", status)
        .put("amount", trai(amount))
}

pub(crate) async fn receive(session: &mut Session, qr: bool, format: Format) -> Result<()> {
    session.reconcile_incoming().await?;
    let fresh = session.receive_address()?;
    output::print(
        format,
        &session
            .owned_address(&fresh)
            .put("network", session.info.network.as_str()),
    );
    if qr {
        crate::qr::show(&fresh.address);
    }
    if format == Format::Human {
        output::note(crate::proof::WORDS_NOTE);
    }
    Ok(())
}

pub(crate) async fn new_address(
    session: &mut Session,
    operation: &OperationLock,
    label: Option<String>,
    qr: bool,
    format: Format,
) -> Result<()> {
    let issued = session.issue_address(label, operation)?;
    output::print(
        format,
        &session
            .owned_address(&issued)
            .put("network", session.info.network.as_str()),
    );
    if qr {
        crate::qr::show(&issued.address);
    }
    if format == Format::Human {
        output::note(crate::proof::WORDS_NOTE);
    }
    Ok(())
}

pub(crate) async fn balance(
    session: &mut Session,
    funded: bool,
    addresses: &[String],
    format: Format,
) -> Result<()> {
    let refused = session.reconcile_incoming().await?;
    let mut document = session.balance_doc(funded)?;
    if !addresses.is_empty() {
        document = document.list("queried", session.queried_balances(addresses).await?);
    }
    output::print(format, &document);
    if refused > 0 {
        output::note(
            "NOTE: the service refused part of the mempool snapshot; unconfirmed payments may be missing.",
        );
    }
    Ok(())
}

pub(crate) async fn history(session: &mut Session, limit: usize, format: Format) -> Result<()> {
    session.reconcile_incoming().await?;
    let document = session.history_doc(limit).await?;
    if format == Format::Human {
        for line in super::readable::history(&document) {
            println!("{line}");
        }
    } else {
        output::print(format, &document);
    }
    Ok(())
}

pub(crate) async fn received(
    session: &Session,
    since: u64,
    change: bool,
    format: Format,
) -> Result<()> {
    output::print(format, &session.received_doc(since, change).await?);
    Ok(())
}

pub(crate) fn outputs(
    session: &Session,
    address: Option<&str>,
    largest: Option<usize>,
    format: Format,
) -> Result<()> {
    output::print(format, &session.outputs_doc(address, largest)?);
    if !session.account.crowded().is_empty() {
        output::note(
            "NOTE: some addresses hold more outputs than the wallet reads; run compound to merge them.",
        );
    }
    Ok(())
}

fn output_cursor(text: &str) -> Result<tenrai_wire::OutPoint> {
    if text.len() != 104
        || !text
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
    {
        bail!("after must be a canonical 104-character output cursor");
    }
    Ok(tenrai_wire::OutPoint {
        transaction_id: Hash384(
            hex::decode(&text[..96])?
                .try_into()
                .map_err(|_| anyhow::anyhow!("invalid output cursor"))?,
        ),
        output_index: u32::from_str_radix(&text[96..], 16)?,
    })
}

pub(crate) fn output_page(
    session: &Session,
    address: Option<&str>,
    largest: Option<usize>,
    after: Option<&str>,
    limit: usize,
    format: Format,
) -> Result<()> {
    output::print(
        format,
        &session.outputs_page_doc(address, largest, after, limit)?,
    );
    Ok(())
}
