use crate::{Service, ServiceError};
#[cfg(test)]
use std::collections::BTreeMap;
#[cfg(test)]
use tenrai_client_api::UtxoPageCursor;
use tenrai_client_api::{
    AddressEvent, AddressEventKind, AddressHistoryPage, MAX_HISTORY_PAGE_LIMIT,
    MAX_UTXO_PAGE_LIMIT, Network, OutPointDto, UtxoCursor, UtxoPage, UtxoPageValidationError,
    UtxoRecord,
};
use tenrai_primitives::SpendLock;
#[cfg(test)]
use tenrai_primitives::params::wallet::MAX_ADDRESS_OUTPUTS;
use thiserror::Error;

#[cfg(test)]
const READ_ATTEMPTS: usize = 3;
#[cfg(test)]
const MAX_CATCH_UP_PAGES: usize = 64;
#[cfg(test)]
const MAX_ANCHOR_MOVES: usize = 10_000;

#[derive(Debug, Error)]
pub enum AddressOutputsError {
    #[error(transparent)]
    Service(#[from] ServiceError),
    #[error(transparent)]
    Page(#[from] UtxoPageValidationError),
    #[error("the service returned outputs of another address or network")]
    Foreign,
    #[error("the service returned outputs out of order")]
    Order,
    #[error("the finalized state went back while the outputs were read")]
    Backwards,
    #[error("the address changed faster than its outputs could be read")]
    Restless,
    #[error("the current address history needed for a moving UTXO snapshot is unavailable")]
    HistoryGap,
    #[error("the public coin scan exceeded its configured work budget")]
    Budget,
    #[error("the local public coin cache rejected a row: {0}")]
    Cache(String),
    #[error("the local public coin cache is out of room: {0}")]
    CacheFull(String),
    #[error("the wallet stops; the read goes on from its last commit at the next start")]
    Stopped,
}

#[cfg(test)]
pub(crate) struct AddressOutputs {
    pub records: BTreeMap<OutPointDto, UtxoRecord>,
    pub height: u64,
    pub complete: bool,
}

pub(crate) trait OutputSource {
    #[cfg(test)]
    async fn page(
        &self,
        address: &str,
        cursor: Option<&str>,
        limit: u16,
    ) -> Result<UtxoPage, ServiceError>;

    async fn moving_page(
        &self,
        address: &str,
        after: Option<&str>,
        limit: u16,
    ) -> Result<UtxoPage, ServiceError>;

    async fn events_range(
        &self,
        address: &str,
        after: u64,
        target: u64,
        cursor: Option<&str>,
        limit: u16,
    ) -> Result<AddressHistoryPage, ServiceError>;

    #[cfg(test)]
    async fn events(
        &self,
        address: &str,
        cursor: Option<&str>,
        limit: u16,
    ) -> Result<AddressHistoryPage, ServiceError>;
}

impl OutputSource for Service {
    #[cfg(test)]
    async fn page(
        &self,
        address: &str,
        cursor: Option<&str>,
        limit: u16,
    ) -> Result<UtxoPage, ServiceError> {
        self.utxo_page(address, cursor, limit).await
    }

    async fn moving_page(
        &self,
        address: &str,
        after: Option<&str>,
        limit: u16,
    ) -> Result<UtxoPage, ServiceError> {
        self.utxo_page_after(address, after, limit).await
    }

    async fn events_range(
        &self,
        address: &str,
        after: u64,
        target: u64,
        cursor: Option<&str>,
        limit: u16,
    ) -> Result<AddressHistoryPage, ServiceError> {
        self.history_range(address, after, target, cursor, limit)
            .await
    }

    #[cfg(test)]
    async fn events(
        &self,
        address: &str,
        cursor: Option<&str>,
        limit: u16,
    ) -> Result<AddressHistoryPage, ServiceError> {
        self.history(address, cursor, limit).await
    }
}

#[cfg(test)]
struct Walk {
    records: BTreeMap<OutPointDto, UtxoRecord>,
    start: u64,
    end: u64,
    complete: bool,
}

/// Pages from moving snapshots plus the events since the first page give the newest outputs.
#[cfg(test)]
pub(crate) async fn read_all(
    source: &impl OutputSource,
    address: &str,
    lock: SpendLock,
    network: Network,
) -> Result<AddressOutputs, AddressOutputsError> {
    for _ in 0..READ_ATTEMPTS {
        let mut walk = walk(source, address, lock, network).await?;
        let Some((events, head)) = events_since(source, address, walk.start).await? else {
            continue;
        };
        if head < walk.end {
            return Err(AddressOutputsError::Backwards);
        }
        replay(&mut walk.records, events);
        return Ok(AddressOutputs {
            records: walk.records,
            height: head,
            complete: walk.complete,
        });
    }
    Err(AddressOutputsError::Restless)
}

#[cfg(test)]
async fn walk(
    source: &impl OutputSource,
    address: &str,
    lock: SpendLock,
    network: Network,
) -> Result<Walk, AddressOutputsError> {
    let first = page(source, address, network, None, MAX_UTXO_PAGE_LIMIT).await?;
    let start = first.anchor.height;
    let mut anchor = first.anchor;
    let mut records = BTreeMap::new();
    let mut last = None;
    let mut cursor = take(&mut records, &mut last, first)?;
    let mut moves = 0;
    while let Some(next) = cursor {
        if records.len() >= MAX_ADDRESS_OUTPUTS {
            return Ok(Walk {
                records,
                start,
                end: anchor.height,
                complete: false,
            });
        }
        match page(source, address, network, Some(&next), MAX_UTXO_PAGE_LIMIT).await {
            Ok(read) if read.anchor == anchor => cursor = take(&mut records, &mut last, read)?,
            Ok(_) => return Err(AddressOutputsError::Order),
            Err(error) if moved(&error) => {
                moves += 1;
                if moves > MAX_ANCHOR_MOVES {
                    return Err(AddressOutputsError::Restless);
                }
                // After a new cut, resume at the last outpoint in the newer snapshot.
                let probe = page(source, address, network, None, 1).await?;
                if probe.anchor.height < anchor.height {
                    return Err(AddressOutputsError::Backwards);
                }
                anchor = probe.anchor;
                let after = last.ok_or(AddressOutputsError::Order)?;
                cursor = Some(
                    UtxoPageCursor::new(lock, anchor, after)
                        .encode()
                        .into_inner(),
                );
            }
            Err(error) => return Err(error),
        }
    }
    Ok(Walk {
        records,
        start,
        end: anchor.height,
        complete: true,
    })
}

#[cfg(test)]
async fn page(
    source: &impl OutputSource,
    address: &str,
    network: Network,
    cursor: Option<&str>,
    limit: u16,
) -> Result<UtxoPage, AddressOutputsError> {
    let page = source.page(address, cursor, limit).await?;
    page.validate()?;
    if page.address != address || page.network != network {
        return Err(AddressOutputsError::Foreign);
    }
    Ok(page)
}

#[cfg(test)]
fn take(
    records: &mut BTreeMap<OutPointDto, UtxoRecord>,
    last: &mut Option<OutPointDto>,
    page: UtxoPage,
) -> Result<Option<String>, AddressOutputsError> {
    for record in page.utxos {
        if last.is_some_and(|previous| record.outpoint <= previous) {
            return Err(AddressOutputsError::Order);
        }
        *last = Some(record.outpoint);
        records.insert(record.outpoint, record);
    }
    Ok(page.next_cursor.map(UtxoCursor::into_inner))
}

#[cfg(test)]
fn moved(error: &AddressOutputsError) -> bool {
    matches!(
        error,
        AddressOutputsError::Service(ServiceError::Refused { status: 409, .. })
    )
}

#[cfg(test)]
fn replay(records: &mut BTreeMap<OutPointDto, UtxoRecord>, events: Vec<AddressEvent>) {
    for event in events {
        match event.kind {
            AddressEventKind::Received => {
                records.insert(event.outpoint, received(&event));
            }
            AddressEventKind::Spent => {
                records.remove(&event.outpoint);
            }
        }
    }
}

/// Events after `after`, oldest first, and the height they reach; `None` when there are too many.
#[cfg(test)]
pub(crate) async fn events_since(
    source: &impl OutputSource,
    address: &str,
    after: u64,
) -> Result<Option<(Vec<AddressEvent>, u64)>, AddressOutputsError> {
    let mut events = Vec::new();
    let mut head = None;
    let mut cursor: Option<String> = None;
    for _ in 0..MAX_CATCH_UP_PAGES {
        let page = source
            .events(address, cursor.as_deref(), MAX_HISTORY_PAGE_LIMIT)
            .await?;
        if page.address != address {
            return Err(AddressOutputsError::Foreign);
        }
        if page.history_from > after.saturating_add(1) {
            return Ok(None);
        }
        let head = *head.get_or_insert(page.indexed_height);
        if head < after {
            return Err(AddressOutputsError::Backwards);
        }
        for event in page.events {
            if event.finalized_height <= after {
                return Ok(Some((ordered(events), head)));
            }
            events.push(event);
        }
        match page.next_cursor {
            Some(next) => cursor = Some(next.into_inner()),
            None => return Ok(Some((ordered(events), head))),
        }
    }
    Ok(None)
}

// Within one cut an output may be received and spent; the receipt has to come first.
#[cfg(test)]
fn ordered(mut events: Vec<AddressEvent>) -> Vec<AddressEvent> {
    events.sort_by_key(|event| {
        (
            event.finalized_height,
            event.kind == AddressEventKind::Spent,
        )
    });
    events
}

pub(crate) const fn received(event: &AddressEvent) -> UtxoRecord {
    UtxoRecord {
        outpoint: event.outpoint,
        amount: event.amount,
        created_finalized_height: event.finalized_height,
        source: event.source,
    }
}

#[cfg(test)]
#[path = "address_outputs/tests.rs"]
mod tests;

mod progress;
mod streamed;
pub(crate) use progress::{BaseProgress, EventPosition, ReadProgress, TailProgress};
pub(crate) use streamed::{OutputSink, advance_into, read_into};
