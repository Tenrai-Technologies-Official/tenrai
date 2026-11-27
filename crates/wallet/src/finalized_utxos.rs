use crate::{Service, ServiceError};
use std::collections::BTreeSet;
use tenrai_client_api::{
    MAX_UTXO_PAGE_LIMIT, Network, OutPointDto, UtxoPage, UtxoPageAnchor, UtxoPageValidationError,
    UtxoRecord,
};
use thiserror::Error;

pub const MAX_FINALIZED_UTXO_PAGES: usize = 10;
const FINALIZED_UTXO_WALK_ATTEMPTS: usize = 5;

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct FinalizedUtxos {
    pub network: Network,
    pub anchor: UtxoPageAnchor,
    pub records: Vec<UtxoRecord>,
    pub complete: bool,
}

#[derive(Debug, Error)]
pub enum FinalizedUtxoError {
    #[error(transparent)]
    Service(#[from] ServiceError),
    #[error(transparent)]
    Page(#[from] UtxoPageValidationError),
    #[error("the service returned a UTXO page for another address")]
    Address,
    #[error("the service returned UTXO pages for different networks")]
    Network,
    #[error("the service returned a duplicate UTXO outpoint")]
    DuplicateOutpoint,
    #[error("UTXO pages are not strictly ordered by outpoint")]
    OutpointsNotStrictlyOrdered,
    #[error("the service repeated a UTXO continuation cursor")]
    RepeatedCursor,
    #[error("the finalized UTXO snapshot moved while it was being read")]
    SnapshotMoved,
}

impl FinalizedUtxoError {
    pub const fn is_snapshot_moved(&self) -> bool {
        matches!(self, Self::SnapshotMoved)
    }
}

/// Reads at most `MAX_FINALIZED_UTXO_PAGES` pages from one finalized address snapshot.
/// If the snapshot moves, retry the walk. With a pinned anchor, the caller refreshes the manifest.
pub async fn load_finalized_utxos(
    service: &Service,
    address: &str,
    expected_network: Network,
    expected_anchor: Option<UtxoPageAnchor>,
) -> Result<FinalizedUtxos, FinalizedUtxoError> {
    let attempts = if expected_anchor.is_some() {
        1
    } else {
        FINALIZED_UTXO_WALK_ATTEMPTS
    };
    for attempt in 0..attempts {
        match walk(service, address, expected_network, expected_anchor).await {
            Err(error) if attempt + 1 < attempts && error.is_snapshot_moved() => continue,
            result => return result,
        }
    }
    unreachable!("a positive UTXO walk attempt count always returns")
}

async fn walk(
    service: &Service,
    address: &str,
    expected_network: Network,
    expected_anchor: Option<UtxoPageAnchor>,
) -> Result<FinalizedUtxos, FinalizedUtxoError> {
    let mut state = PageState::default();
    let mut cursor: Option<String> = None;
    let mut requested_cursors = BTreeSet::new();

    for _ in 0..MAX_FINALIZED_UTXO_PAGES {
        if let Some(value) = &cursor
            && !requested_cursors.insert(value.clone())
        {
            return Err(FinalizedUtxoError::RepeatedCursor);
        }
        let page = service
            .utxo_page(address, cursor.as_deref(), MAX_UTXO_PAGE_LIMIT)
            .await
            .map_err(service_error)?;
        cursor = accept_page(&mut state, address, expected_network, expected_anchor, page)?;
        if cursor.is_none() {
            return state.finish(true);
        }
    }

    state.finish(false)
}

#[derive(Default)]
struct PageState {
    network: Option<Network>,
    anchor: Option<UtxoPageAnchor>,
    last_outpoint: Option<OutPointDto>,
    outpoints: BTreeSet<OutPointDto>,
    records: Vec<UtxoRecord>,
}

impl PageState {
    fn finish(self, complete: bool) -> Result<FinalizedUtxos, FinalizedUtxoError> {
        Ok(FinalizedUtxos {
            network: self.network.expect("a UTXO walk reads at least one page"),
            anchor: self.anchor.expect("a UTXO walk reads at least one page"),
            records: self.records,
            complete,
        })
    }
}

fn accept_page(
    state: &mut PageState,
    address: &str,
    expected_network: Network,
    expected_anchor: Option<UtxoPageAnchor>,
    page: UtxoPage,
) -> Result<Option<String>, FinalizedUtxoError> {
    page.validate().map_err(page_error)?;
    if page.address != address {
        return Err(FinalizedUtxoError::Address);
    }
    if page.network != expected_network {
        return Err(FinalizedUtxoError::Network);
    }

    if let Some(anchor) = state.anchor {
        if page.anchor != anchor {
            return Err(FinalizedUtxoError::SnapshotMoved);
        }
        if page.network != state.network.expect("anchor and network are set together") {
            return Err(FinalizedUtxoError::Network);
        }
    } else {
        if expected_anchor.is_some_and(|anchor| page.anchor != anchor) {
            return Err(FinalizedUtxoError::SnapshotMoved);
        }
        state.anchor = Some(page.anchor);
        state.network = Some(page.network);
    }

    for record in &page.utxos {
        if !state.outpoints.insert(record.outpoint) {
            return Err(FinalizedUtxoError::DuplicateOutpoint);
        }
        if state
            .last_outpoint
            .is_some_and(|previous| record.outpoint <= previous)
        {
            return Err(FinalizedUtxoError::OutpointsNotStrictlyOrdered);
        }
        state.last_outpoint = Some(record.outpoint);
    }
    state.records.extend(page.utxos);
    Ok(page.next_cursor.map(|cursor| cursor.into_inner()))
}

fn page_error(error: UtxoPageValidationError) -> FinalizedUtxoError {
    if matches!(error, UtxoPageValidationError::AnchorChanged) {
        FinalizedUtxoError::SnapshotMoved
    } else {
        FinalizedUtxoError::Page(error)
    }
}

fn service_error(error: ServiceError) -> FinalizedUtxoError {
    if matches!(&error, ServiceError::Refused { status: 409, .. }) {
        FinalizedUtxoError::SnapshotMoved
    } else {
        FinalizedUtxoError::Service(error)
    }
}

#[cfg(test)]
mod tests;
