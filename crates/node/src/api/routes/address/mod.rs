use super::{
    error::Failure,
    indexer::{outpoint_dto, source_dto, utxo_dto},
    state::ApiState,
};
use crate::chain::bootstrap::ChainStore;
use axum::{
    Json,
    extract::{Path, Query, State},
};
use serde::Deserialize;
use std::collections::BTreeSet;
use tenrai_client_api::{
    AddressBalance, AddressBalances, AddressBatchRequest, AddressChange, AddressChanges,
    AddressChangesRequest, AddressEvent, AddressEventKind, AddressHistoryPage, AddressUtxoBatch,
    AddressUtxos, AddressWords, ApiVersion, AtomAmount, BalanceEntry, Hash384Hex,
    MAX_ADDRESS_BATCH, MAX_BATCH_UTXOS_PER_ADDRESS, MAX_CHANGE_EVENTS_PER_ADDRESS,
    MAX_HISTORY_PAGE_LIMIT, MAX_UTXO_PAGE_LIMIT, UtxoCursor, UtxoPage, UtxoPageAnchor,
    UtxoPageCursor,
};
use tenrai_primitives::{Address, Hash384, SpendLock, address_verification_words};
use tenrai_traidag::{KeyRegistry, OutPoint};
use tenrai_traidag_storage::{
    LockBalance, LockEvent, LockEventCursor, LockEventKind, LockIndexHead,
};

mod forward;
mod history_ranges;
use forward::HistoryQuery;
pub(crate) use history_ranges::history_ranges;

const DEFAULT_HISTORY_PAGE: u16 = 100;

/// Cursor pages are pinned; after pages continue a moving keyset without holding a DB snapshot.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct UtxoQuery {
    cursor: Option<String>,
    after: Option<String>,
    limit: Option<u16>,
}
fn decode_after(text: &str) -> Result<OutPoint, Failure> {
    if text.len() != 104
        || !text
            .bytes()
            .all(|byte| matches!(byte,b'0'..=b'9'|b'a'..=b'f'))
    {
        return Err(Failure::invalid(
            "after must be one canonical 104-character outpoint",
        ));
    }
    Ok(OutPoint {
        transaction_id: Hash384::from_hex(&text[..96])
            .map_err(|_| Failure::invalid("invalid after transaction ID"))?,
        output_index: u32::from_str_radix(&text[96..], 16)
            .map_err(|_| Failure::invalid("invalid after output index"))?,
    })
}
pub(crate) async fn utxos(
    State(state): State<ApiState>,
    Path(address): Path<String>,
    Query(query): Query<UtxoQuery>,
) -> Result<Json<UtxoPage>, Failure> {
    let (text, lock) = parse_address(&state, &address)?;
    let limit = usize::from(
        query
            .limit
            .unwrap_or(MAX_UTXO_PAGE_LIMIT)
            .clamp(1, MAX_UTXO_PAGE_LIMIT),
    );
    let cursor = query
        .cursor
        .as_ref()
        .map(|text| {
            let cursor = UtxoCursor::new(text.clone())
                .map_err(|_| Failure::invalid("the UTXO cursor is not valid"))?;
            decode_utxo_cursor(&cursor)
        })
        .transpose()?;
    cursor_lock_matches(cursor, lock)?;
    if query.after.is_some() && cursor.is_some() {
        return Err(Failure::invalid("cursor and after are mutually exclusive"));
    }
    let moving_after = query.after.as_deref().map(decode_after).transpose()?;
    let after = cursor.map(|cursor| {
        let after = cursor.after();
        OutPoint {
            transaction_id: after.transaction_id.hash(),
            output_index: after.output_index,
        }
    });
    let after = after.or(moving_after);
    let requested_anchor = cursor.map(UtxoPageCursor::anchor);
    let network = state.snapshot()?.network;
    state
        .address_query(move |chain| {
            let page = chain
                .store()
                .lock_utxos(lock, after, limit)
                .map_err(|error| Failure::of_address_index(&error))?;
            let head = indexed(page.head)?;
            let anchor = page_anchor(head);
            cursor_anchor_matches(requested_anchor, anchor)?;
            let next_cursor = page
                .more
                .then(|| {
                    page.items.last().map(|record| {
                        UtxoPageCursor::new(lock, anchor, outpoint_dto(record.outpoint())).encode()
                    })
                })
                .flatten();
            Ok(Json(UtxoPage {
                api_version: ApiVersion::V1,
                network,
                address: text,
                anchor,
                utxos: page.items.iter().map(utxo_dto).collect(),
                next_cursor,
            }))
        })
        .await
}

pub(crate) async fn balance(
    State(state): State<ApiState>,
    Path(address): Path<String>,
) -> Result<Json<AddressBalance>, Failure> {
    let (text, lock) = parse_address(&state, &address)?;
    state
        .address_query(move |chain| {
            let (head, balance) = chain
                .store()
                .lock_balance(lock)
                .map_err(|error| Failure::of_address_index(&error))?;
            Ok(Json(AddressBalance {
                api_version: ApiVersion::V1,
                address: text,
                balance: AtomAmount::new(balance.atoms),
                utxos: balance.utxos,
                indexed_height: indexed(head)?.height,
            }))
        })
        .await
}

pub(crate) async fn words(
    State(state): State<ApiState>,
    Path(address): Path<String>,
) -> Result<Json<AddressWords>, Failure> {
    let network = state.feed.address_network();
    let parsed = Address::parse_for_network(&address, network)
        .map_err(|_| Failure::invalid("the address is not valid on this network"))?;
    Ok(Json(AddressWords {
        api_version: ApiVersion::V1,
        address: parsed.to_text(network),
        verification_words: address_verification_words(&parsed, network).join(" "),
    }))
}

pub(crate) async fn balances(
    State(state): State<ApiState>,
    Json(request): Json<AddressBatchRequest>,
) -> Result<Json<AddressBalances>, Failure> {
    let targets = parse_batch(&state, &request.addresses)?;
    state
        .address_query(move |chain| {
            let locks = targets.iter().map(|(_, lock)| *lock).collect::<Vec<_>>();
            let (head, rows) = chain
                .store()
                .lock_balance_batch(&locks)
                .map_err(|error| Failure::of_address_index(&error))?;
            let indexed_height = indexed(head)?.height;
            let balances = targets
                .into_iter()
                .zip(rows)
                .map(|((address, _), balance)| BalanceEntry {
                    address,
                    balance: AtomAmount::new(balance.atoms),
                    utxos: balance.utxos,
                })
                .collect();
            Ok(Json(AddressBalances {
                api_version: ApiVersion::V1,
                indexed_height,
                balances,
            }))
        })
        .await
}

pub(crate) async fn utxo_batch(
    State(state): State<ApiState>,
    Json(request): Json<AddressBatchRequest>,
) -> Result<Json<AddressUtxoBatch>, Failure> {
    let targets = parse_batch(&state, &request.addresses)?;
    state
        .address_query(move |chain| {
            let locks = targets.iter().map(|(_, lock)| *lock).collect::<Vec<_>>();
            let (head, pages) = chain
                .store()
                .lock_utxo_batch(&locks, MAX_BATCH_UTXOS_PER_ADDRESS)
                .map_err(|error| Failure::of_address_index(&error))?;
            let indexed_height = indexed(head)?.height;
            let addresses = targets
                .into_iter()
                .zip(pages)
                .map(|((address, _), page)| AddressUtxos {
                    address,
                    utxos: page.items.iter().map(utxo_dto).collect(),
                    truncated: page.more,
                })
                .collect();
            Ok(Json(AddressUtxoBatch {
                api_version: ApiVersion::V1,
                indexed_height,
                addresses,
            }))
        })
        .await
}

pub(crate) async fn history(
    State(state): State<ApiState>,
    Path(address): Path<String>,
    Query(query): Query<HistoryQuery>,
) -> Result<Json<AddressHistoryPage>, Failure> {
    let (text, lock) = parse_address(&state, &address)?;
    let limit = usize::from(
        query
            .limit
            .unwrap_or(DEFAULT_HISTORY_PAGE)
            .clamp(1, MAX_HISTORY_PAGE_LIMIT),
    );
    if let Some(range) = query.range(lock)? {
        return forward::history(state, text, lock, range, limit).await;
    }
    let before = query
        .cursor
        .as_deref()
        .map(decode_event_cursor)
        .transpose()?;
    state
        .address_query(move |chain| {
            let index = chain
                .store()
                .lock_index_read()
                .map_err(|error| Failure::of_address_index(&error))?;
            let head = indexed(index.head())?;
            let page = index
                .history(lock, before, limit)
                .map_err(|error| Failure::of_address_index(&error))?;
            let next_cursor = page
                .more
                .then(|| page.items.last().map(event_cursor))
                .flatten();
            let history_from = index
                .changes_from()
                .map_err(|error| Failure::of_address_index(&error))?
                .unwrap_or_else(|| head.height.saturating_add(1));
            Ok(Json(AddressHistoryPage {
                api_version: ApiVersion::V1,
                address: text,
                indexed_height: head.height,
                history_from,
                events: page.items.iter().map(event_view).collect(),
                next_cursor,
            }))
        })
        .await
}

pub(crate) async fn changes(
    State(state): State<ApiState>,
    Json(request): Json<AddressChangesRequest>,
) -> Result<Json<AddressChanges>, Failure> {
    let targets = parse_batch(&state, &request.addresses)?;
    let after = request.after_height;
    state
        .address_query(move |chain| read_changes(&chain, &targets, after).map(Json))
        .await
}

fn read_changes(
    chain: &ChainStore,
    targets: &[(String, SpendLock)],
    after: u64,
) -> Result<AddressChanges, Failure> {
    let index = chain
        .store()
        .lock_index_read()
        .map_err(|error| Failure::of_address_index(&error))?;
    let indexed_height = indexed(index.head())?.height;
    let mut answer = AddressChanges {
        api_version: ApiVersion::V1,
        after_height: after,
        indexed_height,
        changes: Vec::new(),
        resync: Vec::new(),
    };
    if indexed_height <= after {
        return Ok(answer);
    }
    let from = index
        .changes_from()
        .map_err(|error| Failure::of_address_index(&error))?;
    if from.is_none_or(|first| first > after + 1) {
        let held = targets
            .iter()
            .map(|(_, lock)| index.balance(*lock).map(|balance| balance.utxos > 0))
            .collect::<Result<Vec<_>, _>>()
            .map_err(|error| Failure::of_address_index(&error))?;
        drop(index);
        answer.resync = used_addresses(chain, targets, &held)?;
        return Ok(answer);
    }
    for (address, lock) in targets {
        let page = index
            .history(*lock, None, MAX_CHANGE_EVENTS_PER_ADDRESS + 1)
            .map_err(|error| Failure::of_address_index(&error))?;
        let recent = page
            .items
            .iter()
            .take_while(|event| event.height > after)
            .count();
        if recent == 0 {
            continue;
        }
        if recent > MAX_CHANGE_EVENTS_PER_ADDRESS {
            answer.resync.push(address.clone());
            continue;
        }
        let balance = index
            .balance(*lock)
            .map_err(|error| Failure::of_address_index(&error))?;
        answer
            .changes
            .extend(address_changes(address, &page.items[..recent], balance)?);
    }
    drop(index);
    answer.changes.sort_by_key(|change| change.finalized_height);
    Ok(answer)
}

/// The addresses something ever happened on, which a node knows without their history: an address
/// holds an output, or it spent one, and spending registers its key for good in the state itself.
fn used_addresses(
    chain: &ChainStore,
    targets: &[(String, SpendLock)],
    held: &[bool],
) -> Result<Vec<String>, Failure> {
    let view = chain
        .store()
        .finalized_state(chain.genesis(), chain.rules())
        .map_err(|_| Failure::internal())?;
    let registry = KeyRegistry::from_root(view.state().key_registry_root());
    let reader = view.state_nodes();
    let mut used = Vec::new();
    for ((address, lock), holds) in targets.iter().zip(held) {
        let registered = registry
            .get(&reader, *lock)
            .map_err(|_| Failure::internal())?
            .is_some();
        if *holds || registered {
            used.push(address.clone());
        }
    }
    Ok(used)
}

/// Walks newest first, so each change carries the balance left after its cut.
fn address_changes(
    address: &str,
    events: &[LockEvent],
    balance: LockBalance,
) -> Result<Vec<AddressChange>, Failure> {
    let (mut atoms, mut utxos) = (balance.atoms, balance.utxos);
    let mut changes = Vec::new();
    for group in events.chunk_by(|left, right| left.height == right.height) {
        let mut change = AddressChange {
            address: address.to_owned(),
            finalized_height: group[0].height,
            received: Vec::new(),
            spent: Vec::new(),
            balance: AtomAmount::new(atoms),
            utxos,
        };
        // Undo receipts before restoring spends, even when spends sort first.
        let mut spent = 0u128;
        for event in group {
            match event.kind {
                LockEventKind::Received => {
                    change.received.push(utxo_dto(&event.record));
                    atoms = atoms
                        .checked_sub(event.record.amount())
                        .ok_or_else(Failure::internal)?;
                    utxos = utxos.checked_sub(1).ok_or_else(Failure::internal)?;
                }
                LockEventKind::Spent => {
                    change.spent.push(outpoint_dto(event.record.outpoint()));
                    spent = spent
                        .checked_add(event.record.amount())
                        .ok_or_else(Failure::internal)?;
                }
            }
        }
        atoms = atoms.checked_add(spent).ok_or_else(Failure::internal)?;
        utxos = utxos
            .checked_add(change.spent.len() as u64)
            .ok_or_else(Failure::internal)?;
        changes.push(change);
    }
    Ok(changes)
}

pub(super) fn parse_address(state: &ApiState, text: &str) -> Result<(String, SpendLock), Failure> {
    let network = state.feed.address_network();
    let address = Address::parse_for_network(text, network)
        .map_err(|_| Failure::invalid("the address is not valid on this network"))?;
    Ok((address.to_text(network), address.lock()))
}

pub(super) fn parse_batch(
    state: &ApiState,
    addresses: &[String],
) -> Result<Vec<(String, SpendLock)>, Failure> {
    if addresses.is_empty() || addresses.len() > MAX_ADDRESS_BATCH {
        return Err(Failure::invalid("a batch names between 1 and 64 addresses"));
    }
    let mut seen = BTreeSet::new();
    let mut targets = Vec::with_capacity(addresses.len());
    for text in addresses {
        let (address, lock) = parse_address(state, text)?;
        if seen.insert(lock) {
            targets.push((address, lock));
        }
    }
    Ok(targets)
}

fn indexed(head: Option<LockIndexHead>) -> Result<LockIndexHead, Failure> {
    head.ok_or(Failure::unavailable(
        "the address index is still being built",
    ))
}

fn event_view(event: &LockEvent) -> AddressEvent {
    AddressEvent {
        finalized_height: event.height,
        kind: match event.kind {
            LockEventKind::Received => AddressEventKind::Received,
            LockEventKind::Spent => AddressEventKind::Spent,
        },
        outpoint: outpoint_dto(event.record.outpoint()),
        amount: AtomAmount::new(event.record.amount()),
        source: source_dto(event.record.source()),
        transaction_id: event.spender.map(Hash384Hex::new),
    }
}

fn cursor_lock_matches(cursor: Option<UtxoPageCursor>, lock: SpendLock) -> Result<(), Failure> {
    if cursor.is_some_and(|cursor| cursor.lock() != lock) {
        return Err(Failure::invalid(
            "the UTXO cursor belongs to another address",
        ));
    }
    Ok(())
}

fn cursor_anchor_matches(
    requested: Option<UtxoPageAnchor>,
    current: UtxoPageAnchor,
) -> Result<(), Failure> {
    if requested.is_some_and(|anchor| anchor != current) {
        return Err(Failure::conflict(
            "the UTXO snapshot advanced; restart the scan",
        ));
    }
    Ok(())
}

fn page_anchor(head: LockIndexHead) -> UtxoPageAnchor {
    UtxoPageAnchor {
        height: head.height,
        cut_id: Hash384Hex::new(head.cut_id),
        state_root: Hash384Hex::new(head.state_root),
    }
}

fn decode_utxo_cursor(cursor: &UtxoCursor) -> Result<UtxoPageCursor, Failure> {
    UtxoPageCursor::decode(cursor).map_err(|_| Failure::invalid("the UTXO cursor is not valid"))
}

fn event_cursor(event: &LockEvent) -> UtxoCursor {
    let outpoint = event.record.outpoint();
    let mut bytes = event.height.to_be_bytes().to_vec();
    bytes.push(event.kind as u8);
    bytes.extend_from_slice(outpoint.transaction_id.as_bytes());
    bytes.extend_from_slice(&outpoint.output_index.to_be_bytes());
    UtxoCursor::new(hex::encode(bytes)).expect("hex is a valid cursor alphabet")
}

fn decode_event_cursor(text: &str) -> Result<LockEventCursor, Failure> {
    let bytes = cursor_bytes(text, 8 + 1 + 48 + 4)?;
    let kind = match bytes[8] {
        0 => LockEventKind::Received,
        1 => LockEventKind::Spent,
        _ => return Err(Failure::invalid("the history cursor is not valid")),
    };
    Ok(LockEventCursor {
        height: u64::from_be_bytes(bytes[..8].try_into().expect("checked length")),
        kind,
        outpoint: OutPoint {
            transaction_id: Hash384(bytes[9..57].try_into().expect("checked length")),
            output_index: u32::from_be_bytes(bytes[57..].try_into().expect("checked length")),
        },
    })
}

fn cursor_bytes(text: &str, length: usize) -> Result<Vec<u8>, Failure> {
    let bytes = hex::decode(text).map_err(|_| Failure::invalid("the cursor is not valid"))?;
    if bytes.len() != length || hex::encode(&bytes) != text {
        return Err(Failure::invalid("the cursor is not valid"));
    }
    Ok(bytes)
}

#[cfg(test)]
#[path = "../../tests/address_routes.rs"]
mod tests;
