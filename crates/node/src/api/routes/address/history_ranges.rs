use super::*;
use tenrai_client_api::{
    AddressHistoryRangeEvent, AddressHistoryRangesPage, AddressHistoryRangesRequest,
};
use tenrai_primitives::sha384_domain_hash;
use tenrai_traidag_storage::LockIndexError;

const VERSION: u8 = 0xf2;
const BYTES: usize = 112;
const POSITION: usize = 51;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct Cursor {
    completed: usize,
    last: Option<LockEventCursor>,
}

pub(crate) async fn history_ranges(
    State(state): State<ApiState>,
    Json(request): Json<AddressHistoryRangesRequest>,
) -> Result<Json<AddressHistoryRangesPage>, Failure> {
    if request.addresses.is_empty() || request.addresses.len() > MAX_ADDRESS_BATCH {
        return Err(Failure::invalid(
            "a batch names between1 and64 unique addresses",
        ));
    }
    let limit = request.limit.unwrap_or(MAX_HISTORY_PAGE_LIMIT);
    if limit == 0 || limit > MAX_HISTORY_PAGE_LIMIT {
        return Err(Failure::invalid(
            "history-range limit must be between1 and256",
        ));
    }
    let mut seen = BTreeSet::new();
    let mut addresses = Vec::with_capacity(request.addresses.len());
    let mut ranges = Vec::with_capacity(request.addresses.len());
    for entry in &request.addresses {
        let (canonical, lock) = parse_address(&state, &entry.address)?;
        if canonical != entry.address
            || !seen.insert(lock)
            || entry.after_height > request.at_height
        {
            return Err(Failure::invalid(
                "history ranges require unique canonical addresses and after_height <= at_height",
            ));
        }
        addresses.push(canonical);
        ranges.push((lock, entry.after_height));
    }
    state
        .address_query(move |chain| {
            let binding = scope(
                chain.genesis().chain_id(),
                chain.genesis().genesis_id(),
                request.at_height,
                &ranges,
            );
            let cursor = request
                .cursor
                .as_ref()
                .map(|text| decode(text.as_str(), binding, request.at_height, &ranges))
                .transpose()?
                .unwrap_or(Cursor {
                    completed: 0,
                    last: None,
                });
            let page = chain
                .store()
                .lock_history_ranges(
                    &ranges,
                    request.at_height,
                    cursor.completed,
                    cursor.last,
                    usize::from(limit),
                )
                .map_err(failure)?;
            let next_cursor = (page.completed < ranges.len()).then(|| {
                encode(
                    binding,
                    Cursor {
                        completed: page.completed,
                        last: page.last,
                    },
                )
            });
            let events = page
                .events
                .iter()
                .map(|(owner, event)| {
                    AddressHistoryRangeEvent::new(addresses[*owner].clone(), event_view(event))
                })
                .collect();
            Ok(Json(AddressHistoryRangesPage {
                api_version: ApiVersion::V1,
                at_height: request.at_height,
                indexed_height: page.head.height,
                history_from: page.history_from,
                events,
                completed: addresses.into_iter().take(page.completed).collect(),
                next_cursor,
            }))
        })
        .await
}

fn failure(error: LockIndexError) -> Failure {
    match error {
        LockIndexError::PageLimit | LockIndexError::InvalidRange => {
            Failure::invalid("invalid finite history-range batch")
        }
        LockIndexError::IndexBehind => {
            Failure::unavailable("the address index has not reached at_height")
        }
        LockIndexError::HistoryNotHeld => {
            Failure::not_held("this node does not hold every original history range")
        }
        LockIndexError::Disabled => Failure::unavailable(crate::api::error::ADDRESS_INDEX_OFF),
        _ => Failure::internal(),
    }
}

fn scope(chain: Hash384, genesis: Hash384, at: u64, ranges: &[(SpendLock, u64)]) -> Hash384 {
    let mut bytes = Vec::with_capacity(105 + ranges.len() * 49);
    bytes.extend_from_slice(chain.as_bytes());
    bytes.extend_from_slice(genesis.as_bytes());
    bytes.extend_from_slice(&at.to_be_bytes());
    bytes.push(u8::try_from(ranges.len()).expect("validated range count"));
    for (lock, after) in ranges {
        bytes.extend_from_slice(lock.as_bytes());
        bytes.extend_from_slice(&after.to_be_bytes());
    }
    sha384_domain_hash(b"TRAI_ADDRESS_HISTORY_RANGE_V1", &[&bytes])
}

fn encode(binding: Hash384, cursor: Cursor) -> UtxoCursor {
    let mut bytes = [0_u8; BYTES];
    bytes[0] = VERSION;
    bytes[1..49].copy_from_slice(binding.as_bytes());
    bytes[49] = u8::try_from(cursor.completed).expect("a bounded active owner index");
    if let Some(last) = cursor.last {
        bytes[50] = 1;
        bytes[POSITION..POSITION + 8].copy_from_slice(&last.height.to_be_bytes());
        bytes[POSITION + 8] = last.kind as u8;
        bytes[POSITION + 9..POSITION + 57].copy_from_slice(last.outpoint.transaction_id.as_bytes());
        bytes[POSITION + 57..].copy_from_slice(&last.outpoint.output_index.to_be_bytes());
    }
    UtxoCursor::new(hex::encode(bytes)).expect("fixed canonical hexadecimal cursor")
}

fn decode(
    text: &str,
    binding: Hash384,
    at: u64,
    ranges: &[(SpendLock, u64)],
) -> Result<Cursor, Failure> {
    if text.len() != BYTES * 2 {
        return Err(Failure::invalid("invalid history-range cursor length"));
    }
    let bytes = cursor_bytes(text, BYTES)?;
    let completed = usize::from(bytes[49]);
    if bytes[0] != VERSION || &bytes[1..49] != binding.as_bytes() || completed >= ranges.len() {
        return Err(Failure::invalid(
            "history-range cursor has another scope or owner",
        ));
    }
    let last = match bytes[50] {
        0 if bytes[POSITION..].iter().all(|byte| *byte == 0) => None,
        1 => Some(decode_event_cursor(&hex::encode(&bytes[POSITION..]))?),
        _ => {
            return Err(Failure::invalid(
                "history-range cursor has an invalid position flag",
            ));
        }
    };
    if last.is_some_and(|last| last.height <= ranges[completed].1 || last.height > at) {
        return Err(Failure::invalid(
            "history-range position lies outside its owner interval",
        ));
    }
    Ok(Cursor { completed, last })
}

#[cfg(test)]
#[path = "../../tests/history_ranges_cursor.rs"]
mod tests;
