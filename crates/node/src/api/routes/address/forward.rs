use super::*;
use tenrai_traidag_storage::LockIndexError;

const CURSOR_VERSION: u8 = 0xf1;
const CURSOR_BYTES: usize = 1 + 41 + 8 + 8 + 61;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct HistoryQuery {
    pub(super) cursor: Option<String>,
    pub(super) limit: Option<u16>,
    after_height: Option<u64>,
    at_height: Option<u64>,
}

#[derive(Clone, Copy)]
pub(super) struct HistoryRange {
    after_height: u64,
    at_height: u64,
    after: Option<LockEventCursor>,
}

impl HistoryQuery {
    pub(super) fn range(&self, lock: SpendLock) -> Result<Option<HistoryRange>, Failure> {
        let (after_height, at_height) = match (self.after_height, self.at_height) {
            (None, None) => return Ok(None),
            (Some(after), Some(at)) if after <= at => (after, at),
            _ => {
                return Err(Failure::invalid(
                    "history requires after_height <= at_height together",
                ));
            }
        };
        let after = self
            .cursor
            .as_deref()
            .map(|text| decode_cursor(text, lock, after_height, at_height))
            .transpose()?;
        Ok(Some(HistoryRange {
            after_height,
            at_height,
            after,
        }))
    }
}

pub(super) async fn history(
    state: ApiState,
    address: String,
    lock: SpendLock,
    range: HistoryRange,
    limit: usize,
) -> Result<Json<AddressHistoryPage>, Failure> {
    state
        .address_query(move |chain| {
            let (page, history_from) = chain
                .store()
                .lock_history_range(
                    lock,
                    range.after_height,
                    range.at_height,
                    range.after,
                    limit,
                )
                .map_err(range_failure)?;
            let next_cursor = page
                .more
                .then(|| {
                    page.items.last().map(|event| {
                        encode_cursor(lock, range.after_height, range.at_height, event)
                    })
                })
                .flatten();
            Ok(Json(AddressHistoryPage {
                api_version: ApiVersion::V1,
                address,
                indexed_height: indexed(page.head)?.height,
                history_from,
                events: page.items.iter().map(event_view).collect(),
                next_cursor,
            }))
        })
        .await
}

fn range_failure(error: LockIndexError) -> Failure {
    match error {
        LockIndexError::InvalidRange => Failure::invalid("the history range is not valid"),
        LockIndexError::IndexBehind => {
            Failure::unavailable("the address index has not reached at_height")
        }
        LockIndexError::HistoryNotHeld => {
            Failure::not_held("this node does not hold the complete history range")
        }
        LockIndexError::Disabled => Failure::unavailable(crate::api::error::ADDRESS_INDEX_OFF),
        _ => Failure::internal(),
    }
}

fn encode_cursor(lock: SpendLock, after: u64, at: u64, event: &LockEvent) -> UtxoCursor {
    let mut bytes = Vec::with_capacity(CURSOR_BYTES);
    bytes.push(CURSOR_VERSION);
    bytes.extend_from_slice(lock.as_bytes());
    bytes.extend_from_slice(&after.to_be_bytes());
    bytes.extend_from_slice(&at.to_be_bytes());
    bytes.extend_from_slice(
        &hex::decode(event_cursor(event).as_str()).expect("canonical event cursor"),
    );
    UtxoCursor::new(hex::encode(bytes)).expect("a fixed-size hexadecimal cursor")
}

fn decode_cursor(
    text: &str,
    lock: SpendLock,
    after: u64,
    at: u64,
) -> Result<LockEventCursor, Failure> {
    if text.len() != CURSOR_BYTES * 2 {
        return Err(Failure::invalid("the forward history cursor is not valid"));
    }
    let bytes = cursor_bytes(text, CURSOR_BYTES)?;
    if bytes[0] != CURSOR_VERSION
        || &bytes[1..42] != lock.as_bytes()
        || bytes[42..50] != after.to_be_bytes()
        || bytes[50..58] != at.to_be_bytes()
    {
        return Err(Failure::invalid(
            "the forward history cursor has another address or range",
        ));
    }
    let last = decode_event_cursor(&hex::encode(&bytes[58..]))?;
    if last.height <= after || last.height > at {
        return Err(Failure::invalid(
            "the forward history cursor lies outside the range",
        ));
    }
    Ok(last)
}

#[cfg(test)]
#[path = "../../tests/forward_history_cursor.rs"]
mod tests;
