use crate::{error::ApiError, text::parse_json};
use serde::{Deserialize, Serialize};
use tenrai_primitives::{
    RecipientPayload, decode_recipient_payloads, encode_recipient_payloads,
    params::consensus::MAX_TRANSPARENT_PAYLOAD_BYTES,
};

const MAX_ENTRIES_JSON_BYTES: usize = 16 * 1024;

#[derive(Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Entry {
    output: u8,
    payload_hex: String,
}

pub(crate) fn encode(entries: &str) -> Result<String, ApiError> {
    let entries: Vec<Entry> = parse_json(entries, MAX_ENTRIES_JSON_BYTES)?;
    let entries = entries
        .into_iter()
        .map(|entry| {
            let payload =
                hex::decode(&entry.payload_hex).map_err(|_| ApiError::Field("payload_hex"))?;
            Ok(RecipientPayload {
                output: entry.output,
                payload,
            })
        })
        .collect::<Result<Vec<_>, ApiError>>()?;
    let encoded = encode_recipient_payloads(&entries).map_err(|_| ApiError::Field("entries"))?;
    if encoded.len() > MAX_TRANSPARENT_PAYLOAD_BYTES {
        return Err(ApiError::Range("payload"));
    }
    Ok(hex::encode(encoded))
}

pub(crate) fn decode(payload_hex: &str) -> Result<Option<String>, ApiError> {
    if payload_hex.len() > MAX_TRANSPARENT_PAYLOAD_BYTES * 2 {
        return Err(ApiError::RequestTooLarge);
    }
    let payload = hex::decode(payload_hex).map_err(|_| ApiError::Field("payload_hex"))?;
    let Some(entries) = decode_recipient_payloads(&payload) else {
        return Ok(None);
    };
    let entries: Vec<Entry> = entries
        .into_iter()
        .map(|entry| Entry {
            output: entry.output,
            payload_hex: hex::encode(entry.payload),
        })
        .collect();
    serde_json::to_string(&entries)
        .map(Some)
        .map_err(|_| ApiError::Response)
}
