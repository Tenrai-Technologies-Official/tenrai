//! One payload per recipient inside a transaction's single payload, `protocol/recipient-payloads-v1.md`.

/// A zero byte, `TRP` and the version; no text payload starts with a zero byte.
pub const RECIPIENT_PAYLOADS_MARKER: [u8; 5] = [0, b'T', b'R', b'P', 1];

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RecipientPayload {
    pub output: u8,
    pub payload: Vec<u8>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, thiserror::Error)]
pub enum RecipientPayloadsError {
    #[error("recipient payloads need at least one entry")]
    NoEntries,
    #[error("the payload for output {0} is empty")]
    Empty(u8),
    #[error("output {0} comes after a higher or the same output; give outputs in rising order")]
    Unordered(u8),
    #[error("the payload for output {0} is longer than 65535 bytes")]
    TooLong(u8),
}

/// The marker and the entries, outputs rising; the network's payload limit is checked when planning.
pub fn encode_recipient_payloads(
    entries: &[RecipientPayload],
) -> Result<Vec<u8>, RecipientPayloadsError> {
    if entries.is_empty() {
        return Err(RecipientPayloadsError::NoEntries);
    }
    let mut encoded = RECIPIENT_PAYLOADS_MARKER.to_vec();
    let mut last: Option<u8> = None;
    for entry in entries {
        if last.is_some_and(|last| entry.output <= last) {
            return Err(RecipientPayloadsError::Unordered(entry.output));
        }
        if entry.payload.is_empty() {
            return Err(RecipientPayloadsError::Empty(entry.output));
        }
        let length = u16::try_from(entry.payload.len())
            .map_err(|_| RecipientPayloadsError::TooLong(entry.output))?;
        encoded.push(entry.output);
        encoded.extend_from_slice(&length.to_be_bytes());
        encoded.extend_from_slice(&entry.payload);
        last = Some(entry.output);
    }
    Ok(encoded)
}

/// The entries when `payload` is in this layout, else `None`: then it is one payload for the whole transaction.
pub fn decode_recipient_payloads(payload: &[u8]) -> Option<Vec<RecipientPayload>> {
    let mut rest = payload.strip_prefix(&RECIPIENT_PAYLOADS_MARKER)?;
    let mut entries: Vec<RecipientPayload> = Vec::new();
    while let [output, high, low, tail @ ..] = rest {
        let length = usize::from(u16::from_be_bytes([*high, *low]));
        if length == 0
            || tail.len() < length
            || entries.last().is_some_and(|last| last.output >= *output)
        {
            return None;
        }
        entries.push(RecipientPayload {
            output: *output,
            payload: tail[..length].to_vec(),
        });
        rest = &tail[length..];
    }
    (rest.is_empty() && !entries.is_empty()).then_some(entries)
}

#[cfg(test)]
mod tests;
