/// A zero byte, `TRM` and the version, `protocol/messenger-v1.md`; no text payload starts with a zero byte.
pub const MESSENGER_MARKER: [u8; 5] = [0, b'T', b'R', b'M', 1];

/// Messenger frames belong in a chat and are never shown as a payload.
pub fn is_messenger_payload(payload: &[u8]) -> bool {
    payload.starts_with(&MESSENGER_MARKER)
}
