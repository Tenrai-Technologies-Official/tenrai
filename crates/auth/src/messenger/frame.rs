use tenrai_primitives::{MESSENGER_MARKER, params::consensus::MAX_TRANSPARENT_PAYLOAD_BYTES};

pub const MESSENGER_KEY_BYTES: usize = 800;
pub const CAPSULE_BYTES: usize = 768;
pub const REFERENCE_BYTES: usize = 8;
pub const CHAT_ID_BYTES: usize = 8;
pub const NONCE_BYTES: usize = 24;
pub const TAG_BYTES: usize = 16;
const HEADER_BYTES: usize = MESSENGER_MARKER.len() + 1;
pub const MAX_NOTE_BYTES: usize =
    MAX_TRANSPARENT_PAYLOAD_BYTES - HEADER_BYTES - MESSENGER_KEY_BYTES;
pub const MAX_ACCEPT_TEXT_BYTES: usize = MAX_TRANSPARENT_PAYLOAD_BYTES
    - HEADER_BYTES
    - REFERENCE_BYTES
    - CAPSULE_BYTES
    - NONCE_BYTES
    - TAG_BYTES;
pub const MAX_TEXT_BYTES: usize =
    MAX_TRANSPARENT_PAYLOAD_BYTES - HEADER_BYTES - CHAT_ID_BYTES - NONCE_BYTES - TAG_BYTES;

const REQUEST: u8 = 1;
const ACCEPT: u8 = 2;
const MESSAGE: u8 = 3;

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum Frame {
    /// The requester's messenger key and a note anyone can read.
    Request {
        key: Box<[u8; MESSENGER_KEY_BYTES]>,
        note: Vec<u8>,
    },
    /// The answer to the request whose transaction id starts with `reference`.
    Accept {
        reference: [u8; REFERENCE_BYTES],
        capsule: Box<[u8; CAPSULE_BYTES]>,
        nonce: [u8; NONCE_BYTES],
        sealed: Vec<u8>,
    },
    Message {
        chat: [u8; CHAT_ID_BYTES],
        nonce: [u8; NONCE_BYTES],
        sealed: Vec<u8>,
    },
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, thiserror::Error)]
pub enum FrameError {
    #[error("the payload is not a messenger frame")]
    NotMessenger,
    #[error("messenger frame kind {0} is unknown")]
    Kind(u8),
    #[error("the messenger frame is cut short")]
    Short,
    #[error("the messenger frame is longer than a payload may be")]
    Long,
}

impl Frame {
    pub fn decode(payload: &[u8]) -> Result<Self, FrameError> {
        let Some(rest) = payload.strip_prefix(MESSENGER_MARKER.as_slice()) else {
            return Err(FrameError::NotMessenger);
        };
        if payload.len() > MAX_TRANSPARENT_PAYLOAD_BYTES {
            return Err(FrameError::Long);
        }
        let (&kind, body) = rest.split_first().ok_or(FrameError::Short)?;
        match kind {
            REQUEST => {
                let (key, note) = split::<MESSENGER_KEY_BYTES>(body)?;
                Ok(Self::Request {
                    key: Box::new(key),
                    note: note.to_vec(),
                })
            }
            ACCEPT => {
                let (reference, body) = split::<REFERENCE_BYTES>(body)?;
                let (capsule, body) = split::<CAPSULE_BYTES>(body)?;
                let (nonce, sealed) = split::<NONCE_BYTES>(body)?;
                if sealed.len() < TAG_BYTES {
                    return Err(FrameError::Short);
                }
                Ok(Self::Accept {
                    reference,
                    capsule: Box::new(capsule),
                    nonce,
                    sealed: sealed.to_vec(),
                })
            }
            MESSAGE => {
                let (chat, body) = split::<CHAT_ID_BYTES>(body)?;
                let (nonce, sealed) = split::<NONCE_BYTES>(body)?;
                if sealed.len() <= TAG_BYTES {
                    return Err(FrameError::Short);
                }
                Ok(Self::Message {
                    chat,
                    nonce,
                    sealed: sealed.to_vec(),
                })
            }
            other => Err(FrameError::Kind(other)),
        }
    }

    pub fn encode(&self) -> Vec<u8> {
        let mut encoded = self.head();
        if let Self::Accept { nonce, sealed, .. } | Self::Message { nonce, sealed, .. } = self {
            encoded.extend_from_slice(nonce);
            encoded.extend_from_slice(sealed);
        }
        encoded
    }

    /// The frame up to the nonce; sealed text is bound to it.
    pub(super) fn head(&self) -> Vec<u8> {
        let mut head = MESSENGER_MARKER.to_vec();
        match self {
            Self::Request { key, note } => {
                head.push(REQUEST);
                head.extend_from_slice(key.as_slice());
                head.extend_from_slice(note);
            }
            Self::Accept {
                reference, capsule, ..
            } => {
                head.push(ACCEPT);
                head.extend_from_slice(reference);
                head.extend_from_slice(capsule.as_slice());
            }
            Self::Message { chat, .. } => {
                head.push(MESSAGE);
                head.extend_from_slice(chat);
            }
        }
        head
    }
}

fn split<const N: usize>(bytes: &[u8]) -> Result<([u8; N], &[u8]), FrameError> {
    let (head, rest) = bytes.split_at_checked(N).ok_or(FrameError::Short)?;
    let head = head.try_into().map_err(|_| FrameError::Short)?;
    Ok((head, rest))
}
