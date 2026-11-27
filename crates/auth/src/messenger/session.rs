use chacha20poly1305::{
    XChaCha20Poly1305, XNonce,
    aead::{Aead, KeyInit, Payload},
};
use libcrux_ml_kem::mlkem512::{self, MlKem512Ciphertext, MlKem512PublicKey};
use rand_core::{OsRng, RngCore};
use sha2::{Digest, Sha384};
use tenrai_primitives::{Hash384, text::is_safe_text};

use zeroize::Zeroizing;

use super::{
    CAPSULE_BYTES, CHAT_ID_BYTES, Frame, MAX_ACCEPT_TEXT_BYTES, MAX_NOTE_BYTES, MAX_TEXT_BYTES,
    MESSENGER_KEY_BYTES, MessengerError, MessengerIdentity, NONCE_BYTES, REFERENCE_BYTES,
    identity::mac,
};

const CHAT_DOMAIN: &[u8] = b"TENRAI-MESSENGER-v1/CHAT";
const REQUESTER_LABEL: &[u8] = b"TENRAI-MESSENGER-v1/REQUESTER";
const ACCEPTER_LABEL: &[u8] = b"TENRAI-MESSENGER-v1/ACCEPTER";

/// Who wrote a frame: the wallet that sent the request or the one that accepted it.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Side {
    Requester,
    Accepter,
}

impl Side {
    pub fn other(self) -> Self {
        match self {
            Self::Requester => Self::Accepter,
            Self::Accepter => Self::Requester,
        }
    }
}

/// The chat id and one key per direction; both sides derive the same.
pub struct ChatKeys {
    chat: [u8; CHAT_ID_BYTES],
    requester: Zeroizing<[u8; 32]>,
    accepter: Zeroizing<[u8; 32]>,
}

impl ChatKeys {
    /// The accepter's keys and capsule for `request`.
    pub fn accept(
        identity: &MessengerIdentity,
        request: &Hash384,
        requester_key: &[u8; MESSENGER_KEY_BYTES],
    ) -> Result<(Box<[u8; CAPSULE_BYTES]>, Self), MessengerError> {
        if !valid_key(requester_key) {
            return Err(MessengerError::Key);
        }
        let public = MlKem512PublicKey::from(requester_key);
        let (capsule, shared) =
            mlkem512::encapsulate(&public, *identity.accept_randomness(request)?);
        let shared = Zeroizing::new(shared);
        let capsule = Box::new(<[u8; CAPSULE_BYTES]>::from(capsule));
        let keys = Self::derive(shared.as_slice(), request, &capsule)?;
        Ok((capsule, keys))
    }

    /// The requester's keys; a capsule made for another key yields keys that open nothing.
    pub fn join(
        identity: &MessengerIdentity,
        request: &Hash384,
        capsule: &[u8; CAPSULE_BYTES],
    ) -> Result<Self, MessengerError> {
        let ciphertext = MlKem512Ciphertext::from(capsule);
        let shared = Zeroizing::new(mlkem512::decapsulate(identity.private_key(), &ciphertext));
        Self::derive(shared.as_slice(), request, capsule)
    }

    fn derive(
        shared: &[u8],
        request: &Hash384,
        capsule: &[u8; CAPSULE_BYTES],
    ) -> Result<Self, MessengerError> {
        let context = Sha384::new()
            .chain_update(CHAT_DOMAIN)
            .chain_update(request.0)
            .chain_update(capsule)
            .finalize();
        let mut chat = [0; CHAT_ID_BYTES];
        chat.copy_from_slice(&context[..CHAT_ID_BYTES]);
        Ok(Self {
            chat,
            requester: first_half(&*mac(shared, &[REQUESTER_LABEL, &context])?),
            accepter: first_half(&*mac(shared, &[ACCEPTER_LABEL, &context])?),
        })
    }

    pub fn chat_id(&self) -> [u8; CHAT_ID_BYTES] {
        self.chat
    }

    pub(super) fn seal(
        &self,
        side: Side,
        nonce: &[u8; NONCE_BYTES],
        head: &[u8],
        text: &[u8],
    ) -> Result<Vec<u8>, MessengerError> {
        self.cipher(side)
            .encrypt(
                XNonce::from_slice(nonce),
                Payload {
                    msg: text,
                    aad: head,
                },
            )
            .map_err(|_| MessengerError::Crypto)
    }

    pub(super) fn open(
        &self,
        side: Side,
        nonce: &[u8; NONCE_BYTES],
        head: &[u8],
        sealed: &[u8],
    ) -> Option<Vec<u8>> {
        self.cipher(side)
            .decrypt(
                XNonce::from_slice(nonce),
                Payload {
                    msg: sealed,
                    aad: head,
                },
            )
            .ok()
    }

    fn cipher(&self, side: Side) -> XChaCha20Poly1305 {
        let key: &[u8; 32] = match side {
            Side::Requester => &self.requester,
            Side::Accepter => &self.accepter,
        };
        XChaCha20Poly1305::new(key.into())
    }
}

/// Chat text may break lines: each line follows the payload rule, and at most two empty lines follow each other.
pub fn is_chat_text(text: &str) -> bool {
    !text.contains("\n\n\n\n") && text.split('\n').all(is_safe_text)
}

// Nothing that could hide or reorder text leaves this wallet, whoever calls in.
fn check_text(text: &[u8]) -> Result<(), MessengerError> {
    if std::str::from_utf8(text).is_ok_and(is_chat_text) {
        Ok(())
    } else {
        Err(MessengerError::Unsafe)
    }
}

pub(super) fn valid_key(key: &[u8; MESSENGER_KEY_BYTES]) -> bool {
    mlkem512::validate_public_key(&MlKem512PublicKey::from(key))
}

/// A random nonce for one frame.
pub fn fresh_nonce() -> [u8; NONCE_BYTES] {
    let mut nonce = [0; NONCE_BYTES];
    OsRng.fill_bytes(&mut nonce);
    nonce
}

/// The first frame of a chat; the note is public.
pub fn request_frame(identity: &MessengerIdentity, note: &[u8]) -> Result<Vec<u8>, MessengerError> {
    if note.len() > MAX_NOTE_BYTES {
        return Err(MessengerError::TooLong(MAX_NOTE_BYTES));
    }
    check_text(note)?;
    Ok(Frame::Request {
        key: Box::new(*identity.public_key()),
        note: note.to_vec(),
    }
    .encode())
}

/// The answer to `request`, sealed for the requester; `text` may be empty.
pub fn accept_frame(
    identity: &MessengerIdentity,
    request: &Hash384,
    requester_key: &[u8; MESSENGER_KEY_BYTES],
    text: &[u8],
    nonce: [u8; NONCE_BYTES],
) -> Result<Vec<u8>, MessengerError> {
    if text.len() > MAX_ACCEPT_TEXT_BYTES {
        return Err(MessengerError::TooLong(MAX_ACCEPT_TEXT_BYTES));
    }
    check_text(text)?;
    let (capsule, keys) = ChatKeys::accept(identity, request, requester_key)?;
    let mut reference = [0; REFERENCE_BYTES];
    reference.copy_from_slice(&request.0[..REFERENCE_BYTES]);
    let mut frame = Frame::Accept {
        reference,
        capsule,
        nonce,
        sealed: Vec::new(),
    };
    let sealed = keys.seal(Side::Accepter, &nonce, &frame.head(), text)?;
    if let Frame::Accept { sealed: slot, .. } = &mut frame {
        *slot = sealed;
    }
    Ok(frame.encode())
}

/// A message `side` writes in an open chat.
pub fn message_frame(
    keys: &ChatKeys,
    side: Side,
    text: &[u8],
    nonce: [u8; NONCE_BYTES],
) -> Result<Vec<u8>, MessengerError> {
    if text.is_empty() {
        return Err(MessengerError::Empty);
    }
    if text.len() > MAX_TEXT_BYTES {
        return Err(MessengerError::TooLong(MAX_TEXT_BYTES));
    }
    check_text(text)?;
    let head = Frame::Message {
        chat: keys.chat,
        nonce,
        sealed: Vec::new(),
    }
    .head();
    let sealed = keys.seal(side, &nonce, &head, text)?;
    Ok(Frame::Message {
        chat: keys.chat,
        nonce,
        sealed,
    }
    .encode())
}

fn first_half(wide: &[u8; 64]) -> Zeroizing<[u8; 32]> {
    let mut half = Zeroizing::new([0; 32]);
    half.copy_from_slice(&wide[..32]);
    half
}
