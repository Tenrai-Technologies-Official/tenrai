use std::collections::{BTreeMap, BTreeSet};

use tenrai_primitives::Hash384;

use super::{
    CAPSULE_BYTES, CHAT_ID_BYTES, ChatKeys, Frame, FrameError, MESSENGER_KEY_BYTES,
    MessengerIdentity, NONCE_BYTES, REFERENCE_BYTES, Side, is_chat_text, messenger_id,
    session::valid_key,
};

/// A transaction with a messenger frame as the wallet saw it.
#[derive(Clone, Debug)]
pub struct Observed {
    pub transaction: Hash384,
    pub payload: Vec<u8>,
    /// This wallet signed it.
    pub sent: bool,
    /// Owners of the spent outputs in input order.
    pub inputs: Vec<String>,
    /// The address the frame's atom went to.
    pub to: Option<String>,
    pub height: Option<u64>,
    pub time: Option<u64>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum MessageKind {
    Request,
    Accept,
    Message,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ChatMessage {
    pub transaction: Hash384,
    pub kind: MessageKind,
    pub mine: bool,
    /// `None` when the bytes are not UTF-8 or hold characters that are not shown safely.
    pub text: Option<String>,
    pub encrypted: bool,
    pub height: Option<u64>,
    pub time: Option<u64>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Chat {
    /// The request's transaction id names the chat.
    pub request: Hash384,
    pub side: Side,
    /// Where this wallet sends its frames.
    pub peer: String,
    /// The address the peer writes to.
    pub own: String,
    /// The requester's Messenger ID; only the accepter learns it.
    pub peer_id: Option<String>,
    pub requester_key: Box<[u8; MESSENGER_KEY_BYTES]>,
    pub capsule: Option<Box<[u8; CAPSULE_BYTES]>>,
    pub chat_id: Option<[u8; CHAT_ID_BYTES]>,
    pub messages: Vec<ChatMessage>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Rejected {
    pub transaction: Hash384,
    pub reason: &'static str,
}

#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct Chats {
    pub chats: Vec<Chat>,
    pub rejected: Vec<Rejected>,
}

struct Builder<'a> {
    identity: &'a MessengerIdentity,
    chats: Vec<Chat>,
    messages: Vec<Vec<(usize, ChatMessage)>>,
    keys: BTreeMap<[u8; CHAT_ID_BYTES], (usize, ChatKeys)>,
    nonces: BTreeSet<(usize, [u8; NONCE_BYTES])>,
    rejected: Vec<Rejected>,
}

/// Every chat in `observed`; requests first, then accepts, then messages, so the order given does not matter.
pub fn build_chats(identity: &MessengerIdentity, observed: &[Observed]) -> Chats {
    let mut builder = Builder {
        identity,
        chats: Vec::new(),
        messages: Vec::new(),
        keys: BTreeMap::new(),
        nonces: BTreeSet::new(),
        rejected: Vec::new(),
    };
    let mut seen = BTreeSet::new();
    let mut frames = Vec::new();
    for (index, entry) in observed.iter().enumerate() {
        if !seen.insert(entry.transaction) {
            continue;
        }
        match Frame::decode(&entry.payload) {
            Ok(frame) => frames.push((index, entry, frame)),
            Err(FrameError::NotMessenger) => {}
            Err(_) => builder.reject(entry, "not a valid messenger frame"),
        }
    }
    for (index, entry, frame) in &frames {
        builder.request(*index, entry, frame);
    }
    for (index, entry, frame) in &frames {
        builder.accept(*index, entry, frame);
    }
    for (index, entry, frame) in &frames {
        builder.message(*index, entry, frame);
    }
    builder.finish()
}

impl Builder<'_> {
    fn request(&mut self, index: usize, entry: &Observed, frame: &Frame) {
        let Frame::Request { key, note } = frame else {
            return;
        };
        let key: &[u8; MESSENGER_KEY_BYTES] = key;
        let own_key = key == self.identity.public_key();
        if own_key != entry.sent {
            return self.reject(entry, "the request carries the wrong messenger key");
        }
        if !valid_key(key) {
            return self.reject(entry, "the request carries no valid messenger key");
        }
        let (side, own, peer) = if entry.sent {
            (Side::Requester, entry.inputs.first(), entry.to.as_ref())
        } else {
            (Side::Accepter, entry.to.as_ref(), entry.inputs.first())
        };
        let (Some(own), Some(peer)) = (own, peer) else {
            return self.reject(entry, "the request names no addresses");
        };
        self.chats.push(Chat {
            request: entry.transaction,
            side,
            peer: peer.clone(),
            own: own.clone(),
            peer_id: (side == Side::Accepter).then(|| messenger_id(key)),
            requester_key: Box::new(*key),
            capsule: None,
            chat_id: None,
            messages: Vec::new(),
        });
        self.messages.push(vec![(
            index,
            message(entry, MessageKind::Request, entry.sent, note, false),
        )]);
    }

    fn accept(&mut self, index: usize, entry: &Observed, frame: &Frame) {
        let Frame::Accept {
            reference,
            capsule,
            nonce,
            sealed,
        } = frame
        else {
            return;
        };
        let capsule: &[u8; CAPSULE_BYTES] = capsule;
        let Some(position) = self
            .chats
            .iter()
            .position(|chat| chat.request.0[..REFERENCE_BYTES] == reference[..])
        else {
            return self.reject(entry, "an accept for an unknown request");
        };
        let chat = &self.chats[position];
        let requested = match chat.side {
            Side::Requester => &chat.peer,
            Side::Accepter => &chat.own,
        };
        if !entry.inputs.iter().any(|input| input == requested) {
            return self.reject(entry, "an accept without a coin of the requested address");
        }
        if entry.sent != (chat.side == Side::Accepter) {
            return self.reject(entry, "an accept from the wrong side");
        }
        let keys = match chat.side {
            Side::Requester => ChatKeys::join(self.identity, &chat.request, capsule),
            Side::Accepter => ChatKeys::accept(self.identity, &chat.request, &chat.requester_key)
                .and_then(|(own, keys)| {
                    if *own == *capsule {
                        Ok(keys)
                    } else {
                        Err(super::MessengerError::Key)
                    }
                }),
        };
        let Ok(keys) = keys else {
            return self.reject(entry, "an accept with another capsule");
        };
        let Some(text) = keys.open(Side::Accepter, nonce, &frame.head(), sealed) else {
            return self.reject(entry, "an accept that does not open");
        };
        if chat.chat_id.is_some_and(|known| known != keys.chat_id()) {
            return self.reject(entry, "an accept with another capsule");
        }
        if !self.nonces.insert((position, *nonce)) {
            return self.reject(entry, "a repeated frame");
        }
        let chat = &mut self.chats[position];
        chat.chat_id = Some(keys.chat_id());
        chat.capsule = Some(Box::new(*capsule));
        self.messages[position].push((
            index,
            message(entry, MessageKind::Accept, entry.sent, &text, true),
        ));
        self.keys.insert(keys.chat_id(), (position, keys));
    }

    fn message(&mut self, index: usize, entry: &Observed, frame: &Frame) {
        let Frame::Message {
            chat,
            nonce,
            sealed,
        } = frame
        else {
            return;
        };
        let Some((position, keys)) = self.keys.get(chat) else {
            return self.reject(entry, "a message for an unknown chat");
        };
        let position = *position;
        let side = self.chats[position].side;
        let head = frame.head();
        // Both sides hold both keys, so the key alone would let one side write in the other's name.
        let author = if entry.sent { side } else { side.other() };
        let Some(text) = keys.open(author, nonce, &head, sealed) else {
            let reason = if keys.open(author.other(), nonce, &head, sealed).is_some() {
                "a message from the wrong side"
            } else {
                "a message that does not open"
            };
            return self.reject(entry, reason);
        };
        if !self.nonces.insert((position, *nonce)) {
            return self.reject(entry, "a repeated frame");
        }
        self.messages[position].push((
            index,
            message(entry, MessageKind::Message, entry.sent, &text, true),
        ));
    }

    fn reject(&mut self, entry: &Observed, reason: &'static str) {
        self.rejected.push(Rejected {
            transaction: entry.transaction,
            reason,
        });
    }

    fn finish(mut self) -> Chats {
        for (chat, mut messages) in self.chats.iter_mut().zip(self.messages) {
            messages.sort_by_key(|(index, message)| {
                (
                    message.height.unwrap_or(u64::MAX),
                    message.time.unwrap_or(u64::MAX),
                    *index,
                )
            });
            chat.messages = messages.into_iter().map(|(_, message)| message).collect();
        }
        Chats {
            chats: self.chats,
            rejected: self.rejected,
        }
    }
}

fn message(
    entry: &Observed,
    kind: MessageKind,
    mine: bool,
    text: &[u8],
    encrypted: bool,
) -> ChatMessage {
    ChatMessage {
        transaction: entry.transaction,
        kind,
        mine,
        text: String::from_utf8(text.to_vec())
            .ok()
            .filter(|text| is_chat_text(text)),
        encrypted,
        height: entry.height,
        time: entry.time,
    }
}
