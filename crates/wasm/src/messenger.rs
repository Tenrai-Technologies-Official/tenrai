use serde::{Deserialize, Serialize};
use tenrai_auth::{
    WalletRoot,
    messenger::{
        CAPSULE_BYTES, Chat, ChatKeys, Chats, Frame, MAX_ACCEPT_TEXT_BYTES, MAX_NOTE_BYTES,
        MAX_TEXT_BYTES, MESSENGER_KEY_BYTES, MessageKind, MessengerIdentity, Observed, Side,
        accept_frame, build_chats, fresh_nonce, message_frame, request_frame,
    },
};
use tenrai_primitives::{
    Hash384, is_messenger_payload, params::consensus::MAX_TRANSPARENT_PAYLOAD_BYTES,
};

use crate::{error::ApiError, text::parse_json};

const MAX_OBSERVED_JSON_BYTES: usize = 16 * 1024 * 1024;
const MAX_CHAT_JSON_BYTES: usize = 64 * 1024;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ObservedJson {
    transaction: String,
    payload_hex: String,
    sent: bool,
    inputs: Vec<String>,
    to: Option<String>,
    height: Option<u64>,
    time: Option<u64>,
}

#[derive(Serialize)]
struct ChatsJson {
    chats: Vec<ChatJson>,
    rejected: Vec<RejectedJson>,
}

#[derive(Deserialize, Serialize)]
struct ChatJson {
    request: String,
    side: String,
    #[serde(default)]
    peer: String,
    #[serde(default)]
    own: String,
    #[serde(default)]
    peer_id: Option<String>,
    #[serde(default)]
    chat_id: Option<String>,
    requester_key: String,
    #[serde(default)]
    capsule: Option<String>,
    #[serde(default)]
    messages: Vec<MessageJson>,
}

#[derive(Deserialize, Serialize)]
struct MessageJson {
    transaction: String,
    kind: String,
    mine: bool,
    text: Option<String>,
    encrypted: bool,
    height: Option<u64>,
    time: Option<u64>,
}

#[derive(Serialize)]
struct RejectedJson {
    transaction: String,
    reason: &'static str,
}

#[derive(Serialize)]
struct LimitsJson {
    note: usize,
    accept: usize,
    text: usize,
}

pub(crate) fn limits() -> String {
    serde_json::to_string(&LimitsJson {
        note: MAX_NOTE_BYTES,
        accept: MAX_ACCEPT_TEXT_BYTES,
        text: MAX_TEXT_BYTES,
    })
    .unwrap_or_default()
}

pub(crate) fn is_messenger(payload_hex: &str) -> bool {
    payload_hex.len() <= MAX_TRANSPARENT_PAYLOAD_BYTES * 2
        && hex::decode(payload_hex).is_ok_and(|payload| is_messenger_payload(&payload))
}

pub(crate) fn id(root: &WalletRoot) -> Result<String, ApiError> {
    Ok(identity(root)?.id())
}

pub(crate) fn request(root: &WalletRoot, note: &str) -> Result<String, ApiError> {
    request_frame(&identity(root)?, note.as_bytes())
        .map(hex::encode)
        .map_err(ApiError::Messenger)
}

pub(crate) fn accept(
    root: &WalletRoot,
    request: &str,
    request_payload_hex: &str,
    text: &str,
) -> Result<String, ApiError> {
    let request = transaction(request, "request")?;
    let payload = payload(request_payload_hex)?;
    let Ok(Frame::Request { key, .. }) = Frame::decode(&payload) else {
        return Err(ApiError::Field("request_payload_hex"));
    };
    accept_frame(
        &identity(root)?,
        &request,
        &key,
        text.as_bytes(),
        fresh_nonce(),
    )
    .map(hex::encode)
    .map_err(ApiError::Messenger)
}

pub(crate) fn message(root: &WalletRoot, chat: &str, text: &str) -> Result<String, ApiError> {
    let chat: ChatJson = parse_json(chat, MAX_CHAT_JSON_BYTES)?;
    let identity = identity(root)?;
    let request = transaction(&chat.request, "request")?;
    let side = side(&chat.side)?;
    let keys = match side {
        Side::Requester => {
            let capsule = chat.capsule.as_deref().ok_or(ApiError::Field("capsule"))?;
            let capsule: [u8; CAPSULE_BYTES] = fixed(capsule, "capsule")?;
            ChatKeys::join(&identity, &request, &capsule).map_err(ApiError::Messenger)?
        }
        Side::Accepter => {
            let key: [u8; MESSENGER_KEY_BYTES] = fixed(&chat.requester_key, "requester_key")?;
            ChatKeys::accept(&identity, &request, &key)
                .map_err(ApiError::Messenger)?
                .1
        }
    };
    message_frame(&keys, side, text.as_bytes(), fresh_nonce())
        .map(hex::encode)
        .map_err(ApiError::Messenger)
}

pub(crate) fn chats(root: &WalletRoot, observed: &str) -> Result<String, ApiError> {
    let observed: Vec<ObservedJson> = parse_json(observed, MAX_OBSERVED_JSON_BYTES)?;
    let observed = observed
        .into_iter()
        .map(|entry| {
            Ok(Observed {
                transaction: transaction(&entry.transaction, "transaction")?,
                payload: payload(&entry.payload_hex)?,
                sent: entry.sent,
                inputs: entry.inputs,
                to: entry.to,
                height: entry.height,
                time: entry.time,
            })
        })
        .collect::<Result<Vec<_>, ApiError>>()?;
    let Chats { chats, rejected } = build_chats(&identity(root)?, &observed);
    serde_json::to_string(&ChatsJson {
        chats: chats.into_iter().map(chat_json).collect(),
        rejected: rejected
            .into_iter()
            .map(|rejected| RejectedJson {
                transaction: rejected.transaction.to_hex(),
                reason: rejected.reason,
            })
            .collect(),
    })
    .map_err(|_| ApiError::Response)
}

fn chat_json(chat: Chat) -> ChatJson {
    ChatJson {
        request: chat.request.to_hex(),
        side: match chat.side {
            Side::Requester => "requester",
            Side::Accepter => "accepter",
        }
        .to_owned(),
        peer: chat.peer,
        own: chat.own,
        peer_id: chat.peer_id,
        chat_id: chat.chat_id.map(hex::encode),
        requester_key: hex::encode(chat.requester_key.as_slice()),
        capsule: chat.capsule.map(|capsule| hex::encode(capsule.as_slice())),
        messages: chat
            .messages
            .into_iter()
            .map(|message| MessageJson {
                transaction: message.transaction.to_hex(),
                kind: match message.kind {
                    MessageKind::Request => "request",
                    MessageKind::Accept => "accept",
                    MessageKind::Message => "message",
                }
                .to_owned(),
                mine: message.mine,
                text: message.text,
                encrypted: message.encrypted,
                height: message.height,
                time: message.time,
            })
            .collect(),
    }
}

fn identity(root: &WalletRoot) -> Result<MessengerIdentity, ApiError> {
    MessengerIdentity::derive(root).map_err(ApiError::Messenger)
}

fn side(value: &str) -> Result<Side, ApiError> {
    match value {
        "requester" => Ok(Side::Requester),
        "accepter" => Ok(Side::Accepter),
        _ => Err(ApiError::Field("side")),
    }
}

fn transaction(value: &str, field: &'static str) -> Result<Hash384, ApiError> {
    Hash384::from_hex(value).map_err(|_| ApiError::Field(field))
}

fn payload(value: &str) -> Result<Vec<u8>, ApiError> {
    if value.len() > MAX_TRANSPARENT_PAYLOAD_BYTES * 2 {
        return Err(ApiError::Field("payload_hex"));
    }
    hex::decode(value).map_err(|_| ApiError::Field("payload_hex"))
}

fn fixed<const N: usize>(value: &str, field: &'static str) -> Result<[u8; N], ApiError> {
    let bytes = hex::decode(value).map_err(|_| ApiError::Field(field))?;
    bytes.try_into().map_err(|_| ApiError::Field(field))
}
