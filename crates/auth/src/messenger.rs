mod chats;
mod frame;
mod identity;
mod session;

pub use chats::{Chat, ChatMessage, Chats, MessageKind, Observed, Rejected, build_chats};
pub use frame::{
    CAPSULE_BYTES, CHAT_ID_BYTES, Frame, FrameError, MAX_ACCEPT_TEXT_BYTES, MAX_NOTE_BYTES,
    MAX_TEXT_BYTES, MESSENGER_KEY_BYTES, NONCE_BYTES, REFERENCE_BYTES, TAG_BYTES,
};
pub use identity::{MessengerIdentity, messenger_id};
pub use session::{
    ChatKeys, Side, accept_frame, fresh_nonce, is_chat_text, message_frame, request_frame,
};

#[derive(Clone, Copy, Debug, Eq, PartialEq, thiserror::Error)]
pub enum MessengerError {
    #[error("messenger cryptography failed")]
    Crypto,
    #[error("the request carries no valid messenger key")]
    Key,
    #[error("the text is longer than {0} bytes")]
    TooLong(usize),
    #[error("a message needs text")]
    Empty,
    #[error("the text holds control, direction or invisible characters")]
    Unsafe,
}

#[cfg(test)]
mod tests;
