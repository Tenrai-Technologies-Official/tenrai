mod difficulty;
mod login;
mod message;
pub mod v2;

pub use difficulty::{
    DifficultyParseError, ShareDifficulty, difficulty_of, format_difficulty, format_scaled,
    target_for,
};
pub use login::{DEFAULT_WORKER, join_login, parse_worker, split_login, worker_name};
pub use message::{
    BlockSubmission, ClientMessage, JobNotice, ProtocolError, RejectReason, ServerMessage,
    SubscribeResult,
};

pub const PROTOCOL: &str = "tenrai-mining-v1";
pub const ALPN: &[u8] = b"tenrai-mining/1";
pub const MAX_LINE_BYTES: usize = 16_384;

/// The wire format of a listener or a pool URL; both carry the same mining messages.
#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub enum Protocol {
    V1,
    V2,
}

impl Protocol {
    pub const ALL: [Self; 2] = [Self::V1, Self::V2];

    pub const fn name(self) -> &'static str {
        match self {
            Self::V1 => "v1",
            Self::V2 => "v2",
        }
    }

    pub const fn label(self) -> &'static str {
        match self {
            Self::V1 => "V1",
            Self::V2 => "V2",
        }
    }

    pub const fn id(self) -> &'static str {
        match self {
            Self::V1 => PROTOCOL,
            Self::V2 => v2::PROTOCOL,
        }
    }

    pub const fn alpn(self) -> &'static [u8] {
        match self {
            Self::V1 => ALPN,
            Self::V2 => v2::ALPN,
        }
    }

    pub const fn scheme(self, tls: bool) -> &'static str {
        match (self, tls) {
            (Self::V1, false) => "stratum+tcp",
            (Self::V1, true) => "stratum+tls",
            (Self::V2, _) => "stratum2+tls",
        }
    }
}
