use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use thiserror::Error;

/// Extra fields from other bridges are ignored; every listed field is required.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct JobNotice {
    pub job_id: String,
    pub header: String,
    /// Bound share target.
    pub share_target: String,
    pub target: String,
    pub registration_height: u64,
    pub network: String,
    pub clean: bool,
    /// The body carries transactions, so the job's first block uses it up; older servers leave it out.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub single_block: bool,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct SubscribeResult {
    pub protocol: String,
    pub pow_algorithm_id: u8,
    pub spec_revision: u32,
    pub chain_id: String,
    pub nonce_prefix: String,
    /// Sent by pools whose blocks pay the pool; a miner takes such work only when told to.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pool_address: Option<String>,
}

#[derive(Clone, Debug, PartialEq)]
pub enum ClientMessage {
    Subscribe {
        id: Value,
        agent: String,
        tag: String,
        pow_algorithm_id: u8,
        spec_revision: u32,
    },
    Authorize {
        id: Value,
        login: String,
        password: String,
    },
    EnableStandby {
        id: Value,
        window: Option<u64>,
        batch: bool,
    },
    SubmitBatch(Vec<BlockSubmission>),
    Submit {
        id: Value,
        worker: String,
        job_id: String,
        nonce: String,
    },
    Unknown {
        id: Value,
        method: String,
    },
}

#[derive(Clone, Debug, PartialEq)]
pub struct BlockSubmission {
    pub id: Value,
    pub job_id: String,
    pub nonce: String,
}

#[derive(Clone, Debug, PartialEq)]
pub enum ServerMessage {
    Response {
        id: Value,
        outcome: Result<Value, (i64, String)>,
    },
    Notify(JobNotice),
    SetTarget(String),
    /// A notification this protocol does not define, such as `client.show_message`.
    Other(String),
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum RejectReason {
    Unsupported,
    StaleJob,
    Duplicate,
    LowDifficulty,
    Unauthorized,
    RateLimited,
    Malformed,
    InvalidAddress,
    InvalidTag,
    Banned,
}

#[derive(Debug, Error)]
pub enum ProtocolError {
    #[error("invalid JSON: {0}")]
    Json(#[from] serde_json::Error),
    #[error("malformed {0}")]
    Shape(&'static str),
}

impl RejectReason {
    pub const fn code(self) -> i64 {
        match self {
            Self::Unsupported => 20,
            Self::StaleJob => 21,
            Self::Duplicate => 22,
            Self::LowDifficulty => 23,
            Self::Unauthorized => 24,
            Self::RateLimited => 25,
            Self::Malformed => 26,
            Self::InvalidAddress => 27,
            Self::InvalidTag => 28,
            Self::Banned => 29,
        }
    }

    pub const fn from_code(code: i64) -> Self {
        match code {
            21 => Self::StaleJob,
            22 => Self::Duplicate,
            23 => Self::LowDifficulty,
            24 => Self::Unauthorized,
            25 => Self::RateLimited,
            26 => Self::Malformed,
            27 => Self::InvalidAddress,
            28 => Self::InvalidTag,
            29 => Self::Banned,
            _ => Self::Unsupported,
        }
    }

    pub const fn message(self) -> &'static str {
        match self {
            Self::Unsupported => "unsupported request",
            Self::StaleJob => "job not found or stale",
            Self::Duplicate => "duplicate share",
            Self::LowDifficulty => "share above target",
            Self::Unauthorized => "subscribe and authorize first",
            Self::RateLimited => "submission rate limit exceeded",
            Self::Malformed => "malformed share",
            Self::InvalidAddress => "log in as <address>.<worker> with an address of this network",
            Self::InvalidTag => "the miner tag is not allowed",
            Self::Banned => "banned for invalid shares or requests; try again later",
        }
    }
}

impl ClientMessage {
    pub fn to_line(&self) -> String {
        let (id, method, params) = match self {
            Self::Subscribe {
                id,
                agent,
                tag,
                pow_algorithm_id,
                spec_revision,
            } => (
                id,
                "mining.subscribe",
                json!([agent, tag, pow_algorithm_id, spec_revision]),
            ),
            Self::Authorize {
                id,
                login,
                password,
            } => (id, "mining.authorize", json!([login, password])),
            Self::Submit {
                id,
                worker,
                job_id,
                nonce,
            } => (id, "mining.submit", json!([worker, job_id, nonce])),
            Self::EnableStandby { id, window, batch } => {
                let params = match (window, batch) {
                    (Some(window), true) => json!([window, true]),
                    (Some(window), false) => json!([window]),
                    (None, _) => json!([]),
                };
                (id, "mining.enable_standby", params)
            }
            Self::SubmitBatch(proofs) => (
                proofs.first().map_or(&Value::Null, |proof| &proof.id),
                "mining.submit_batch",
                Value::Array(
                    proofs
                        .iter()
                        .map(|proof| json!([proof.id, proof.job_id, proof.nonce]))
                        .collect(),
                ),
            ),
            Self::Unknown { id, method } => (id, method.as_str(), json!([])),
        };
        json!({"id": id, "method": method, "params": params}).to_string()
    }

    pub fn parse(line: &str) -> Result<Self, ProtocolError> {
        let value: Value = serde_json::from_str(line)?;
        let id = value.get("id").cloned().unwrap_or(Value::Null);
        if !matches!(id, Value::Null | Value::Number(_) | Value::String(_)) {
            return Err(ProtocolError::Shape("request id"));
        }
        let method = value
            .get("method")
            .and_then(Value::as_str)
            .ok_or(ProtocolError::Shape("request method"))?;
        let params = value
            .get("params")
            .and_then(Value::as_array)
            .map(Vec::as_slice)
            .unwrap_or_default();
        let text = |index: usize| params.get(index).and_then(Value::as_str).map(str::to_owned);
        Ok(match method {
            "mining.subscribe" => {
                if params.len() != 4 {
                    return Err(ProtocolError::Shape("subscribe work identity"));
                }
                Self::Subscribe {
                    id,
                    agent: text(0).ok_or(ProtocolError::Shape("subscribe agent"))?,
                    tag: text(1).ok_or(ProtocolError::Shape("subscribe tag"))?,
                    pow_algorithm_id: params[2]
                        .as_u64()
                        .and_then(|value| u8::try_from(value).ok())
                        .ok_or(ProtocolError::Shape("subscribe algorithm"))?,
                    spec_revision: params[3]
                        .as_u64()
                        .and_then(|value| u32::try_from(value).ok())
                        .ok_or(ProtocolError::Shape("subscribe revision"))?,
                }
            }
            "mining.authorize" => Self::Authorize {
                id,
                login: text(0).ok_or(ProtocolError::Shape("authorize login"))?,
                password: text(1).unwrap_or_default(),
            },
            "mining.submit" => Self::Submit {
                id,
                worker: text(0).unwrap_or_default(),
                job_id: text(1).ok_or(ProtocolError::Shape("submit job id"))?,
                nonce: text(2).ok_or(ProtocolError::Shape("submit nonce"))?,
            },
            other => Self::Unknown {
                id,
                method: other.to_owned(),
            },
        })
    }
}

impl ServerMessage {
    pub fn reply(id: Value, result: Value) -> Self {
        Self::Response {
            id,
            outcome: Ok(result),
        }
    }

    pub fn reject(id: Value, reason: RejectReason) -> Self {
        Self::Response {
            id,
            outcome: Err((reason.code(), reason.message().to_owned())),
        }
    }

    pub fn to_line(&self) -> String {
        match self {
            Self::Response { id, outcome } => match outcome {
                Ok(result) => json!({"id": id, "result": result, "error": null}),
                Err((code, message)) => {
                    json!({"id": id, "result": null, "error": [code, message, null]})
                }
            },
            Self::Notify(job) => json!({"id": null, "method": "mining.notify", "params": job}),
            Self::SetTarget(target) => {
                json!({"id": null, "method": "mining.set_target", "params": [target]})
            }
            Self::Other(method) => json!({"id": null, "method": method, "params": []}),
        }
        .to_string()
    }

    pub fn parse(line: &str) -> Result<Self, ProtocolError> {
        let mut value: Value = serde_json::from_str(line)?;
        match value.get("method").and_then(Value::as_str) {
            Some("mining.notify") => {
                let params = value
                    .get_mut("params")
                    .map(Value::take)
                    .ok_or(ProtocolError::Shape("job notice"))?;
                Ok(Self::Notify(serde_json::from_value(params)?))
            }
            Some("mining.set_target") => value
                .pointer("/params/0")
                .and_then(Value::as_str)
                .map(|target| Self::SetTarget(target.to_owned()))
                .ok_or(ProtocolError::Shape("share target")),
            Some(method) => Ok(Self::Other(method.to_owned())),
            None => {
                let id = value.get("id").cloned().unwrap_or(Value::Null);
                let outcome = match value.get("error") {
                    Some(Value::Array(error)) => Err((
                        error.first().and_then(Value::as_i64).unwrap_or(20),
                        error
                            .get(1)
                            .and_then(Value::as_str)
                            .unwrap_or_default()
                            .to_owned(),
                    )),
                    Some(Value::Object(error)) => Err((
                        error.get("code").and_then(Value::as_i64).unwrap_or(20),
                        error
                            .get("message")
                            .and_then(Value::as_str)
                            .unwrap_or_default()
                            .to_owned(),
                    )),
                    Some(Value::Null) | None => {
                        Ok(value.get("result").cloned().unwrap_or(Value::Null))
                    }
                    Some(_) => return Err(ProtocolError::Shape("response error")),
                };
                Ok(Self::Response { id, outcome })
            }
        }
    }
}

#[cfg(test)]
#[path = "tests/message.rs"]
mod tests;
