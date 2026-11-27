use serde::Deserialize;
use std::sync::Arc;
use tenrai_primitives::{Hash384, params::consensus::WORK_TRANSACTIONS};
use tenrai_traidag::{
    Network, RewardLock, TENQ_ALGORITHM_ID, TENQ_SPEC_REVISION, Target, WorkBody, WorkHeader,
    consensus_profile::canonical::execution_rules,
};
use thiserror::Error;

/// Wire form returned by the node's loopback mining endpoint.
#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TemplateResponse {
    pub job_id: String,
    pub chain_id: String,
    pub pow_algorithm_id: u8,
    pub spec_revision: u32,
    pub work_ref: String,
    pub target: String,
    pub registration_height: u64,
    pub registration_window_end: u64,
    pub parents_root: String,
    pub payload_root: String,
    pub payload_length: u32,
    pub payload_mass: u64,
    pub reward_lock: String,
    pub body_hex: String,
}

/// A checked template with a nonce-free header and canonical body.
#[derive(Clone, Debug)]
pub struct MiningTemplate {
    job_id: Hash384,
    header: WorkHeader,
    body: Arc<WorkBody>,
    target: [u8; 32],
    registration_height: u64,
    registration_window_end: u64,
}

#[derive(Debug, Error)]
pub enum TemplateError {
    #[error("template {field} is not canonical hexadecimal")]
    Hex { field: &'static str },
    #[error("template {field} has the wrong length")]
    Length { field: &'static str },
    #[error("template {field} is invalid")]
    Field { field: &'static str },
    #[error("template chain ID does not match the configured network")]
    ChainId,
    #[error("template uses unsupported TenQ algorithm {algorithm_id} revision {spec_revision}")]
    UnsupportedTenq {
        algorithm_id: u8,
        spec_revision: u32,
    },
    #[error("template reward lock does not match the requested payout")]
    Payout,
    #[error("mining rewards require a direct or threshold lock")]
    RewardLockProfile,
    #[error("template registration window is invalid")]
    RegistrationWindow,
    #[error("template body is not canonical")]
    Body,
    #[error("template body does not match its header commitments")]
    BodyCommitment,
}

impl MiningTemplate {
    pub fn from_response(
        response: TemplateResponse,
        expected_payout: RewardLock,
        expected_chain_id: Hash384,
        network: Network,
        extranonce: [u8; 32],
    ) -> Result<Self, TemplateError> {
        if expected_chain_id == Hash384::ZERO {
            return Err(TemplateError::Field { field: "chain_id" });
        }
        if response.pow_algorithm_id != TENQ_ALGORITHM_ID
            || response.spec_revision != TENQ_SPEC_REVISION
        {
            return Err(TemplateError::UnsupportedTenq {
                algorithm_id: response.pow_algorithm_id,
                spec_revision: response.spec_revision,
            });
        }
        if response.registration_height == 0
            || response.registration_window_end < response.registration_height
        {
            return Err(TemplateError::RegistrationWindow);
        }

        let job_id = hash384(&response.job_id, "job_id")?;
        let chain_id = hash384(&response.chain_id, "chain_id")?;
        if chain_id != expected_chain_id {
            return Err(TemplateError::ChainId);
        }
        let work_ref = hash384(&response.work_ref, "work_ref")?;
        let parents_root = hash384(&response.parents_root, "parents_root")?;
        let payload_root = hash384(&response.payload_root, "payload_root")?;
        let target = fixed_hex(&response.target, "target")?;
        Target::from_be_bytes(target).map_err(|_| TemplateError::Field { field: "target" })?;
        let reward_lock = RewardLock::from_bytes(fixed_hex(&response.reward_lock, "reward_lock")?)
            .map_err(|_| TemplateError::Field {
                field: "reward_lock",
            })?;
        if reward_lock != expected_payout {
            return Err(TemplateError::Payout);
        }

        let rules = execution_rules(
            network,
            expected_chain_id,
            Hash384([1; 48]),
            WORK_TRANSACTIONS,
        )
        .map_err(|_| TemplateError::Field { field: "network" })?;
        if response.body_hex.len() > rules.work_body().max_body_bytes.saturating_mul(2) {
            return Err(TemplateError::Body);
        }
        let body_bytes = decode_hex(&response.body_hex, "body_hex")?;
        let body = WorkBody::from_bytes(&body_bytes, rules.work_body())
            .map_err(|_| TemplateError::Body)?;
        if body.encode() != body_bytes {
            return Err(TemplateError::Body);
        }
        let header = WorkHeader::new(
            chain_id,
            work_ref,
            parents_root,
            payload_root,
            response.payload_length,
            response.payload_mass,
            reward_lock,
            [0; 32],
            extranonce,
        )
        .map_err(|_| TemplateError::Field { field: "header" })?;
        body.validate_header(&header, rules.work_mass())
            .map_err(|_| TemplateError::BodyCommitment)?;

        Ok(Self {
            job_id,
            header,
            body: Arc::new(body),
            target,
            registration_height: response.registration_height,
            registration_window_end: response.registration_window_end,
        })
    }

    pub const fn job_id(&self) -> Hash384 {
        self.job_id
    }

    pub fn header(&self) -> &WorkHeader {
        &self.header
    }

    pub fn body(&self) -> &WorkBody {
        self.body.as_ref()
    }

    pub const fn target(&self) -> [u8; 32] {
        self.target
    }

    pub const fn registration_height(&self) -> u64 {
        self.registration_height
    }

    pub const fn registration_window_end(&self) -> u64 {
        self.registration_window_end
    }

    pub fn candidate_header(&self, nonce: [u8; 32]) -> WorkHeader {
        self.rebuild(self.header.reward_lock(), nonce, self.header.extranonce())
    }

    /// The same work paid to `payout`; the body does not depend on the reward lock.
    pub fn with_payout(
        &self,
        payout: RewardLock,
        extranonce: [u8; 32],
    ) -> Result<Self, TemplateError> {
        let header = WorkHeader::new(
            self.header.chain_id(),
            self.header.work_ref(),
            self.header.parents_root(),
            self.header.payload_root(),
            self.header.payload_length(),
            self.header.payload_mass(),
            payout,
            [0; 32],
            extranonce,
        )
        .map_err(|_| TemplateError::RewardLockProfile)?;
        Ok(Self {
            header,
            ..self.clone()
        })
    }

    fn rebuild(
        &self,
        reward_lock: RewardLock,
        nonce: [u8; 32],
        extranonce: [u8; 32],
    ) -> WorkHeader {
        WorkHeader::new(
            self.header.chain_id(),
            self.header.work_ref(),
            self.header.parents_root(),
            self.header.payload_root(),
            self.header.payload_length(),
            self.header.payload_mass(),
            reward_lock,
            nonce,
            extranonce,
        )
        .expect("a validated template always rebuilds")
    }

    pub fn body_hex(&self) -> String {
        hex::encode(self.body.encode())
    }

    /// Two templates share work only when their body and validity window match.
    pub fn same_work(&self, other: &Self) -> bool {
        self.header.chain_id() == other.header.chain_id()
            && self.header.work_ref() == other.header.work_ref()
            && self.header.parents_root() == other.header.parents_root()
            && self.header.payload_root() == other.header.payload_root()
            && self.header.payload_length() == other.header.payload_length()
            && self.header.payload_mass() == other.header.payload_mass()
            && self.target == other.target
            && self.registration_height == other.registration_height
            && self.registration_window_end == other.registration_window_end
    }
}

fn hash384(value: &str, field: &'static str) -> Result<Hash384, TemplateError> {
    if value.len() != 96 {
        return Err(TemplateError::Length { field });
    }
    Hash384::from_hex(value).map_err(|_| TemplateError::Hex { field })
}

fn decode_hex(value: &str, field: &'static str) -> Result<Vec<u8>, TemplateError> {
    if !value.len().is_multiple_of(2) {
        return Err(TemplateError::Length { field });
    }
    hex::decode(value).map_err(|_| TemplateError::Hex { field })
}

fn fixed_hex<const N: usize>(value: &str, field: &'static str) -> Result<[u8; N], TemplateError> {
    if value.len() != N * 2 {
        return Err(TemplateError::Length { field });
    }
    let bytes = decode_hex(value, field)?;
    bytes
        .try_into()
        .map_err(|_| TemplateError::Length { field })
}

#[cfg(test)]
#[path = "tests/template.rs"]
mod tests;
