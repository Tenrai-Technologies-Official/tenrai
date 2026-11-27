use std::{
    collections::{HashMap, HashSet},
    ops::RangeInclusive,
};
use tenrai_auth::{
    ML_DSA65_SIGNATURE_BYTES, ML_DSA65_SIGNING_RANDOMNESS_BYTES, MlDsa65KeygenSeed,
    MlDsa65PublicKey, MlDsa65Signature, SigningError,
};
use tenrai_primitives::{Hash384, sha384_domain_hash};
use tenrai_traidag::ActiveCommittee;
use thiserror::Error;

const ABSTENTION_DOMAIN: &[u8] = b"TRAI_PROPOSER_ABSTENTION_V1";
const ABSTENTION_CONTEXT: &[u8] = b"TRAI/PROPOSER/ABSTENTION/1";
const BODY_BYTES: usize = 48 + 2 + 48 + 8 + 8 + 4;
pub(crate) const ABSTENTION_BYTES: usize = BODY_BYTES + ML_DSA65_SIGNATURE_BYTES;
/// A validator only abstains at heights it cannot reach in time, a few cuts ahead at most.
pub(crate) const MAX_ABSTENTION_HEIGHTS: u64 = 32;

/// Advisory promises of the current certified validator set. No peer's advertised
/// height can expire another member's promise; only the local certified head can.
#[derive(Default)]
pub(crate) struct AbstentionBook {
    validator_set_id: Option<Hash384>,
    members: HashSet<Hash384>,
    promises: HashMap<Hash384, RangeInclusive<u64>>,
    finalized_height: u64,
}

impl AbstentionBook {
    pub(crate) fn set_committee(&mut self, committee: &ActiveCommittee) {
        if self.validator_set_id == Some(committee.validator_set_id()) {
            return;
        }
        self.validator_set_id = Some(committee.validator_set_id());
        self.members = committee
            .active()
            .iter()
            .map(|member| member.validator_id)
            .collect();
        // The signatures bind this set ID, so a new set cannot use the old promises.
        self.promises = HashMap::new();
    }

    pub(crate) fn note(
        &mut self,
        validator_set_id: Hash384,
        member: Hash384,
        heights: RangeInclusive<u64>,
        certified_height: Option<u64>,
    ) -> bool {
        if self.validator_set_id != Some(validator_set_id) || !self.members.contains(&member) {
            return false;
        }
        if let Some(height) = certified_height {
            self.finalized_height = self.finalized_height.max(height);
        }
        self.promises
            .retain(|_, promise| *promise.end() > self.finalized_height);
        if *heights.end() <= self.finalized_height {
            return false;
        }
        self.promises.insert(member, heights);
        true
    }

    pub(crate) fn contains(&self, validator_set_id: Hash384, member: Hash384, height: u64) -> bool {
        self.validator_set_id == Some(validator_set_id)
            && self
                .promises
                .get(&member)
                .is_some_and(|promise| promise.contains(&height))
    }
}

/// A validator's signed word that it will not propose at these heights, because it would have
/// to install at least three more cuts first. The others then end the wait for its proposal
/// there at once; nothing else about the round changes.
#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) struct ProposerAbstention {
    chain_id: Hash384,
    protocol_version: u16,
    validator_set_id: Hash384,
    from_height: u64,
    to_height: u64,
    signer_index: u32,
    signature: [u8; ML_DSA65_SIGNATURE_BYTES],
}

#[derive(Debug, Error, Eq, PartialEq)]
pub(crate) enum AbstentionError {
    #[error("proposer abstention has the wrong length")]
    Length,
    #[error("proposer abstention names no heights or too many")]
    Heights,
    #[error("proposer abstention is not signed by its member")]
    Signature,
    #[error("proposer abstention could not be signed: {0}")]
    Signing(#[from] SigningError),
}

impl ProposerAbstention {
    pub(crate) fn sign(
        committee: &ActiveCommittee,
        chain_id: Hash384,
        protocol_version: u16,
        heights: std::ops::RangeInclusive<u64>,
        signer_index: u32,
        seed: &MlDsa65KeygenSeed,
        randomness: [u8; ML_DSA65_SIGNING_RANDOMNESS_BYTES],
    ) -> Result<Self, AbstentionError> {
        let mut abstention = Self {
            chain_id,
            protocol_version,
            validator_set_id: committee.validator_set_id(),
            from_height: *heights.start(),
            to_height: *heights.end(),
            signer_index,
            signature: [0; ML_DSA65_SIGNATURE_BYTES],
        };
        abstention.check_heights()?;
        abstention.signature = *seed
            .sign(
                abstention.signable().as_bytes(),
                ABSTENTION_CONTEXT,
                randomness,
            )?
            .as_bytes();
        Ok(abstention)
    }

    fn check_heights(&self) -> Result<(), AbstentionError> {
        let span = self.to_height.checked_sub(self.from_height);
        if self.from_height == 0 || span.is_none_or(|span| span >= MAX_ABSTENTION_HEIGHTS) {
            return Err(AbstentionError::Heights);
        }
        Ok(())
    }

    fn body(&self) -> [u8; BODY_BYTES] {
        let mut body = [0; BODY_BYTES];
        let mut at = 0;
        for part in [
            self.chain_id.as_bytes().as_slice(),
            &self.protocol_version.to_be_bytes(),
            self.validator_set_id.as_bytes(),
            &self.from_height.to_be_bytes(),
            &self.to_height.to_be_bytes(),
            &self.signer_index.to_be_bytes(),
        ] {
            body[at..at + part.len()].copy_from_slice(part);
            at += part.len();
        }
        body
    }

    fn signable(&self) -> Hash384 {
        sha384_domain_hash(ABSTENTION_DOMAIN, &[&self.body()])
    }

    /// Whether the member it names signed it, under this committee.
    pub(crate) fn verify(&self, committee: &ActiveCommittee) -> Result<(), AbstentionError> {
        let validator = committee
            .validator(self.signer_index)
            .filter(|_| self.validator_set_id == committee.validator_set_id())
            .ok_or(AbstentionError::Signature)?;
        MlDsa65PublicKey::from_bytes(validator.consensus_public_key)
            .verify(
                self.signable().as_bytes(),
                ABSTENTION_CONTEXT,
                &MlDsa65Signature::from_bytes(self.signature),
            )
            .map_err(|_| AbstentionError::Signature)
    }

    pub(crate) const fn signer_index(&self) -> u32 {
        self.signer_index
    }

    pub(crate) const fn chain_id(&self) -> Hash384 {
        self.chain_id
    }

    pub(crate) const fn heights(&self) -> std::ops::RangeInclusive<u64> {
        self.from_height..=self.to_height
    }

    pub(crate) fn encode(&self) -> Vec<u8> {
        let mut bytes = Vec::with_capacity(ABSTENTION_BYTES);
        bytes.extend_from_slice(&self.body());
        bytes.extend_from_slice(&self.signature);
        bytes
    }

    pub(crate) fn from_bytes(bytes: &[u8]) -> Result<Self, AbstentionError> {
        if bytes.len() != ABSTENTION_BYTES {
            return Err(AbstentionError::Length);
        }
        let hash = |at: usize| Hash384(bytes[at..at + 48].try_into().expect("48 bytes"));
        let word = |at: usize| u64::from_be_bytes(bytes[at..at + 8].try_into().expect("8 bytes"));
        let abstention = Self {
            chain_id: hash(0),
            protocol_version: u16::from_be_bytes([bytes[48], bytes[49]]),
            validator_set_id: hash(50),
            from_height: word(98),
            to_height: word(106),
            signer_index: u32::from_be_bytes(bytes[114..118].try_into().expect("4 bytes")),
            signature: bytes[BODY_BYTES..]
                .try_into()
                .expect("the length was checked"),
        };
        abstention.check_heights()?;
        Ok(abstention)
    }
}

#[cfg(test)]
#[path = "tests/consensus/abstention.rs"]
mod tests;
