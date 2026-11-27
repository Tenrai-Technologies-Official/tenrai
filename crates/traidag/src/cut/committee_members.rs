use super::{ActiveValidator, CommitteeError, committee::duplicate_error};
use crate::{Decoder, Encoder, ValidatorOverlayEndpoint};
use tenrai_primitives::{Hash384, MLDSA65_PUBLIC_KEY_BYTES, sha384_domain_hash};

pub const COMMITTEE_MEMBER_DOMAIN: &[u8] = b"TRAI_COMMITTEE_MEMBER_V1";
pub const COMMITTEE_MEMBERS_DOMAIN: &[u8] = b"TRAI_COMMITTEE_MEMBERS_V1";
pub const COMMITTEE_MEMBERS_NODE_DOMAIN: &[u8] = b"TRAI_COMMITTEE_MEMBERS_NODE_V1";
pub const COMMITTEE_MEMBER_FIXED_BYTES: usize = 4 + 48 + MLDSA65_PUBLIC_KEY_BYTES + 16;

/// The committee membership committed by one epoch, in signer-index order.
///
/// Certificates address members by signer index, so the index is part of the
/// commitment rather than an artefact of how the list happens to be stored.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct CommitteeMembers {
    members: Vec<ActiveValidator>,
}

impl CommitteeMembers {
    pub fn new(members: Vec<ActiveValidator>) -> Result<Self, CommitteeError> {
        if members.is_empty() {
            return Err(CommitteeError::Empty);
        }
        u32::try_from(members.len()).map_err(|_| CommitteeError::TooManyValidators)?;
        if let Some(error) = duplicate_error(&members) {
            return Err(error);
        }
        Ok(Self { members })
    }

    pub fn as_slice(&self) -> &[ActiveValidator] {
        &self.members
    }

    pub fn len(&self) -> usize {
        self.members.len()
    }

    pub fn is_empty(&self) -> bool {
        self.members.is_empty()
    }

    pub fn get(&self, signer_index: u32) -> Option<&ActiveValidator> {
        self.members.get(usize::try_from(signer_index).ok()?)
    }

    pub fn total_weight(&self) -> Result<u128, CommitteeError> {
        self.members
            .iter()
            .try_fold(0_u128, |total, member| total.checked_add(member.weight))
            .ok_or(CommitteeError::Arithmetic)
    }

    pub fn root(&self) -> Result<Hash384, CommitteeError> {
        let count =
            u32::try_from(self.members.len()).map_err(|_| CommitteeError::TooManyValidators)?;
        let mut level: Vec<Hash384> = self
            .members
            .iter()
            .enumerate()
            .map(|(index, member)| {
                member_leaf(
                    u32::try_from(index).map_err(|_| CommitteeError::TooManyValidators)?,
                    member,
                )
            })
            .collect::<Result<_, _>>()?;

        while level.len() > 1 {
            level = level
                .chunks(2)
                .map(|pair| {
                    let right = pair.get(1).copied().unwrap_or(pair[0]);
                    sha384_domain_hash(
                        COMMITTEE_MEMBERS_NODE_DOMAIN,
                        &[pair[0].as_bytes(), right.as_bytes()],
                    )
                })
                .collect();
        }

        Ok(sha384_domain_hash(
            COMMITTEE_MEMBERS_DOMAIN,
            &[&count.to_be_bytes(), level[0].as_bytes()],
        ))
    }

    pub fn encode(&self) -> Vec<u8> {
        let mut encoder = Encoder::default();
        encoder.u32(u32::try_from(self.members.len()).expect("validated member count"));
        for (index, member) in self.members.iter().enumerate() {
            encoder.u32(u32::try_from(index).expect("validated member count"));
            encoder.hash384(member.validator_id);
            encoder.bytes(&member.consensus_public_key);
            member.endpoint.encode(&mut encoder);
            encoder.u128(member.weight);
        }
        encoder.finish()
    }

    pub fn decode(bytes: &[u8], max_members: u32) -> Result<Self, CommitteeError> {
        let mut decoder = Decoder::new(bytes);
        let count = decoder.u32().map_err(|_| CommitteeError::MembersEncoding)?;
        if count == 0 {
            return Err(CommitteeError::Empty);
        }
        if count > max_members {
            return Err(CommitteeError::TooManyValidators);
        }
        let mut members = Vec::with_capacity(usize::try_from(count).expect("checked count"));
        for index in 0..count {
            if decoder.u32().map_err(|_| CommitteeError::MembersEncoding)? != index {
                return Err(CommitteeError::InvalidOrder);
            }
            members.push(ActiveValidator {
                validator_id: decoder
                    .hash384()
                    .map_err(|_| CommitteeError::MembersEncoding)?,
                consensus_public_key: decoder
                    .fixed()
                    .map_err(|_| CommitteeError::MembersEncoding)?,
                endpoint: ValidatorOverlayEndpoint::decode(&mut decoder)
                    .map_err(|_| CommitteeError::MembersEncoding)?,
                weight: decoder
                    .u128()
                    .map_err(|_| CommitteeError::MembersEncoding)?,
            });
        }
        decoder
            .ensure_finished()
            .map_err(|_| CommitteeError::MembersEncoding)?;
        Self::new(members)
    }
}

fn member_leaf(signer_index: u32, member: &ActiveValidator) -> Result<Hash384, CommitteeError> {
    let endpoint = member.endpoint.canonical_bytes();
    Ok(sha384_domain_hash(
        COMMITTEE_MEMBER_DOMAIN,
        &[
            &signer_index.to_be_bytes(),
            member.validator_id.as_bytes(),
            &member.consensus_public_key,
            &endpoint,
            &member.weight.to_be_bytes(),
        ],
    ))
}

#[cfg(test)]
#[path = "tests/committee_members.rs"]
mod tests;
