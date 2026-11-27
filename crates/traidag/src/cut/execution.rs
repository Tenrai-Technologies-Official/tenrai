use super::QueueEntry;
use tenrai_primitives::{Hash384, sha384_domain_hash};
use thiserror::Error;

pub const EXECUTION_ROOT_DOMAIN: &[u8] = b"TRAI_EXEC_ROOT_V1";
pub const EXECUTION_ID_DOMAIN: &[u8] = b"TRAI_EXEC_V1";
pub const ORDER_DOMAIN: &[u8] = b"TRAI_ORD_V1";

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ExecutionLimits {
    pub max_blocks: u32,
    pub max_encoded_bytes: u64,
    pub max_logical_mass: u64,
    pub max_authorizations: u32,
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct ExecutionUsage {
    pub blocks: u32,
    pub encoded_bytes: u64,
    pub logical_mass: u64,
    pub authorizations: u32,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ExecutionPrefix {
    pub entries: Vec<QueueEntry>,
    pub usage: ExecutionUsage,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ExecutionSet(Vec<Hash384>);

#[derive(Debug, Error, PartialEq, Eq)]
pub enum ExecutionError {
    #[error("execution set is not lexicographically sorted")]
    NotSorted,
    #[error("execution set has duplicate block IDs")]
    Duplicate,
    #[error("execution resource accounting overflowed")]
    Arithmetic,
}

impl ExecutionPrefix {
    pub fn set(&self) -> Result<ExecutionSet, ExecutionError> {
        ExecutionSet::from_entries(&self.entries)
    }
}

impl ExecutionSet {
    pub fn new(block_ids: Vec<Hash384>) -> Result<Self, ExecutionError> {
        if u32::try_from(block_ids.len()).is_err() {
            return Err(ExecutionError::Arithmetic);
        }
        for pair in block_ids.windows(2) {
            if pair[0] == pair[1] {
                return Err(ExecutionError::Duplicate);
            }
            if pair[0] > pair[1] {
                return Err(ExecutionError::NotSorted);
            }
        }
        Ok(Self(block_ids))
    }

    pub fn from_entries(entries: &[QueueEntry]) -> Result<Self, ExecutionError> {
        let mut block_ids: Vec<Hash384> = entries
            .iter()
            .map(|entry| entry.registered().block_id())
            .collect();
        block_ids.sort_unstable();
        Self::new(block_ids)
    }

    pub fn root(&self) -> Hash384 {
        let count = u32::try_from(self.0.len()).expect("validated execution set length");
        let mut fields = Vec::with_capacity(self.0.len() + 1);
        fields.push(count.to_be_bytes().to_vec());
        fields.extend(self.0.iter().map(|block_id| block_id.as_bytes().to_vec()));
        let references: Vec<&[u8]> = fields.iter().map(Vec::as_slice).collect();
        sha384_domain_hash(EXECUTION_ROOT_DOMAIN, &references)
    }

    pub fn execution_id(
        &self,
        chain_id: Hash384,
        protocol_version: u16,
        height: u64,
        previous_cut_id: Hash384,
    ) -> Hash384 {
        let root = self.root();
        sha384_domain_hash(
            EXECUTION_ID_DOMAIN,
            &[
                chain_id.as_bytes(),
                &protocol_version.to_be_bytes(),
                &height.to_be_bytes(),
                previous_cut_id.as_bytes(),
                root.as_bytes(),
            ],
        )
    }

    pub fn ordered(&self, execution_id: Hash384) -> Vec<Hash384> {
        let mut block_ids = self.0.clone();
        block_ids.sort_unstable_by_key(|block_id| {
            (
                sha384_domain_hash(
                    ORDER_DOMAIN,
                    &[execution_id.as_bytes(), block_id.as_bytes()],
                ),
                *block_id,
            )
        });
        block_ids
    }

    pub fn as_slice(&self) -> &[Hash384] {
        &self.0
    }
}

pub fn select_execution_prefix(
    queue: &[QueueEntry],
    limits: ExecutionLimits,
) -> Result<ExecutionPrefix, ExecutionError> {
    let mut usage = ExecutionUsage::default();
    let mut entries = Vec::new();
    for entry in queue {
        let next = ExecutionUsage {
            blocks: usage
                .blocks
                .checked_add(1)
                .ok_or(ExecutionError::Arithmetic)?,
            encoded_bytes: usage
                .encoded_bytes
                .checked_add(entry.registered().encoded_bytes())
                .ok_or(ExecutionError::Arithmetic)?,
            logical_mass: usage
                .logical_mass
                .checked_add(entry.registered().logical_mass())
                .ok_or(ExecutionError::Arithmetic)?,
            authorizations: usage
                .authorizations
                .checked_add(entry.registered().authorizations())
                .ok_or(ExecutionError::Arithmetic)?,
        };
        if next.blocks > limits.max_blocks
            || next.encoded_bytes > limits.max_encoded_bytes
            || next.logical_mass > limits.max_logical_mass
            || next.authorizations > limits.max_authorizations
        {
            break;
        }
        entries.push(*entry);
        usage = next;
    }
    Ok(ExecutionPrefix { entries, usage })
}

#[cfg(test)]
#[path = "tests/execution.rs"]
mod tests;
