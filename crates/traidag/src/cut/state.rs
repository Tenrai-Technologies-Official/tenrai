#[cfg(test)]
use crate::pos::PendingExitQueue;
use tenrai_primitives::{
    Hash384, params::consensus::FINALIZED_STATE_COMMITMENT_BYTES, sha384_domain_hash,
};
use thiserror::Error;

pub const STATE_DOMAIN: &[u8] = b"TRAI_STATE_V1";
pub const VALUE_ROOT_BYTES: usize = 64;
pub const STATE_COMMITMENT_BYTES: usize = FINALIZED_STATE_COMMITMENT_BYTES;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ValueRoot {
    root: Hash384,
    subtotal: u128,
}

impl ValueRoot {
    pub const fn new(root: Hash384, subtotal: u128) -> Self {
        Self { root, subtotal }
    }

    pub const fn root(self) -> Hash384 {
        self.root
    }

    pub const fn subtotal(self) -> u128 {
        self.subtotal
    }

    pub fn encode(self) -> [u8; VALUE_ROOT_BYTES] {
        let mut bytes = [0; VALUE_ROOT_BYTES];
        bytes[..48].copy_from_slice(self.root.as_bytes());
        bytes[48..].copy_from_slice(&self.subtotal.to_be_bytes());
        bytes
    }

    pub fn from_bytes(bytes: &[u8]) -> Result<Self, StateCommitmentError> {
        let bytes: &[u8; VALUE_ROOT_BYTES] = bytes
            .try_into()
            .map_err(|_| StateCommitmentError::WrongLength)?;
        Ok(Self::new(
            Hash384(bytes[..48].try_into().expect("fixed value root")),
            u128::from_be_bytes(bytes[48..].try_into().expect("fixed value root")),
        ))
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct StateCommitment {
    protocol_version: u16,
    height: u64,
    utxo: ValueRoot,
    queue_root: Hash384,
    availability_queue_root: Hash384,
    block_status_root: Hash384,
    validator_registry_root: Hash384,
    key_registry_root: Hash384,
    stake_state_root: Hash384,
    pending_exit_root: Hash384,
    attendance_root: Hash384,
    proposer_priority_root: Hash384,
    epoch_state_root: Hash384,
    emission_root: Hash384,
    emission_accounting_root: Hash384,
    daa_root: Hash384,
    settlement_root: Hash384,
    compute_root: Hash384,
    params_hash: Hash384,
}

#[derive(Debug, Error, Eq, PartialEq)]
pub enum StateCommitmentError {
    #[error("state commitment has the wrong length")]
    WrongLength,
}

impl StateCommitment {
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        protocol_version: u16,
        height: u64,
        utxo: ValueRoot,
        queue_root: Hash384,
        availability_queue_root: Hash384,
        block_status_root: Hash384,
        validator_registry_root: Hash384,
        key_registry_root: Hash384,
        stake_state_root: Hash384,
        pending_exit_root: Hash384,
        proposer_priority_root: Hash384,
        epoch_state_root: Hash384,
        emission_root: Hash384,
        emission_accounting_root: Hash384,
        daa_root: Hash384,
        settlement_root: Hash384,
        compute_root: Hash384,
        params_hash: Hash384,
    ) -> Self {
        Self {
            protocol_version,
            height,
            utxo,
            queue_root,
            availability_queue_root,
            block_status_root,
            validator_registry_root,
            key_registry_root,
            stake_state_root,
            pending_exit_root,
            attendance_root: crate::AttendanceState::empty().root(),
            proposer_priority_root,
            epoch_state_root,
            emission_root,
            emission_accounting_root,
            daa_root,
            settlement_root,
            compute_root,
            params_hash,
        }
    }

    /// Binds the authenticated validator-attendance state for this cut.
    pub const fn with_attendance_root(mut self, attendance_root: Hash384) -> Self {
        self.attendance_root = attendance_root;
        self
    }

    pub fn encode(&self) -> [u8; STATE_COMMITMENT_BYTES] {
        let mut bytes = [0; STATE_COMMITMENT_BYTES];
        let mut offset = 0;
        write(
            &mut bytes,
            &mut offset,
            &self.protocol_version.to_be_bytes(),
        );
        write(&mut bytes, &mut offset, &self.height.to_be_bytes());
        write(&mut bytes, &mut offset, &self.utxo.encode());
        for root in [
            self.queue_root,
            self.availability_queue_root,
            self.block_status_root,
            self.validator_registry_root,
            self.key_registry_root,
            self.stake_state_root,
            self.pending_exit_root,
            self.attendance_root,
            self.proposer_priority_root,
            self.epoch_state_root,
            self.emission_root,
            self.emission_accounting_root,
            self.daa_root,
            self.settlement_root,
            self.compute_root,
            self.params_hash,
        ] {
            write(&mut bytes, &mut offset, root.as_bytes());
        }
        debug_assert_eq!(offset, STATE_COMMITMENT_BYTES);
        bytes
    }

    pub fn from_bytes(bytes: &[u8]) -> Result<Self, StateCommitmentError> {
        let bytes: &[u8; STATE_COMMITMENT_BYTES] = bytes
            .try_into()
            .map_err(|_| StateCommitmentError::WrongLength)?;
        let mut offset = 0;
        let protocol_version = u16::from_be_bytes(read(bytes, &mut offset));
        let height = u64::from_be_bytes(read(bytes, &mut offset));
        let utxo = ValueRoot::from_bytes(&read::<VALUE_ROOT_BYTES>(bytes, &mut offset))?;
        let queue_root = Hash384(read(bytes, &mut offset));
        let availability_queue_root = Hash384(read(bytes, &mut offset));
        let block_status_root = Hash384(read(bytes, &mut offset));
        let validator_registry_root = Hash384(read(bytes, &mut offset));
        let key_registry_root = Hash384(read(bytes, &mut offset));
        let stake_state_root = Hash384(read(bytes, &mut offset));
        let pending_exit_root = Hash384(read(bytes, &mut offset));
        let attendance_root = Hash384(read(bytes, &mut offset));
        let proposer_priority_root = Hash384(read(bytes, &mut offset));
        let epoch_state_root = Hash384(read(bytes, &mut offset));
        let emission_root = Hash384(read(bytes, &mut offset));
        let emission_accounting_root = Hash384(read(bytes, &mut offset));
        let daa_root = Hash384(read(bytes, &mut offset));
        let settlement_root = Hash384(read(bytes, &mut offset));
        let compute_root = Hash384(read(bytes, &mut offset));
        let params_hash = Hash384(read(bytes, &mut offset));
        debug_assert_eq!(offset, STATE_COMMITMENT_BYTES);
        Ok(Self::new(
            protocol_version,
            height,
            utxo,
            queue_root,
            availability_queue_root,
            block_status_root,
            validator_registry_root,
            key_registry_root,
            stake_state_root,
            pending_exit_root,
            proposer_priority_root,
            epoch_state_root,
            emission_root,
            emission_accounting_root,
            daa_root,
            settlement_root,
            compute_root,
            params_hash,
        )
        .with_attendance_root(attendance_root))
    }

    pub fn root(&self) -> Hash384 {
        let bytes = self.encode();
        sha384_domain_hash(STATE_DOMAIN, &[&bytes])
    }

    pub const fn protocol_version(&self) -> u16 {
        self.protocol_version
    }

    pub const fn height(&self) -> u64 {
        self.height
    }

    pub const fn utxo(&self) -> ValueRoot {
        self.utxo
    }

    pub const fn queue_root(&self) -> Hash384 {
        self.queue_root
    }

    pub const fn availability_queue_root(&self) -> Hash384 {
        self.availability_queue_root
    }

    pub const fn block_status_root(&self) -> Hash384 {
        self.block_status_root
    }

    pub const fn validator_registry_root(&self) -> Hash384 {
        self.validator_registry_root
    }

    pub const fn key_registry_root(&self) -> Hash384 {
        self.key_registry_root
    }

    pub const fn stake_state_root(&self) -> Hash384 {
        self.stake_state_root
    }

    pub const fn pending_exit_root(&self) -> Hash384 {
        self.pending_exit_root
    }

    pub const fn attendance_root(&self) -> Hash384 {
        self.attendance_root
    }

    pub const fn proposer_priority_root(&self) -> Hash384 {
        self.proposer_priority_root
    }

    pub const fn epoch_state_root(&self) -> Hash384 {
        self.epoch_state_root
    }

    pub const fn emission_root(&self) -> Hash384 {
        self.emission_root
    }

    pub const fn emission_accounting_root(&self) -> Hash384 {
        self.emission_accounting_root
    }

    pub const fn daa_root(&self) -> Hash384 {
        self.daa_root
    }

    pub const fn settlement_root(&self) -> Hash384 {
        self.settlement_root
    }

    pub const fn compute_root(&self) -> Hash384 {
        self.compute_root
    }

    pub const fn params_hash(&self) -> Hash384 {
        self.params_hash
    }

    /// The rules this state was produced under.
    pub const fn rules(&self) -> crate::RuleSetId {
        crate::RuleSetId {
            protocol_version: self.protocol_version,
            params_hash: self.params_hash,
        }
    }
}

fn write(bytes: &mut [u8], offset: &mut usize, value: &[u8]) {
    let end = *offset + value.len();
    bytes[*offset..end].copy_from_slice(value);
    *offset = end;
}

fn read<const N: usize>(bytes: &[u8], offset: &mut usize) -> [u8; N] {
    let end = *offset + N;
    let value = bytes[*offset..end].try_into().expect("fixed state layout");
    *offset = end;
    value
}

#[cfg(test)]
#[path = "tests/state.rs"]
mod tests;
