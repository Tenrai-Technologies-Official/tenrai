use super::*;
use crate::consensus_profile::canonical::NetworkIdentity;
use crate::cut::queue::{TestRegisteredWork, TestVerifiedWork};
use crate::genesis::allocation::{GenesisAllocation, GenesisAllocationManifest};
use crate::genesis::build::{GenesisValidator, build_genesis_state};
use crate::patricia::MemoryNodeStore;
use crate::state::{HistoricalAnchorStates, TenQExecutionCaches, WorkArtifacts};
use crate::{
    AvailabilityDescriptor, AvailabilityQueue, AvailabilityQueueEntry,
    AvailabilitySelectionContext, AvailabilityTransition, Certificate, CertificateSignature,
    ConsensusProfile, CutTransitionProof, EpochState, FinalizedAnchorIndex, FinalizedDaaCut,
    Network, ParentPrecommitReceipt, PosState, PostCutQueueUsage, ProposerPriorityState,
    RegisteredWork, RegistrationBatchUsage, RegistrationQueue, RewardLock, Target, VoteBody,
    VotePhase, WorkHeader,
};
use std::collections::BTreeMap;
use tenrai_auth::{ML_DSA65_SIGNATURE_BYTES, MlDsa65KeygenSeed};
use tenrai_primitives::SpendLock;

mod produce;
use produce::*;
mod stake_phase;

#[derive(Default)]
struct Nodes {
    nodes: BTreeMap<Hash384, Vec<u8>>,
}

impl NodeReader for Nodes {
    fn read_node(&self, id: Hash384) -> Result<Option<Vec<u8>>, crate::patricia::MapError> {
        Ok(self.nodes.get(&id).cloned())
    }
}

impl OrderedIndexNodeReader for Nodes {
    fn read_ordered_index_node(
        &self,
        id: Hash384,
    ) -> Result<Option<Vec<u8>>, crate::ordered_index::OrderedIndexError> {
        Ok(self.nodes.get(&id).cloned())
    }
}

mod prefix;
mod private_effects;

mod registration_funding;
