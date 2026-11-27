use super::*;
use crate::rocks::test_support::{test_directory, validator_endpoint};
use crate::rocks::{SNAPSHOT_STATE_NODE_SINK_DIRECTORY, schema};
use crate::{
    CertifiedCutInstallLimits, CertifiedCutRecordLimits, CommitBudgetLimits, CommitFootprint,
    CutExecutionRecord, FinalizedStateStoreError, MAX_CUT_EXECUTION_WORK_IDS,
    RocksEpochSnapshotResolver, RocksSnapshotStateNodeSink, RocksSnapshotStateNodeSinkLimits,
    StateWrite, TraiDagStore, ValidatedCutInstall, ValidatedCutInstallError,
};
use std::collections::BTreeMap;
use tenrai_auth::{ML_DSA65_SIGNING_RANDOMNESS_BYTES, MlDsa65KeygenSeed};
use tenrai_primitives::{Hash384, SpendLock};
use tenrai_traidag::consensus_profile::canonical::NetworkIdentity;
use tenrai_traidag::pos::initial_validator_position_index_update;
use tenrai_traidag::{
    ActiveValidator, BlockStatus, Certificate, CommitteeLimits, CommitteeMembers,
    ConsensusCutVerifier, ConsensusProfile, CutCandidate, CutCommitment, DaaControllerState,
    DaaControllerStateRecord, EmissionAccounting, EmissionState, EpochSnapshot,
    EpochSnapshotOrigin, EpochSnapshotRequest, EpochSnapshotResolution,
    EpochSnapshotResolutionError, EpochSnapshotResolver, EpochSnapshotSource, EpochState,
    ExecutionSet, FinalizedDaaCut, FinalizedHead, GenesisDescriptor, GenesisStateBundle,
    KeyRegistry, Network, OutPoint, PosState, PostCutQueueUsage, PreparedEmissionTransition,
    RegistrationBatchUsage, RegistrationQueue, ResolvedFinalizedState, SettlementLimits,
    SettlementState, StakePositionKind, StakePositionLifecycle, StakePositionRecord,
    StateCommitment, Target, UtxoMap, UtxoRecord, UtxoSource, ValidatorLifecycle, ValidatorRecord,
    Vote, VoteBody, VotePhase, canonical_genesis_emission_accounting,
    canonical_genesis_proposer_priority_state, canonical_genesis_settlement_root,
    disabled_compute_root,
    patricia::{MapError, NodeReader},
};

#[path = "genesis_state/complete.rs"]
mod complete;
pub(in crate::rocks::install::genesis_state) use complete::*;
#[path = "genesis_state/rejects.rs"]
mod rejects;

#[derive(Default)]
struct TestNodeReader {
    nodes: BTreeMap<Hash384, Vec<u8>>,
}

impl TestNodeReader {
    fn insert_all(&mut self, nodes: &[(Hash384, Vec<u8>)]) {
        for (id, bytes) in nodes {
            assert!(self.nodes.insert(*id, bytes.clone()).is_none());
        }
    }
}

impl NodeReader for TestNodeReader {
    fn read_node(&self, id: Hash384) -> Result<Option<Vec<u8>>, MapError> {
        Ok(self.nodes.get(&id).cloned())
    }
}

struct StaticEpochSnapshotResolver {
    snapshot: EpochSnapshot,
    members: CommitteeMembers,
    epoch_state_root: Hash384,
    source: EpochSnapshotSource,
}

impl EpochSnapshotResolver for StaticEpochSnapshotResolver {
    fn resolve_epoch_snapshot(
        &self,
        _request: EpochSnapshotRequest,
    ) -> Result<Option<EpochSnapshotResolution>, EpochSnapshotResolutionError> {
        Ok(Some(EpochSnapshotResolution::new(
            self.snapshot.clone(),
            self.members.clone(),
            self.epoch_state_root,
            self.source.clone(),
        )))
    }
}

#[path = "validated_install.rs"]
mod validated_install_tests;

#[path = "fault_injection.rs"]
mod fault_injection_tests;

#[path = "historical_conflict.rs"]
mod historical_conflict_tests;

#[path = "transaction_location.rs"]
mod transaction_location_tests;
