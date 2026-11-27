use super::{
    SnapshotSemanticError, SnapshotSemanticLimits, SnapshotSemanticLimitsError,
    validate_snapshot_semantics,
};
use crate::consensus_profile::NetworkIdentity;
use crate::materialize_snapshot_payload;
use crate::{
    CommitteeLimits, ConsensusProfile, DirectBootstrapError, DirectBootstrapVerifier,
    GenesisAllocation, GenesisAllocationManifest, GenesisState, GenesisValidator, Network,
    SegmentDescriptor, SettlementLimits, SettlementState, SnapshotFrame, SnapshotFrameKind,
    SnapshotNamespace, SnapshotPayloadSinkError, SnapshotPayloadSinkVerifier,
    SnapshotPayloadVerifier, SnapshotSegment, SnapshotStateNodeError, SnapshotStateNodeLimits,
    SnapshotStateNodeSink, SnapshotStateNodes, SnapshotTargetError, StateSnapshotManifest, Target,
    TrustedFinalizedCheckpoint, build_genesis_state, collect_finalized_snapshot_nodes,
    decode_snapshot_frames, encode_segment_frames, encode_snapshot_frames, snapshot_walked_map,
    verify_direct_bootstrap, visit_segment_frames,
};
use crate::{
    ordered_index::{OrderedIndexError, OrderedIndexNodeReader},
    patricia::{MapError, NodeReader, WalkLimits},
};
use std::collections::BTreeMap;
use tenrai_auth::MlDsa65KeygenSeed;
use tenrai_primitives::{Hash384, SpendLock};

#[path = "snapshot_semantic/limits.rs"]
mod limits;
use limits::*;
#[path = "snapshot_semantic/walked.rs"]
mod walked;

#[derive(Debug)]
struct StagedNodeStore {
    nodes: SnapshotStateNodes,
}

impl StagedNodeStore {
    fn new(limits: SnapshotStateNodeLimits) -> Self {
        Self {
            nodes: SnapshotStateNodes::empty(limits),
        }
    }
}

impl NodeReader for StagedNodeStore {
    fn read_node(&self, id: Hash384) -> Result<Option<Vec<u8>>, MapError> {
        self.nodes.read_node(id)
    }
}

impl OrderedIndexNodeReader for StagedNodeStore {
    fn read_ordered_index_node(&self, id: Hash384) -> Result<Option<Vec<u8>>, OrderedIndexError> {
        self.nodes.read_ordered_index_node(id)
    }
}

impl SnapshotStateNodeSink for StagedNodeStore {
    type Error = SnapshotStateNodeError;

    fn insert_state_node(&mut self, id: Hash384, bytes: &[u8]) -> Result<(), Self::Error> {
        self.nodes.insert(id, bytes)
    }

    fn insert_walked_node(&mut self, id: Hash384, bytes: &[u8]) -> Result<(), Self::Error> {
        self.nodes.insert_walked(id, bytes)
    }

    fn insert_record_row(&mut self, index: u64, row: &[u8]) -> Result<(), Self::Error> {
        self.nodes.insert_record_row(index, row);
        Ok(())
    }

    fn insert_anchor_change(
        &mut self,
        _index: u64,
        key: Hash384,
        value: &[u8],
    ) -> Result<(), Self::Error> {
        self.nodes.insert_anchor_change(key, value);
        Ok(())
    }

    fn insert_private_recovery_row(
        &mut self,
        namespace: SnapshotNamespace,
        key: Hash384,
        row: &[u8],
    ) -> Result<(), Self::Error> {
        self.nodes.insert_private_recovery_row(namespace, key, row)
    }

    fn visit_private_spend_rows(
        &self,
        visit: &mut dyn FnMut(Hash384, &[u8]),
    ) -> Result<(), Self::Error> {
        for ((namespace, key), row) in self.nodes.private_recovery_rows() {
            if *namespace == SnapshotNamespace::PrivateSpendLog {
                visit(*key, row);
            }
        }
        Ok(())
    }

    fn begin_closure_check(&self) -> Result<(), Self::Error> {
        self.nodes.clear_visited();
        Ok(())
    }

    fn require_complete_closure(&self) -> Result<(), Self::Error> {
        self.nodes.require_complete_closure()
    }
}

fn limits() -> SnapshotSemanticLimits {
    SnapshotSemanticLimits::new(
        SnapshotStateNodeLimits::new(100_000, 64 * 1024 * 1024).unwrap(),
        64 * 1024 * 1024,
        100_000,
        100_000,
    )
    .unwrap()
}
