//! Verify a finalized cut from a genesis or epoch anchor.
//! The proof authenticates the cut's committee against the anchor's epoch state
//! and checks its precommit quorum.

use super::{
    Certificate, CertifiedSnapshotBridge, CertifiedSnapshotBridgeError,
    CertifiedSnapshotBridgeLimits, CutCandidate, CutCommitment, FinalizedHead,
    ResolvedFinalizedState, SnapshotBridgeCommitteeWitness, StateCommitment,
    VerifiedSnapshotAnchor,
    snapshot_bridge::{
        append_length_prefixed, committee_from_witness, compute_root_fits,
        maximum_cut_certificate_bytes, maximum_members_bytes, read_length_prefixed,
        verify_target_certificate,
    },
};
use crate::{
    Decoder, GenesisDescriptor, RuleSchedule, TrustedGenesisFinalityBundle,
    TrustedGenesisFinalityBundleError, next_snapshot_bridge_anchor_height,
};
use thiserror::Error;

const FINALIZED_CUT_PROOF_VERSION: u16 = 1;
/// Genesis ID, head record and state commitment of a stored finality anchor.
pub const FINALITY_ANCHOR_RECORD_BYTES: usize =
    48 + super::FINALIZED_HEAD_RECORD_BYTES + super::STATE_COMMITMENT_BYTES;

/// The bridge anchor whose state records the committee of `height`: the last cut of the epoch
/// before it, or genesis in the first epoch.
pub fn finality_source_height(
    rules: RuleSchedule,
    height: u64,
) -> Result<u64, CertifiedSnapshotBridgeError> {
    let epochs = rules.at(height).epoch_rules();
    let start = epochs
        .epoch_start_height(epochs.epoch_at_finalized_height(height))
        .map_err(|_| CertifiedSnapshotBridgeError::Arithmetic)?;
    Ok(start.saturating_sub(1))
}

/// One cut, the quorum that finalized it and the witness of the committee behind that quorum.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct FinalizedCutProof {
    target: CutCandidate,
    certificate: Certificate,
    witness: SnapshotBridgeCommitteeWitness,
}

impl FinalizedCutProof {
    pub const fn new(
        target: CutCandidate,
        certificate: Certificate,
        witness: SnapshotBridgeCommitteeWitness,
    ) -> Self {
        Self {
            target,
            certificate,
            witness,
        }
    }

    pub const fn target(&self) -> CutCandidate {
        self.target
    }

    pub fn encode(&self) -> Result<Vec<u8>, CertifiedSnapshotBridgeError> {
        let certificate = self.certificate.encode();
        let mut bytes = Vec::new();
        bytes.extend_from_slice(&FINALIZED_CUT_PROOF_VERSION.to_be_bytes());
        bytes.extend_from_slice(&self.target.commitment().encode());
        bytes.extend_from_slice(&self.target.state().encode());
        append_length_prefixed(&mut bytes, &certificate)?;
        bytes.extend_from_slice(&self.witness.snapshot_epoch().to_be_bytes());
        append_length_prefixed(&mut bytes, self.witness.snapshot_record())?;
        append_length_prefixed(&mut bytes, self.witness.membership_proof())?;
        append_length_prefixed(&mut bytes, self.witness.members())?;
        Ok(bytes)
    }

    pub fn decode(rules: RuleSchedule, bytes: &[u8]) -> Result<Self, CertifiedSnapshotBridgeError> {
        let refuse = |_| CertifiedSnapshotBridgeError::NonCanonicalEncoding;
        let mut decoder = Decoder::new(bytes);
        if decoder.u16().map_err(refuse)? != FINALIZED_CUT_PROOF_VERSION {
            return Err(CertifiedSnapshotBridgeError::NonCanonicalEncoding);
        }
        let commitment =
            CutCommitment::from_bytes(decoder.bytes(super::CUT_COMMITMENT_BYTES).map_err(refuse)?)?;
        let state = StateCommitment::from_bytes(
            decoder
                .bytes(super::STATE_COMMITMENT_BYTES)
                .map_err(refuse)?,
        )?;
        let certificate = Certificate::from_bytes(
            read_length_prefixed(&mut decoder, maximum_cut_certificate_bytes(rules)?)?,
            rules.widest_committee_limits().max_active_validators,
        )?;
        let snapshot_epoch = decoder.u64().map_err(refuse)?;
        let snapshot_record =
            read_length_prefixed(&mut decoder, crate::MAX_EPOCH_SNAPSHOT_RECORD_BYTES)?.to_vec();
        let membership_proof = read_length_prefixed(
            &mut decoder,
            crate::MAX_EPOCH_SNAPSHOT_MEMBERSHIP_PROOF_BYTES,
        )?
        .to_vec();
        let members = read_length_prefixed(&mut decoder, maximum_members_bytes(rules)?)?.to_vec();
        decoder.ensure_finished().map_err(refuse)?;
        Ok(Self::new(
            CutCandidate::new(commitment, state)?,
            certificate,
            SnapshotBridgeCommitteeWitness::from_wire(
                snapshot_epoch,
                snapshot_record,
                membership_proof,
                members,
            ),
        ))
    }

    /// The cut's head and state, if the committee `source` records for its epoch finalized it.
    /// The cut must lie in the epoch right after `source`.
    pub fn verify_from_anchor(
        &self,
        rules: RuleSchedule,
        source: VerifiedSnapshotAnchor,
    ) -> Result<ResolvedFinalizedState, CertifiedSnapshotBridgeError> {
        let target = self.target;
        let commitment = target.commitment();
        let height = commitment.height();
        let source_height = source.head().height();
        if height <= source_height
            || height > next_snapshot_bridge_anchor_height(rules, source_height)?
        {
            return Err(CertifiedSnapshotBridgeError::TargetSchedule);
        }
        if commitment.pacing_slot() != height {
            return Err(CertifiedSnapshotBridgeError::TargetPacing);
        }
        if !compute_root_fits(rules, target) {
            return Err(CertifiedSnapshotBridgeError::TargetSchedule);
        }
        let epoch = rules
            .at(height)
            .epoch_rules()
            .epoch_at_finalized_height(height);
        let committee = committee_from_witness(rules, source.state(), epoch, &self.witness)?;
        verify_target_certificate(target, &self.certificate, &committee)?;
        Ok(ResolvedFinalizedState::new(
            rules,
            FinalizedHead::from_candidate(target),
            target.state(),
        )?)
    }
}

#[derive(Debug, Error)]
pub enum FinalityTrackerError {
    #[error(transparent)]
    TrustRoot(#[from] TrustedGenesisFinalityBundleError),
    #[error("the finality proof does not hold: {0}")]
    Proof(#[from] CertifiedSnapshotBridgeError),
    #[error("the cut lies before this client's anchor, so the node is behind what it verified")]
    Behind,
    #[error("the cut needs a later anchor; take the bridges up to height {0} first")]
    NeedsBridge(u64),
    #[error("the stored finality anchor is malformed or belongs to another Genesis")]
    AnchorRecord,
}

/// Tracks verified finality from the client's trust anchor.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct FinalityTracker {
    rules: RuleSchedule,
    genesis: GenesisDescriptor,
    anchor: VerifiedSnapshotAnchor,
}

impl FinalityTracker {
    /// A client that has verified nothing beyond its trust root.
    pub fn from_trust_root(
        bundle: TrustedGenesisFinalityBundle,
    ) -> Result<Self, FinalityTrackerError> {
        Ok(Self {
            rules: bundle.rules(),
            genesis: bundle.descriptor(),
            anchor: bundle.verified_anchor()?,
        })
    }

    /// Takes back an anchor from a wallet's sealed state, whose authentication shows that this
    /// client verified it earlier.
    pub(crate) fn restored(
        bundle: TrustedGenesisFinalityBundle,
        head: FinalizedHead,
        state: StateCommitment,
    ) -> Result<Self, FinalityTrackerError> {
        Ok(Self {
            rules: bundle.rules(),
            genesis: bundle.descriptor(),
            anchor: VerifiedSnapshotAnchor::restored(
                bundle.rules(),
                bundle.descriptor(),
                head,
                state,
            )?,
        })
    }

    /// The anchor this client verified, to keep under its own authenticated encryption: the
    /// trusted Genesis, the head and the state that head commits.
    pub fn anchor_record(&self) -> Vec<u8> {
        let mut record = Vec::with_capacity(FINALITY_ANCHOR_RECORD_BYTES);
        record.extend_from_slice(self.anchor.genesis_id().as_bytes());
        record.extend_from_slice(&self.anchor.head().encode());
        record.extend_from_slice(&self.anchor.state().encode());
        record
    }

    /// Takes back an anchor that `anchor_record` wrote and the caller opened from its own
    /// authenticated encryption, so its authentication shows this client verified it. It must name
    /// `bundle`'s Genesis and its head must commit its state; bytes a peer sends must never reach
    /// this.
    pub fn from_authenticated_record(
        bundle: TrustedGenesisFinalityBundle,
        record: &[u8],
    ) -> Result<Self, FinalityTrackerError> {
        if record.len() != FINALITY_ANCHOR_RECORD_BYTES {
            return Err(FinalityTrackerError::AnchorRecord);
        }
        let (genesis, rest) = record.split_at(48);
        let (head, state) = rest.split_at(super::FINALIZED_HEAD_RECORD_BYTES);
        if genesis != bundle.descriptor().genesis_id().as_bytes() {
            return Err(FinalityTrackerError::AnchorRecord);
        }
        let head = FinalizedHead::decode_record(head)
            .map_err(|_| FinalityTrackerError::AnchorRecord)?
            .into_head();
        let state =
            StateCommitment::from_bytes(state).map_err(|_| FinalityTrackerError::AnchorRecord)?;
        if head.chain_id() != bundle.rules().chain_id() {
            return Err(FinalityTrackerError::AnchorRecord);
        }
        Self::restored(bundle, head, state)
    }

    pub const fn rules(&self) -> RuleSchedule {
        self.rules
    }

    pub const fn anchor(&self) -> VerifiedSnapshotAnchor {
        self.anchor
    }

    /// Whether a bridge must come before a cut at `height` can be verified.
    pub fn needs_bridge_for(&self, height: u64) -> Result<bool, FinalityTrackerError> {
        Ok(self.anchor.head().height() < finality_source_height(self.rules, height)?)
    }

    /// Moves the anchor over one served bridge and returns its new height. A bridge proves itself
    /// from the current anchor, so a node can only move it along the real chain.
    pub fn advance(&mut self, bridge: &[u8]) -> Result<u64, FinalityTrackerError> {
        let limits = CertifiedSnapshotBridgeLimits::standard();
        let bridge = CertifiedSnapshotBridge::decode(self.rules, bridge, limits)
            .map_err(FinalityTrackerError::Proof)?;
        self.anchor = bridge
            .verify_from_anchor(self.rules, self.genesis, self.anchor, limits)
            .map_err(FinalityTrackerError::Proof)?;
        Ok(self.anchor.head().height())
    }

    /// The head and state of the cut a served proof authenticates.
    pub fn verify_cut(&self, proof: &[u8]) -> Result<ResolvedFinalizedState, FinalityTrackerError> {
        let proof = FinalizedCutProof::decode(self.rules, proof)?;
        let height = proof.target().commitment().height();
        let anchor = self.anchor.head().height();
        if height <= anchor {
            return Err(FinalityTrackerError::Behind);
        }
        let source = finality_source_height(self.rules, height)?;
        if anchor < source {
            return Err(FinalityTrackerError::NeedsBridge(source));
        }
        Ok(proof.verify_from_anchor(self.rules, self.anchor)?)
    }
}

#[cfg(test)]
#[path = "tests/finalized_cut_proof.rs"]
mod tests;
