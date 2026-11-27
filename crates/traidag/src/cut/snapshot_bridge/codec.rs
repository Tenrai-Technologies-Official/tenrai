use super::*;

impl VerifiedSnapshotAnchor {
    pub(super) fn from_resolved(genesis_id: Hash384, resolved: ResolvedFinalizedState) -> Self {
        Self {
            genesis_id,
            head: resolved.head(),
            state: resolved.state(),
        }
    }

    /// Seeds a bridge from the locally compiled height-zero trust root.
    ///
    /// This is crate-visible only: a peer-supplied height-zero state must never become a trust
    /// anchor because it has the right shape.
    pub(crate) fn from_trusted_genesis(
        genesis: GenesisDescriptor,
        state: StateCommitment,
    ) -> Result<Self, VerifiedSnapshotAnchorError> {
        let head = genesis.finalized_head();
        if head.height() != 0
            || head.pacing_slot() != 0
            || head.chain_id() != genesis.chain_id()
            || head.protocol_version() != genesis.protocol_version()
            || head.params_hash() != genesis.params_hash()
            || state.height() != 0
            || state.protocol_version() != head.protocol_version()
            || state.params_hash() != head.params_hash()
            || state.root() != head.state_root()
        {
            return Err(VerifiedSnapshotAnchorError::GenesisState);
        }
        Ok(Self {
            genesis_id: genesis.genesis_id(),
            head,
            state,
        })
    }

    /// Build a bridge anchor from locally verified finalized state.
    /// Recheck the network and canonical pacing slot.
    pub fn from_local_finalized_state(
        genesis: GenesisDescriptor,
        state: ResolvedFinalizedState,
    ) -> Result<Self, VerifiedSnapshotAnchorError> {
        let head = state.head();
        if head.chain_id() != genesis.chain_id() {
            return Err(VerifiedSnapshotAnchorError::GenesisIdentity);
        }
        if head.height() == 0 || head.pacing_slot() != head.height() {
            return Err(VerifiedSnapshotAnchorError::FinalizedHead);
        }
        Ok(Self::from_resolved(genesis.genesis_id(), state))
    }

    pub const fn genesis_id(self) -> Hash384 {
        self.genesis_id
    }

    pub const fn head(self) -> FinalizedHead {
        self.head
    }

    pub const fn state(self) -> StateCommitment {
        self.state
    }

    /// Takes back an anchor this client verified earlier and kept where only it can write:
    /// behind the authentication of a wallet's sealed state. A peer's bytes never come here.
    pub(crate) fn restored(
        rules: RuleSchedule,
        genesis: GenesisDescriptor,
        head: FinalizedHead,
        state: StateCommitment,
    ) -> Result<Self, CertifiedSnapshotBridgeError> {
        let resolved = ResolvedFinalizedState::new(rules, head, state)?;
        Ok(Self::from_resolved(genesis.genesis_id(), resolved))
    }

    /// Adapts this verified result to the existing exact-checkpoint bootstrap
    /// API.  Callers cannot construct this checkpoint from peer input: this
    /// conversion is available only after bridge verification has created the
    /// anchor.
    pub fn trusted_checkpoint(self) -> TrustedFinalizedCheckpoint {
        TrustedFinalizedCheckpoint::from_verified_snapshot_anchor(self.genesis_id, self.head)
    }

    /// Binds a separately transferred snapshot package to this verified result.
    pub fn require_target(
        self,
        genesis_id: Hash384,
        head: FinalizedHead,
    ) -> Result<(), VerifiedSnapshotAnchorError> {
        if self.genesis_id != genesis_id {
            return Err(VerifiedSnapshotAnchorError::GenesisIdentity);
        }
        if self.head != head {
            return Err(VerifiedSnapshotAnchorError::FinalizedHead);
        }
        Ok(())
    }
}

/// The link's target and the committee that finalized it.
pub(super) fn verify_link(
    rules: RuleSchedule,
    source: VerifiedSnapshotAnchor,
    link: &CertifiedSnapshotBridgeLink,
) -> Result<(VerifiedSnapshotAnchor, ActiveCommittee), CertifiedSnapshotBridgeError> {
    let expected_height = next_snapshot_bridge_anchor_height(rules, source.head.height())?;
    let target = link.target;
    let commitment = target.commitment();
    if commitment.height() != expected_height {
        return Err(CertifiedSnapshotBridgeError::TargetSchedule);
    }
    if commitment.pacing_slot() != expected_height {
        return Err(CertifiedSnapshotBridgeError::TargetPacing);
    }
    if commitment.transition_id() != no_transition_id() {
        return Err(CertifiedSnapshotBridgeError::TargetTransition);
    }
    if !compute_root_fits(rules, target) {
        return Err(CertifiedSnapshotBridgeError::TargetSchedule);
    }

    let target_head = FinalizedHead::from_candidate(target);
    let target_epoch = rules
        .at(expected_height)
        .epoch_rules()
        .epoch_at_finalized_height(expected_height);
    let expected_body = SnapshotBridgeBody::new(
        source.head,
        target_head,
        target_epoch,
        commitment.validator_set_id(),
    );
    if link.bridge_certificate.body().source_head() != source.head
        || link.bridge_certificate.body().target_head() != target_head
    {
        return Err(CertifiedSnapshotBridgeError::TargetHeadMismatch);
    }

    let committee =
        committee_from_witness(rules, source.state, target_epoch, &link.committee_witness)?;
    if committee.validator_set_id() != expected_body.attesting_validator_set_id() {
        return Err(CertifiedSnapshotBridgeError::TargetCommitteeMismatch);
    }
    verify_target_certificate(target, &link.target_certificate, &committee)?;
    link.bridge_certificate
        .verify_expected(&committee, expected_body)
        .map_err(CertifiedSnapshotBridgeError::RangeCertificate)?;

    let resolved = ResolvedFinalizedState::new(rules, target_head, target.state())?;
    Ok((
        VerifiedSnapshotAnchor::from_resolved(source.genesis_id, resolved),
        committee,
    ))
}

/// Whether the cut's compute root is the one its rules ask for: disabled unless private
/// transfers run at its height.
pub(in crate::cut) fn compute_root_fits(rules: RuleSchedule, target: CutCandidate) -> bool {
    let private = rules
        .at(target.commitment().height())
        .tsp2_parameters()
        .private_profile()
        .is_some();
    private != (target.state().compute_root() == crate::disabled_compute_root())
}

/// The committee of `target_epoch` as the source state records it. A served witness proves it;
/// nothing here takes a peer's word for who the validators are.
pub(in crate::cut) fn committee_from_witness(
    rules: RuleSchedule,
    source: StateCommitment,
    target_epoch: u64,
    witness: &SnapshotBridgeCommitteeWitness,
) -> Result<ActiveCommittee, CertifiedSnapshotBridgeError> {
    let snapshot = EpochState::verify_snapshot_membership_bytes_at_root(
        rules,
        source.epoch_state_root(),
        witness.snapshot_epoch,
        &witness.snapshot_record,
        &witness.membership_proof,
    )?;
    if !snapshot.covers(target_epoch) {
        return Err(CertifiedSnapshotBridgeError::CommitteeSchedule);
    }
    let members = super::super::CommitteeMembers::decode(
        &witness.members,
        rules.widest_committee_limits().max_active_validators,
    )
    .map_err(CertifiedSnapshotBridgeError::Committee)?;
    if members.encode() != witness.members {
        return Err(CertifiedSnapshotBridgeError::NonCanonicalEncoding);
    }
    snapshot
        .resolve_committee(rules, &members)
        .map_err(CertifiedSnapshotBridgeError::EpochSnapshot)
}

/// The committee's precommit quorum over exactly this cut, the proof that it is final.
pub(in crate::cut) fn verify_target_certificate(
    target: CutCandidate,
    certificate: &Certificate,
    committee: &ActiveCommittee,
) -> Result<(), CertifiedSnapshotBridgeError> {
    let commitment = target.commitment();
    if committee.validator_set_id() != commitment.validator_set_id() {
        return Err(CertifiedSnapshotBridgeError::TargetCommitteeMismatch);
    }
    let expected = VoteBody::new(
        commitment.chain_id(),
        commitment.protocol_version(),
        commitment.validator_set_id(),
        commitment.height(),
        certificate.body().view(),
        VotePhase::Precommit,
        target.id(),
    );
    certificate
        .verify_expected(committee, expected)
        .map_err(CertifiedSnapshotBridgeError::TargetCertificate)
}

/// Returns the next eligible epoch-end height after `source_height`: the last cut of the epoch
/// the cut after the source lies in.
pub fn next_snapshot_bridge_anchor_height(
    rules: RuleSchedule,
    source_height: u64,
) -> Result<u64, CertifiedSnapshotBridgeError> {
    let next_height = source_height
        .checked_add(1)
        .ok_or(CertifiedSnapshotBridgeError::Arithmetic)?;
    let epochs = rules.at(next_height).epoch_rules();
    epochs
        .epoch_at_finalized_height(next_height)
        .checked_add(1)
        .and_then(|epoch| epochs.epoch_start_height(epoch).ok())
        .and_then(|height| height.checked_sub(1))
        .ok_or(CertifiedSnapshotBridgeError::Arithmetic)
}

pub(in crate::cut) fn maximum_cut_certificate_bytes(
    rules: RuleSchedule,
) -> Result<usize, CertifiedSnapshotBridgeError> {
    certificate_encoded_len(
        usize::try_from(rules.widest_committee_limits().max_active_validators)
            .map_err(|_| CertifiedSnapshotBridgeError::Arithmetic)?,
    )
}

pub(super) fn maximum_bridge_certificate_bytes(
    rules: RuleSchedule,
) -> Result<usize, CertifiedSnapshotBridgeError> {
    bridge_certificate_encoded_len(
        usize::try_from(rules.widest_committee_limits().max_active_validators)
            .map_err(|_| CertifiedSnapshotBridgeError::Arithmetic)?,
    )
}

pub(in crate::cut) fn maximum_members_bytes(
    rules: RuleSchedule,
) -> Result<usize, CertifiedSnapshotBridgeError> {
    let maximum_members = usize::try_from(rules.widest_committee_limits().max_active_validators)
        .map_err(|_| CertifiedSnapshotBridgeError::Arithmetic)?;
    let member_bytes = super::super::COMMITTEE_MEMBER_FIXED_BYTES
        .checked_add(MAX_VALIDATOR_OVERLAY_ENDPOINT_BYTES)
        .ok_or(CertifiedSnapshotBridgeError::Arithmetic)?;
    4usize
        .checked_add(
            maximum_members
                .checked_mul(member_bytes)
                .ok_or(CertifiedSnapshotBridgeError::Arithmetic)?,
        )
        .ok_or(CertifiedSnapshotBridgeError::Arithmetic)
}

pub(super) fn maximum_link_bytes(
    rules: RuleSchedule,
) -> Result<usize, CertifiedSnapshotBridgeError> {
    LINK_FIXED_BYTES
        .checked_add(4)
        .and_then(|size| size.checked_add(maximum_cut_certificate_bytes(rules).ok()?))
        .and_then(|size| size.checked_add(4))
        .and_then(|size| size.checked_add(maximum_bridge_certificate_bytes(rules).ok()?))
        .and_then(|size| size.checked_add(4))
        .and_then(|size| size.checked_add(crate::MAX_EPOCH_SNAPSHOT_RECORD_BYTES))
        .and_then(|size| size.checked_add(4))
        .and_then(|size| size.checked_add(crate::MAX_EPOCH_SNAPSHOT_MEMBERSHIP_PROOF_BYTES))
        .and_then(|size| size.checked_add(4))
        .and_then(|size| size.checked_add(maximum_members_bytes(rules).ok()?))
        .ok_or(CertifiedSnapshotBridgeError::Arithmetic)
}

pub(super) fn certificate_encoded_len(
    signers: usize,
) -> Result<usize, CertifiedSnapshotBridgeError> {
    super::super::VOTE_BODY_BYTES
        .checked_add(4)
        .and_then(|size| size.checked_add(signers.checked_mul(4 + ML_DSA65_SIGNATURE_BYTES)?))
        .ok_or(CertifiedSnapshotBridgeError::Arithmetic)
}

pub(super) fn bridge_certificate_encoded_len(
    signers: usize,
) -> Result<usize, CertifiedSnapshotBridgeError> {
    SNAPSHOT_BRIDGE_BODY_BYTES
        .checked_add(4)
        .and_then(|size| {
            size.checked_add(signers.checked_mul(SNAPSHOT_BRIDGE_CERTIFICATE_SIGNATURE_BYTES)?)
        })
        .ok_or(CertifiedSnapshotBridgeError::Arithmetic)
}

pub(in crate::cut) fn append_length_prefixed(
    output: &mut Vec<u8>,
    value: &[u8],
) -> Result<(), CertifiedSnapshotBridgeError> {
    let length =
        u32::try_from(value.len()).map_err(|_| CertifiedSnapshotBridgeError::EncodingLimit)?;
    output.extend_from_slice(&length.to_be_bytes());
    output.extend_from_slice(value);
    Ok(())
}

pub(in crate::cut) fn read_length_prefixed<'a>(
    decoder: &mut Decoder<'a>,
    maximum: usize,
) -> Result<&'a [u8], CertifiedSnapshotBridgeError> {
    let length = usize::try_from(
        decoder
            .u32()
            .map_err(|_| CertifiedSnapshotBridgeError::NonCanonicalEncoding)?,
    )
    .map_err(|_| CertifiedSnapshotBridgeError::EncodingLimit)?;
    if length > maximum {
        return Err(CertifiedSnapshotBridgeError::EncodingLimit);
    }
    decoder
        .bytes(length)
        .map_err(|_| CertifiedSnapshotBridgeError::NonCanonicalEncoding)
}
