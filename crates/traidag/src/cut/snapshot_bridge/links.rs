use super::*;

/// One bounded scheduled link: source state proof, target cut QC, and range certificate.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct CertifiedSnapshotBridgeLink {
    pub(super) target: CutCandidate,
    pub(super) target_certificate: Certificate,
    pub(super) bridge_certificate: SnapshotBridgeCertificate,
    pub(super) committee_witness: SnapshotBridgeCommitteeWitness,
}

impl CertifiedSnapshotBridgeLink {
    pub fn new(
        target: CutCandidate,
        target_certificate: Certificate,
        bridge_certificate: SnapshotBridgeCertificate,
        committee_witness: SnapshotBridgeCommitteeWitness,
    ) -> Self {
        Self {
            target,
            target_certificate,
            bridge_certificate,
            committee_witness,
        }
    }

    pub const fn target(&self) -> CutCandidate {
        self.target
    }

    pub fn target_certificate(&self) -> &Certificate {
        &self.target_certificate
    }

    pub fn bridge_certificate(&self) -> &SnapshotBridgeCertificate {
        &self.bridge_certificate
    }

    pub fn committee_witness(&self) -> &SnapshotBridgeCommitteeWitness {
        &self.committee_witness
    }

    pub(super) fn encode(
        &self,
        rules: RuleSchedule,
    ) -> Result<Vec<u8>, CertifiedSnapshotBridgeError> {
        self.validate_wire_bounds(rules)?;
        let target_certificate = self.target_certificate.encode();
        let bridge_certificate = self.bridge_certificate.encode();
        let mut bytes = Vec::with_capacity(self.encoded_len(rules)?);
        bytes.extend_from_slice(&self.target.commitment().encode());
        bytes.extend_from_slice(&self.target.state().encode());
        append_length_prefixed(&mut bytes, &target_certificate)?;
        append_length_prefixed(&mut bytes, &bridge_certificate)?;
        bytes.extend_from_slice(&self.committee_witness.snapshot_epoch.to_be_bytes());
        append_length_prefixed(&mut bytes, &self.committee_witness.snapshot_record)?;
        append_length_prefixed(&mut bytes, &self.committee_witness.membership_proof)?;
        append_length_prefixed(&mut bytes, &self.committee_witness.members)?;
        Ok(bytes)
    }

    pub(super) fn decode(
        rules: RuleSchedule,
        bytes: &[u8],
    ) -> Result<Self, CertifiedSnapshotBridgeError> {
        if bytes.len() > maximum_link_bytes(rules)? {
            return Err(CertifiedSnapshotBridgeError::EncodingLimit);
        }
        let max_signers = rules.widest_committee_limits().max_active_validators;
        let max_certificate = maximum_cut_certificate_bytes(rules)?;
        let max_bridge_certificate = maximum_bridge_certificate_bytes(rules)?;
        let max_members = maximum_members_bytes(rules)?;
        let mut decoder = Decoder::new(bytes);
        let commitment = CutCommitment::from_bytes(
            decoder
                .bytes(super::super::CUT_COMMITMENT_BYTES)
                .map_err(|_| CertifiedSnapshotBridgeError::NonCanonicalEncoding)?,
        )?;
        let state = StateCommitment::from_bytes(
            decoder
                .bytes(super::super::STATE_COMMITMENT_BYTES)
                .map_err(|_| CertifiedSnapshotBridgeError::NonCanonicalEncoding)?,
        )?;
        let target_certificate = Certificate::from_bytes(
            read_length_prefixed(&mut decoder, max_certificate)?,
            max_signers,
        )?;
        let bridge_certificate = SnapshotBridgeCertificate::decode(
            read_length_prefixed(&mut decoder, max_bridge_certificate)?,
            max_signers,
        )?;
        let snapshot_epoch = decoder
            .u64()
            .map_err(|_| CertifiedSnapshotBridgeError::NonCanonicalEncoding)?;
        let snapshot_record =
            read_length_prefixed(&mut decoder, crate::MAX_EPOCH_SNAPSHOT_RECORD_BYTES)?.to_vec();
        let membership_proof = read_length_prefixed(
            &mut decoder,
            crate::MAX_EPOCH_SNAPSHOT_MEMBERSHIP_PROOF_BYTES,
        )?
        .to_vec();
        let members = read_length_prefixed(&mut decoder, max_members)?.to_vec();
        decoder
            .ensure_finished()
            .map_err(|_| CertifiedSnapshotBridgeError::NonCanonicalEncoding)?;
        let target = CutCandidate::new(commitment, state)?;
        let link = Self::new(
            target,
            target_certificate,
            bridge_certificate,
            SnapshotBridgeCommitteeWitness::from_wire(
                snapshot_epoch,
                snapshot_record,
                membership_proof,
                members,
            ),
        );
        link.validate_wire_bounds(rules)?;
        Ok(link)
    }

    pub(super) fn encoded_len(
        &self,
        rules: RuleSchedule,
    ) -> Result<usize, CertifiedSnapshotBridgeError> {
        self.validate_wire_bounds(rules)?;
        self.encoded_len_without_validation()
    }

    fn validate_wire_bounds(
        &self,
        rules: RuleSchedule,
    ) -> Result<(), CertifiedSnapshotBridgeError> {
        let max_signers = usize::try_from(rules.widest_committee_limits().max_active_validators)
            .map_err(|_| CertifiedSnapshotBridgeError::Arithmetic)?;
        if self.target_certificate.signatures().len() > max_signers
            || self.bridge_certificate.signatures().len() > max_signers
        {
            return Err(CertifiedSnapshotBridgeError::TooManySigners);
        }
        if self.committee_witness.snapshot_record.len() > crate::MAX_EPOCH_SNAPSHOT_RECORD_BYTES
            || self.committee_witness.membership_proof.len()
                > crate::MAX_EPOCH_SNAPSHOT_MEMBERSHIP_PROOF_BYTES
            || self.committee_witness.members.len() > maximum_members_bytes(rules)?
        {
            return Err(CertifiedSnapshotBridgeError::EncodingLimit);
        }
        if self.encoded_len_without_validation()? > maximum_link_bytes(rules)? {
            return Err(CertifiedSnapshotBridgeError::EncodingLimit);
        }
        Ok(())
    }

    fn encoded_len_without_validation(&self) -> Result<usize, CertifiedSnapshotBridgeError> {
        let target_certificate_len =
            certificate_encoded_len(self.target_certificate.signatures().len())?;
        let bridge_certificate_len =
            bridge_certificate_encoded_len(self.bridge_certificate.signatures().len())?;
        LINK_FIXED_BYTES
            .checked_add(4)
            .and_then(|size| size.checked_add(target_certificate_len))
            .and_then(|size| size.checked_add(4))
            .and_then(|size| size.checked_add(bridge_certificate_len))
            .and_then(|size| size.checked_add(4))
            .and_then(|size| size.checked_add(self.committee_witness.snapshot_record.len()))
            .and_then(|size| size.checked_add(4))
            .and_then(|size| size.checked_add(self.committee_witness.membership_proof.len()))
            .and_then(|size| size.checked_add(4))
            .and_then(|size| size.checked_add(self.committee_witness.members.len()))
            .ok_or(CertifiedSnapshotBridgeError::Arithmetic)
    }
}

/// A finite sequence of scheduled links beginning at one supplied source state.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct CertifiedSnapshotBridge {
    pub(super) source_state: StateCommitment,
    pub(super) links: Vec<CertifiedSnapshotBridgeLink>,
}

/// A durable trust result, suitable for binding a snapshot package or for the
/// source of the next independently bounded bridge segment.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct VerifiedSnapshotAnchor {
    pub(super) genesis_id: Hash384,
    pub(super) head: FinalizedHead,
    pub(super) state: StateCommitment,
}

#[derive(Debug, Error, Eq, PartialEq)]
pub enum VerifiedSnapshotAnchorError {
    #[error("verified snapshot anchor belongs to another genesis identity")]
    GenesisIdentity,
    #[error("trusted genesis state does not match its finalized descriptor")]
    GenesisState,
    #[error("verified snapshot anchor does not match the expected finalized head")]
    FinalizedHead,
}

#[derive(Debug, Error, Eq, PartialEq)]
pub enum CertifiedSnapshotBridgeError {
    #[error(transparent)]
    Limits(#[from] CertifiedSnapshotBridgeLimitsError),
    #[error("certified snapshot bridge has no links")]
    Empty,
    #[error("certified snapshot bridge exceeds its configured link limit")]
    TooManyLinks,
    #[error("certified snapshot bridge uses a noncanonical encoding")]
    NonCanonicalEncoding,
    #[error("certified snapshot bridge exceeds an authenticated wire-size limit")]
    EncodingLimit,
    #[error("certified snapshot bridge arithmetic overflowed")]
    Arithmetic,
    #[error("certified snapshot bridge source does not match the supplied trusted anchor")]
    SourceMismatch,
    #[error("certified snapshot bridge genesis identity does not match the supplied descriptor")]
    GenesisIdentity,
    #[error("certified snapshot bridge source pacing slot is not canonical")]
    SourcePacing,
    #[error("certified snapshot bridge target is not the next scheduled epoch anchor")]
    TargetSchedule,
    #[error("certified snapshot bridge target must use an ordinary transition")]
    TargetTransition,
    #[error("certified snapshot bridge target uses a noncanonical pacing slot")]
    TargetPacing,
    #[error("certified snapshot bridge body does not bind the exact target cut")]
    TargetHeadMismatch,
    #[error("certified snapshot bridge committee witness does not cover the target epoch")]
    CommitteeSchedule,
    #[error("certified snapshot bridge target does not use its authenticated committee")]
    TargetCommitteeMismatch,
    #[error("certified snapshot bridge has too many certificate signers")]
    TooManySigners,
    #[error("certified snapshot bridge target QC failed: {0}")]
    TargetCertificate(#[source] CertificateError),
    #[error("certified snapshot bridge range certificate failed: {0}")]
    RangeCertificate(#[source] SnapshotBridgeCertificateError),
    #[error(transparent)]
    Candidate(#[from] CutValidationError),
    #[error(transparent)]
    CutCommitment(#[from] CutCommitmentError),
    #[error(transparent)]
    State(#[from] StateCommitmentError),
    #[error(transparent)]
    Certificate(#[from] CertificateError),
    #[error(transparent)]
    BridgeCertificate(#[from] SnapshotBridgeCertificateError),
    #[error(transparent)]
    EpochState(#[from] EpochStateError),
    #[error(transparent)]
    EpochSnapshot(#[from] EpochSnapshotError),
    #[error(transparent)]
    ResolvedState(#[from] ResolvedFinalizedStateError),
    #[error(transparent)]
    HeadRecord(#[from] FinalizedHeadRecordError),
    #[error("certified snapshot bridge committee membership is invalid: {0}")]
    Committee(#[source] super::super::CommitteeError),
}

impl CertifiedSnapshotBridge {
    pub fn new(
        source_state: StateCommitment,
        links: Vec<CertifiedSnapshotBridgeLink>,
        limits: CertifiedSnapshotBridgeLimits,
    ) -> Result<Self, CertifiedSnapshotBridgeError> {
        if links.is_empty() {
            return Err(CertifiedSnapshotBridgeError::Empty);
        }
        if u32::try_from(links.len()).map_err(|_| CertifiedSnapshotBridgeError::TooManyLinks)?
            > limits.maximum_links()
        {
            return Err(CertifiedSnapshotBridgeError::TooManyLinks);
        }
        Ok(Self {
            source_state,
            links,
        })
    }

    pub const fn source_state(&self) -> StateCommitment {
        self.source_state
    }

    pub fn links(&self) -> &[CertifiedSnapshotBridgeLink] {
        &self.links
    }

    pub fn encode(
        &self,
        rules: RuleSchedule,
        limits: CertifiedSnapshotBridgeLimits,
    ) -> Result<Vec<u8>, CertifiedSnapshotBridgeError> {
        self.validate_bounds(rules, limits)?;
        let mut bytes = Vec::with_capacity(self.encoded_len(rules)?);
        bytes.extend_from_slice(&CERTIFIED_SNAPSHOT_BRIDGE_VERSION.to_be_bytes());
        bytes.extend_from_slice(&self.source_state.encode());
        bytes.extend_from_slice(
            &u32::try_from(self.links.len())
                .expect("validated snapshot bridge link count")
                .to_be_bytes(),
        );
        for link in &self.links {
            let encoded = link.encode(rules)?;
            append_length_prefixed(&mut bytes, &encoded)?;
        }
        if bytes.len() > limits.maximum_encoded_bytes() {
            return Err(CertifiedSnapshotBridgeError::EncodingLimit);
        }
        Ok(bytes)
    }

    pub fn decode(
        rules: RuleSchedule,
        bytes: &[u8],
        limits: CertifiedSnapshotBridgeLimits,
    ) -> Result<Self, CertifiedSnapshotBridgeError> {
        if bytes.len() > limits.maximum_encoded_bytes() {
            return Err(CertifiedSnapshotBridgeError::EncodingLimit);
        }
        if bytes.len() < BRIDGE_HEADER_BYTES {
            return Err(CertifiedSnapshotBridgeError::NonCanonicalEncoding);
        }
        let mut decoder = Decoder::new(bytes);
        let version = decoder
            .u16()
            .map_err(|_| CertifiedSnapshotBridgeError::NonCanonicalEncoding)?;
        if version != CERTIFIED_SNAPSHOT_BRIDGE_VERSION {
            return Err(CertifiedSnapshotBridgeError::NonCanonicalEncoding);
        }
        let source_state = StateCommitment::from_bytes(
            decoder
                .bytes(super::super::STATE_COMMITMENT_BYTES)
                .map_err(|_| CertifiedSnapshotBridgeError::NonCanonicalEncoding)?,
        )?;
        let count = decoder
            .u32()
            .map_err(|_| CertifiedSnapshotBridgeError::NonCanonicalEncoding)?;
        if count == 0 {
            return Err(CertifiedSnapshotBridgeError::Empty);
        }
        if count > limits.maximum_links() {
            return Err(CertifiedSnapshotBridgeError::TooManyLinks);
        }
        let max_link = maximum_link_bytes(rules)?;
        let mut links = Vec::with_capacity(
            usize::try_from(count).map_err(|_| CertifiedSnapshotBridgeError::TooManyLinks)?,
        );
        for _ in 0..count {
            let bytes = read_length_prefixed(&mut decoder, max_link)?;
            links.push(CertifiedSnapshotBridgeLink::decode(rules, bytes)?);
        }
        decoder
            .ensure_finished()
            .map_err(|_| CertifiedSnapshotBridgeError::NonCanonicalEncoding)?;
        let bridge = Self::new(source_state, links, limits)?;
        bridge.validate_bounds(rules, limits)?;
        Ok(bridge)
    }

    /// Verifies a bridge whose source is a compiled checkpoint.
    pub fn verify_from_checkpoint(
        &self,
        rules: RuleSchedule,
        genesis: GenesisDescriptor,
        checkpoint: TrustedFinalizedCheckpoint,
        limits: CertifiedSnapshotBridgeLimits,
    ) -> Result<VerifiedSnapshotAnchor, CertifiedSnapshotBridgeError> {
        self.verify_committees_from_checkpoint(rules, genesis, checkpoint, limits)
            .map(|(target, _)| target)
    }

    /// Like [`Self::verify_from_checkpoint`], also giving the committee of each link in order:
    /// the committees that finalized the bridge's epoch ends.
    pub fn verify_committees_from_checkpoint(
        &self,
        rules: RuleSchedule,
        genesis: GenesisDescriptor,
        checkpoint: TrustedFinalizedCheckpoint,
        limits: CertifiedSnapshotBridgeLimits,
    ) -> Result<(VerifiedSnapshotAnchor, Vec<ActiveCommittee>), CertifiedSnapshotBridgeError> {
        if checkpoint.genesis_id() != genesis.genesis_id() {
            return Err(CertifiedSnapshotBridgeError::GenesisIdentity);
        }
        let source = ResolvedFinalizedState::new(rules, checkpoint.head(), self.source_state)?;
        self.verify_from_verified(
            rules,
            genesis,
            VerifiedSnapshotAnchor::from_resolved(genesis.genesis_id(), source),
            limits,
        )
    }

    /// Verifies the next bounded segment from an earlier verified bridge result.
    pub fn verify_from_anchor(
        &self,
        rules: RuleSchedule,
        genesis: GenesisDescriptor,
        source: VerifiedSnapshotAnchor,
        limits: CertifiedSnapshotBridgeLimits,
    ) -> Result<VerifiedSnapshotAnchor, CertifiedSnapshotBridgeError> {
        self.verify_committees_from_anchor(rules, genesis, source, limits)
            .map(|(target, _)| target)
    }

    /// Like [`Self::verify_from_anchor`], also giving the committee of each link in order.
    pub fn verify_committees_from_anchor(
        &self,
        rules: RuleSchedule,
        genesis: GenesisDescriptor,
        source: VerifiedSnapshotAnchor,
        limits: CertifiedSnapshotBridgeLimits,
    ) -> Result<(VerifiedSnapshotAnchor, Vec<ActiveCommittee>), CertifiedSnapshotBridgeError> {
        if source.genesis_id != genesis.genesis_id() {
            return Err(CertifiedSnapshotBridgeError::GenesisIdentity);
        }
        self.verify_from_verified(rules, genesis, source, limits)
    }

    fn verify_from_verified(
        &self,
        rules: RuleSchedule,
        genesis: GenesisDescriptor,
        source: VerifiedSnapshotAnchor,
        limits: CertifiedSnapshotBridgeLimits,
    ) -> Result<(VerifiedSnapshotAnchor, Vec<ActiveCommittee>), CertifiedSnapshotBridgeError> {
        self.validate_bounds(rules, limits)?;
        if self.source_state != source.state {
            return Err(CertifiedSnapshotBridgeError::SourceMismatch);
        }
        if source.genesis_id != genesis.genesis_id() {
            return Err(CertifiedSnapshotBridgeError::GenesisIdentity);
        }
        if source.head.pacing_slot() != source.head.height() {
            return Err(CertifiedSnapshotBridgeError::SourcePacing);
        }
        let mut current = source;
        let mut committees = Vec::with_capacity(self.links.len());
        for link in &self.links {
            let (target, committee) = verify_link(rules, current, link)?;
            current = target;
            committees.push(committee);
        }
        Ok((current, committees))
    }

    fn validate_bounds(
        &self,
        rules: RuleSchedule,
        limits: CertifiedSnapshotBridgeLimits,
    ) -> Result<(), CertifiedSnapshotBridgeError> {
        if self.links.is_empty() {
            return Err(CertifiedSnapshotBridgeError::Empty);
        }
        if u32::try_from(self.links.len())
            .map_err(|_| CertifiedSnapshotBridgeError::TooManyLinks)?
            > limits.maximum_links()
        {
            return Err(CertifiedSnapshotBridgeError::TooManyLinks);
        }
        if self.encoded_len(rules)? > limits.maximum_encoded_bytes() {
            return Err(CertifiedSnapshotBridgeError::EncodingLimit);
        }
        Ok(())
    }

    pub(super) fn encoded_len(
        &self,
        rules: RuleSchedule,
    ) -> Result<usize, CertifiedSnapshotBridgeError> {
        let mut total = BRIDGE_HEADER_BYTES;
        for link in &self.links {
            let link_len = link.encoded_len(rules)?;
            total = total
                .checked_add(4)
                .and_then(|value| value.checked_add(link_len))
                .ok_or(CertifiedSnapshotBridgeError::Arithmetic)?;
        }
        Ok(total)
    }
}
