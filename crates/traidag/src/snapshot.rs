use crate::{
    CanonicalDecodeError, Decoder, Encoder, GenesisDescriptor, Network, STATE_COMMITMENT_BYTES,
    StateCommitment, StateCommitmentError,
};
use tenrai_primitives::{Hash384, sha384_domain_hash};
use thiserror::Error;

pub const STATE_SNAPSHOT_MANIFEST_DOMAIN: &[u8] = b"TRAI_STATE_SNAPSHOT_MANIFEST_V1";
pub const STATE_SNAPSHOT_MANIFEST_VERSION: u16 = 7;
pub const SEGMENT_DESCRIPTOR_BYTES: usize = 105;
pub const STATE_SNAPSHOT_MANIFEST_HEADER_BYTES: usize =
    2 + 1 + 48 + 48 + 2 + 48 + 48 + 48 + STATE_COMMITMENT_BYTES + 4;
/// With the segment size 16 TiB, tens of billions of unspent outputs. A manifest takes 7 MiB per
/// TiB of snapshot, and 110 MiB at this limit.
pub const MAX_SNAPSHOT_SEGMENTS: usize = 1 << 20;
pub const MAX_SNAPSHOT_SEGMENT_BYTES: u32 = 16 * 1024 * 1024;
pub const MAX_STATE_SNAPSHOT_MANIFEST_BYTES: usize =
    STATE_SNAPSHOT_MANIFEST_HEADER_BYTES + MAX_SNAPSHOT_SEGMENTS * SEGMENT_DESCRIPTOR_BYTES;
pub const STATE_NODES_NAMESPACE_ROOT_DOMAIN: &[u8] = b"TRAI_SNAPSHOT_STATE_NODES_ROOT_V1";
pub const ANCHOR_CHANGES_NAMESPACE_ROOT_DOMAIN: &[u8] = b"TRAI_SNAPSHOT_ANCHOR_CHANGES_ROOT_V1";

const SNAPSHOT_NAMESPACE_COUNT: usize = 23;

/// State partitions that a complete snapshot must describe.
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
#[repr(u8)]
pub enum SnapshotNamespace {
    Utxo = 0,
    RegistrationQueue = 1,
    BlockStatus = 2,
    ValidatorRegistry = 3,
    KeyRegistry = 4,
    StakeState = 5,
    ProposerPriority = 6,
    EpochState = 7,
    Emission = 8,
    Daa = 9,
    Settlement = 10,
    Compute = 11,
    PendingExit = 12,
    EmissionAccounting = 13,
    StateNodes = 14,
    AvailabilityQueue = 15,
    Attendance = 16,
    PrivateNullifiers = 17,
    PrivateRecipients = 18,
    /// The record log in index order, which a sender rebuilds to prove its recipient.
    PrivateRecordLog = 19,
    /// The changes that lead from this state down to the states below it that work may still
    /// anchor to, see [`crate::anchor_changes`].
    AnchorChanges = 20,
    /// Complete private note entries and capsules in leaf order.
    PrivateNoteLog = 21,
    /// Raw nullifiers of the committed permanent set, in height and position order.
    PrivateSpendLog = 22,
}

/// One bounded state-snapshot segment. The bytes themselves travel separately.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct SegmentDescriptor {
    namespace: SnapshotNamespace,
    index: u32,
    namespace_root: Hash384,
    segment_root: Hash384,
    encoded_bytes: u32,
}

/// Canonical identity and segment map for one complete finalized state snapshot.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct StateSnapshotManifest {
    network: Network,
    chain_id: Hash384,
    genesis_id: Hash384,
    protocol_version: u16,
    params_hash: Hash384,
    anchor_cut_id: Hash384,
    state_root: Hash384,
    state: StateCommitment,
    segments: Vec<SegmentDescriptor>,
}

#[derive(Debug, Error, Eq, PartialEq)]
pub enum SegmentDescriptorError {
    #[error("snapshot segment descriptor has the wrong length")]
    WrongLength,
    #[error("snapshot segment namespace {0} is unsupported")]
    UnknownNamespace(u8),
    #[error("snapshot segment commitment must not be zero")]
    ZeroSegmentRoot,
    #[error("snapshot segment exceeds the protocol byte limit")]
    TooLarge,
    #[error(transparent)]
    Decode(#[from] CanonicalDecodeError),
}

#[derive(Debug, Error, Eq, PartialEq)]
pub enum StateSnapshotManifestError {
    #[error("state snapshot manifest has the wrong length")]
    WrongLength,
    #[error("unsupported state snapshot manifest version {0}")]
    UnsupportedVersion(u16),
    #[error("state snapshot manifest network {0} is unsupported")]
    UnknownNetwork(u8),
    #[error("state snapshot manifest chain ID must not be zero")]
    ZeroChainId,
    #[error("state snapshot manifest genesis ID must not be zero")]
    ZeroGenesisId,
    #[error("state snapshot manifest parameters hash must not be zero")]
    ZeroParameters,
    #[error("state snapshot manifest anchor cut ID must not be zero")]
    ZeroAnchorCutId,
    #[error("state snapshot manifest does not match the active genesis descriptor")]
    IdentityMismatch,
    #[error("state snapshot manifest protocol version does not match its state")]
    StateProtocolVersion,
    #[error("state snapshot manifest parameters do not match its state")]
    StateParameters,
    #[error("state snapshot manifest state root does not match its state bytes")]
    StateRootMismatch,
    #[error("state snapshot manifest has no segments")]
    EmptySegments,
    #[error("state snapshot manifest has too many segments")]
    TooManySegments,
    #[error("state snapshot manifest segment length overflowed")]
    LengthOverflow,
    #[error("state snapshot manifest segment descriptors are not canonically ordered")]
    NonCanonicalDescriptorOrder,
    #[error("state snapshot manifest segment index is not contiguous")]
    NonContiguousSegment,
    #[error("state snapshot manifest does not describe {0:?}")]
    MissingNamespace(SnapshotNamespace),
    #[error("state snapshot manifest segment root does not match {0:?}")]
    NamespaceRootMismatch(SnapshotNamespace),
    #[error(transparent)]
    Segment(#[from] SegmentDescriptorError),
    #[error(transparent)]
    State(#[from] StateCommitmentError),
    #[error(transparent)]
    Decode(#[from] CanonicalDecodeError),
}

impl SnapshotNamespace {
    pub const ALL: [Self; SNAPSHOT_NAMESPACE_COUNT] = [
        Self::Utxo,
        Self::RegistrationQueue,
        Self::BlockStatus,
        Self::ValidatorRegistry,
        Self::KeyRegistry,
        Self::StakeState,
        Self::ProposerPriority,
        Self::EpochState,
        Self::Emission,
        Self::Daa,
        Self::Settlement,
        Self::Compute,
        Self::PendingExit,
        Self::EmissionAccounting,
        Self::StateNodes,
        Self::AvailabilityQueue,
        Self::Attendance,
        Self::PrivateNullifiers,
        Self::PrivateRecipients,
        Self::PrivateRecordLog,
        Self::AnchorChanges,
        Self::PrivateNoteLog,
        Self::PrivateSpendLog,
    ];

    pub const fn as_byte(self) -> u8 {
        self as u8
    }

    pub fn from_byte(value: u8) -> Result<Self, SegmentDescriptorError> {
        match value {
            0 => Ok(Self::Utxo),
            1 => Ok(Self::RegistrationQueue),
            2 => Ok(Self::BlockStatus),
            3 => Ok(Self::ValidatorRegistry),
            4 => Ok(Self::KeyRegistry),
            5 => Ok(Self::StakeState),
            6 => Ok(Self::ProposerPriority),
            7 => Ok(Self::EpochState),
            8 => Ok(Self::Emission),
            9 => Ok(Self::Daa),
            10 => Ok(Self::Settlement),
            11 => Ok(Self::Compute),
            12 => Ok(Self::PendingExit),
            13 => Ok(Self::EmissionAccounting),
            14 => Ok(Self::StateNodes),
            15 => Ok(Self::AvailabilityQueue),
            16 => Ok(Self::Attendance),
            17 => Ok(Self::PrivateNullifiers),
            18 => Ok(Self::PrivateRecipients),
            19 => Ok(Self::PrivateRecordLog),
            20 => Ok(Self::AnchorChanges),
            21 => Ok(Self::PrivateNoteLog),
            22 => Ok(Self::PrivateSpendLog),
            _ => Err(SegmentDescriptorError::UnknownNamespace(value)),
        }
    }

    pub fn state_root(self, state: StateCommitment) -> Hash384 {
        match self {
            Self::Utxo => state.utxo().root(),
            Self::RegistrationQueue => state.queue_root(),
            Self::AvailabilityQueue => state.availability_queue_root(),
            Self::BlockStatus => state.block_status_root(),
            Self::ValidatorRegistry => state.validator_registry_root(),
            Self::KeyRegistry => state.key_registry_root(),
            Self::StakeState => state.stake_state_root(),
            Self::ProposerPriority => state.proposer_priority_root(),
            Self::EpochState => state.epoch_state_root(),
            Self::Emission => state.emission_root(),
            Self::Daa => state.daa_root(),
            Self::Settlement => state.settlement_root(),
            Self::Compute
            | Self::PrivateNullifiers
            | Self::PrivateRecipients
            | Self::PrivateRecordLog
            | Self::PrivateNoteLog
            | Self::PrivateSpendLog => state.compute_root(),
            Self::PendingExit => state.pending_exit_root(),
            Self::Attendance => state.attendance_root(),
            Self::EmissionAccounting => state.emission_accounting_root(),
            Self::StateNodes => state_nodes_namespace_root(state),
            Self::AnchorChanges => anchor_changes_namespace_root(state),
        }
    }

    /// Whether this namespace carries the nodes of one map in the order of its walk. These are
    /// the maps that grow for as long as the chain runs: an exporter writes them as it walks and
    /// a client checks them as they arrive, so neither sorts them nor reads them back one by one.
    pub const fn carries_walked_nodes(self) -> bool {
        matches!(
            self,
            Self::Utxo
                | Self::BlockStatus
                | Self::KeyRegistry
                | Self::PrivateNullifiers
                | Self::PrivateRecipients
        )
    }

    /// Whether this namespace's frames run in ascending key order, which the frame layer checks.
    /// Walked maps run in the order of their walk and anchor changes in the order of the heights
    /// they lead down to; their readers check those orders.
    pub fn frames_in_key_order(self) -> bool {
        !self.carries_walked_nodes() && self != Self::AnchorChanges
    }

    const fn index(self) -> usize {
        self as usize
    }
}

/// Namespaces the deduplicated content-addressed node pool by its committed state.
pub fn state_nodes_namespace_root(state: StateCommitment) -> Hash384 {
    sha384_domain_hash(
        STATE_NODES_NAMESPACE_ROOT_DOMAIN,
        &[state.root().as_bytes()],
    )
}

/// Binds the anchor changes to the state they lead down from.
pub fn anchor_changes_namespace_root(state: StateCommitment) -> Hash384 {
    sha384_domain_hash(
        ANCHOR_CHANGES_NAMESPACE_ROOT_DOMAIN,
        &[state.root().as_bytes()],
    )
}

impl SegmentDescriptor {
    pub fn new(
        namespace: SnapshotNamespace,
        index: u32,
        namespace_root: Hash384,
        segment_root: Hash384,
        encoded_bytes: u32,
    ) -> Result<Self, SegmentDescriptorError> {
        if segment_root == Hash384::ZERO {
            return Err(SegmentDescriptorError::ZeroSegmentRoot);
        }
        if encoded_bytes > MAX_SNAPSHOT_SEGMENT_BYTES {
            return Err(SegmentDescriptorError::TooLarge);
        }
        Ok(Self {
            namespace,
            index,
            namespace_root,
            segment_root,
            encoded_bytes,
        })
    }

    pub fn from_bytes(bytes: &[u8]) -> Result<Self, SegmentDescriptorError> {
        if bytes.len() != SEGMENT_DESCRIPTOR_BYTES {
            return Err(SegmentDescriptorError::WrongLength);
        }
        let mut decoder = Decoder::new(bytes);
        let descriptor = Self::new(
            SnapshotNamespace::from_byte(decoder.u8()?)?,
            decoder.u32()?,
            decoder.hash384()?,
            decoder.hash384()?,
            decoder.u32()?,
        )?;
        decoder.ensure_finished()?;
        Ok(descriptor)
    }

    pub fn encode(self) -> [u8; SEGMENT_DESCRIPTOR_BYTES] {
        let mut encoder = Encoder::default();
        encoder.u8(self.namespace.as_byte());
        encoder.u32(self.index);
        encoder.hash384(self.namespace_root);
        encoder.hash384(self.segment_root);
        encoder.u32(self.encoded_bytes);
        encoder
            .finish()
            .try_into()
            .expect("fixed snapshot segment descriptor length")
    }

    pub const fn namespace(self) -> SnapshotNamespace {
        self.namespace
    }

    pub const fn index(self) -> u32 {
        self.index
    }

    pub const fn namespace_root(self) -> Hash384 {
        self.namespace_root
    }

    pub const fn segment_root(self) -> Hash384 {
        self.segment_root
    }

    pub const fn encoded_bytes(self) -> u32 {
        self.encoded_bytes
    }

    const fn ordering_key(self) -> (SnapshotNamespace, u32) {
        (self.namespace, self.index)
    }
}

impl StateSnapshotManifest {
    pub fn new(
        genesis: GenesisDescriptor,
        anchor_cut_id: Hash384,
        state: StateCommitment,
        segments: Vec<SegmentDescriptor>,
    ) -> Result<Self, StateSnapshotManifestError> {
        let manifest = Self {
            network: genesis.network(),
            chain_id: genesis.chain_id(),
            genesis_id: genesis.genesis_id(),
            protocol_version: state.protocol_version(),
            params_hash: state.params_hash(),
            anchor_cut_id,
            state_root: state.root(),
            state,
            segments,
        };
        manifest.validate()?;
        Ok(manifest)
    }

    pub fn decode(
        bytes: &[u8],
        genesis: GenesisDescriptor,
    ) -> Result<Self, StateSnapshotManifestError> {
        if bytes.len() < STATE_SNAPSHOT_MANIFEST_HEADER_BYTES {
            return Err(StateSnapshotManifestError::WrongLength);
        }

        let mut decoder = Decoder::new(bytes);
        let version = decoder.u16()?;
        if version != STATE_SNAPSHOT_MANIFEST_VERSION {
            return Err(StateSnapshotManifestError::UnsupportedVersion(version));
        }
        let network = decode_network(decoder.u8()?)?;
        let chain_id = decoder.hash384()?;
        let genesis_id = decoder.hash384()?;
        let protocol_version = decoder.u16()?;
        let params_hash = decoder.hash384()?;
        let anchor_cut_id = decoder.hash384()?;
        let state_root = decoder.hash384()?;
        let state = StateCommitment::from_bytes(&decoder.fixed::<STATE_COMMITMENT_BYTES>()?)?;
        let segment_count = usize::try_from(decoder.u32()?)
            .map_err(|_| StateSnapshotManifestError::TooManySegments)?;
        if segment_count > MAX_SNAPSHOT_SEGMENTS {
            return Err(StateSnapshotManifestError::TooManySegments);
        }
        if bytes.len() != encoded_len(segment_count)? {
            return Err(StateSnapshotManifestError::WrongLength);
        }

        let mut segments = Vec::with_capacity(segment_count);
        for _ in 0..segment_count {
            segments.push(SegmentDescriptor::from_bytes(
                &decoder.fixed::<SEGMENT_DESCRIPTOR_BYTES>()?,
            )?);
        }
        decoder.ensure_finished()?;

        let manifest = Self {
            network,
            chain_id,
            genesis_id,
            protocol_version,
            params_hash,
            anchor_cut_id,
            state_root,
            state,
            segments,
        };
        manifest.validate()?;
        manifest.require_genesis(genesis)?;
        Ok(manifest)
    }

    pub fn encode(&self) -> Vec<u8> {
        self.validate()
            .expect("a state snapshot manifest remains valid after construction");
        let mut encoder = Encoder::default();
        encoder.u16(STATE_SNAPSHOT_MANIFEST_VERSION);
        encoder.u8(self.network as u8);
        encoder.hash384(self.chain_id);
        encoder.hash384(self.genesis_id);
        encoder.u16(self.protocol_version);
        encoder.hash384(self.params_hash);
        encoder.hash384(self.anchor_cut_id);
        encoder.hash384(self.state_root);
        encoder.bytes(&self.state.encode());
        encoder.u32(
            u32::try_from(self.segments.len()).expect("bounded snapshot segment count fits u32"),
        );
        for segment in &self.segments {
            encoder.bytes(&segment.encode());
        }
        encoder.finish()
    }

    pub fn commitment(&self) -> Hash384 {
        let encoded = self.encode();
        sha384_domain_hash(STATE_SNAPSHOT_MANIFEST_DOMAIN, &[&encoded])
    }

    /// The chain this snapshot belongs to. Its rules are those of its height and are checked
    /// against the schedule where the records are read.
    pub fn require_genesis(
        &self,
        genesis: GenesisDescriptor,
    ) -> Result<(), StateSnapshotManifestError> {
        if self.network != genesis.network()
            || self.chain_id != genesis.chain_id()
            || self.genesis_id != genesis.genesis_id()
        {
            return Err(StateSnapshotManifestError::IdentityMismatch);
        }
        Ok(())
    }

    pub const fn network(&self) -> Network {
        self.network
    }

    pub const fn chain_id(&self) -> Hash384 {
        self.chain_id
    }

    pub const fn genesis_id(&self) -> Hash384 {
        self.genesis_id
    }

    pub const fn protocol_version(&self) -> u16 {
        self.protocol_version
    }

    pub const fn params_hash(&self) -> Hash384 {
        self.params_hash
    }

    pub const fn anchor_cut_id(&self) -> Hash384 {
        self.anchor_cut_id
    }

    pub const fn anchor_height(&self) -> u64 {
        self.state.height()
    }

    pub const fn state_root(&self) -> Hash384 {
        self.state_root
    }

    pub const fn state(&self) -> StateCommitment {
        self.state
    }

    pub fn segments(&self) -> &[SegmentDescriptor] {
        &self.segments
    }

    /// The descriptor at one position; the list is ordered by it.
    pub fn segment(&self, namespace: SnapshotNamespace, index: u32) -> Option<SegmentDescriptor> {
        self.segments
            .binary_search_by_key(&(namespace, index), |segment| segment.ordering_key())
            .ok()
            .map(|position| self.segments[position])
    }

    fn validate(&self) -> Result<(), StateSnapshotManifestError> {
        if self.chain_id == Hash384::ZERO {
            return Err(StateSnapshotManifestError::ZeroChainId);
        }
        if self.genesis_id == Hash384::ZERO {
            return Err(StateSnapshotManifestError::ZeroGenesisId);
        }
        if self.params_hash == Hash384::ZERO {
            return Err(StateSnapshotManifestError::ZeroParameters);
        }
        if self.anchor_cut_id == Hash384::ZERO {
            return Err(StateSnapshotManifestError::ZeroAnchorCutId);
        }
        if self.state.protocol_version() != self.protocol_version {
            return Err(StateSnapshotManifestError::StateProtocolVersion);
        }
        if self.state.params_hash() != self.params_hash {
            return Err(StateSnapshotManifestError::StateParameters);
        }
        if self.state.root() != self.state_root {
            return Err(StateSnapshotManifestError::StateRootMismatch);
        }
        if self.segments.is_empty() {
            return Err(StateSnapshotManifestError::EmptySegments);
        }
        if self.segments.len() > MAX_SNAPSHOT_SEGMENTS {
            return Err(StateSnapshotManifestError::TooManySegments);
        }

        let mut covered = [false; SNAPSHOT_NAMESPACE_COUNT];
        let mut next_index = [0_u32; SNAPSHOT_NAMESPACE_COUNT];
        let mut previous = None;
        for segment in &self.segments {
            if previous.is_some_and(|last| segment.ordering_key() <= last) {
                return Err(StateSnapshotManifestError::NonCanonicalDescriptorOrder);
            }
            if segment.index != next_index[segment.namespace.index()] {
                return Err(StateSnapshotManifestError::NonContiguousSegment);
            }
            if segment.namespace_root != segment.namespace.state_root(self.state) {
                return Err(StateSnapshotManifestError::NamespaceRootMismatch(
                    segment.namespace,
                ));
            }
            covered[segment.namespace.index()] = true;
            next_index[segment.namespace.index()] = next_index[segment.namespace.index()]
                .checked_add(1)
                .ok_or(StateSnapshotManifestError::NonContiguousSegment)?;
            previous = Some(segment.ordering_key());
        }
        for namespace in SnapshotNamespace::ALL {
            if !covered[namespace.index()] {
                return Err(StateSnapshotManifestError::MissingNamespace(namespace));
            }
        }
        Ok(())
    }
}

fn decode_network(value: u8) -> Result<Network, StateSnapshotManifestError> {
    match value {
        0 => Ok(Network::Development),
        1 => Ok(Network::Testnet),
        2 => Ok(Network::Mainnet),
        3 => Ok(Network::Testnet100),
        _ => Err(StateSnapshotManifestError::UnknownNetwork(value)),
    }
}

fn encoded_len(segment_count: usize) -> Result<usize, StateSnapshotManifestError> {
    STATE_SNAPSHOT_MANIFEST_HEADER_BYTES
        .checked_add(
            segment_count
                .checked_mul(SEGMENT_DESCRIPTOR_BYTES)
                .ok_or(StateSnapshotManifestError::LengthOverflow)?,
        )
        .ok_or(StateSnapshotManifestError::LengthOverflow)
}

const _: () = assert!(MAX_STATE_SNAPSHOT_MANIFEST_BYTES <= 128 * 1024 * 1024);
const _: () = assert!(MAX_SNAPSHOT_SEGMENTS <= u32::MAX as usize);

#[cfg(test)]
#[path = "tests/snapshot.rs"]
mod tests;
