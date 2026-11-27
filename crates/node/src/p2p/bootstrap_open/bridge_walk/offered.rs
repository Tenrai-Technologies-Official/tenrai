use super::*;
use std::{
    collections::BTreeMap,
    io::{Read, Write},
    path::PathBuf,
};
use tenrai_primitives::Hash384;

const FILE: &str = ".traidag-bridge-offered";
const STAGING: &str = ".traidag-bridge-offered.staging";
const MAX_HINT_BYTES: u64 = 2 + 48 + 48 + 1 + MAX_PINNED_SNAPSHOT_PEERS as u64 * (1 + 64 + 8);

/// One candidate per pinned peer keeps a false offer from displacing an honest provider.
pub(super) struct OfferedTargets {
    path: PathBuf,
    genesis: Hash384,
    source: Hash384,
    heights: BTreeMap<libp2p::PeerId, u64>,
    targets: BTreeMap<libp2p::PeerId, PeerBootstrapTarget>,
}

impl OfferedTargets {
    pub(super) fn open(
        root: &Path,
        genesis: Hash384,
        source: Hash384,
        peers: &[libp2p::PeerId],
    ) -> io::Result<Self> {
        let path = root.join(FILE);
        let heights = match tenrai_platform::open_private_read_file(&path) {
            Ok(file) => {
                let mut bytes = Vec::new();
                file.take(MAX_HINT_BYTES + 1).read_to_end(&mut bytes)?;
                decode(&bytes, genesis, source).unwrap_or_default()
            }
            Err(error) if error.kind() == io::ErrorKind::NotFound => BTreeMap::new(),
            Err(error) => return Err(error),
        };
        let original = heights.len();
        let heights: BTreeMap<_, _> = heights
            .into_iter()
            .filter(|(peer, _)| peers.contains(peer))
            .collect();
        let changed = heights.len() != original;
        let offered = Self {
            path,
            genesis,
            source,
            heights,
            targets: BTreeMap::new(),
        };
        if changed {
            offered.persist()?;
        }
        Ok(offered)
    }

    /// Only bridge-verified targets can give meaning to an untrusted local availability hint.
    pub(super) fn replay(&mut self, target: PeerBootstrapTarget) {
        for (peer, height) in &self.heights {
            if *height == target.snapshot_head().height() {
                self.targets.insert(*peer, target.clone());
            }
        }
    }

    pub(super) fn record(
        &mut self,
        target: PeerBootstrapTarget,
        peers: &[libp2p::PeerId],
    ) -> io::Result<()> {
        let mut changed = false;
        for peer in peers {
            if !self.heights.contains_key(peer) && self.heights.len() >= MAX_PINNED_SNAPSHOT_PEERS {
                return Err(io::Error::other("too many snapshot availability providers"));
            }
            changed |= self.heights.insert(*peer, target.snapshot_head().height())
                != Some(target.snapshot_head().height());
            self.targets.insert(*peer, target.clone());
        }
        if changed {
            self.persist()?;
        }
        Ok(())
    }

    pub(super) fn cached_targets(
        &self,
    ) -> impl Iterator<Item = (&libp2p::PeerId, &PeerBootstrapTarget)> {
        self.targets.iter()
    }

    pub(super) fn extend_targets(self, targets: &mut Vec<PeerBootstrapTarget>) {
        for (_, target) in self.targets {
            if !targets
                .iter()
                .any(|known| known.snapshot_head() == target.snapshot_head())
            {
                targets.push(target);
            }
        }
        targets.sort_unstable_by_key(|target| std::cmp::Reverse(target.snapshot_head().height()));
    }

    fn persist(&self) -> io::Result<()> {
        let bytes = encode(self.genesis, self.source, &self.heights)?;
        let staging = self.path.with_file_name(STAGING);
        match tenrai_platform::open_private_read_file(&staging) {
            Ok(_) => fs::remove_file(&staging)?,
            Err(error) if error.kind() == io::ErrorKind::NotFound => {}
            Err(error) => return Err(error),
        }
        let mut file = tenrai_platform::create_private_file(&staging)?;
        file.write_all(&bytes)?;
        file.sync_all()?;
        drop(file);
        tenrai_platform::put_private_file_atomically(&staging, &self.path)
    }
}

fn encode(
    genesis: Hash384,
    source: Hash384,
    heights: &BTreeMap<libp2p::PeerId, u64>,
) -> io::Result<Vec<u8>> {
    if heights.len() > MAX_PINNED_SNAPSHOT_PEERS {
        return Err(io::Error::other("too many snapshot provider hints"));
    }
    let mut bytes = Vec::new();
    bytes.extend_from_slice(&1_u16.to_be_bytes());
    bytes.extend_from_slice(genesis.as_bytes());
    bytes.extend_from_slice(source.as_bytes());
    bytes.push(heights.len() as u8);
    for (peer, height) in heights {
        let peer = peer.to_bytes();
        if peer.len() > 64 {
            return Err(io::Error::other("snapshot provider identity exceeds bound"));
        }
        bytes.push(peer.len() as u8);
        bytes.extend_from_slice(&peer);
        bytes.extend_from_slice(&height.to_be_bytes());
    }
    Ok(bytes)
}

fn decode(
    bytes: &[u8],
    genesis: Hash384,
    source: Hash384,
) -> Option<BTreeMap<libp2p::PeerId, u64>> {
    if bytes.len() < 99
        || bytes.len() as u64 > MAX_HINT_BYTES
        || bytes[..2] != 1_u16.to_be_bytes()
        || bytes[2..50] != genesis.as_bytes()[..]
        || bytes[50..98] != source.as_bytes()[..]
        || usize::from(bytes[98]) > MAX_PINNED_SNAPSHOT_PEERS
    {
        return None;
    }
    let mut offset = 99;
    let mut heights = BTreeMap::new();
    for _ in 0..bytes[98] {
        let length = usize::from(*bytes.get(offset)?);
        if length > 64 {
            return None;
        }
        offset += 1;
        let peer = libp2p::PeerId::from_bytes(bytes.get(offset..offset + length)?).ok()?;
        offset += length;
        let height = u64::from_be_bytes(bytes.get(offset..offset + 8)?.try_into().ok()?);
        offset += 8;
        if heights.insert(peer, height).is_some() {
            return None;
        }
    }
    (offset == bytes.len()).then_some(heights)
}

/// Only peer-controlled semantic failures permit another isolated install attempt.
pub(super) fn semantic_failure_allows_older_target(error: &PeerBootstrapInstallError) -> bool {
    use tenrai_traidag::{DirectBootstrapSinkError as Direct, SnapshotPayloadSinkError as Payload};
    use tenrai_traidag_storage::{
        BootstrapRecoveryStreamError as Stream,
        LocalMaskedBootstrapBundlePackageSinkVerificationError as Verify,
        RocksSnapshotStateNodeSinkError as Sink,
    };
    match error {
        PeerBootstrapInstallError::Target(_) => true,
        PeerBootstrapInstallError::Chain(ChainStoreError::LocalPeerSnapshotVerification(
            Verify::Recovery(Stream::Recovery(
                tenrai_traidag_storage::BootstrapRecoveryError::Continuation(
                    tenrai_traidag_storage::BootstrapContinuationModelError::MetadataAdmission(_),
                ),
            )),
        )) => false,
        PeerBootstrapInstallError::Chain(ChainStoreError::LocalPeerSnapshotVerification(
            Verify::Recovery(
                Stream::Recovery(_)
                | Stream::Direct(Direct::Target(_) | Direct::Snapshot(Payload::Semantic(_))),
            ),
        )) => true,
        PeerBootstrapInstallError::Chain(ChainStoreError::LocalPeerSnapshotVerification(
            Verify::Recovery(Stream::Direct(Direct::Snapshot(
                Payload::Insert(error) | Payload::Closure(error),
            ))),
        )) => matches!(
            error,
            Sink::DuplicateNode
                | Sink::DuplicatePrivateRecovery
                | Sink::ClosureMismatch
                | Sink::NodeBytes
        ),
        _ => false,
    }
}

#[cfg(test)]
mod tests;
