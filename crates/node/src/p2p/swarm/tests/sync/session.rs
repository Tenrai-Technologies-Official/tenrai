use super::super::super::P2P_WIRE_VERSION;
use super::*;
use crate::chain::engine::EngineLock;

#[path = "session_bodies.rs"]
mod bodies;
#[path = "session_ranges.rs"]
mod ranges;
#[path = "session_ranking.rs"]
mod ranking;
use bodies::*;
#[path = "session_staged_ahead.rs"]
mod staged_ahead;

fn test_relay_limits() -> crate::p2p::swarm::session::RelayLimits {
    let manifest = crate::genesis::manifest::GenesisManifest::from_json(include_bytes!(
        "../../../../../../../config/development.traidag.json"
    ))
    .expect("the manifest parses");
    crate::p2p::swarm::session::RelayLimits::for_rules(manifest.build().expect("it builds").0)
}
use crate::chain::engine::tests::{advance_with_receipt, directory, engine, mine_to};
use crate::chain::follow::CutAnnouncement;
use crate::p2p::host::{Acceptance, HostError, NodeHost};
use crate::{StorageCapability, StorageMode};
use std::sync::Arc;
use std::{
    path::PathBuf,
    time::{Duration, Instant},
};

/// A local node plus the run of cuts a peer could offer it.
struct Fixture {
    node: NodeHost,
    cuts: Vec<CutAnnouncement>,
    path: PathBuf,
}

fn fixture(label: &str, cuts: usize, work: bool) -> Fixture {
    let source_path = directory(&format!("{label}-src"));
    let mut source = engine(&source_path);
    let mut announcements = Vec::with_capacity(cuts);
    for height in 0..cuts {
        if work && height == 1 {
            mine_to(&mut source, u64::try_from(height).unwrap() + 1, [7; 40], 0);
        }
        announcements.push(advance_with_receipt(&mut source).payload.announcement());
    }
    drop(source);
    let _ = std::fs::remove_dir_all(&source_path);

    let path = directory(label);
    Fixture {
        node: NodeHost::new(Arc::new(EngineLock::new(engine(&path)))),
        cuts: announcements,
        path,
    }
}

impl Fixture {
    fn session(&self, remote_height: u64) -> PeerSession {
        let mut session = PeerSession::new(test_relay_limits());
        session
            .mark_node_authenticated(NodeIdentityId::from_bytes([1; 32]))
            .unwrap();
        session.remote = Some(Hello {
            version: P2P_WIRE_VERSION,
            chain_id: self.node.chain_id().unwrap(),
            height: remote_height,
            tip: Hash384([1; 48]),
            history_floor: 0,
            storage: StorageCapability::default(),
            catching_up: false,
            rules: crate::p2p::wire::TEST_RULES,
        });
        session
    }

    /// Puts the session in the state of having asked for the range at height 1.
    fn awaiting(&self, remote_height: u64) -> PeerSession {
        let mut session = self.session(remote_height);
        let head = self.node.head().unwrap();
        session.cut_request = Some(CutRequest {
            from_height: head.height() + 1,
            from_cut_id: head.cut_id(),
        });
        session
    }

    fn close(self) {
        drop(self.node);
        let _ = std::fs::remove_dir_all(&self.path);
    }
}

fn expected_sync_peer_error<T>(result: SyncResult<T>) -> io::Error {
    match result {
        Ok(_) => panic!("protocol violation was accepted"),
        Err(SyncFault::Peer(error)) => error,
        Err(SyncFault::FinalizedHeadConflict) => {
            panic!("a finalized-head conflict was not an ordinary peer-data error")
        }
        Err(SyncFault::Local(error)) => panic!("local node fault blamed on a peer: {error}"),
    }
}

#[path = "role_matrix.rs"]
mod role_matrix;
