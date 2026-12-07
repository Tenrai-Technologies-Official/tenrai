pub(crate) mod abstention;
pub(crate) mod availability;
pub(crate) mod bootstrap_client;
pub(crate) mod bootstrap_open;
mod bootstrap_provider;
#[cfg(test)]
#[path = "p2p/tests/bootstrap/rollover.rs"]
pub(crate) mod bootstrap_rollover_tests;
pub(crate) mod bootstrap_server;
pub(crate) mod bootstrap_sync;
pub(crate) mod bootstrap_wire;
pub(crate) mod certificate_wants;
mod codec;
pub(crate) mod compact_work;
pub(crate) mod consensus;
mod equivocation_reports;
mod handshake;
mod history_check;
pub(crate) mod host;
mod identity;
mod links;
pub(crate) mod mailbox;
pub(crate) mod metrics;
pub(crate) mod network_status;
mod node_auth;
pub(crate) mod overlay_hints;
mod path_rate;
mod pending_sources;
pub(crate) mod persistence_mask;
mod quic_path;
mod rules_notice;
pub(crate) mod snapshot_bridge_relay;
pub(crate) mod staged_tail_client;
pub(crate) mod staged_tail_recovery;
mod swarm;
pub(crate) mod timings;
mod transport;
pub(crate) mod validator_address;
mod validator_overlay;
pub(crate) mod wire;

pub use bootstrap_client::forget_stale_snapshot_download;
pub use bootstrap_open::{
    PeerSnapshotRuntime, PeerSnapshotRuntimeOptions, start_compiled_mainnet_peer_bootstrap,
    try_start_compiled_mainnet_peer_bootstrap, try_start_configured_history_handoff,
    try_start_configured_peer_snapshot, try_start_history_handoff_peer_bootstrap,
};
pub use history_check::run_history_check;
pub use identity::host_key_path;
pub use swarm::{
    AddressPeer, AddressPeerSettings, PublicP2pConfig, PublicP2pSettings, PublicPeerSettings,
    RELAY_FANOUT_ALL, SwarmPeer, peer_book_path, run_public_swarm, snapshot_recovery_sources,
};
pub use transport::QuicCongestionControl;
pub use validator_overlay::{
    AttachedValidatorOverlay, ValidatorOverlayConfig, ValidatorOverlaySettings,
    attach_validator_overlay, prepare_validator_overlay_endpoint, run_validator_overlay,
};

use std::io;

const P2P_WIRE_VERSION: u16 = 10;

pub(super) fn invalid_data(message: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message)
}

#[cfg(test)]
#[path = "p2p/tests/sync/swarm_socket.rs"]
mod swarm_socket_tests;

#[cfg(test)]
#[path = "p2p/tests/transport/congestion.rs"]
mod congestion_tests;

#[cfg(test)]
#[path = "p2p/tests/relay/live_work.rs"]
mod live_work_tests;

#[cfg(test)]
#[path = "p2p/tests/relay/compact_admission.rs"]
mod compact_admission_tests;

#[cfg(test)]
#[path = "p2p/tests/relay/checked_admission.rs"]
mod checked_admission_tests;

#[cfg(test)]
#[path = "p2p/tests/relay/compact_relay.rs"]
mod compact_relay_tests;

#[cfg(test)]
#[path = "p2p/tests/relay/pending_work.rs"]
mod pending_work_tests;

#[cfg(test)]
#[path = "p2p/tests/relay/private_relay_attack.rs"]
mod private_relay_attack_tests;
#[cfg(test)]
#[path = "p2p/tests/relay/private_relay.rs"]
pub(crate) mod private_relay_tests;

#[cfg(test)]
#[path = "p2p/tests/sync/startup.rs"]
mod startup_tests;

#[cfg(test)]
#[path = "p2p/tests/sync/resync.rs"]
mod resync_tests;

#[cfg(test)]
#[path = "p2p/tests/sync/interrupt.rs"]
mod interrupt_tests;

#[cfg(test)]
#[path = "p2p/tests/sync/sync_matrix.rs"]
mod sync_matrix_tests;

#[cfg(test)]
#[path = "p2p/tests/sync/host_served.rs"]
mod host_served_tests;

#[cfg(test)]
#[path = "p2p/tests/sync/state_history.rs"]
mod state_history_tests;

#[cfg(test)]
#[path = "p2p/tests/sync/pruned_state_history.rs"]
mod pruned_state_history_tests;

#[cfg(test)]
#[path = "p2p/tests/bootstrap/snapshot_bridge_relay.rs"]
mod snapshot_bridge_relay_tests;

#[cfg(test)]
#[path = "p2p/tests/bootstrap/node_kinds.rs"]
mod node_kinds_tests;
#[cfg(test)]
#[path = "p2p/tests/bootstrap/snapshot_start.rs"]
pub(crate) mod snapshot_start_tests;

#[cfg(test)]
#[path = "p2p/tests/bootstrap/snapshot_start_private.rs"]
mod snapshot_start_private_tests;

#[cfg(test)]
#[path = "p2p/tests/transport/garbage.rs"]
mod garbage_tests;

#[cfg(test)]
#[path = "p2p/tests/transport/fingerprint.rs"]
mod fingerprint_tests;

#[cfg(test)]
#[path = "p2p/tests/consensus/determinism.rs"]
mod determinism_tests;

#[cfg(test)]
#[path = "p2p/tests/load/workload.rs"]
mod load_tests;

#[cfg(test)]
#[path = "p2p/tests/load/load_fixture.rs"]
pub(crate) mod load_fixture;

#[cfg(test)]
#[path = "p2p/tests/consensus/payments.rs"]
mod payments;

#[cfg(test)]
#[path = "p2p/tests/load/capacity.rs"]
mod capacity;

#[cfg(test)]
#[path = "p2p/tests/load/prefill.rs"]
mod prefill;

#[cfg(test)]
#[path = "p2p/tests/load/saturated.rs"]
mod saturated;

#[cfg(test)]
pub(crate) use saturated::copy_tree as copy_test_store;

#[cfg(test)]
#[path = "p2p/tests/load/saturated_run.rs"]
mod saturated_run;

#[cfg(test)]
#[path = "p2p/tests/load/saturated_report.rs"]
mod saturated_report;

#[cfg(test)]
#[path = "p2p/tests/load/storage_load.rs"]
mod storage_load_tests;

#[cfg(test)]
#[path = "p2p/tests/consensus/daa_observation.rs"]
mod daa_observation;

#[cfg(test)]
#[path = "p2p/tests/load/process_stats.rs"]
mod process_stats;

#[cfg(test)]
#[path = "p2p/tests/load/admission_sweep.rs"]
mod admission_sweep_tests;

#[cfg(test)]
#[path = "p2p/tests/load/disk_pressure.rs"]
mod disk_pressure_tests;

#[cfg(test)]
#[path = "p2p/tests/bootstrap/staged_tail_refresh.rs"]
mod staged_tail_refresh_tests;

#[cfg(test)]
#[path = "p2p/tests/bootstrap/wire.rs"]
mod bootstrap_wire_tests;

#[cfg(test)]
#[path = "p2p/tests/bootstrap/sync.rs"]
mod bootstrap_sync_tests;

#[cfg(test)]
#[path = "p2p/tests/bootstrap/client.rs"]
mod bootstrap_client_tests;

#[cfg(test)]
#[path = "p2p/tests/bootstrap/server.rs"]
mod bootstrap_server_tests;

#[cfg(test)]
#[path = "p2p/tests/consensus/many_stakers.rs"]
mod many_stakers_tests;

#[cfg(test)]
#[path = "p2p/tests/consensus/work_rewards.rs"]
mod work_rewards;

#[cfg(test)]
#[path = "p2p/tests/consensus/stake_weights.rs"]
mod stake_weights_tests;

#[cfg(test)]
#[path = "p2p/tests/transport/hello_poisoning.rs"]
mod hello_poisoning_tests;

#[cfg(test)]
#[path = "p2p/tests/sync/history_while_syncing.rs"]
mod history_while_syncing_tests;
