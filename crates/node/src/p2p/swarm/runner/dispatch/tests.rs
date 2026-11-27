use super::*;
use crate::chain::engine::EngineLock;
use crate::{
    DiskPressureConfig, DiskPressureMode, DiskPressureMonitor,
    chain::engine::tests::{directory, engine},
    p2p::swarm::live_work::LiveWorkLimits,
};
use std::{collections::HashMap, sync::Arc, time::Duration};

fn request_tracker() -> RequestTracker {
    RequestTracker::new(LiveWorkLimits::for_test(64, 16, 8, 8, 64))
}

#[test]
fn storage_pressure_defers_optional_relay_fetches() {
    let path = directory("relay-storage-pressure");
    let monitor = DiskPressureMonitor::new(
        &path,
        DiskPressureConfig::new(
            DiskPressureMode::Enforce,
            10,
            20,
            30,
            Duration::from_secs(1),
        )
        .unwrap(),
    );
    monitor.observe_probe_result(Ok(10));
    let node =
        NodeHost::with_disk_pressure(Arc::new(EngineLock::new(engine(&path))), monitor.clone());
    let sessions = HashMap::new();
    let requests = request_tracker();
    let peer = PeerId::random();

    let waiting = WaitingTransactions::default();
    let silence = super::super::super::silence::SilentPeers::default();

    for slot in [RelaySlot::Work, RelaySlot::Transactions] {
        assert_eq!(
            relay_fetch_readiness(&node, &sessions, &requests, &waiting, &silence, peer, slot),
            FetchReadiness::Deferred
        );
    }

    monitor.observe_probe_result(Ok(30));
    assert_eq!(
        relay_fetch_readiness(
            &node,
            &sessions,
            &requests,
            &waiting,
            &silence,
            peer,
            RelaySlot::Work
        ),
        FetchReadiness::Unavailable
    );

    drop(node);
    let _ = std::fs::remove_dir_all(path);
}
