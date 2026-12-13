use super::{
    SYNC_GRACE_CUTS, backlog_after_install, history_sync_blocker, mining_refusal,
    peers_report_far_ahead, verified_backlog_by,
};
use crate::p2p::network_status::PeerStatus;

fn peer(authenticated: bool, height: Option<u64>, floor: Option<u64>) -> PeerStatus {
    PeerStatus {
        peer_id: "peer".to_owned(),
        address: None,
        outbound: None,
        authenticated,
        finalized_height: height,
        advertised_history_floor: floor,
        connected_at: None,
    }
}

#[test]
fn reports_set_wide_extrema_for_unbridgeable_advertisements() {
    let blocker = history_sync_blocker(
        40,
        &[
            peer(false, Some(100), Some(100)),
            peer(true, Some(50), Some(44)),
            peer(true, Some(60), Some(48)),
        ],
    )
    .expect("no authenticated source advertises a bridge from the local head");

    assert_eq!(blocker.local_height, 40);
    // The peer heights summarize the whole peer set.
    assert_eq!(blocker.best_peer_height, 60);
    assert_eq!(blocker.lowest_advertised_floor, 44);
}

#[test]
fn omits_the_blocker_when_an_authenticated_peer_can_bridge() {
    assert!(
        history_sync_blocker(
            40,
            &[
                peer(true, Some(60), Some(44)),
                peer(true, Some(48), Some(40)),
            ],
        )
        .is_none()
    );
}

#[test]
fn omits_the_blocker_without_an_authenticated_ahead_status() {
    assert!(
        history_sync_blocker(
            40,
            &[
                peer(false, Some(60), Some(44)),
                peer(true, Some(40), Some(0)),
                peer(true, None, None),
            ],
        )
        .is_none()
    );
}

#[test]
fn work_waits_for_sync_unless_the_operator_allows_it() {
    let status = |synced: bool, peers: u32| tenrai_client_api::SyncStatus {
        api_version: tenrai_client_api::ApiVersion::V1,
        synced,
        finalized_height: 10,
        best_peer_height: None,
        behind_by: 0,
        peers,
    };
    assert_eq!(mining_refusal(&status(true, 3), false, None), None);
    assert!(
        mining_refusal(&status(false, 0), false, None)
            .is_some_and(|why| why.contains("--mine-when-not-synced"))
    );
    assert!(
        mining_refusal(&status(false, 4), false, None)
            .is_some_and(|why| why.contains("catching up"))
    );
    assert_eq!(mining_refusal(&status(false, 0), true, None), None);
}

#[test]
fn transactions_wait_only_for_locally_verified_certified_backlog() {
    let status = |behind_by: u64, peers: u32| tenrai_client_api::SyncStatus {
        api_version: tenrai_client_api::ApiVersion::V1,
        synced: behind_by == 0 && peers > 0,
        finalized_height: 10,
        best_peer_height: (peers > 0).then_some(10 + behind_by),
        behind_by,
        peers,
    };
    assert_eq!(verified_backlog_by(&status(0, 3)), None);
    assert_eq!(
        verified_backlog_by(&status(1, 3)),
        Some(1),
        "even one successor QC is already final"
    );
    assert_eq!(
        verified_backlog_by(&status(0, 0)),
        None,
        "a node without peers is not catching up"
    );
}

#[test]
fn a_short_dip_keeps_the_work_coming() {
    let status = |behind_by: u64, peers: u32| tenrai_client_api::SyncStatus {
        api_version: tenrai_client_api::ApiVersion::V1,
        synced: false,
        finalized_height: 10,
        best_peer_height: None,
        behind_by,
        peers,
    };
    let moment = |seconds: u64| Some(std::time::Duration::from_secs(seconds));
    assert_eq!(mining_refusal(&status(0, 0), false, moment(5)), None);
    assert_eq!(mining_refusal(&status(12, 3), false, moment(25)), None);
    assert!(mining_refusal(&status(500, 3), false, moment(1)).is_some());
    assert!(mining_refusal(&status(0, 0), false, moment(31)).is_some());
    assert!(mining_refusal(&status(3, 3), false, None).is_some());
}

#[tokio::test(start_paused = true)]
async fn a_cut_still_installing_is_waited_for_until_it_is_in() {
    use std::sync::{
        Arc,
        atomic::{AtomicU64, Ordering},
    };
    let behind = Arc::new(AtomicU64::new(1));
    let (installs, mut installed) = tokio::sync::broadcast::channel::<u64>(4);
    let install = {
        let behind = Arc::clone(&behind);
        tokio::spawn(async move {
            tokio::time::sleep(std::time::Duration::from_millis(400)).await;
            behind.store(0, Ordering::SeqCst);
            installs.send(11).unwrap();
            installs
        })
    };
    let started = tokio::time::Instant::now();
    let backlog = backlog_after_install(
        || Some(behind.load(Ordering::SeqCst)).filter(|cuts| *cuts > 0),
        &mut installed,
        std::time::Duration::from_secs(2),
    )
    .await;
    assert_eq!(backlog, None, "admission goes on against the installed cut");
    assert_eq!(started.elapsed(), std::time::Duration::from_millis(400));
    drop(install.await.unwrap());
}

#[tokio::test(start_paused = true)]
async fn a_catch_up_or_an_install_that_takes_too_long_is_still_refused() {
    let (installs, mut installed) = tokio::sync::broadcast::channel::<u64>(4);
    let started = tokio::time::Instant::now();
    assert_eq!(
        backlog_after_install(
            || Some(3),
            &mut installed,
            std::time::Duration::from_secs(2)
        )
        .await,
        Some(3),
        "more than one certified cut behind is a catch-up, answered at once"
    );
    assert_eq!(started.elapsed(), std::time::Duration::ZERO);
    assert_eq!(
        backlog_after_install(|| None, &mut installed, std::time::Duration::from_secs(2)).await,
        None
    );
    // A cut install only ends the wait once the backlog clears.
    installs.send(9).unwrap();
    assert_eq!(
        backlog_after_install(
            || Some(1),
            &mut installed,
            std::time::Duration::from_secs(2)
        )
        .await,
        Some(1),
        "the wait ends at its limit and the submission is refused as before"
    );
    assert_eq!(started.elapsed(), std::time::Duration::from_secs(2));
    drop(installs);
    let closed = tokio::time::Instant::now();
    assert_eq!(
        backlog_after_install(
            || Some(1),
            &mut installed,
            std::time::Duration::from_secs(2)
        )
        .await,
        Some(1)
    );
    assert_eq!(
        closed.elapsed(),
        std::time::Duration::ZERO,
        "a closed feed ends the wait"
    );
}

#[test]
fn most_authenticated_peers_far_ahead_withhold_synced() {
    let head = 1_000;
    let far = Some(head + SYNC_GRACE_CUTS + 1);
    let near = Some(head + SYNC_GRACE_CUTS);
    assert!(peers_report_far_ahead(
        head,
        &[
            peer(true, far, None),
            peer(true, far, None),
            peer(true, far, None)
        ]
    ));
    assert!(peers_report_far_ahead(
        head,
        &[
            peer(true, far, None),
            peer(true, far, None),
            peer(true, near, None)
        ]
    ));
    assert!(
        !peers_report_far_ahead(
            head,
            &[
                peer(true, far, None),
                peer(true, near, None),
                peer(true, Some(head), None)
            ]
        ),
        "one peer alone cannot withhold synced"
    );
    assert!(
        !peers_report_far_ahead(head, &[peer(true, near, None), peer(true, near, None)]),
        "the sync grace still counts as synchronized"
    );
    assert!(
        !peers_report_far_ahead(
            head,
            &[
                peer(false, far, None),
                peer(false, far, None),
                peer(true, Some(head), None)
            ]
        ),
        "unauthenticated peers are not counted"
    );
    assert!(
        !peers_report_far_ahead(head, &[peer(true, None, None), peer(true, None, None)]),
        "without reported heights nothing is withheld"
    );
    assert!(!peers_report_far_ahead(head, &[]));
}
