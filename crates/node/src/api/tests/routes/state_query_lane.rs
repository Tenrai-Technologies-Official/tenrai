//! Regression tests for nested StateQuery reads.

use super::*;

fn private_reads(head: u64) -> [String; 3] {
    [
        format!("/v1/private/nullifier-keys?at_height={head}"),
        format!("/v1/private/cuts/{head}"),
        format!("/v1/private/statements/{}", "ab".repeat(48)),
    ]
}

async fn statuses(router: &Router, paths: &[String]) -> Vec<StatusCode> {
    let mut found = Vec::new();
    for path in paths {
        found.push(get(router, path).await.0);
    }
    found
}

#[tokio::test]
async fn one_state_query_slot_serves_every_private_read() {
    let cuts = 3;
    let (default, _, _, _) =
        api_routers_with_cuts_with_limits("api-private-reads-default", cuts, RpcLimits::default());
    let one = RpcLimits {
        state_query_slots: 1,
        ..RpcLimits::default()
    };
    let (single, _, _, _) =
        api_routers_with_cuts_with_limits("api-private-reads-one-slot", cuts, one);
    let paths = private_reads(cuts as u64);
    let expected = statuses(&default, &paths).await;
    assert!(
        expected
            .iter()
            .all(|status| *status != StatusCode::SERVICE_UNAVAILABLE),
        "{expected:?}"
    );
    assert_eq!(
        statuses(&single, &paths).await,
        expected,
        "a read must not wait for the slot it holds"
    );
}

/// Run each read in its own task to match HTTP request scheduling.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn many_private_reads_at_once_do_not_hold_the_slots_from_each_other() {
    let cuts = 3;
    let limits = RpcLimits::default();
    let (router, _, _, _) =
        api_routers_with_cuts_with_limits("api-private-reads-at-once", cuts, limits);
    for path in private_reads(cuts as u64) {
        let reads = (0..8 * limits.state_query_slots).map(|_| {
            let (router, path) = (router.clone(), path.clone());
            tokio::spawn(async move { get(&router, &path).await.0 })
        });
        let found: Vec<StatusCode> = futures_util::future::join_all(reads)
            .await
            .into_iter()
            .map(|read| read.expect("a read task"))
            .collect();
        assert!(
            found
                .iter()
                .all(|status| *status != StatusCode::SERVICE_UNAVAILABLE),
            "{path}: {found:?}"
        );
    }
}

/// Private item reads use a snapshot while a cut install holds the write lock.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn private_cut_items_do_not_wait_behind_an_install() {
    let cuts = 3;
    let (router, _, node, _, _) = api_routers_with_node(
        "api-private-cut-items-install",
        cuts,
        RpcLimits::default(),
        PublicApi::default(),
    );
    let chain = node.shared_engine().read().unwrap().chain().clone();
    let (held, holding) = std::sync::mpsc::channel();
    let (release, released) = std::sync::mpsc::channel::<()>();
    let install = std::thread::spawn(move || {
        chain.store().with_install_lock_for_test(|| {
            held.send(()).unwrap();
            let _ = released.recv();
        });
    });
    holding.recv().unwrap();
    let read = tokio::time::timeout(
        std::time::Duration::from_secs(2),
        get(&router, &format!("/v1/private/cuts/{cuts}")),
    )
    .await;
    release.send(()).unwrap();
    install.join().unwrap();
    assert_eq!(
        read.expect("the read waited for the install").0,
        StatusCode::OK
    );
}
