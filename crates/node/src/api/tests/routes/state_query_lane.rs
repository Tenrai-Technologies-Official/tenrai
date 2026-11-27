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

/// Oversubscribe the lane to catch requests that hold one permit while waiting for another.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn many_private_reads_at_once_do_not_hold_the_slots_from_each_other() {
    let cuts = 3;
    let limits = RpcLimits::default();
    let (router, _, _, _) =
        api_routers_with_cuts_with_limits("api-private-reads-at-once", cuts, limits);
    for path in private_reads(cuts as u64) {
        let reads = (0..8 * limits.state_query_slots).map(|_| get(&router, &path));
        let found: Vec<StatusCode> = futures_util::future::join_all(reads)
            .await
            .into_iter()
            .map(|(status, _)| status)
            .collect();
        assert!(
            found
                .iter()
                .all(|status| *status != StatusCode::SERVICE_UNAVAILABLE),
            "{path}: {found:?}"
        );
    }
}
