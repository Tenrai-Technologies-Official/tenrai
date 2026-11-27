use super::*;
use std::sync::{
    Arc,
    atomic::{AtomicUsize, Ordering},
};
use std::task::Poll;

struct Dropped(Arc<AtomicUsize>);
impl Drop for Dropped {
    fn drop(&mut self) {
        self.0.fetch_add(1, Ordering::SeqCst);
    }
}

fn pool(tasks: Vec<OwnedClientTask>) -> PinnedBootstrapTransport {
    PinnedBootstrapTransport {
        clients: Vec::new(),
        routes: BTreeMap::new(),
        tasks,
        cooldowns: Mutex::default(),
        _memory: None,
    }
}

#[tokio::test]
async fn cancellation_during_task_drain_still_aborts_every_owned_transport_task() {
    let dropped = Arc::new(AtomicUsize::new(0));
    let mut tasks = Vec::new();
    for _ in 0..6 {
        let guard = Dropped(Arc::clone(&dropped));
        tasks.push(OwnedClientTask(tokio::spawn(async move {
            let _guard = guard;
            std::future::pending::<()>().await;
        })));
    }
    tokio::task::yield_now().await;
    let mut pool = pool(tasks);
    let mut close = Box::pin(pool.close());
    futures_util::future::poll_fn(|cx| {
        assert!(close.as_mut().poll(cx).is_pending());
        Poll::Ready(())
    })
    .await;
    drop(close);
    drop(pool);
    tokio::time::timeout(Duration::from_secs(5), async {
        while dropped.load(Ordering::SeqCst) != 6 {
            tokio::task::yield_now().await;
        }
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn normal_close_joins_completed_owners_and_unknown_peers_do_not_open_a_route() {
    let task = tokio::spawn(async {});
    let mut pool = pool(vec![OwnedClientTask(task)]);
    let request = crate::p2p::bootstrap_wire::BootstrapOfferRequest::new(
        tenrai_primitives::Hash384([1; 48]),
        tenrai_primitives::Hash384([2; 48]),
        tenrai_primitives::Hash384([3; 48]),
    )
    .unwrap();
    assert!(matches!(
        pool.request(PeerId::random(), BootstrapRequest::Offer(request))
            .await,
        Err(BootstrapTransportError::Unavailable)
    ));
    pool.close().await;
    assert!(pool.tasks.is_empty());
}
