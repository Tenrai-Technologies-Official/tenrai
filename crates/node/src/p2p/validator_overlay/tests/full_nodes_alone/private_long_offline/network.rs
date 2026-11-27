use super::*;
use tokio::sync::watch;

pub(super) struct Retention {
    stopped: watch::Sender<bool>,
    task: JoinHandle<()>,
}

impl Retention {
    pub(super) fn start(node: &NodeHost, storage: StorageConfig) -> Self {
        let chain = node.chain_store().unwrap();
        chain.store().require_retention_provider().unwrap();
        let cadence = u32::try_from(86_400_000 / JOIN_DAY_CUTS).unwrap();
        let body = PruningPolicy::new(storage.body_history_days().unwrap(), cadence).unwrap();
        let compact = PruningPolicy::new(storage.prune_days().unwrap(), cadence).unwrap();
        assert_eq!(
            body.retained_cuts(),
            u64::from(storage.body_history_days().unwrap()) * JOIN_DAY_CUTS
        );
        assert_eq!(
            compact.retained_cuts(),
            u64::from(QUERY_DAYS) * JOIN_DAY_CUTS
        );
        let limits = RetentionLimits {
            keep_private_rows: true,
            ..retention_limits().unwrap()
        };
        let (stopped, mut stop) = watch::channel(false);
        let task = tokio::spawn(async move {
            loop {
                tokio::select! {
                    _ = sleep(Duration::from_secs(2)) => {},
                    _ = stop.changed() => { if *stop.borrow() { break } },
                }
                if *stop.borrow() {
                    break;
                }
                let chain = chain.clone();
                // A bounded physical pass remains owned until it finishes, even during stop.
                tokio::task::spawn_blocking(move || {
                    for _ in 0..64 {
                        let outcome = chain
                            .store()
                            .maintain_retention_with_test_policies(
                                chain.genesis(),
                                chain.rules(),
                                body,
                                compact,
                                limits,
                            )
                            .unwrap();
                        if outcome.deferred() || !outcome.pruning_pending() {
                            break;
                        }
                    }
                })
                .await
                .unwrap();
            }
        });
        Self { stopped, task }
    }

    pub(super) async fn stop(self) {
        self.stopped.send(true).unwrap();
        self.task.await.unwrap();
    }
}

pub(super) async fn wait_height(nodes: &[Option<Running>], height: u64, deadline: Instant) {
    eprintln!("long-offline phase=wait-height target={height}");
    loop {
        for running in nodes.iter().flatten() {
            running.healthy();
        }
        if nodes
            .iter()
            .flatten()
            .all(|running| running.node.head().unwrap().height() >= height)
        {
            eprintln!("long-offline phase=height-reached target={height}");
            return;
        }
        assert!(
            Instant::now() < deadline,
            "3 TCP signers did not reach {height}; heads {:?}",
            nodes
                .iter()
                .flatten()
                .map(|running| running.node.head().unwrap().height())
                .collect::<Vec<_>>()
        );
        sleep(Duration::from_millis(200)).await;
    }
}

pub(super) async fn wait_height_until(
    nodes: &[Option<Running>],
    height: u64,
    deadline: Instant,
) -> bool {
    eprintln!("long-offline phase=wait-height target={height}");
    loop {
        for running in nodes.iter().flatten() {
            running.healthy();
        }
        if nodes
            .iter()
            .flatten()
            .all(|running| running.node.head().unwrap().height() >= height)
        {
            eprintln!("long-offline phase=height-reached target={height}");
            return true;
        }
        if Instant::now() >= deadline {
            return false;
        }
        sleep(Duration::from_millis(200)).await;
    }
}

/// Pause producers only at proof/recovery checkpoints; public and committee transports stay up.
pub(super) async fn pause(nodes: &mut [Option<Running>]) -> u64 {
    eprintln!("long-offline phase=pause-producers");
    for running in nodes.iter_mut().flatten() {
        if let Some(task) = running.finality.take() {
            task.abort();
            let _ = task.await;
        }
    }
    let deadline = Instant::now() + PHASE;
    let mut last = None;
    let mut since = Instant::now();
    loop {
        let heads = nodes
            .iter()
            .flatten()
            .map(|running| running.node.head().unwrap())
            .collect::<Vec<_>>();
        let current = heads[0];
        if last != Some(current) {
            last = Some(current);
            since = Instant::now();
        }
        if heads.iter().all(|head| *head == current) && since.elapsed() >= Duration::from_secs(1) {
            eprintln!(
                "long-offline phase=producers-paused height={}",
                current.height()
            );
            return current.height();
        }
        assert!(
            Instant::now() < deadline,
            "in-flight certified heads did not converge: {heads:?}"
        );
        sleep(Duration::from_millis(50)).await;
    }
}

/// An attached service consumes its inbox once. Resume the same engine/pool through fresh
/// NodeHost channels and real transports, rather than reattaching to the consumed host.
pub(super) async fn resume(fixture: &Fixture, nodes: &mut [Option<Running>]) {
    eprintln!("long-offline phase=stop-old-transports");
    let mut engines = Vec::with_capacity(nodes.len());
    for entry in nodes.iter_mut() {
        let running = entry
            .take()
            .expect("a stopped producer still owns its live transports");
        assert!(running.finality.is_none());
        engines.push(running.node.shared_engine());
        running.stop().await;
    }
    for address in fixture
        .public_addresses
        .iter()
        .chain(&fixture.overlay_addresses)
    {
        listener_stopped(address).await;
    }
    eprintln!("long-offline phase=old-listeners-refused");
    // The stop guard requests shutdown. Actor teardown joins the prefix worker.
    // Acquire the same engine lock outside the network runtime before reopening its channels.
    // Cancellation alone does not release the lock or clear pending work.
    for shared in &engines {
        let shared = shared.clone();
        tokio::time::timeout(
            PHASE,
            tokio::task::spawn_blocking(move || {
                drop(shared.write().expect("the retained engine is healthy"));
            }),
        )
        .await
        .expect("bounded stopped-engine work drain")
        .unwrap();
    }
    let rules = fixture.manifest.build().unwrap().0;
    eprintln!("long-offline phase=relaunch-same-engines");
    for (index, shared) in engines.into_iter().enumerate() {
        let counts = shared.read().unwrap().private_pool_counts();
        let node = NodeHost::new(shared.clone());
        assert!(Arc::ptr_eq(&shared, &node.shared_engine()));
        assert_eq!(
            node.shared_engine().read().unwrap().private_pool_counts(),
            counts,
            "refreshing host channels must retain the original admitted private pool"
        );
        nodes[index] = Some(fixture.run_on(index, node, rules));
    }
    for address in fixture
        .public_addresses
        .iter()
        .chain(&fixture.overlay_addresses)
    {
        listening(address).await;
    }
    eprintln!("long-offline phase=fresh-listeners-ready");
}

#[derive(Debug)]
enum ListenerProbe {
    Accepted,
    Refused,
    Unknown(String),
}

async fn listener_probe<T>(
    wait: Duration,
    connect: impl std::future::Future<Output = std::io::Result<T>>,
) -> ListenerProbe {
    match tokio::time::timeout(wait, connect).await {
        Ok(Ok(_)) => ListenerProbe::Accepted,
        Ok(Err(error)) if error.kind() == std::io::ErrorKind::ConnectionRefused => {
            ListenerProbe::Refused
        }
        Ok(Err(error)) => ListenerProbe::Unknown(format!("connect-error: {error}")),
        Err(_) => ListenerProbe::Unknown("connect timed out; listener state is unknown".into()),
    }
}

/// Do not infer listener release from cancellation of its outer task. Wait until both real
/// loopback transports stop accepting before the existing fixture launcher binds them again.
async fn listener_stopped(address: &Multiaddr) {
    let port = address
        .iter()
        .find_map(|protocol| match protocol {
            libp2p::multiaddr::Protocol::Tcp(port) => Some(port),
            _ => None,
        })
        .expect("this acceptance uses TCP listeners");
    let deadline = Instant::now() + PHASE;
    let mut last = None;
    eprintln!("long-offline phase=probe-old-listener address={address}");
    loop {
        let remaining = deadline.saturating_duration_since(Instant::now());
        assert!(
            !remaining.is_zero(),
            "old listener probe deadline: {address}; last={last:?}"
        );
        // Windows may finish a refused loopback connect only after about two seconds. Cancelling
        // every attempt at 200ms repeatedly erased that refusal, making a closed port time out.
        let probe = listener_probe(
            remaining.min(crate::p2p::transport::DIRECT_CONNECTION_TIMEOUT),
            tokio::net::TcpStream::connect(("127.0.0.1", port)),
        )
        .await;
        let observation = match probe {
            ListenerProbe::Refused => {
                eprintln!("long-offline phase=old-listener-refused address={address}");
                return;
            }
            ListenerProbe::Accepted => "accepted TCP connection".to_owned(),
            ListenerProbe::Unknown(reason) => reason,
        };
        if last.as_ref() != Some(&observation) {
            eprintln!("long-offline old-listener address={address} observation={observation}");
            last = Some(observation);
        }
        assert!(
            Instant::now() < deadline,
            "old TCP listener was not proven stopped: {address}; last={last:?}"
        );
        sleep(Duration::from_millis(100)).await;
    }
}

#[test]
fn a_refusal_completing_after_200ms_is_observed_instead_of_cancelled() {
    runtime().block_on(async {
        let probe = listener_probe(crate::p2p::transport::DIRECT_CONNECTION_TIMEOUT, async {
            sleep(Duration::from_millis(350)).await;
            Err::<(), _>(std::io::Error::from(std::io::ErrorKind::ConnectionRefused))
        })
        .await;
        assert!(matches!(probe, ListenerProbe::Refused));
        let unknown = listener_probe(
            Duration::from_millis(1),
            std::future::pending::<std::io::Result<()>>(),
        )
        .await;
        assert!(matches!(unknown, ListenerProbe::Unknown(_)));
    });
}

#[test]
fn a_genuine_closed_loopback_listener_is_proven_refused() {
    runtime().block_on(async {
        let port = crate::p2p::swarm_socket_tests::test_port(|port| {
            let probe = std::net::TcpListener::bind(("127.0.0.1", port)).ok()?;
            probe.local_addr().ok().map(|address| address.port())
        });
        let socket = tokio::net::TcpListener::bind(("127.0.0.1", port))
            .await
            .unwrap();
        let endpoint = socket.local_addr().unwrap();
        let address: Multiaddr = format!("/ip4/127.0.0.1/tcp/{}", endpoint.port())
            .parse()
            .unwrap();
        assert!(matches!(
            listener_probe(
                crate::p2p::transport::DIRECT_CONNECTION_TIMEOUT,
                tokio::net::TcpStream::connect(endpoint)
            )
            .await,
            ListenerProbe::Accepted
        ));
        drop(socket);
        listener_stopped(&address).await;
    });
}

pub(super) fn genuine_three_qc(nodes: &[Option<Running>], height: u64) {
    for running in nodes.iter().flatten() {
        let shared = running.node.shared_engine();
        let committee = shared.read().unwrap().successor_committee().unwrap();
        assert_eq!(committee.active().len(), 3);
        let cut = running.node.cuts_from(height, 1).unwrap().remove(0);
        cut.certificate.verify(&committee).unwrap();
        cut.availability_receipt.verify(&committee).unwrap();
        let signers = cut
            .certificate
            .signatures()
            .iter()
            .map(|signature| signature.signer_index)
            .collect::<std::collections::BTreeSet<_>>();
        assert_eq!(signers, [0, 1, 2].into_iter().collect());
        assert!(committee.quorum_weight() > committee.total_eligible_weight() * 2 / 3);
        assert_eq!(running.node.head().unwrap().height(), height);
    }
}

pub(super) async fn wait_retired(
    providers: &[NodeHost],
    old: u64,
    items: &[Tsp2ItemId],
    block: Hash384,
) {
    let deadline = Instant::now() + PHASE;
    loop {
        let done = providers.iter().all(|node| {
            let chain = node.chain_store().unwrap();
            assert!(!chain.storage_status().unwrap().archive_capable);
            assert!(matches!(
                chain.storage_config().mode,
                StorageMode::Full | StorageMode::Pruned
            ));
            let raw = chain.storage_status().unwrap().body_history_floor;
            let compact = chain
                .store()
                .retained_compact_history_floor(chain.genesis())
                .unwrap();
            raw > old + 1 && compact > old + 1
        });
        if done {
            break;
        }
        assert!(
            Instant::now() < deadline,
            "all four actual providers must physically retire BOTH old raw and query history"
        );
        sleep(Duration::from_millis(200)).await;
    }
    for node in providers {
        let chain = node.chain_store().unwrap();
        let raw = chain.storage_status().unwrap().body_history_floor;
        let compact = chain
            .store()
            .retained_compact_history_floor(chain.genesis())
            .unwrap();
        let usable = chain
            .store()
            .retained_provider_package()
            .unwrap()
            .unwrap()
            .0;
        assert!(usable > old);
        assert!(
            raw <= usable + 1,
            "the explicit scaled body policy still obeys its actual served-package cap"
        );
        assert!(
            compact <= usable,
            "the package target itself remains available for checked restoration"
        );
        let protected = tenrai_traidag::tsp2::chain::tsp2_anchor_floor(
            chain.rules(),
            chain.finalized_head().unwrap().height(),
        )
        .unwrap();
        assert!(
            compact <= protected,
            "scaled compact retirement cannot pass still-valid private anchor obligations"
        );
        assert!(
            chain
                .store()
                .historical_cut(chain.genesis(), chain.rules(), protected)
                .unwrap()
                .is_some(),
            "the real1800-cut validity anchor remains authenticated"
        );
        assert!(
            chain
                .store()
                .retained_work(chain.rules(), block)
                .unwrap()
                .is_none()
        );
        assert!(
            chain
                .store()
                .compact_work(chain.rules(), block)
                .unwrap()
                .is_none()
        );
        assert!(
            chain
                .store()
                .historical_cut(chain.genesis(), chain.rules(), old)
                .unwrap()
                .is_none()
        );
        assert!(chain.store().cut_summary(old).unwrap().is_none());
        for item in items {
            assert!(
                chain.store().tsp2_item(*item).unwrap().is_none(),
                "old raw private frame remains"
            );
            if let Tsp2ItemId::Statement(statement) = item {
                assert!(
                    chain
                        .store()
                        .tsp2_statement_height(*statement)
                        .unwrap()
                        .is_none(),
                    "old compact private locator remains"
                );
            }
        }
        println!(
            "long-offline provider {:?} raw_floor={raw} compact_floor={compact}",
            chain.storage_config().mode
        );
    }
}
