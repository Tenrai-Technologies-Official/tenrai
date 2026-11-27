use super::{Registration, Routes};
use libp2p::{Multiaddr, PeerId, multiaddr::Protocol};
use serde_json::{Value, json};
use std::{
    collections::BTreeMap,
    io,
    net::{Ipv4Addr, SocketAddr},
    sync::{
        Arc,
        atomic::{AtomicU64, AtomicUsize, Ordering},
    },
    time::Duration,
};
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    sync::{Semaphore, watch},
    task::{JoinHandle, JoinSet},
};

const BUFFER_BYTES: usize = 16 * 1024;
const MAX_CONNECTIONS: usize = 24;
const CONNECTIONS_PER_ROUTE: usize = 4;
const DELAYS_MS: [u64; 8] = [90, 135, 210, 110, 250, 175, 125, 230];

pub(crate) struct NodeEndpoints {
    pub(crate) public: (PeerId, Multiaddr),
    pub(crate) overlay: (PeerId, Multiaddr),
}

#[derive(Default)]
struct Counters {
    bytes: [AtomicU64; 2],
    samples: AtomicU64,
    min_delay: AtomicU64,
    max_delay: AtomicU64,
    partition_closures: AtomicU64,
    capacity_rejections: AtomicU64,
    active: AtomicUsize,
    peak: AtomicUsize,
}

struct Route {
    from: usize,
    to: usize,
    lane: usize,
    blocked: watch::Sender<bool>,
    shutdown: watch::Sender<bool>,
    task: Option<JoinHandle<()>>,
    counters: Arc<Counters>,
}
impl Drop for Route {
    fn drop(&mut self) {
        self.blocked.send_replace(true);
        self.shutdown.send_replace(true);
        if let Some(task) = &self.task {
            task.abort();
        }
    }
}

/// Twelve directed routes cover both lanes of three nodes. A route carries opaque encrypted
/// bytes in both directions, with fixed user buffers and real socket backpressure.
pub(crate) struct WanMesh {
    routes: Vec<Route>,
    connections: Arc<Semaphore>,
    _registration: Registration,
}
impl WanMesh {
    pub(crate) async fn start(nodes: &[NodeEndpoints]) -> io::Result<Self> {
        if nodes.len() != 3 {
            return Err(io::Error::other("WAN fixture needs three nodes"));
        }
        let forbidden = nodes
            .iter()
            .flat_map(|node| [&node.public.1, &node.overlay.1])
            .map(socket_address)
            .collect::<io::Result<Vec<_>>>()?;
        let connections = Arc::new(Semaphore::new(MAX_CONNECTIONS));
        let mut routes = Vec::with_capacity(12);
        let mut registry = BTreeMap::<PeerId, Routes>::new();
        for from in 0..3 {
            for to in 0..3 {
                if from == to {
                    continue;
                }
                for lane in 0..2 {
                    let source = if lane == 0 {
                        &nodes[from].public
                    } else {
                        &nodes[from].overlay
                    };
                    let target = if lane == 0 {
                        &nodes[to].public
                    } else {
                        &nodes[to].overlay
                    };
                    let listener = bind_proxy(&forbidden).await?;
                    let redirected =
                        format!("/ip4/127.0.0.1/tcp/{}", listener.local_addr()?.port())
                            .parse::<Multiaddr>()
                            .map_err(io::Error::other)?;
                    registry
                        .entry(source.0)
                        .or_default()
                        .insert(target.1.clone(), redirected);
                    let (blocked, block_rx) = watch::channel(false);
                    let (shutdown, stop_rx) = watch::channel(false);
                    let counters = Arc::new(Counters {
                        min_delay: AtomicU64::new(u64::MAX),
                        ..Counters::default()
                    });
                    let destination = socket_address(&target.1)?;
                    let (budget, counted) = (connections.clone(), counters.clone());
                    let seed = from * 19 + to * 7 + lane * 3;
                    let task = tokio::spawn(listen(
                        listener,
                        destination,
                        block_rx,
                        stop_rx,
                        budget,
                        counted,
                        seed,
                    ));
                    routes.push(Route {
                        from,
                        to,
                        lane,
                        blocked,
                        shutdown,
                        task: Some(task),
                        counters,
                    });
                }
            }
        }
        let registration = Registration::install(registry.into_iter().collect())?;
        Ok(Self {
            routes,
            connections,
            _registration: registration,
        })
    }

    pub(crate) fn isolate(&self, member: usize, isolated: bool) {
        assert!(member < 3);
        for route in &self.routes {
            if route.from == member || route.to == member {
                route.blocked.send_replace(isolated);
            }
        }
    }

    pub(crate) fn isolation_drained(&self, member: usize) -> bool {
        self.routes
            .iter()
            .filter(|route| route.from == member || route.to == member)
            .all(|route| route.counters.active.load(Ordering::Acquire) == 0)
    }

    pub(crate) fn evidence(&self) -> Value {
        let routes = self.routes.iter().map(|route| {
            let c = &route.counters;
            json!({"from":route.from,"to":route.to,"lane":if route.lane==0 {"public"} else {"overlay"},
                "bytes_forward":c.bytes[0].load(Ordering::Acquire),
                "bytes_reverse":c.bytes[1].load(Ordering::Acquire),
                "delay_samples":c.samples.load(Ordering::Acquire),
                "minimum_delay_ms":(c.samples.load(Ordering::Acquire)>0).then(||c.min_delay.load(Ordering::Acquire)),
                "maximum_delay_ms":c.max_delay.load(Ordering::Acquire),
                "partition_closures":c.partition_closures.load(Ordering::Acquire),
                "capacity_rejections":c.capacity_rejections.load(Ordering::Acquire),
                "active_connections":c.active.load(Ordering::Acquire),"peak_connections":c.peak.load(Ordering::Acquire)})
        }).collect::<Vec<_>>();
        json!({"directed_routes":routes,"fixed_buffer_bytes_per_direction":BUFFER_BYTES,
            "connection_limit":MAX_CONNECTIONS,"per_route_limit":CONNECTIONS_PER_ROUTE,
            "configured_oneway_delays_ms":DELAYS_MS,"tcp_packet_loss_emulated":false})
    }

    pub(crate) fn assert_exercised(&self) {
        for lane in 0..2 {
            for direction in 0..2 {
                assert!(
                    self.routes
                        .iter()
                        .filter(|route| route.lane == lane)
                        .any(|route| route.counters.bytes[direction].load(Ordering::Acquire) > 0),
                    "both authenticated lanes must traverse the bidirectional proxies"
                );
            }
        }
        assert!(
            self.routes.iter().any(|route| route
                .counters
                .partition_closures
                .load(Ordering::Acquire)
                > 0),
            "the partition must close actual live sockets"
        );
        assert!(
            self.routes
                .iter()
                .all(|route| route.counters.peak.load(Ordering::Acquire) <= CONNECTIONS_PER_ROUTE)
        );
    }

    pub(crate) async fn close(mut self) {
        for route in &self.routes {
            route.blocked.send_replace(true);
            route.shutdown.send_replace(true);
        }
        for route in &mut self.routes {
            if let Some(mut task) = route.task.take() {
                match tokio::time::timeout(Duration::from_secs(5), &mut task).await {
                    Ok(Ok(())) => {}
                    Ok(Err(error)) => panic!("WAN proxy listener exited abnormally: {error}"),
                    Err(_) => {
                        task.abort();
                        let _ = task.await;
                        panic!("WAN proxy did not drain its bounded connection jobs");
                    }
                }
            }
            assert_eq!(route.counters.active.load(Ordering::Acquire), 0);
        }
        assert_eq!(self.connections.available_permits(), MAX_CONNECTIONS);
    }
}

fn socket_address(address: &Multiaddr) -> io::Result<SocketAddr> {
    let protocols = address.iter().collect::<Vec<_>>();
    match protocols.as_slice() {
        [Protocol::Ip4(ip), Protocol::Tcp(port)] if *ip == Ipv4Addr::LOCALHOST => {
            Ok(SocketAddr::from((*ip, *port)))
        }
        _ => Err(io::Error::other(
            "WAN test routes must use exact loopback TCP endpoints",
        )),
    }
}
async fn bind_proxy(forbidden: &[SocketAddr]) -> io::Result<TcpListener> {
    for _ in 0..16 {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await?;
        if !forbidden.contains(&listener.local_addr()?) {
            return Ok(listener);
        }
    }
    Err(io::Error::other(
        "could not reserve a distinct WAN proxy listener",
    ))
}
async fn blocked(receiver: &mut watch::Receiver<bool>) {
    loop {
        if *receiver.borrow_and_update() {
            return;
        }
        if receiver.changed().await.is_err() {
            return;
        }
    }
}

async fn listen(
    listener: TcpListener,
    destination: SocketAddr,
    mut partition: watch::Receiver<bool>,
    mut shutdown: watch::Receiver<bool>,
    connections: Arc<Semaphore>,
    counters: Arc<Counters>,
    seed: usize,
) {
    let slots = Arc::new(Semaphore::new(CONNECTIONS_PER_ROUTE));
    let mut jobs = JoinSet::new();
    loop {
        tokio::select! {
            _ = blocked(&mut shutdown) => break,
            result = jobs.join_next(), if !jobs.is_empty() => {
                if let Some(Err(error))=result { assert!(!error.is_panic(),"WAN connection job panicked"); }
            }
            accepted = listener.accept() => {
                let Ok((stream,_)) = accepted else { break; };
                if *partition.borrow_and_update() { drop(stream); continue; }
                let (Ok(global),Ok(local))=(connections.clone().try_acquire_owned(),slots.clone().try_acquire_owned()) else {
                    counters.capacity_rejections.fetch_add(1,Ordering::Relaxed);
                    drop(stream);continue;
                };
                let (c, mut cut) = (counters.clone(),partition.clone());
                jobs.spawn(async move {
                    // Permits are declared before socket/future owners and therefore drop last.
                    let (_global,_local)=(global,local);
                    let active=c.active.fetch_add(1,Ordering::AcqRel)+1;
                    c.peak.fetch_max(active,Ordering::Relaxed);
                    let _counted=Active(c.clone());
                    let operation=async {
                        let upstream=tokio::time::timeout(Duration::from_secs(2),TcpStream::connect(destination)).await
                            .map_err(io::Error::other)??;
                        stream.set_nodelay(true)?;upstream.set_nodelay(true)?;
                        let (cr,cw)=tokio::io::split(stream);let (ur,uw)=tokio::io::split(upstream);
                        tokio::try_join!(pipe(cr,uw,c.clone(),0,seed),pipe(ur,cw,c.clone(),1,seed+3))?;
                        Ok::<_,io::Error>(())
                    };
                    tokio::select! {
                        result=operation=>result,
                        _=blocked(&mut cut)=>{ c.partition_closures.fetch_add(1,Ordering::Relaxed);Ok(()) }
                    }
                });
            }
        }
    }
    jobs.abort_all();
    while jobs.join_next().await.is_some() {}
}
struct Active(Arc<Counters>);
impl Drop for Active {
    fn drop(&mut self) {
        self.0.active.fetch_sub(1, Ordering::AcqRel);
    }
}

async fn pipe<R: AsyncRead + Unpin, W: AsyncWrite + Unpin>(
    mut read: R,
    mut write: W,
    counters: Arc<Counters>,
    direction: usize,
    seed: usize,
) -> io::Result<()> {
    let mut bytes = [0_u8; BUFFER_BYTES];
    let mut ordinal = 0_usize;
    loop {
        let count = read.read(&mut bytes).await?;
        if count == 0 {
            write.shutdown().await?;
            return Ok(());
        }
        let delay = DELAYS_MS[(ordinal.wrapping_add(seed)) % DELAYS_MS.len()];
        ordinal = ordinal.wrapping_add(1);
        counters.samples.fetch_add(1, Ordering::Relaxed);
        counters.min_delay.fetch_min(delay, Ordering::Relaxed);
        counters.max_delay.fetch_max(delay, Ordering::Relaxed);
        tokio::time::sleep(Duration::from_millis(delay)).await;
        write.write_all(&bytes[..count]).await?;
        counters.bytes[direction].fetch_add(count as u64, Ordering::Relaxed);
    }
}

#[test]
fn jitter_schedule_is_bounded_asymmetric_and_uses_integer_durations() {
    assert_eq!(*DELAYS_MS.iter().min().unwrap(), 90);
    assert_eq!(*DELAYS_MS.iter().max().unwrap(), 250);
    assert!(
        DELAYS_MS
            .iter()
            .enumerate()
            .any(|(i, delay)| *delay != DELAYS_MS[(i + 3) % DELAYS_MS.len()])
    );
    assert_eq!(MAX_CONNECTIONS * 2 * BUFFER_BYTES, 786_432);
}

#[tokio::test]
async fn the_tcp_proxy_delays_both_directions_closes_partitioned_links_and_drains_permits() {
    let mut listeners = Vec::new();
    let mut nodes = Vec::new();
    for _ in 0..3 {
        let public = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let overlay = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let address = |listener: &TcpListener| {
            format!(
                "/ip4/127.0.0.1/tcp/{}",
                listener.local_addr().unwrap().port()
            )
            .parse::<Multiaddr>()
            .unwrap()
        };
        nodes.push(NodeEndpoints {
            public: (PeerId::random(), address(&public)),
            overlay: (PeerId::random(), address(&overlay)),
        });
        listeners.push([public, overlay]);
    }
    let mesh = WanMesh::start(&nodes).await.unwrap();
    let redirected = super::route(nodes[0].public.0, nodes[1].public.1.clone()).unwrap();
    let mut client = TcpStream::connect(socket_address(&redirected).unwrap())
        .await
        .unwrap();
    let (mut server, _) = listeners[1][0].accept().await.unwrap();
    let began = tokio::time::Instant::now();
    client.write_all(b"ping").await.unwrap();
    let mut bytes = [0_u8; 4];
    tokio::time::timeout(Duration::from_secs(5), server.read_exact(&mut bytes))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(&bytes, b"ping");
    assert!(began.elapsed() >= Duration::from_millis(90));
    let reverse = tokio::time::Instant::now();
    server.write_all(b"pong").await.unwrap();
    tokio::time::timeout(Duration::from_secs(5), client.read_exact(&mut bytes))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(&bytes, b"pong");
    assert!(reverse.elapsed() >= Duration::from_millis(90));
    mesh.isolate(1, true);
    let mut eof = [0_u8; 1];
    let closed = tokio::time::timeout(Duration::from_secs(5), client.read(&mut eof))
        .await
        .unwrap();
    assert!(matches!(closed, Ok(0) | Err(_)));
    let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    while !mesh.isolation_drained(1) {
        assert!(tokio::time::Instant::now() < deadline);
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    mesh.isolate(1, false);
    let mut reopened = TcpStream::connect(socket_address(&redirected).unwrap())
        .await
        .unwrap();
    let (mut accepted, _) = listeners[1][0].accept().await.unwrap();
    reopened.write_all(b"live").await.unwrap();
    tokio::time::timeout(Duration::from_secs(5), accepted.read_exact(&mut bytes))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(&bytes, b"live");
    drop((client, server, reopened, accepted));
    mesh.close().await;
}
