use super::path_rate::{PathRate, PathRateFactory};
use super::transport::{QuicCongestionControl, quic_config};
use futures_util::future::poll_fn;
use libp2p::core::{
    Endpoint,
    transport::{DialOpts, ListenerId, PortUse, TransportEvent},
};
use libp2p::{Transport, identity::Keypair};
use quinn::congestion::{Controller, ControllerFactory};
use std::io;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant};

#[test]
fn bbr_is_the_default_and_cubic_stays_as_a_choice() {
    assert_eq!(QuicCongestionControl::default(), QuicCongestionControl::Bbr);
    assert!(QuicCongestionControl::Cubic.factory().is_none());
    let bbr = QuicCongestionControl::Bbr
        .factory()
        .expect("a controller after BBR");
    assert!(
        bbr.build(Instant::now(), 1200)
            .into_any()
            .downcast::<PathRate>()
            .is_ok()
    );
}

#[test]
fn only_cubic_and_bbr_are_accepted() {
    for control in [QuicCongestionControl::Cubic, QuicCongestionControl::Bbr] {
        assert_eq!(
            QuicCongestionControl::parse(control.name()).unwrap(),
            control
        );
    }
    for name in ["", "BBR", "reno", "new_reno", "bbr2"] {
        assert_eq!(
            QuicCongestionControl::parse(name).unwrap_err().kind(),
            io::ErrorKind::InvalidInput
        );
    }
}

/// Hands out controllers and counts them.
#[derive(Default)]
struct Counted {
    built: AtomicUsize,
}

impl ControllerFactory for Counted {
    fn build(self: Arc<Self>, now: Instant, current_mtu: u16) -> Box<dyn Controller> {
        self.built.fetch_add(1, Ordering::SeqCst);
        Arc::new(PathRateFactory).build(now, current_mtu)
    }
}

fn counted_quic(factory: &Arc<Counted>) -> libp2p::quic::tokio::Transport {
    let key = Keypair::generate_ed25519();
    let config = quic_config(&key)
        .expect("a QUIC config pinned to the hybrid group")
        .with_congestion_controller(factory.clone());
    libp2p::quic::tokio::Transport::new(config)
}

/// The vendored libp2p-quic hands the factory to quinn on both ends of a connection.
#[test]
fn both_ends_of_a_quic_connection_take_the_configured_controller() {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("a test runtime");
    let counted = Arc::new(Counted::default());
    runtime.block_on(async {
        let mut server = counted_quic(&counted);
        let mut client = counted_quic(&counted);
        server
            .listen_on(
                ListenerId::next(),
                "/ip4/127.0.0.1/udp/0/quic-v1".parse().unwrap(),
            )
            .expect("a loopback listener");
        let address = loop {
            if let TransportEvent::NewAddress { listen_addr, .. } =
                poll_fn(|cx| Pin::new(&mut server).poll(cx)).await
            {
                break listen_addr;
            }
        };
        let dial = client
            .dial(
                address,
                DialOpts {
                    role: Endpoint::Dialer,
                    port_use: PortUse::New,
                },
            )
            .expect("a dial");
        let accept = async {
            loop {
                if let TransportEvent::Incoming { upgrade, .. } =
                    poll_fn(|cx| Pin::new(&mut server).poll(cx)).await
                {
                    return upgrade.await;
                }
            }
        };
        let (dialed, accepted) = tokio::time::timeout(Duration::from_secs(10), async {
            futures_util::join!(dial, accept)
        })
        .await
        .expect("the connection completes in time");
        let (_, dialed) = dialed.expect("the dialer connects");
        let (_, accepted) = accepted.expect("the listener accepts");
        assert_eq!(counted.built.load(Ordering::SeqCst), 2);
        drop((dialed, accepted));
    });
}
