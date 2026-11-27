use libp2p::PeerId;
use std::time::Duration;
use tracing::debug;

/// How often the path of an open QUIC connection is reported.
const REPORT_EVERY: Duration = Duration::from_secs(10);

/// Reports a QUIC connection's path at debug level until it closes: what holds the link back,
/// from round trip and congestion window to packets lost and the congestion events they caused,
/// bytes carried each way, and how often either side was blocked by the other's flow control.
pub(super) fn watch(peer: PeerId, connection: quinn::Connection) {
    if !tracing::enabled!(tracing::Level::DEBUG) {
        return;
    }
    let Ok(runtime) = tokio::runtime::Handle::try_current() else {
        return;
    };
    runtime.spawn(async move {
        let mut reported = connection.stats();
        loop {
            tokio::select! {
                _ = connection.closed() => return,
                () = tokio::time::sleep(REPORT_EVERY) => {}
            }
            let now = connection.stats();
            report(peer, &now, &reported);
            reported = now;
        }
    });
}

fn report(peer: PeerId, now: &quinn::ConnectionStats, then: &quinn::ConnectionStats) {
    let seconds = REPORT_EVERY.as_secs();
    let rate = |now: u64, then: u64| now.saturating_sub(then) / seconds;
    let more = |now: u64, then: u64| now.saturating_sub(then);
    let blocked = |frames: &quinn::FrameStats| frames.data_blocked + frames.stream_data_blocked;
    debug!(
        peer = %peer,
        rtt_ms = now.path.rtt.as_millis(),
        cwnd = now.path.cwnd,
        mtu = now.path.current_mtu,
        sent_bytes_s = rate(now.udp_tx.bytes, then.udp_tx.bytes),
        received_bytes_s = rate(now.udp_rx.bytes, then.udp_rx.bytes),
        sent = more(now.path.sent_packets, then.path.sent_packets),
        lost = more(now.path.lost_packets, then.path.lost_packets),
        congestion_events = more(now.path.congestion_events, then.path.congestion_events),
        blocked_sending = more(blocked(&now.frame_tx), blocked(&then.frame_tx)),
        peer_blocked = more(blocked(&now.frame_rx), blocked(&then.frame_rx)),
        "quic path"
    );
}
