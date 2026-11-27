use super::*;
use crate::p2p::metrics::PressureSample;
use crate::p2p::wire::Hello;
use tenrai_primitives::Hash384;

fn hello() -> PeerMessage {
    PeerMessage::Hello(Hello {
        version: 1,
        chain_id: Hash384([1; 48]),
        height: 7,
        tip: Hash384([2; 48]),
        history_floor: 0,
        storage: Default::default(),
        catching_up: false,
        rules: crate::p2p::wire::TEST_RULES,
    })
}

#[test]
fn every_message_lands_in_one_class() {
    assert_eq!(MessageClass::of(&hello()), MessageClass::Status);
    assert_eq!(
        MessageClass::of(&PeerMessage::GetWork {
            ids: vec![Hash384([3; 48])]
        }),
        MessageClass::WorkRequest
    );
    assert_eq!(
        MessageClass::of(&PeerMessage::Work(Vec::new())),
        MessageClass::WorkBody
    );
    assert_eq!(
        MessageClass::of(&PeerMessage::CutInventory(vec![Hash384([4; 48])])),
        MessageClass::Inventory
    );
    assert_eq!(MessageClass::of(&PeerMessage::Ack), MessageClass::Control);
}

#[test]
fn class_indices_are_distinct() {
    let mut seen = Vec::new();
    for class in MessageClass::ALL {
        let name = class.name();
        assert!(!seen.contains(&name), "duplicate class name {name}");
        seen.push(name);
    }
    assert_eq!(seen.len(), MessageClass::ALL.len());
}

#[test]
fn bytes_are_attributed_to_the_class_that_moved_them() {
    let metrics = SwarmMetrics::new();
    metrics.record_rx(MessageClass::WorkBody, 4_096);
    metrics.record_rx(MessageClass::WorkBody, 2_048);
    metrics.record_tx(MessageClass::CutRange, 512);

    let bodies = metrics.class(MessageClass::WorkBody);
    assert_eq!(bodies.rx_bytes, 6_144);
    assert_eq!(bodies.rx_frames, 2);
    assert_eq!(bodies.tx_bytes, 0);

    assert_eq!(metrics.ingress_bytes(), 6_144);
    assert_eq!(metrics.egress_bytes(), 512);
}

#[test]
fn amplification_counts_every_copy_against_the_useful_one() {
    let metrics = SwarmMetrics::new();
    metrics.record_work(true);
    for _ in 0..5 {
        metrics.record_work(false);
    }
    let work = metrics.work();
    assert_eq!(work.unique, 1);
    assert_eq!(work.duplicate, 5);
    assert!((work.amplification() - 6.0).abs() < f64::EPSILON);
}

#[test]
fn nothing_received_reports_no_amplification() {
    assert_eq!(SwarmMetrics::new().work().amplification(), 0.0);
}

#[test]
fn pressure_keeps_the_high_water_mark() {
    let metrics = SwarmMetrics::new();
    let mut sample = PressureSample {
        sessions: 3,
        pending_cuts: 6,
        queued_work: 2,
        ..PressureSample::default()
    };
    metrics.record_pressure(sample);
    sample.pending_cuts = 0;
    sample.queued_work = 0;
    metrics.record_pressure(sample);

    let now = metrics.pressure();
    assert_eq!(now.pending_cuts, 0, "the gauge follows the current value");
    assert_eq!(now.peak_pending_cuts, 6, "the peak is kept");
    assert_eq!(now.peak_queued_work, 2);
    assert_eq!(now.sessions, 3);
}

#[test]
fn a_busy_pool_and_a_disconnect_are_counted_apart() {
    let metrics = SwarmMetrics::new();
    metrics.record_rejected_busy(MessageClass::CutRange);
    metrics.record_deferred(MessageClass::WorkBody);
    metrics.record_deferred(MessageClass::WorkBody);
    metrics.record_disconnect(false);
    metrics.record_disconnect(true);

    assert_eq!(metrics.rejected_busy(MessageClass::CutRange), 1);
    assert_eq!(metrics.rejected_busy(MessageClass::WorkBody), 0);
    assert_eq!(metrics.deferred(MessageClass::WorkBody), 2);
    assert_eq!(
        metrics.disconnects(),
        (2, 1),
        "one of the two disconnects was misconduct"
    );
}
