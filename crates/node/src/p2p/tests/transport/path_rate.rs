use super::*;
use std::{cell::Cell, rc::Rc};

const PACKET: u64 = 1_400;
const MTU: u16 = 1_452;
const TICK: Duration = Duration::from_millis(1);
/// A receiver acknowledges in batches, not per packet.
const ACK_EVERY_TICKS: u64 = 5;
const MB: f64 = 1_000_000.0;

/// A path with one bottleneck, as a sender sees it.
#[derive(Clone, Copy)]
struct Link {
    /// Bytes a second through the bottleneck.
    capacity: f64,
    trip: Duration,
    /// How long the bottleneck's queue may get before it drops.
    queue: Duration,
    random_loss_per_mille: u64,
}

impl Link {
    const fn long(capacity: f64) -> Self {
        Self {
            capacity,
            trip: Duration::from_millis(300),
            queue: Duration::from_millis(100),
            random_loss_per_mille: 5,
        }
    }
}

struct Packet {
    sent: Instant,
    back: Instant,
    lost: bool,
}

/// A sender that keeps `PathModel`'s window, paced as quinn paces, over a simulated `Link`.
/// Senders on one bottleneck share when it is free again.
struct Sender {
    model: PathModel,
    link: Link,
    now: Instant,
    ticks: u64,
    free_at: Rc<Cell<Instant>>,
    /// A window held regardless of the path, as a sender that fills every queue would hold.
    fixed_window: Option<u64>,
    /// Messages of this many bytes this often, as votes and proposals; none for a sender that
    /// always has data.
    messages: Option<(Duration, u64)>,
    next_message: Instant,
    /// How long each packet waited at the bottleneck.
    waits: Vec<Duration>,
    flying: VecDeque<Packet>,
    in_flight: u64,
    smoothed: Duration,
    tokens: f64,
    /// Bytes the application still has to send; none left makes the sender short of data.
    backlog: u64,
    random: u64,
    arrived: u64,
    lost: u64,
    longest_queue: Duration,
}

impl Sender {
    fn new(link: Link) -> Self {
        let start = Instant::now();
        Self::at(link, start, Rc::new(Cell::new(start)))
    }

    /// Another sender through the bottleneck of `other`, on a path with its own round trip.
    fn beside(other: &Self, trip: Duration) -> Self {
        let link = Link { trip, ..other.link };
        let mut sender = Self::at(link, other.now, Rc::clone(&other.free_at));
        sender.random ^= 0x2545_f491_4f6c_dd1d;
        sender
    }

    fn at(link: Link, start: Instant, free_at: Rc<Cell<Instant>>) -> Self {
        Self {
            model: PathModel::new(start, MTU),
            link,
            now: start,
            ticks: 0,
            free_at,
            fixed_window: None,
            messages: None,
            next_message: start,
            waits: Vec::new(),
            flying: VecDeque::new(),
            in_flight: 0,
            smoothed: link.trip,
            tokens: 0.0,
            backlog: u64::MAX,
            random: 0x9e37_79b9_7f4a_7c15,
            arrived: 0,
            lost: 0,
            longest_queue: Duration::ZERO,
        }
    }

    fn chance(&mut self, per_mille: u64) -> bool {
        self.random ^= self.random << 13;
        self.random ^= self.random >> 7;
        self.random ^= self.random << 17;
        self.random % 1_000 < per_mille
    }

    fn send(&mut self) {
        let window = self.fixed_window.unwrap_or_else(|| self.model.window());
        let per_second = 1.25 * window as f64 / self.smoothed.as_secs_f64();
        let capacity =
            (window as f64 * 0.002 / self.smoothed.as_secs_f64()).max(10.0 * PACKET as f64);
        self.tokens = (self.tokens + per_second * TICK.as_secs_f64()).min(capacity);
        while self.tokens >= PACKET as f64
            && self.in_flight + PACKET <= window
            && self.backlog >= PACKET
        {
            self.tokens -= PACKET as f64;
            self.backlog -= PACKET;
            self.in_flight += PACKET;
            self.model.sent(self.now);
            let service = Duration::from_secs_f64(PACKET as f64 / self.link.capacity);
            let departure = self.free_at.get().max(self.now) + service;
            let queued = departure.saturating_duration_since(self.now);
            let dropped = queued > self.link.queue;
            if !dropped {
                self.free_at.set(departure);
                self.longest_queue = self.longest_queue.max(queued);
                self.waits.push(queued);
            }
            let lost = dropped || self.chance(self.link.random_loss_per_mille);
            self.flying.push_back(Packet {
                sent: self.now,
                back: (departure + self.link.trip)
                    .max(self.flying.back().map_or(self.now, |last| last.back)),
                lost,
            });
        }
    }

    fn receive(&mut self, app_limited: bool) {
        let mut acked = false;
        while self
            .flying
            .front()
            .is_some_and(|packet| packet.back <= self.now)
        {
            let Some(packet) = self.flying.pop_front() else {
                break;
            };
            self.in_flight -= PACKET;
            if packet.lost {
                self.lost += PACKET;
                self.model.lost(self.now, PACKET, false);
                continue;
            }
            let trip = self.now.saturating_duration_since(packet.sent);
            self.smoothed = (self.smoothed * 7 + trip) / 8;
            self.arrived += PACKET;
            self.model
                .acked(packet.sent, PACKET, app_limited, self.smoothed);
            acked = true;
        }
        if acked {
            self.model.acks_ended(self.now, self.in_flight);
        }
    }

    fn step(&mut self) {
        self.now += TICK;
        self.ticks += 1;
        if let Some((every, bytes)) = self.messages
            && self.now >= self.next_message
        {
            self.backlog += bytes;
            self.next_message += every;
        }
        self.send();
        if self.ticks.is_multiple_of(ACK_EVERY_TICKS) {
            self.receive(self.backlog < PACKET);
        }
    }

    fn run_for(&mut self, time: Duration) {
        let end = self.now + time;
        while self.now < end {
            self.step();
        }
    }

    /// Bytes a second that arrived while it ran for `time`.
    fn goodput_over(&mut self, time: Duration) -> f64 {
        let before = self.arrived;
        self.run_for(time);
        (self.arrived - before) as f64 / time.as_secs_f64()
    }
}

const fn seconds(seconds: u64) -> Duration {
    Duration::from_secs(seconds)
}

/// Runs the senders of one bottleneck side by side.
fn run_together(senders: &mut [&mut Sender], time: Duration) {
    let end = senders[0].now + time;
    while senders[0].now < end {
        for sender in senders.iter_mut() {
            sender.step();
        }
    }
}

/// Bytes a second that arrived at each sender while they ran together for `time`.
fn goodputs_over(senders: &mut [&mut Sender], time: Duration) -> Vec<f64> {
    let before = senders
        .iter()
        .map(|sender| sender.arrived)
        .collect::<Vec<_>>();
    run_together(senders, time);
    senders
        .iter()
        .zip(before)
        .map(|(sender, before)| (sender.arrived - before) as f64 / time.as_secs_f64())
        .collect()
}

/// The wait at the bottleneck that nine in ten packets stay below.
fn ninetieth(waits: &[Duration]) -> Duration {
    let mut waits = waits.to_vec();
    waits.sort_unstable();
    waits.get(waits.len() * 9 / 10).copied().unwrap_or_default()
}

/// The second comes five seconds after the first, over a shorter round trip, and within half a
/// minute they share the bottleneck about evenly and keep it full.
#[test]
fn two_connections_on_one_bottleneck_share_it_about_evenly_and_fill_it() {
    let link = Link {
        capacity: 6.0 * MB,
        ..Link::long(0.0)
    };
    let mut first = Sender::new(link);
    first.run_for(seconds(5));
    let mut second = Sender::beside(&first, Duration::from_millis(250));
    run_together(&mut [&mut first, &mut second], seconds(25));

    let shares = goodputs_over(&mut [&mut first, &mut second], seconds(30));
    let total = shares.iter().sum::<f64>();
    println!("two flows: {shares:?} of {} bytes a second", link.capacity);
    assert!(total > 0.8 * link.capacity, "together {total}");
    for share in &shares {
        assert!(
            *share > 0.35 * total && *share < 0.65 * total,
            "like parts: {shares:?}"
        );
    }
}

/// Round trips of 50, 150 and 300 ms, started three seconds apart: each ends up with a like part,
/// the far one as much as the near one.
#[test]
fn three_connections_over_round_trips_of_50_150_and_300_ms_share_alike() {
    let link = Link {
        capacity: 9.0 * MB,
        ..Link::long(0.0)
    };
    let mut far = Sender::new(link);
    far.run_for(seconds(3));
    let mut middle = Sender::beside(&far, Duration::from_millis(150));
    run_together(&mut [&mut far, &mut middle], seconds(3));
    let mut near = Sender::beside(&far, Duration::from_millis(50));
    near.random ^= 0x1234_5678;
    run_together(&mut [&mut far, &mut middle, &mut near], seconds(30));

    let shares = goodputs_over(&mut [&mut far, &mut middle, &mut near], seconds(30));
    let total = shares.iter().sum::<f64>();
    println!(
        "three flows: {shares:?} of {} bytes a second",
        link.capacity
    );
    assert!(total > 0.85 * link.capacity, "together {total}");
    for share in &shares {
        assert!(
            *share > 0.22 * total && *share < 0.45 * total,
            "like parts: {shares:?}"
        );
    }
}

#[test]
fn a_connection_left_alone_fills_the_bottleneck_again_within_seconds() {
    let link = Link {
        capacity: 6.0 * MB,
        ..Link::long(0.0)
    };
    let mut first = Sender::new(link);
    first.run_for(seconds(5));
    let mut second = Sender::beside(&first, Duration::from_millis(250));
    run_together(&mut [&mut first, &mut second], seconds(30));

    second.backlog = 0;
    run_together(&mut [&mut first, &mut second], seconds(4));
    let alone = first.goodput_over(seconds(3));
    assert!(alone > 0.85 * link.capacity, "{alone}");
}
/// Votes and proposals take another connection than the sync, but on the way to a validator
/// they cross the same lines. A sync connection that keeps only what the path carries leaves
/// the queues there short, so the votes beside it are not held up, also behind a router with
/// a second of buffer; one that filled the buffer would hold every vote for most of a second.
#[test]
fn consensus_messages_beside_a_sync_connection_wait_little_at_the_bottleneck() {
    let link = Link {
        capacity: 4.0 * MB,
        queue: Duration::from_secs(1),
        ..Link::long(0.0)
    };
    let waits_beside = |fixed_window: Option<u64>| {
        let mut sync = Sender::new(link);
        sync.fixed_window = fixed_window;
        sync.run_for(seconds(10));
        let mut votes = Sender::beside(&sync, link.trip);
        votes.backlog = 0;
        votes.messages = Some((Duration::from_millis(100), 6_000));
        run_together(&mut [&mut sync, &mut votes], seconds(30));
        (ninetieth(&votes.waits), sync.arrived)
    };

    let (beside_rate, arrived) = waits_beside(None);
    let full_buffer = (link.capacity * (link.trip.as_secs_f64() + 0.9)) as u64;
    let (beside_full, _) = waits_beside(Some(full_buffer));
    println!("votes wait {beside_rate:?} beside the sync, {beside_full:?} beside a full buffer");
    assert!(arrived > 0);
    assert!(beside_rate < Duration::from_millis(150), "{beside_rate:?}");
    assert!(beside_full > Duration::from_millis(500), "{beside_full:?}");
}

#[test]
fn links_of_50_to_600_ms_that_lose_up_to_5_percent_keep_most_of_their_rate() {
    for trip in [50, 150, 300, 600] {
        for loss in [0, 5, 20, 50] {
            let link = Link {
                capacity: 4.0 * MB,
                trip: Duration::from_millis(trip),
                random_loss_per_mille: loss,
                ..Link::long(0.0)
            };
            let mut sender = Sender::new(link);
            sender.run_for(seconds(15));
            let goodput = sender.goodput_over(seconds(20));
            let share = goodput / link.capacity;
            println!(
                "{trip:>3} ms, {:.1} % lost: {:.0} % of the link",
                loss as f64 / 10.0,
                share * 100.0
            );
            let least = if loss >= 50 { 0.6 } else { 0.75 };
            assert!(share > least, "{trip} ms, {loss} per mille: {share}");
        }
    }
}

#[test]
fn a_long_link_that_loses_a_packet_now_and_then_carries_what_it_can() {
    let mut sender = Sender::new(Link::long(5.0 * MB));
    sender.run_for(seconds(10));

    let goodput = sender.goodput_over(seconds(30));

    assert!(goodput > 4.0 * MB, "{goodput} bytes a second");
    assert!(goodput < 5.0 * MB);
    assert!(
        sender.model.rate() > 4.0 * MB && sender.model.rate() < 6.0 * MB,
        "the estimate follows the path: {}",
        sender.model.rate()
    );
}

#[test]
fn a_faster_link_is_found_within_seconds() {
    let mut sender = Sender::new(Link::long(50.0 * MB));
    sender.run_for(seconds(5));
    assert!(sender.model.rate() > 20.0 * MB, "{}", sender.model.rate());
}

#[test]
fn a_narrow_path_gets_its_capacity_without_a_queue_that_stays_full() {
    let link = Link {
        capacity: 0.6 * MB,
        ..Link::long(0.0)
    };
    let mut sender = Sender::new(link);
    sender.run_for(seconds(20));
    let lost_before = sender.lost;

    let goodput = sender.goodput_over(seconds(30));

    assert!(goodput > 0.45 * MB, "{goodput} bytes a second");
    let lost_share = (sender.lost - lost_before) as f64 / (goodput * 30.0);
    assert!(lost_share < 0.05, "{lost_share} of the bytes lost");
    let path = 0.6 * MB * link.trip.as_secs_f64();
    assert!(
        (sender.model.window() as f64) < 2.0 * path,
        "the window stays near the path: {} of {path}",
        sender.model.window()
    );
}

#[test]
fn a_path_that_clears_up_after_a_stall_is_filled_again_within_seconds() {
    let capacity = 3.0 * MB;
    let mut sender = Sender::new(Link::long(capacity));
    sender.run_for(seconds(20));
    assert!(sender.model.rate() > 2.0 * MB);

    // The state of a starved host: little comes through, late, and much of it is lost.
    let healthy = sender.link;
    sender.link = Link {
        capacity: 0.05 * MB,
        trip: healthy.trip + Duration::from_millis(600),
        random_loss_per_mille: 50,
        ..healthy
    };
    sender.run_for(seconds(30));
    assert!(sender.model.rate() < 0.5 * MB, "{}", sender.model.rate());

    sender.link = healthy;
    sender.run_for(seconds(8));
    assert!(
        sender.goodput_over(seconds(4)) > 0.5 * capacity,
        "{}",
        sender.model.rate()
    );
}

#[test]
fn a_link_with_little_to_send_keeps_no_window_it_never_used() {
    let mut sender = Sender::new(Link::long(50.0 * MB));
    for _ in 0..200 {
        sender.backlog = 20_000;
        sender.run_for(Duration::from_millis(100));
    }
    assert!(
        sender.model.window() <= INITIAL_WINDOW_BYTES,
        "{}",
        sender.model.window()
    );

    sender.backlog = u64::MAX;
    sender.run_for(seconds(5));
    assert!(sender.model.rate() > 10.0 * MB, "{}", sender.model.rate());
}

#[test]
fn losing_everything_starts_over_from_the_least_window() {
    let mut sender = Sender::new(Link::long(5.0 * MB));
    sender.run_for(seconds(10));

    sender.model.lost(sender.now, PACKET, true);

    assert_eq!(sender.model.rate(), 0.0);
    assert_eq!(sender.model.window(), LEAST_WINDOW_PACKETS * u64::from(MTU));
    sender.run_for(seconds(5));
    assert!(sender.model.rate() > 3.0 * MB, "{}", sender.model.rate());
}

#[test]
fn acknowledgements_that_arrive_together_raise_no_rate() {
    let start = Instant::now();
    let mut model = PathModel::new(start, MTU);
    let trip = Duration::from_millis(300);
    let sent = start + Duration::from_millis(1);
    let back = sent + trip;
    for packet in 0..10_u32 {
        let at = back + Duration::from_micros(u64::from(packet) * 10);
        model.acked(sent, PACKET, false, trip);
        model.acks_ended(at, 0);
    }
    let in_a_trip = 10.0 * PACKET as f64 / trip.as_secs_f64();
    assert!(model.rate() <= in_a_trip * 1.01, "{}", model.rate());
}

#[test]
fn a_lost_packet_in_a_small_round_changes_nothing() {
    let mut sender = Sender::new(Link::long(5.0 * MB));
    sender.run_for(seconds(10));
    let rate = sender.model.rate();

    sender.model.lost(sender.now, PACKET, false);
    sender.now += TICK;
    sender
        .model
        .acked(sender.now, PACKET, true, sender.smoothed);
    sender.now += sender.smoothed;
    sender.model.acks_ended(sender.now, 0);

    assert_eq!(sender.model.rate(), rate);
}

#[test]
fn a_new_maximum_is_forgotten_after_its_rounds() {
    let mut sender = Sender::new(Link::long(5.0 * MB));
    sender.run_for(seconds(10));
    let fast = sender.model.rate();

    sender.link.capacity = 0.5 * MB;
    sender.run_for(seconds(10));

    assert!(
        sender.model.rate() < fast / 4.0,
        "{} after {fast}",
        sender.model.rate()
    );
}
