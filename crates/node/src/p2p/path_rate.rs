use quinn::congestion::{Controller, ControllerFactory};
use quinn_proto::RttEstimator;
use std::{
    any::Any,
    collections::VecDeque,
    sync::Arc,
    time::{Duration, Instant},
};

/// Round trips the delivery rate is remembered over.
const RATE_ROUNDS: usize = 10;
/// A common time window lets minimum RTT age at the same rate on every path.
const TRIP_MEMORY: Duration = Duration::from_secs(10);
/// Periodic low-inflight probes let the queue drain before measuring RTT.
const MEASURE_EVERY: Duration = Duration::from_secs(5);
/// Rounds remembered at most, for paths whose round trips are very short.
const MAX_TRIPS: usize = 512;
const STARTUP_GAIN: f64 = 2.89;
const DRAIN_GAIN: f64 = 0.75;
/// A startup goes on while each round delivers this much more than the last.
const STARTUP_GROWTH: f64 = 1.25;
/// Rounds without that growth that end a startup.
const FLAT_ROUNDS: u8 = 3;
/// Acknowledgements come in batches and late; a window of exactly the path would stall on them.
const ACK_SLACK: Duration = Duration::from_millis(50);
/// In plain sailing a flow keeps this many packets in the bottleneck's queue, whatever its rate:
/// its window moves halfway, each round, toward what the path holds of it plus these. Every
/// flow on the path sees the same queue, so all of them settle where each carries the same rate,
/// and the queue stays a few milliseconds long.
const QUEUED_PACKETS: u64 = 24;
const SETTLE_SHARE: f64 = 0.5;
/// A round with less than this share of those packets in the queue found the path with room:
/// the window grows by `ROOM_GROWTH`, and after `ROOM_ROUNDS` such rounds a startup fills the
/// room within a few round trips.
const ROOM_SHARE: f64 = 0.25;
const ROOM_GROWTH: f64 = 1.25;
const ROOM_ROUNDS: u8 = 3;
/// The rounds after the one without queued packets find the queue short because of it, not
/// because the path has room.
const REFILL_ROUNDS: u32 = 2;
/// A share of a round's bytes lost at random changes nothing, and neither does a packet or two
/// in a small round. Above this share a startup ends.
const STARTUP_LOSS_PERCENT: u64 = 2;
/// Above this share the path is overloaded, and the window falls to `HEAVY_LOSS_KEEP`.
const HEAVY_LOSS_PERCENT: u64 = 10;
const HEAVY_LOSS_KEEP: f64 = 0.85;
const INITIAL_WINDOW_BYTES: u64 = 200 * 1_200;
const LEAST_WINDOW_PACKETS: u64 = 4;
/// Deliveries remembered at most, should a round trip ever span more acknowledgements.
const MAX_DELIVERIES: usize = 8_192;

/// Estimate delivery rate across packet round trips. Keep a small queue at the
/// bottleneck to limit the delay of consensus votes.
#[derive(Clone, Debug)]
pub(super) struct PathRate {
    model: PathModel,
}

#[derive(Clone, Copy, Debug, PartialEq)]
enum Phase {
    Startup {
        best: f64,
        flat: u8,
    },
    Drain,
    Cruise {
        /// Rounds in a row that found the path with room.
        roomy: u8,
        /// Rounds since the last one without queued packets.
        since_measured: u32,
    },
}

/// Transport-independent path estimates for the pacing controller.
#[derive(Clone, Debug)]
pub(super) struct PathModel {
    phase: Phase,
    rates: [f64; RATE_ROUNDS],
    next_rate: usize,
    /// The shortest round trip of each recent round, with when the round ended.
    trips: VecDeque<(Instant, Duration)>,
    /// The next round keeps nothing in the queue, to see the path's own round trip.
    measuring: bool,
    measured_at: Instant,
    /// What is sent from now on belongs to the next round.
    round_started: Instant,
    round_rate: f64,
    round_counts: bool,
    round_trip: Option<Duration>,
    /// The shortest round trip of the round before.
    last_round_trip: Option<Duration>,
    round_acked: u64,
    round_lost: u64,
    latest_trip: Duration,
    delivered: u64,
    /// When how much was delivered, oldest first.
    deliveries: VecDeque<(Instant, u64)>,
    batch_sent: Option<Instant>,
    batch_bytes: u64,
    batch_app_limited: bool,
    /// Nothing is on its way, so the next packet starts a delivery of its own.
    idle: bool,
    /// The window of plain sailing, in bytes.
    cruise_window: f64,
    /// The least window while there is no rate to go by.
    start_window: u64,
    packet: u64,
    least_window: u64,
    window: u64,
}

impl PathModel {
    pub(super) fn new(now: Instant, mtu: u16) -> Self {
        Self {
            phase: Phase::Startup { best: 0.0, flat: 0 },
            rates: [0.0; RATE_ROUNDS],
            next_rate: 0,
            trips: VecDeque::new(),
            measuring: false,
            measured_at: now,
            round_started: now,
            round_rate: 0.0,
            round_counts: false,
            round_trip: None,
            last_round_trip: None,
            round_acked: 0,
            round_lost: 0,
            latest_trip: Duration::ZERO,
            delivered: 0,
            deliveries: VecDeque::from([(now, 0)]),
            batch_sent: None,
            batch_bytes: 0,
            batch_app_limited: false,
            idle: false,
            cruise_window: 0.0,
            start_window: INITIAL_WINDOW_BYTES,
            packet: u64::from(mtu),
            least_window: LEAST_WINDOW_PACKETS * u64::from(mtu),
            window: INITIAL_WINDOW_BYTES,
        }
    }

    /// The bytes a second this path carries, as far as it has shown.
    pub(super) fn rate(&self) -> f64 {
        self.rates.iter().copied().fold(0.0, f64::max)
    }

    pub(super) const fn window(&self) -> u64 {
        self.window
    }

    pub(super) fn set_mtu(&mut self, mtu: u16) {
        self.packet = u64::from(mtu);
        self.least_window = LEAST_WINDOW_PACKETS * u64::from(mtu);
        self.update_window();
    }

    /// A packet goes out. The first after a pause must not count the pause as time on its way.
    pub(super) fn sent(&mut self, now: Instant) {
        if self.idle {
            self.idle = false;
            self.deliveries.push_back((now, self.delivered));
        }
    }

    /// A packet sent at `sent` arrived, with `trip` the smoothed round trip by now.
    pub(super) fn acked(&mut self, sent: Instant, bytes: u64, app_limited: bool, trip: Duration) {
        self.batch_sent = Some(self.batch_sent.map_or(sent, |newest| newest.max(sent)));
        self.batch_bytes += bytes;
        self.batch_app_limited = app_limited;
        self.latest_trip = trip;
        self.round_trip = Some(self.round_trip.map_or(trip, |least| least.min(trip)));
    }

    /// The packets of one acknowledgement are counted; `in_flight` bytes remain on their way.
    pub(super) fn acks_ended(&mut self, now: Instant, in_flight: u64) {
        let Some(sent) = self.batch_sent.take() else {
            return;
        };
        self.delivered += self.batch_bytes;
        self.round_acked += self.batch_bytes;
        self.batch_bytes = 0;
        self.note_rate(now, sent);
        self.deliveries.push_back((now, self.delivered));
        if self.deliveries.len() > MAX_DELIVERIES {
            self.deliveries.pop_front();
        }
        if sent >= self.round_started {
            self.end_round(now);
        }
        if self.phase == Phase::Drain && in_flight <= self.path_bytes() {
            self.cruise_window = self.path_bytes() as f64 + self.queued_bytes();
            self.phase = Phase::Cruise {
                roomy: 0,
                since_measured: 0,
            };
        }
        self.idle = in_flight == 0;
        self.update_window();
    }

    /// Packets were lost, or so many in a row that the path counts as gone.
    pub(super) fn lost(&mut self, now: Instant, bytes: u64, persistent: bool) {
        self.round_lost += bytes;
        if persistent {
            self.rates = [0.0; RATE_ROUNDS];
            self.cruise_window = 0.0;
            self.measuring = false;
            self.phase = Phase::Startup { best: 0.0, flat: 0 };
            self.start_window = self.least_window;
            self.round_started = now;
            self.update_window();
        }
    }

    /// The bytes that came through while the newest packet of this acknowledgement was on its
    /// way, over the time that took. A round that was short of data only counts if it delivered
    /// more than the rate so far: it says nothing of a limit.
    fn note_rate(&mut self, now: Instant, sent: Instant) {
        let earlier = self.deliveries.partition_point(|(at, _)| *at <= sent);
        let Some(&(since, delivered)) = earlier
            .checked_sub(1)
            .and_then(|index| self.deliveries.get(index))
        else {
            return;
        };
        self.deliveries.drain(..earlier - 1);
        let seconds = now.saturating_duration_since(since).as_secs_f64();
        if seconds == 0.0 {
            return;
        }
        let rate = (self.delivered - delivered) as f64 / seconds;
        if !self.batch_app_limited || rate > self.rate() {
            self.round_rate = self.round_rate.max(rate);
            self.round_counts = true;
        }
    }

    fn end_round(&mut self, now: Instant) {
        if self.round_counts {
            self.rates[self.next_rate] = self.round_rate;
            self.next_rate = (self.next_rate + 1) % RATE_ROUNDS;
        }
        if let Some(trip) = self.round_trip {
            if self.trips.len() == MAX_TRIPS {
                self.trips.pop_front();
            }
            self.trips.push_back((now, trip));
        }
        while self
            .trips
            .front()
            .is_some_and(|(at, _)| now.saturating_duration_since(*at) > TRIP_MEMORY)
        {
            self.trips.pop_front();
        }
        let (lost, total) = (self.round_lost, self.round_acked + self.round_lost);
        let enough = self.least_window * 2;
        let lost_over = |percent: u64| lost >= enough && lost * 100 >= total * percent;
        if lost_over(HEAVY_LOSS_PERCENT) {
            let limit = self.rate() * HEAVY_LOSS_KEEP;
            self.rates
                .iter_mut()
                .for_each(|rate| *rate = rate.min(limit));
            self.cruise_window *= HEAVY_LOSS_KEEP;
        }
        self.phase = match self.phase {
            Phase::Startup { best, flat } => {
                let rate = self.rate();
                if lost_over(STARTUP_LOSS_PERCENT) {
                    Phase::Drain
                } else if rate >= best * STARTUP_GROWTH {
                    Phase::Startup {
                        best: rate,
                        flat: 0,
                    }
                } else if !self.round_counts {
                    self.phase
                } else if flat + 1 >= FLAT_ROUNDS {
                    Phase::Drain
                } else {
                    Phase::Startup {
                        best,
                        flat: flat + 1,
                    }
                }
            }
            Phase::Drain => Phase::Drain,
            Phase::Cruise {
                roomy,
                since_measured,
            } => self.settle(roomy, since_measured, now),
        };
        if self.phase == Phase::Drain {
            self.start_window = self.least_window;
        }
        self.last_round_trip = self.round_trip.or(self.last_round_trip);
        self.round_started = now;
        self.round_rate = 0.0;
        self.round_counts = false;
        self.round_trip = None;
        self.round_acked = 0;
        self.round_lost = 0;
    }

    /// Moves the window of plain sailing halfway toward what the path holds of it plus the
    /// queued packets. A round short of data, or one taken to see the path's own round trip,
    /// leaves it as it is.
    fn settle(&mut self, roomy: u8, since_measured: u32, now: Instant) -> Phase {
        if self.measuring {
            self.measuring = false;
            self.measured_at = now;
            return Phase::Cruise {
                roomy,
                since_measured: 0,
            };
        }
        self.measuring = now.saturating_duration_since(self.measured_at) >= MEASURE_EVERY;
        if !self.round_counts {
            return Phase::Cruise {
                roomy,
                since_measured: since_measured + 1,
            };
        }
        let base = self.trip().as_secs_f64();
        let trip = self
            .round_trip
            .map_or(base, |trip| trip.as_secs_f64().max(base));
        let window = self.cruise_window;
        let on_path = window * base / trip.max(f64::MIN_POSITIVE);
        let queued = self.queued_bytes();
        let mut next = window + SETTLE_SHARE * (on_path + queued - window);
        let room = since_measured >= REFILL_ROUNDS && window - on_path < queued * ROOM_SHARE;
        if room {
            next = next.max(window * ROOM_GROWTH);
        }
        self.cruise_window = next.clamp(window / 2.0, window * 2.0);
        let roomy = if room { roomy + 1 } else { 0 };
        if roomy >= ROOM_ROUNDS {
            Phase::Startup {
                best: self.rate(),
                flat: 0,
            }
        } else {
            Phase::Cruise {
                roomy,
                since_measured: since_measured + 1,
            }
        }
    }

    fn queued_bytes(&self) -> f64 {
        (QUEUED_PACKETS * self.packet) as f64
    }

    /// The shortest round trip of the last rounds.
    fn trip(&self) -> Duration {
        self.trips
            .iter()
            .map(|(_, trip)| *trip)
            .min()
            .unwrap_or(self.latest_trip)
    }

    /// What fits on the path without a queue.
    fn path_bytes(&self) -> u64 {
        (self.rate() * self.trip().as_secs_f64()) as u64
    }

    fn update_window(&mut self) {
        let trip = self.trip().as_secs_f64();
        let window = match self.phase {
            Phase::Startup { .. } => self.rate() * (STARTUP_GAIN * trip + ACK_SLACK.as_secs_f64()),
            Phase::Drain => self.rate() * (DRAIN_GAIN * trip + ACK_SLACK.as_secs_f64()),
            // The round that sees the path's own round trip keeps nothing in the queue.
            Phase::Cruise { .. } if self.measuring => {
                let last = self
                    .last_round_trip
                    .map_or(trip, |last| last.as_secs_f64().max(trip));
                self.cruise_window * trip / last.max(f64::MIN_POSITIVE)
            }
            Phase::Cruise { .. } => self.cruise_window,
        };
        let least = match self.phase {
            Phase::Startup { .. } => self.start_window.max(self.least_window),
            Phase::Drain | Phase::Cruise { .. } => self.least_window,
        };
        // A float cast saturates.
        self.window = (window as u64).max(least);
    }
}
impl Controller for PathRate {
    fn on_sent(&mut self, now: Instant, _bytes: u64, _last_packet_number: u64) {
        self.model.sent(now);
    }

    fn on_ack(
        &mut self,
        _now: Instant,
        sent: Instant,
        bytes: u64,
        app_limited: bool,
        rtt: &RttEstimator,
    ) {
        self.model.acked(sent, bytes, app_limited, rtt.get());
    }

    fn on_end_acks(
        &mut self,
        now: Instant,
        in_flight: u64,
        _app_limited: bool,
        _largest_packet_num_acked: Option<u64>,
    ) {
        self.model.acks_ended(now, in_flight);
    }

    fn on_congestion_event(
        &mut self,
        now: Instant,
        _sent: Instant,
        is_persistent_congestion: bool,
        lost_bytes: u64,
    ) {
        self.model.lost(now, lost_bytes, is_persistent_congestion);
    }

    fn on_mtu_update(&mut self, new_mtu: u16) {
        self.model.set_mtu(new_mtu);
    }

    fn window(&self) -> u64 {
        self.model.window()
    }

    fn clone_box(&self) -> Box<dyn Controller> {
        Box::new(self.clone())
    }

    fn initial_window(&self) -> u64 {
        INITIAL_WINDOW_BYTES
    }

    fn into_any(self: Box<Self>) -> Box<dyn Any> {
        self
    }
}

/// Hands every QUIC connection a [`PathRate`] of its own.
#[derive(Debug, Default)]
pub(super) struct PathRateFactory;

impl ControllerFactory for PathRateFactory {
    fn build(self: Arc<Self>, now: Instant, current_mtu: u16) -> Box<dyn Controller> {
        Box::new(PathRate {
            model: PathModel::new(now, current_mtu),
        })
    }
}

#[cfg(test)]
#[path = "tests/transport/path_rate.rs"]
mod tests;
