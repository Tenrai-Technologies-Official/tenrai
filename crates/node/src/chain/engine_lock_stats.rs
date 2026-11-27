use std::{
    collections::HashMap,
    panic::Location,
    sync::Mutex,
    time::{Duration, Instant},
};

const REPORT_EVERY: Duration = Duration::from_secs(10);

#[derive(Default)]
struct Site {
    count: u64,
    waited: Duration,
    held: Duration,
    longest_wait: Duration,
}

struct Sites {
    since: Instant,
    sites: HashMap<&'static Location<'static>, Site>,
}

static SITES: Mutex<Option<Sites>> = Mutex::new(None);

/// Adds one use of the engine lock to its call site and, every few seconds, logs what each
/// site waited for and held it, so that waits too short to log one by one still show up.
pub(super) fn note(at: &'static Location<'static>, waited: Duration, held: Duration) {
    let Ok(mut guard) = SITES.lock() else {
        return;
    };
    let now = Instant::now();
    let sites = guard.get_or_insert_with(|| Sites {
        since: now,
        sites: HashMap::new(),
    });
    let site = sites.sites.entry(at).or_default();
    site.count += 1;
    site.waited += waited;
    site.held += held;
    site.longest_wait = site.longest_wait.max(waited);
    if now.saturating_duration_since(sites.since) < REPORT_EVERY {
        return;
    }
    for (at, site) in sites.sites.drain() {
        tracing::debug!(
            %at,
            count = site.count,
            waited_ms = site.waited.as_millis(),
            held_ms = site.held.as_millis(),
            longest_wait_ms = site.longest_wait.as_millis(),
            "engine lock use"
        );
    }
    sites.since = now;
}
