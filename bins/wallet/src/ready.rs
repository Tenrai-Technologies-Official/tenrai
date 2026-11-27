use crate::output;
use std::{
    fmt,
    time::{Duration, Instant},
};
use tenrai_mining::node::sync_progress;
use tenrai_wallet::Service;

const POLL: Duration = Duration::from_secs(2);

/// The node stayed behind its peers, so what it knows of the wallet's coins may be old.
#[derive(Debug)]
pub(crate) struct NotSynced(pub(crate) String);

impl fmt::Display for NotSynced {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            formatter,
            "the node is not synchronized ({}), so what it knows of your coins may be out of date; nothing was sent. Send again once it has caught up or use another service with --service; on a new chain or a lone test node pass --send-when-not-synced",
            self.0
        )
    }
}

impl std::error::Error for NotSynced {}

/// Formats catch-up progress when the service reports an unsynchronized node.
pub(crate) async fn behind(service: &Service) -> Option<String> {
    let status = service.sync().await.ok()?;
    (!status.synced).then(|| sync_progress(&status))
}

/// Goes on at once while the node is synchronized and waits up to `wait` for one that catches up,
/// as after a short dip; `None` sends either way. A service that cannot tell holds nothing up.
pub(crate) async fn before_sending(
    service: &Service,
    wait: Option<Duration>,
) -> Result<(), NotSynced> {
    let Some(wait) = wait else {
        return Ok(());
    };
    let started = Instant::now();
    let mut noted = false;
    loop {
        let status = match service.sync().await {
            Ok(status) => status,
            Err(error) => {
                tracing::debug!("the node's sync state is unknown: {error}");
                return Ok(());
            }
        };
        if status.synced {
            if noted {
                output::note("NOTE: the node is synchronized; sending.");
            }
            return Ok(());
        }
        let left = wait.saturating_sub(started.elapsed());
        if left.is_zero() {
            return Err(NotSynced(sync_progress(&status)));
        }
        if !noted {
            output::note(&format!(
                "NOTE: the node is not synchronized yet ({}); the send waits up to {} s for it.",
                sync_progress(&status),
                wait.as_secs()
            ));
            noted = true;
        }
        tokio::time::sleep(POLL.min(left)).await;
    }
}
