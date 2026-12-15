mod api;
mod auto;
pub(crate) mod methods;
mod proofs;
pub(crate) mod refunds;

use crate::{
    DaemonArgs, connect, live,
    output::{self, Doc},
    session::{OperationLock, Session, now_millis},
    transfer::{self, Step},
};
use anyhow::{Context, Result, bail};
use auto::Auto;
use rand_core::{OsRng, RngCore};
use serde_json::Value;
use std::{
    future::IntoFuture,
    io::Write,
    path::Path,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    time::Duration,
};
use tenrai_primitives::params::wallet::{DAEMON_EVENT_BUFFER, DAEMON_MAX_CLIENTS};
use tenrai_wallet::Rules;
use tokio::sync::{Mutex, Notify, Semaphore, broadcast, mpsc, watch};
use zeroize::{Zeroize, Zeroizing};

const MIN_TOKEN_CHARS: usize = 32;
const START_RETRY: Duration = Duration::from_secs(10);

pub(crate) const EVENTS: [&str; 16] = [
    "refund_watch",
    "wallet_lock",
    "live",
    "reconnecting",
    "resync",
    "watching",
    "unconfirmed",
    "removed",
    "finalized",
    "confirmed",
    "confirmations",
    "balance",
    "status",
    "settled",
    "sent",
    "address",
];

#[derive(Clone)]
pub(crate) struct Event {
    pub(crate) kind: &'static str,
    pub(crate) data: Arc<Value>,
}

pub(crate) struct State {
    pub(crate) session: Arc<Mutex<Session>>,
    pub(crate) events: broadcast::Sender<Event>,
    pub(crate) watch: mpsc::UnboundedSender<Vec<String>>,
    pub(crate) token: Zeroizing<String>,
    pub(crate) live: AtomicBool,
    pub(crate) started_at_millis: u64,
    pub(crate) auto: Auto,
    pub(crate) clients: Arc<Semaphore>,
    pub(crate) poke: Notify,
    pub(crate) signing: Arc<crate::signing::SigningGate>,
    pub(crate) refunds: refunds::Runtime,
    pub(crate) private_trust: crate::private_scan::Trust,
    pub(crate) private_prover: Option<std::path::PathBuf>,
    pub(crate) private_accept_unreviewed: bool,
    /// One read of the private notes at a time: they share one saved state.
    pub(crate) private_scan: Mutex<()>,
    /// Cached status for polls while the session is busy.
    pub(crate) status: StatusCache,
}

/// Status snapshot and its capture time.
#[derive(Default)]
pub(crate) struct StatusCache(std::sync::Mutex<Option<(std::time::Instant, Doc)>>);

impl StatusCache {
    /// The latest status with `live`, when it is no older than `age`.
    pub(crate) fn recent(&self, age: Duration, live: bool) -> Option<Doc> {
        let kept = self.0.lock().ok()?;
        let (at, doc) = kept.as_ref()?;
        (at.elapsed() <= age).then(|| doc.clone().put("live", live))
    }
    pub(crate) fn keep(&self, doc: &Doc) {
        if let Ok(mut kept) = self.0.lock() {
            *kept = Some((std::time::Instant::now(), doc.clone()));
        }
    }
}

impl State {
    pub(crate) fn emit(&self, kind: &'static str, document: Doc) {
        match kind {
            "live" => self.live.store(true, Ordering::Relaxed),
            "reconnecting" => self.live.store(false, Ordering::Relaxed),
            "balance" => self.poke.notify_one(),
            _ => {}
        }
        if matches!(kind, "resync" | "watching" | "status") {
            tracing::debug!("{kind}: {}", document.log_inline());
        } else {
            tracing::info!("{kind}: {}", document.log_inline());
        }
        let data = serde_json::to_value(&document).unwrap_or_default();
        let _ = self.events.send(Event {
            kind,
            data: Arc::new(data),
        });
    }
}

pub(crate) async fn run(mut arguments: DaemonArgs) -> Result<()> {
    output::notes_to_log();
    arguments.online.endpoint.unattended = true;
    let port = crate::net::ports().wallet_rpc;
    let listen = match &arguments.listen {
        Some(value) => tenrai_primitives::net::bind_address(value, port)
            .with_context(|| format!("--listen {value} is neither an IP nor IP:PORT"))?,
        None => std::net::SocketAddr::from(([127, 0, 0, 1], port)),
    };
    if !listen.ip().is_loopback() && !arguments.allow_remote {
        bail!(
            "--listen {listen} is reachable from other machines; pass --allow-remote and put TLS in front of it"
        );
    }
    let auto = Auto::new(&arguments)?;
    let unsealed = crate::secrets::unseal(&arguments.online.vault);
    // Runtime lock must leave no copy in this buffer.
    if let Some(mut password) = arguments.online.vault.password.take() {
        password.zeroize();
    }
    let unsealed = unsealed?;
    let online = &arguments.online;
    let token_path = arguments
        .token_file
        .clone()
        .unwrap_or_else(|| crate::home::beside(&online.vault.file, ".token"));
    let token = token(&token_path)?;
    // Let SQLite cache queries stop during startup and background refresh.
    tokio::spawn(async {
        if tenrai_platform::stop_requested().await.is_ok() {
            tenrai_wallet::request_stop();
        }
    });
    tracing::info!(
        "opening {} and scanning account {}",
        online.vault.file.display(),
        online.account
    );
    let mut session = loop {
        let started = Session::start(
            unsealed.wallet()?,
            &online.endpoint,
            &online.vault.file,
            online.account,
            None,
        );
        // Interrupt cache reads before waiting for shutdown.
        let Some(started) = unless_stopped(started, tenrai_platform::stop_requested()).await else {
            tracing::info!("stopping while the wallet opens");
            return Ok(());
        };
        match started {
            Ok(session) => break session,
            Err(error) if connect::transient(&error) => {
                tracing::warn!(
                    "cannot connect: {}; trying again in {} s",
                    crate::output::error_text(&error),
                    START_RETRY.as_secs()
                );
                tokio::select! {
                    () = tokio::time::sleep(START_RETRY) => {}
                    _ = tenrai_platform::stop_requested() => return Ok(()),
                }
            }
            Err(error) => return Err(error),
        }
    };
    // Keeping either would let it outlive a later wallet lock.
    drop(unsealed);
    if arguments.start_locked {
        session.wallet.lock();
    } else if let Some(seconds) = arguments.unlock_for_seconds {
        session
            .wallet
            .set_lease(Some(Duration::from_secs(seconds)))?;
    }
    let signing = session.wallet.gate();
    auto.check(&session)?;
    tracing::info!(
        "{} on {}: {} addresses, balance {} TRAI in {} outputs, {} pending sends, finalized height {}",
        session.info.network.as_str(),
        session.service.key(),
        session.account.addresses().len(),
        output::trai(session.account.total()?),
        session.account.outputs()?,
        session.waiting().count(),
        session.tip()
    );
    let listener = tokio::net::TcpListener::bind(listen)
        .await
        .with_context(|| format!("cannot listen on {listen}"))?;
    let (events, _) = broadcast::channel(DAEMON_EVENT_BUFFER);
    let (watch_sender, watch_receiver) = mpsc::unbounded_channel();
    let state = Arc::new(State {
        session: Arc::new(Mutex::new(session)),
        events,
        watch: watch_sender,
        token,
        live: AtomicBool::new(false),
        started_at_millis: now_millis(),
        auto,
        clients: Arc::new(Semaphore::new(DAEMON_MAX_CLIENTS)),
        poke: Notify::new(),
        signing,
        refunds: refunds::Runtime::new(arguments.auto_refund),
        private_trust: arguments.trust.clone(),
        private_prover: arguments.prover.clone(),
        private_accept_unreviewed: arguments.accept_unreviewed,
        private_scan: Mutex::new(()),
        status: StatusCache::default(),
    });
    let (stop, stopping) = watch::channel(false);
    tokio::spawn({
        let stop = stop.clone();
        async move {
            let _ = tenrai_platform::stop_requested().await;
            tracing::info!("stopping");
            let _ = stop.send(true);
        }
    });
    let sink: live::Sink = {
        let state = Arc::clone(&state);
        Arc::new(move |kind, document| state.emit(kind, document))
    };
    let follower = tokio::spawn(live::follow(
        Arc::clone(&state.session),
        sink,
        watch_receiver,
        arguments.confirmations,
        stopped(stopping.clone()),
    ));
    if state.auto.enabled() {
        tokio::spawn(auto::run(Arc::clone(&state), stopped(stopping.clone())));
    }
    tokio::spawn(refunds::run(Arc::clone(&state), stopped(stopping.clone())));
    tracing::info!(
        "listening on http://{listen} (JSON-RPC POST /v1/rpc, WebSocket /v1/ws); bearer token in {}",
        token_path.display()
    );
    let server = tokio::spawn(
        axum::serve(
            listener,
            api::router(Arc::clone(&state))
                .into_make_service_with_connect_info::<std::net::SocketAddr>(),
        )
        .with_graceful_shutdown(stopped(stopping))
        .into_future(),
    );
    let followed = follower.await;
    let _ = stop.send(true);
    server.await??;
    followed?.context("the wallet stopped following the service")
}

async fn stopped(mut stopping: watch::Receiver<bool>) {
    let _ = stopping.wait_for(|stop| *stop).await;
}

/// Cancels work at an await point when shutdown starts.
async fn unless_stopped<T, S>(
    work: impl Future<Output = T>,
    stop: impl Future<Output = S>,
) -> Option<T> {
    tokio::select! {
        biased;
        _ = stop => None,
        done = work => Some(done),
    }
}

#[cfg(test)]
pub(crate) fn test_state(session: Session) -> State {
    let signing = session.wallet.gate();
    let (events, _) = tokio::sync::broadcast::channel(8);
    let (watch, _) = tokio::sync::mpsc::unbounded_channel();
    State {
        session: Arc::new(tokio::sync::Mutex::new(session)),
        events,
        watch,
        token: zeroize::Zeroizing::new("test-only".into()),
        live: std::sync::atomic::AtomicBool::new(false),
        started_at_millis: 0,
        auto: crate::daemon::auto::Auto::refund_fixture(),
        clients: Arc::new(tokio::sync::Semaphore::new(1)),
        poke: tokio::sync::Notify::new(),
        signing,
        refunds: refunds::Runtime::new(true),
        private_trust: crate::private_scan::Trust::default(),
        private_prover: None,
        private_accept_unreviewed: false,
        private_scan: tokio::sync::Mutex::new(()),
        status: crate::daemon::StatusCache::default(),
    }
}

#[cfg(test)]
mod start_tests;

fn token(path: &Path) -> Result<Zeroizing<String>> {
    match std::fs::read_to_string(path) {
        Ok(text) => {
            let token = Zeroizing::new(text.trim().to_owned());
            if token.len() < MIN_TOKEN_CHARS || !token.bytes().all(|byte| byte.is_ascii_graphic()) {
                bail!(
                    "{} must hold a token of at least {MIN_TOKEN_CHARS} printable characters",
                    path.display()
                );
            }
            Ok(token)
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            let mut bytes = Zeroizing::new([0_u8; 32]);
            OsRng.fill_bytes(bytes.as_mut());
            let token = Zeroizing::new(hex::encode(bytes.as_ref()));
            let mut file = tenrai_platform::create_private_file(path)
                .with_context(|| format!("cannot create {}", path.display()))?;
            file.write_all(token.as_bytes())?;
            file.sync_all()?;
            tracing::info!("created a new API token in {}", path.display());
            Ok(token)
        }
        Err(error) => Err(error).with_context(|| format!("cannot read {}", path.display())),
    }
}

pub(crate) async fn execute(
    state: &State,
    session: &mut Session,
    operation: &OperationLock,
    rules: &Rules,
    steps: Vec<Step>,
    dry_run: bool,
) -> Result<Vec<Doc>> {
    if steps.is_empty() {
        return Ok(Vec::new());
    }
    let prepared = transfer::prepare_verified_steps(session, rules, steps).await?;
    if dry_run {
        return transfer::export_signed(session, &prepared, operation).await;
    }
    let started = std::time::Instant::now();
    transfer::reserve(session, &prepared, operation).await?;
    let reserved = started.elapsed();
    let mut results = Vec::with_capacity(prepared.len());
    let mut submitted = Vec::new();
    for (index, step) in prepared.iter().enumerate() {
        if let Err(error) = transfer::send_reserved(session, step, operation).await {
            let unsent = &prepared[index + 1..];
            tracing::warn!(
                "step {} of {} failed after {} were sent; {} unsent originals remain reserved: {error:#}",
                index + 1,
                prepared.len(),
                submitted.len(),
                unsent.len()
            );
            if let Err(release) = transfer::release(session, unsent, operation) {
                tracing::warn!("unsent transactions stay reserved until they expire: {release:#}");
            }
            return Err(if submitted.is_empty() {
                error
            } else {
                error.context(format!(
                    "{} earlier transactions of this request were submitted: {}",
                    submitted.len(),
                    submitted.join(", ")
                ))
            });
        }
        submitted.push(step.id.to_hex());
        let document = step.review.clone().put("submitted", true);
        state.emit("sent", document.clone());
        results.push(document);
    }
    if prepared.len() >= transfer::TIMED_STEPS {
        tracing::info!(
            "reserved {} transactions in {} ms and sent them in {} ms",
            prepared.len(),
            reserved.as_millis(),
            started.elapsed().saturating_sub(reserved).as_millis()
        );
    }
    Ok(results)
}
