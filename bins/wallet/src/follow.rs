use crate::{
    details::{self, Details},
    output::{self, Doc, Format, trai},
    socket::Socket,
    staking::parse_id,
};
use anyhow::Result;
use std::time::{Duration, Instant};
use tenrai_client_api::{
    ServerFrame, SocketEvent, TransactionFailure, TransactionLifecycle, TransactionStatus,
    TransactionView,
};
use tenrai_primitives::Hash384;
use tenrai_wallet::{Service, ServiceError};

const PROMPTED_CHECK: Duration = Duration::from_secs(30);
const UNPROMPTED_CHECK: Duration = Duration::from_secs(2);
const MAX_OUTAGE: Duration = Duration::from_secs(120);

pub(crate) async fn status(
    service: &Service,
    transaction: &str,
    wait_final: bool,
    ignore_payloads: bool,
    format: Format,
) -> Result<()> {
    let id = parse_id(transaction, "--transaction")?;
    if wait_final {
        return wait(service, id, format).await;
    }
    output::print(format, &lookup(service, id, ignore_payloads).await?);
    Ok(())
}

/// The full view, or only the status once the node no longer serves the transaction itself.
pub(crate) async fn lookup(service: &Service, id: Hash384, ignore_payloads: bool) -> Result<Doc> {
    match service.transaction(id).await {
        Ok(view) => Ok(transaction_doc(&view, ignore_payloads)),
        Err(ServiceError::Refused { status: 404, .. }) => {
            Ok(status_doc(&service.status(id).await?))
        }
        Err(error) => Err(error.into()),
    }
}

pub(crate) fn transaction_doc(view: &TransactionView, ignore_payloads: bool) -> Doc {
    let outputs = view
        .outputs
        .iter()
        .map(|output| {
            Doc::new()
                .put("index", output.index)
                .put("address", output.address.clone())
                .put("amount", trai(output.amount.atoms()))
        })
        .collect();
    details::put(
        status_doc(&view.status)
            .put("confirmations", view.confirmations)
            .put("work_confirmations", view.work_confirmations)
            .put("finalized_at_millis", view.finalized_at_millis)
            .list("outputs", outputs),
        Details::of(view, ignore_payloads).as_ref(),
        ignore_payloads,
    )
}

/// Action to take on a socket frame while awaiting finalization.
#[derive(Debug, Eq, PartialEq)]
enum Prompt {
    Read,
    Ignore,
    Lost,
}

fn prompt(frame: &ServerFrame, id: Hash384, request: u64) -> Prompt {
    match frame {
        ServerFrame::Notification(notice) => match &notice.event {
            SocketEvent::TransactionStatus(pushed) if pushed.transaction_id.hash() == id => {
                Prompt::Read
            }
            _ => Prompt::Ignore,
        },
        // Poll the transaction over HTTP after a resync closes the watch
        // or a busy node refuses the subscription.
        ServerFrame::ResyncRequired(_) => Prompt::Lost,
        ServerFrame::Error(failure) if failure.id == Some(request) => Prompt::Lost,
        _ => Prompt::Ignore,
    }
}

/// The node's socket watching the transaction, with the id of the watch request.
async fn watch(service: &Service, id: Hash384) -> Option<(Socket, u64)> {
    let mut socket = Socket::open(&service.socket_url()).await.ok()?;
    let request = socket.watch_transaction(id).await.ok()?;
    Some((socket, request))
}

pub(crate) async fn wait(service: &Service, id: Hash384, format: Format) -> Result<()> {
    let mut socket = watch(service, id).await;
    let mut last = None;
    let mut outage: Option<Instant> = None;
    loop {
        let status = match service.status(id).await {
            Ok(status) => {
                outage = None;
                status
            }
            Err(error) if error.is_transient() => {
                let since = *outage.get_or_insert_with(|| {
                    output::note(&format!("{error}; the transaction is sent, still waiting"));
                    Instant::now()
                });
                if since.elapsed() > MAX_OUTAGE {
                    return Err(error.into());
                }
                tokio::time::sleep(UNPROMPTED_CHECK).await;
                continue;
            }
            Err(error) => return Err(error.into()),
        };
        if last != Some(status.lifecycle) {
            if format == Format::Human {
                println!("{}", stage(&status));
            } else {
                output::event(
                    format,
                    &Doc::new().put("event", "status").merge(status_doc(&status)),
                );
            }
            last = Some(status.lifecycle);
        }
        if status.is_terminal() {
            if let Some((socket, _)) = socket {
                socket.close().await;
            }
            return Ok(());
        }
        let Some((open, request)) = socket.as_mut() else {
            tokio::time::sleep(UNPROMPTED_CHECK).await;
            continue;
        };
        let request = *request;
        let deadline = tokio::time::sleep(PROMPTED_CHECK);
        tokio::pin!(deadline);
        loop {
            tokio::select! {
                () = &mut deadline => break,
                frame = open.next() => match frame {
                    Ok(Some(frame)) => match prompt(&frame, id, request) {
                        Prompt::Read => break,
                        Prompt::Ignore => {}
                        Prompt::Lost => {
                            tracing::debug!("the node no longer watches the transaction; following it by reads");
                            socket = None;
                            break;
                        }
                    },
                    Ok(None) | Err(_) => {
                        socket = None;
                        break;
                    }
                },
            }
        }
    }
}

/// Formats the lifecycle using the explorer's status labels.
pub(crate) fn stage(status: &TransactionStatus) -> String {
    let in_cut =
        |height: Option<u64>| height.map_or_else(String::new, |height| format!(" in cut {height}"));
    match status.lifecycle {
        TransactionLifecycle::Processing => "In the mempool, waiting for a block ...".to_owned(),
        TransactionLifecycle::Receiving => match status.observed_work {
            Some(work) => format!("Mined in block {} ...", work.block_id.to_hex()),
            None => "Mined ...".to_owned(),
        },
        TransactionLifecycle::Registered => format!(
            "Registered{} ...",
            in_cut(status.registered_cut.map(|cut| cut.height))
        ),
        TransactionLifecycle::Finalized => format!(
            "Final{}.",
            in_cut(status.finalized_cut.map(|cut| cut.height))
        ),
        TransactionLifecycle::Failed => {
            let reason = status.failure.map_or("no reason given", failure_reason);
            if status.is_terminal() {
                format!("Failed: {reason}.")
            } else {
                format!("Failed for now: {reason}. This can still change, watching ...")
            }
        }
    }
}

const fn failure_reason(failure: TransactionFailure) -> &'static str {
    match failure {
        TransactionFailure::Conflict => "another transaction spent the same outputs first",
        TransactionFailure::Invalid => "the network found it invalid",
        TransactionFailure::Expired => "no block took it before it expired",
        TransactionFailure::Dropped => "the node dropped it from its mempool",
        TransactionFailure::NoEffect => "it changed nothing",
    }
}

pub(crate) fn status_doc(status: &TransactionStatus) -> Doc {
    Doc::new()
        .put("transaction", status.transaction_id.to_hex())
        .put("lifecycle", lifecycle_name(status.lifecycle))
        .put(
            "block",
            status.observed_work.map(|work| work.block_id.to_hex()),
        )
        .put(
            "registered_cut",
            status.registered_cut.map(|cut| cut.height),
        )
        .put("finalized_cut", status.finalized_cut.map(|cut| cut.height))
        .put("failure", status.failure.map(failure_name))
}

pub(crate) const fn lifecycle_name(lifecycle: TransactionLifecycle) -> &'static str {
    match lifecycle {
        TransactionLifecycle::Processing => "processing",
        TransactionLifecycle::Receiving => "receiving",
        TransactionLifecycle::Registered => "registered",
        TransactionLifecycle::Finalized => "finalized",
        TransactionLifecycle::Failed => "failed",
    }
}

pub(crate) const fn failure_name(failure: TransactionFailure) -> &'static str {
    match failure {
        TransactionFailure::Conflict => "conflict",
        TransactionFailure::Invalid => "invalid",
        TransactionFailure::Expired => "expired",
        TransactionFailure::Dropped => "dropped",
        TransactionFailure::NoEffect => "no_effect",
    }
}

#[cfg(test)]
mod tests;
