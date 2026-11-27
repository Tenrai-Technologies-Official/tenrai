use crate::{
    Endpoint, home, net,
    output::{self, Doc, Format},
    settings,
    trust::TrustStore,
};
use anyhow::{Context, Result, bail};
use std::path::Path;
use tenrai_client_api::{NodeInfo, StorageModeName};
use tenrai_primitives::params::network::PUBLIC_API_URL;
use tenrai_wallet::{AccountError, Service, ServiceError};

/// A node on this machine accepts a connection well within this.
const LOCAL_ANSWER: std::time::Duration = std::time::Duration::from_millis(300);

pub(crate) struct Connected {
    pub(crate) service: Service,
    pub(crate) info: NodeInfo,
    pub(crate) ignore_payloads: bool,
    pub(crate) sync_wait: Option<std::time::Duration>,
}

/// Uses the fallback only when the service cannot be reached, never when it fails a check.
pub(crate) async fn connect(endpoint: &Endpoint, wallet_file: Option<&Path>) -> Result<Connected> {
    let usual = home::existing_wallet_file();
    let wallet_file = wallet_file.or(usual.as_deref());
    let targets = settings::targets(endpoint, wallet_file)?;
    let identity = endpoint.identity.as_deref();
    let (ignore_payloads, sync_wait) = (targets.ignore_payloads, targets.sync_wait);
    let first = if targets.fallback.is_some() && !listening(&targets.service).await {
        None
    } else {
        Some(reach(&targets.service, identity, endpoint, wallet_file).await)
    };
    let connected = match (first, targets.fallback) {
        (Some(Err(error)), Some(fallback)) if transient(&error) => {
            switch(&targets.service, &fallback, endpoint, wallet_file).await?
        }
        (None, Some(fallback)) => {
            switch(&targets.service, &fallback, endpoint, wallet_file).await?
        }
        (Some(result), _) => result?,
        (None, None) => bail!("{} could not be reached", targets.service),
    };
    Ok(Connected {
        ignore_payloads,
        sync_wait,
        ..connected
    })
}

async fn switch(
    service: &str,
    fallback: &str,
    endpoint: &Endpoint,
    wallet_file: Option<&Path>,
) -> Result<Connected> {
    if fallback == PUBLIC_API_URL {
        output::note(&format!(
            "NOTE: {service} could not be reached; using the public Tenrai API, {fallback}. It sees which addresses this wallet asks about; a node of your own does not have that."
        ));
    } else {
        output::note(&format!(
            "NOTE: {service} could not be reached; using {fallback} instead."
        ));
    }
    match reach(fallback, None, endpoint, wallet_file).await {
        Err(error) if transient(&error) => Err(error.context(format!(
            "neither {service} nor {fallback} could be reached. Start a node on this machine, or name one with --service"
        ))),
        result => result,
    }
}

/// Whether something listens at a service on this machine. Windows takes two seconds to
/// refuse a closed local port; a node that is there answers at once.
async fn listening(service: &str) -> bool {
    let Ok(url) = url::Url::parse(service) else {
        return true;
    };
    let (Some(host), Some(port)) = (url.host_str(), url.port_or_known_default()) else {
        return true;
    };
    let host = host.trim_start_matches('[').trim_end_matches(']');
    let Ok(address) = host.parse::<std::net::IpAddr>() else {
        return true;
    };
    if !address.is_loopback() {
        return true;
    }
    matches!(
        tokio::time::timeout(
            LOCAL_ANSWER,
            tokio::net::TcpStream::connect((address, port)),
        )
        .await,
        Ok(Ok(_))
    )
}

/// Outages and busy answers: worth asking again later, or another service now.
pub(crate) fn transient(error: &anyhow::Error) -> bool {
    service_error(error, ServiceError::is_transient)
}

pub(crate) fn service_error(error: &anyhow::Error, test: fn(&ServiceError) -> bool) -> bool {
    error.chain().any(|cause| {
        cause.downcast_ref::<ServiceError>().is_some_and(test)
            || matches!(cause.downcast_ref::<AccountError>(), Some(AccountError::Service(service)) if test(service))
    })
}

async fn reach(
    url: &str,
    identity: Option<&str>,
    endpoint: &Endpoint,
    wallet_file: Option<&Path>,
) -> Result<Connected> {
    let mut service = Service::new(url)?;
    if !service.encrypted() {
        output::note(
            "NOTE: this is plain HTTP to another machine. Answers stay signed, but anyone on the path can see which addresses this wallet asks about.",
        );
    }
    let key = service.key();
    let store_path = endpoint
        .trust_file
        .clone()
        .or_else(|| wallet_file.map(TrustStore::path));
    let mut store = store_path.as_deref().map(TrustStore::load).transpose()?;
    let stored = store
        .as_ref()
        .and_then(|store| store.get(&key))
        .map(str::to_owned);
    let expected = identity.map(parse_identity).transpose()?;
    if let (Some(expected), Some(stored)) = (&expected, &stored)
        && expected != stored
    {
        bail!("--identity differs from the identity already pinned for {key}");
    }
    let trust = service.read_identity().await?;
    let seen = trust.identity_hex();
    if let Some(pinned) = expected.as_ref().or(stored.as_ref())
        && *pinned != seen
    {
        let place = store_path.as_ref().map_or_else(
            || "--identity".to_owned(),
            |path| path.display().to_string(),
        );
        bail!(
            "{key} now signs as {seen}, but {pinned} is pinned. If its operator really replaced the key, remove the entry from {place} and connect again."
        );
    }
    let wanted = net::chosen();
    if wanted != trust.network {
        bail!(
            "{key} serves {}, and this wallet runs on {wanted}. Start it with --network {} to use that network.",
            trust.network,
            trust.network
        );
    }
    let (chain_id, network) = (trust.chain_id, trust.network);
    service.pin(trust);
    let info = service
        .info()
        .await
        .context("the service's first signed answer failed")?;
    if info.chain_id.hash() != chain_id || info.network != network {
        bail!("the service's answers name another chain than its key");
    }
    if stored.is_none() {
        match (store.as_mut(), store_path.as_deref()) {
            (Some(store), Some(path)) => {
                if store.remember(&key, &seen)? {
                    store.save(path)?;
                    if expected.is_none() {
                        output::note(&format!(
                            "NOTE: pinned {key} to identity {seen} on first use; compare it with the operator's published identity."
                        ));
                    }
                }
            }
            _ if expected.is_none() => output::note(&format!(
                "NOTE: identity {seen} is trusted for this run only; pass --identity or --trust-file to pin it."
            )),
            _ => {}
        }
    }
    Ok(Connected {
        service,
        info,
        ignore_payloads: false,
        sync_wait: None,
    })
}

fn parse_identity(value: &str) -> Result<String> {
    let value = value.trim();
    if value.len() != 64
        || !value
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
    {
        bail!("--identity must be 64 lower-case hexadecimal characters");
    }
    Ok(value.to_owned())
}

pub(crate) async fn info(endpoint: &Endpoint, format: Format) -> Result<()> {
    let connected = connect(endpoint, None).await?;
    output::print(format, &describe(&connected.service, &connected.info));
    Ok(())
}

pub(crate) fn describe(service: &Service, info: &NodeInfo) -> Doc {
    let storage = match info.storage_mode {
        StorageModeName::Full => "full",
        StorageModeName::Archive => "archive",
        StorageModeName::Pruned => "pruned",
    };
    Doc::new()
        .put("service", service.key())
        .put(
            "identity",
            service.trust().map(|trust| trust.identity_hex()),
        )
        .put("node_identity", info.identity.to_hex())
        .put("network", info.network.as_str())
        .put("chain_id", info.chain_id.to_hex())
        .put("protocol_version", info.protocol_version)
        .put("node_version", info.node_version.clone())
        .put("storage_mode", storage)
        .put("history_floor", info.history_floor)
        .put("address_index_height", info.address_index_height)
        .put("finalized_height", info.finalized.height)
        .put("finalized_cut", info.finalized.cut_id.to_hex())
        .put("encrypted", service.encrypted())
}
