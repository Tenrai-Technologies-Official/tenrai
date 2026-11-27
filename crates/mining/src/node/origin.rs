use std::net::IpAddr;
use url::Url;

pub fn node_url(value: &str) -> Result<Url, String> {
    let mut url = Url::parse(value.trim()).map_err(|_| "node URL is invalid".to_owned())?;
    if !matches!(url.scheme(), "http" | "https")
        || url.host_str().is_none()
        || !url.username().is_empty()
        || url.password().is_some()
        || url.query().is_some()
        || url.fragment().is_some()
        || url.path() != "/"
    {
        return Err(
            "node URL must be an HTTP(S) origin without credentials, paths, or query data".into(),
        );
    }
    let host = url.host_str().unwrap_or_default();
    if url.scheme() == "http" && !is_loopback_host(host) {
        return Err("a non-local node URL must use HTTPS".into());
    }
    url.set_path("/");
    Ok(url)
}

pub fn is_loopback_host(host: &str) -> bool {
    let host = host.trim_start_matches('[').trim_end_matches(']');
    host.eq_ignore_ascii_case("localhost")
        || host
            .parse::<IpAddr>()
            .is_ok_and(|address| address.is_loopback())
}

pub(crate) fn endpoint(node: &Url, path: &str) -> Url {
    node.join(path)
        .expect("a relative API path always joins onto a node origin")
}

#[cfg(test)]
#[path = "tests/origin.rs"]
mod tests;
