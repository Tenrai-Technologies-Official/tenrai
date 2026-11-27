use std::net::{IpAddr, SocketAddr};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Host<'a> {
    Ip(IpAddr),
    Name(&'a str),
}

pub fn bind_address(value: &str, default_port: u16) -> Option<SocketAddr> {
    match host_port(value, default_port)? {
        (Host::Ip(ip), port) => Some(SocketAddr::new(ip, port)),
        (Host::Name(_), _) => None,
    }
}

/// IPv6 with a port needs brackets.
pub fn host_port(value: &str, default_port: u16) -> Option<(Host<'_>, u16)> {
    if let Ok(address) = value.parse::<SocketAddr>() {
        return (address.port() != 0).then_some((Host::Ip(address.ip()), address.port()));
    }
    let bare = value
        .strip_prefix('[')
        .and_then(|inner| inner.strip_suffix(']'))
        .unwrap_or(value);
    if let Ok(ip) = bare.parse::<IpAddr>() {
        return Some((Host::Ip(ip), default_port));
    }
    let (name, port) = match value.rsplit_once(':') {
        Some((name, port)) => (name, port.parse::<u16>().ok().filter(|port| *port != 0)?),
        None => (value, default_port),
    };
    is_host_name(name).then_some((Host::Name(name), port))
}

pub fn http_origin(value: &str, default_port: u16) -> String {
    let value = value.trim();
    if value.contains("://") {
        return value.to_owned();
    }
    match host_port(value, default_port) {
        Some((Host::Ip(IpAddr::V6(ip)), port)) => format!("http://[{ip}]:{port}"),
        Some((Host::Ip(ip), port)) => format!("http://{ip}:{port}"),
        Some((Host::Name(name), port)) => format!("http://{name}:{port}"),
        None => value.to_owned(),
    }
}

fn is_host_name(name: &str) -> bool {
    let labels = || name.split('.');
    !name.is_empty()
        && name.len() <= 253
        && labels().all(|label| {
            !label.is_empty()
                && label.len() <= 63
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-')
        })
        && labels()
            .next_back()
            .is_some_and(|label| label.bytes().any(|byte| byte.is_ascii_alphabetic()))
}

#[cfg(test)]
#[path = "net_tests.rs"]
mod tests;
