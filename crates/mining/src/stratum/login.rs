use tenrai_primitives::params::mining::MAX_WORKER_NAME_BYTES;

pub const DEFAULT_WORKER: &str = "default";

/// A login is `<address>` or `<address>.<worker>`; blocks pay the address.
pub fn join_login(address: &str, worker: &str) -> String {
    format!("{address}.{worker}")
}

pub fn split_login(login: &str) -> (&str, String) {
    let (address, worker) = login.split_once('.').unwrap_or((login, ""));
    (address, worker_name(worker))
}

pub fn worker_name(raw: &str) -> String {
    let name: String = raw
        .chars()
        .take(MAX_WORKER_NAME_BYTES)
        .map(|c| {
            if c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-') {
                c
            } else {
                '_'
            }
        })
        .collect();
    if name.is_empty() {
        DEFAULT_WORKER.to_owned()
    } else {
        name
    }
}

pub fn parse_worker(value: &str) -> Result<String, String> {
    if !value.is_empty() && worker_name(value) == value {
        return Ok(value.to_owned());
    }
    Err(format!(
        "a worker name has 1 to {MAX_WORKER_NAME_BYTES} letters, digits, dots, dashes or underscores"
    ))
}

#[cfg(test)]
#[path = "tests/login.rs"]
mod tests;
