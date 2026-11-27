use tenrai_primitives::{Hash384, sha384_domain_hash};

pub const DISABLED_COMPUTE_ROOT_DOMAIN: &[u8] = b"TRAI_COMPUTE_DISABLED_ROOT_V1";

const DISABLED_COMPUTE_ROOT_MARKER: &[u8] = b"EMPTY";

/// Canonical state root while the compute lane is inactive.
pub fn disabled_compute_root() -> Hash384 {
    sha384_domain_hash(
        DISABLED_COMPUTE_ROOT_DOMAIN,
        &[DISABLED_COMPUTE_ROOT_MARKER],
    )
}

#[cfg(test)]
#[path = "tests/compute.rs"]
mod tests;
