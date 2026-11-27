use tenrai_primitives::{Hash384, sha384_domain_hash};

pub const NO_TRANSITION_DOMAIN: &[u8] = b"TRAI_NO_TRANSITION_V1";

/// The only transition identifier allowed outside an epoch handoff.
pub fn no_transition_id() -> Hash384 {
    sha384_domain_hash(NO_TRANSITION_DOMAIN, &[])
}

#[cfg(test)]
#[path = "tests/transition.rs"]
mod tests;
