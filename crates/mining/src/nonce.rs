pub const NONCE_BYTES: usize = 32;
pub const COUNTER_BYTES: usize = 8;
pub const UNIT_BYTES: usize = 4;
pub const MAX_PREFIX_BYTES: usize = 8;

/// Counter LE in bytes 0..8 (the GPU kernels write these), unit in 8..12, pool prefix last.
pub fn compose(prefix: &[u8], unit: u32, counter: u64) -> [u8; NONCE_BYTES] {
    assert!(prefix.len() <= MAX_PREFIX_BYTES, "nonce prefix is too long");
    let mut nonce = [0_u8; NONCE_BYTES];
    nonce[..COUNTER_BYTES].copy_from_slice(&counter.to_le_bytes());
    nonce[COUNTER_BYTES..COUNTER_BYTES + UNIT_BYTES].copy_from_slice(&unit.to_le_bytes());
    nonce[NONCE_BYTES - prefix.len()..].copy_from_slice(prefix);
    nonce
}

pub fn counter(nonce: &[u8; NONCE_BYTES]) -> u64 {
    u64::from_le_bytes(
        nonce[..COUNTER_BYTES]
            .try_into()
            .expect("the counter is eight bytes"),
    )
}

pub fn has_prefix(nonce: &[u8; NONCE_BYTES], prefix: &[u8]) -> bool {
    prefix.len() <= MAX_PREFIX_BYTES && nonce.ends_with(prefix)
}

#[cfg(test)]
#[path = "tests/nonce.rs"]
mod tests;
