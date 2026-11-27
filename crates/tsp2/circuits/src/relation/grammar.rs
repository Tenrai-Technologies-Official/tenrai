//! Canonical identity of the relation grammar the generic-circuit profile proves.

use sha2::{Digest, Sha384};

/// Domain for the grammar fingerprint, distinct from both a proof profile and
/// an individual public transfer statement.
const FULL_RELATION_GRAMMAR_FINGERPRINT_DOMAIN: &[u8] = b"TENRAI/TSP2/FULL-RELATION-GRAMMAR/V1";

/// Increment this whenever the semantic relation below changes.  This is an
/// explicit review boundary; a fingerprint cannot turn an unreviewed circuit
/// change into a compatible proof system.
const FULL_RELATION_GRAMMAR_VERSION: u16 = 1;

const RELATION_COMPONENTS: [&[u8]; 12] = [
    b"v4-public-transfer-statement",
    b"two-sources-two-outputs",
    b"source-owner-authorization-and-nullifier",
    b"source-note-tree-membership-depth-64",
    b"source-recipient-registry-membership-depth-64",
    b"transfer-intent-and-resource-schedule",
    b"output-note-opening-and-commitment",
    b"output-recipient-registry-membership-depth-64",
    b"ml-kem-768-kpke-and-finite-sample-ntt",
    b"shake-kdf-and-xchacha20-poly1305-capsule",
    b"v4-anchor-and-public-statement-binding",
    b"two-input-two-output-value-conservation",
];

fn absorb_len_prefixed(hasher: &mut Sha384, bytes: &[u8]) {
    hasher.update((bytes.len() as u64).to_be_bytes());
    hasher.update(bytes);
}

/// Returns a stable, public identity for the one-context TSP-2 relation.
pub(crate) fn full_relation_grammar_fingerprint() -> [u8; 48] {
    let mut hasher = Sha384::new();
    absorb_len_prefixed(&mut hasher, FULL_RELATION_GRAMMAR_FINGERPRINT_DOMAIN);
    hasher.update(FULL_RELATION_GRAMMAR_VERSION.to_be_bytes());
    hasher.update((RELATION_COMPONENTS.len() as u16).to_be_bytes());
    for component in RELATION_COMPONENTS {
        absorb_len_prefixed(&mut hasher, component);
    }
    hasher.finalize().into()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn grammar_fingerprint_is_stable_and_not_the_zero_sentinel() {
        assert_eq!(
            full_relation_grammar_fingerprint(),
            full_relation_grammar_fingerprint()
        );
        assert_ne!(full_relation_grammar_fingerprint(), [0; 48]);
    }
}
