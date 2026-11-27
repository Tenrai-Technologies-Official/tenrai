use super::*;

#[test]
fn ordinary_transition_id_is_stable_and_nonzero() {
    let id = no_transition_id();

    assert_eq!(
        id.to_hex(),
        "1b0d41bb0c75609803c96f762b04e70621b04a57540d755d0546dff1c11bc93f0a241249a90910eddc3b52dc86927ce6"
    );
    assert_ne!(id, Hash384::ZERO);
    assert_ne!(id, sha384_domain_hash(b"TRAI_TRANSITION_V1", &[]));
}
