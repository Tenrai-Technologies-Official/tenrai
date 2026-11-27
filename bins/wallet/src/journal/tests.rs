use super::*;
#[test]
fn request_ids_are_canonical_bounded_plain_tokens() {
    for good in ["withdrawal:2026-09-28.17_a-b", "x"] {
        check_request_id(good).unwrap();
    }
    for bad in ["", "with space", "caf\u{e9}"] {
        assert!(check_request_id(bad).is_err());
    }
    assert!(check_request_id(&"a".repeat(65)).is_err());
}
fn bound(id: &str, account: u32, chain: tenrai_primitives::Hash384, recover: bool) -> RequestScope {
    RequestScope::from_fields(
        Some("bound"),
        Some(id.into()),
        Some(account),
        Some(chain.to_hex()),
        Some(recover),
    )
    .unwrap()
    .unwrap()
}
#[test]
fn recovery_scope_requires_authenticated_identity_account_chain_and_original_presence() {
    let id = "ab".repeat(32);
    let chain = tenrai_primitives::Hash384([7; 48]);
    bound(&id, 0, chain, true)
        .check_sealed(&id, 0, chain, true)
        .unwrap();
    assert!(
        bound(&id, 0, chain, true)
            .check_sealed(&id, 0, chain, false)
            .unwrap_err()
            .downcast_ref::<RequestNotArchived>()
            .is_some()
    );
    assert!(
        bound(&id, 1, chain, true)
            .check_sealed(&id, 0, chain, true)
            .is_err()
    );
    assert!(
        bound(&id, 0, tenrai_primitives::Hash384([8; 48]), true)
            .check_sealed(&id, 0, chain, true)
            .is_err()
    );
    assert!(
        bound(&"cd".repeat(32), 0, chain, true)
            .check_sealed(&id, 0, chain, true)
            .is_err()
    );
    bound(&id, 0, chain, false)
        .check_sealed(&id, 0, chain, false)
        .unwrap();
}
#[test]
fn bound_scope_refuses_incomplete_or_noncanonical_fields() {
    assert!(
        RequestScope::from_fields(None, None, None, None, None)
            .unwrap()
            .is_none()
    );
    let id = "ab".repeat(32);
    let chain = tenrai_primitives::Hash384([7; 48]).to_hex();
    for (request, identity, account, expected) in [
        (None, Some(id.clone()), Some(0), Some(chain.clone())),
        (Some(""), Some(id.clone()), Some(0), Some(chain.clone())),
        (Some("bound"), None, Some(0), Some(chain.clone())),
        (Some("bound"), Some(id.clone()), None, Some(chain.clone())),
        (Some("bound"), Some(id.clone()), Some(0), None),
        (
            Some("bound"),
            Some(id.to_uppercase()),
            Some(0),
            Some(chain.clone()),
        ),
        (
            Some("bound"),
            Some(id.clone()),
            Some(0),
            Some("ff".repeat(48).to_uppercase()),
        ),
    ] {
        assert!(
            RequestScope::from_fields(request, identity, account, expected, Some(true)).is_err()
        );
    }
}
