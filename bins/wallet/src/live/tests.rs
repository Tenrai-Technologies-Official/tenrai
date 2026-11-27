use super::payments::ripe;
use super::*;

#[test]
fn only_broken_trust_ends_a_watch() {
    assert!(breaks_trust(&ServiceError::Signature.into()));
    assert!(breaks_trust(&ServiceError::Stranger.into()));
    assert!(breaks_trust(
        &AccountError::Service(ServiceError::Unsigned("x-tenrai-signature")).into()
    ));
    assert!(breaks_trust(
        &anyhow::Error::from(ServiceError::Identity).context("while reading")
    ));
    let busy = ServiceError::Refused {
        status: 503,
        message: "busy".to_owned(),
        authenticated: false,
        retry_after: None,
        reason: None,
    };
    assert!(!breaks_trust(&busy.into()));
    assert!(!breaks_trust(
        &ServiceError::Unreachable("reset".to_owned()).into()
    ));
    assert!(!breaks_trust(&anyhow::anyhow!("socket closed")));
}

#[test]
fn a_payment_is_reported_once_it_has_the_wanted_confirmations() {
    let mut maturing = vec![
        (10, Doc::new().put("transaction", "a")),
        (12, Doc::new().put("transaction", "b")),
    ];
    assert!(ripe(&mut maturing, 11, 3).is_empty());
    let ready = ripe(&mut maturing, 12, 3);
    assert_eq!(ready.len(), 1);
    assert_eq!(ready[0].0, 3);
    assert_eq!(maturing.len(), 1);
    let late = ripe(&mut maturing, 30, 3);
    assert_eq!(late[0].0, 19);
    assert!(maturing.is_empty());
}

#[test]
fn removal_reasons_use_the_api_names() {
    assert_eq!(reason_name(MempoolRemovalReason::Evicted), "evicted");
    assert_eq!(reason_name(MempoolRemovalReason::Conflict), "conflict");
}

#[test]
fn a_refused_subscription_keeps_backing_off_and_a_closed_socket_starts_over() {
    assert_eq!(attempts_after(&Exit::Refused, 3), 3);
    assert_eq!(attempts_after(&Exit::Closed, 3), 0);
}
