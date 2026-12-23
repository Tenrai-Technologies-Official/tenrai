use super::*;
use axum::{Router, body::Body, http::Request, routing::get};
use tower::ServiceExt;

#[test]
fn a_client_cannot_exceed_its_burst() {
    let limiter = RequestRateLimiter::new(1, 2, 2);
    let client: IpAddr = "192.0.2.1".parse().unwrap();
    let now = Instant::now();

    assert!(limiter.allow_at(client, now));
    assert!(limiter.allow_at(client, now));
    assert!(!limiter.allow_at(client, now));
    assert!(limiter.allow_at("192.0.2.2".parse().unwrap(), now));
}

#[test]
fn ipv6_privacy_addresses_share_one_budget_per_prefix() {
    let limiter = RequestRateLimiter::new(1, 1, 4);
    let now = Instant::now();
    let first: IpAddr = "2001:db8:2:3::1".parse().unwrap();
    let same_prefix: IpAddr = "2001:db8:2:3:ffff::2".parse().unwrap();
    let other_prefix: IpAddr = "2001:db8:2:4::1".parse().unwrap();

    assert!(limiter.allow_at(first, now));
    assert!(!limiter.allow_at(same_prefix, now));
    assert!(limiter.allow_at(other_prefix, now));
}

#[test]
fn ipv4_mapped_addresses_use_the_ipv4_bucket() {
    let v4: IpAddr = "192.0.2.7".parse().unwrap();
    let mapped: IpAddr = "::ffff:192.0.2.7".parse().unwrap();

    assert_eq!(client_key(v4), client_key(mapped));
}

#[test]
fn a_full_table_replaces_the_oldest_client() {
    let limiter = RequestRateLimiter::new(1, 1, 2);
    let now = Instant::now();
    let first: IpAddr = "192.0.2.1".parse().unwrap();
    let second: IpAddr = "192.0.2.2".parse().unwrap();
    let third: IpAddr = "192.0.2.3".parse().unwrap();

    assert!(limiter.allow_at(first, now));
    assert!(limiter.allow_at(second, now + Duration::from_millis(1)));
    assert!(limiter.allow_at(third, now + Duration::from_millis(2)));
    assert!(limiter.allow_at(first, now + Duration::from_millis(3)));
}

#[test]
fn stream_slots_are_released_when_the_socket_closes() {
    let limiter = StreamLimiter::new(2);
    let client: IpAddr = "192.0.2.1".parse().unwrap();
    let first = limiter.try_acquire(client).unwrap();
    let second = limiter.try_acquire(client).unwrap();
    assert!(limiter.try_acquire(client).is_none());
    assert!(limiter.try_acquire("192.0.2.2".parse().unwrap()).is_some());
    drop(first);
    assert!(limiter.try_acquire(client).is_some());
    drop(second);
}

#[test]
fn stream_slots_group_ipv6_privacy_addresses() {
    let limiter = StreamLimiter::new(1);
    let first: IpAddr = "2001:db8:4:5::1".parse().unwrap();
    let same_prefix: IpAddr = "2001:db8:4:5:abcd::2".parse().unwrap();

    let lease = limiter.try_acquire(first).unwrap();
    assert!(limiter.try_acquire(same_prefix).is_none());
    drop(lease);
    assert!(limiter.try_acquire(same_prefix).is_some());
}

#[tokio::test]
async fn middleware_returns_a_bounded_rate_error() {
    let limiter = RequestRateLimiter::new(1, 1, 1);
    let router = Router::new()
        .route("/v1/ok", get(|| async { "ok" }))
        .layer(axum::middleware::from_fn_with_state(limiter, enforce));
    let peer = ConnectInfo("192.0.2.1:9000".parse::<std::net::SocketAddr>().unwrap());

    for expected in [
        axum::http::StatusCode::OK,
        axum::http::StatusCode::TOO_MANY_REQUESTS,
    ] {
        let mut request = Request::get("/v1/ok").body(Body::empty()).unwrap();
        request.extensions_mut().insert(peer);
        assert_eq!(
            router.clone().oneshot(request).await.unwrap().status(),
            expected
        );
    }
}

#[test]
fn private_submissions_have_a_separate_bounded_burst() {
    let shared = RequestRateLimiter::new(50, 100, 8);
    let writes = shared.private_submissions(4);
    let client = "192.0.2.1".parse().unwrap();
    let now = Instant::now();
    for _ in 0..8 {
        assert!(writes.allow_at(client, now));
    }
    assert!(!writes.allow_at(client, now));
    assert!(shared.allow_at(client, now));
    assert!(writes.allow_at(client, now + Duration::from_millis(250)));
}

#[test]
fn a_gateway_can_raise_the_private_rate_within_the_http_limit() {
    let shared = RequestRateLimiter::new(50, 100, 8);
    let writes = shared.private_submissions(16);
    let client = "192.0.2.1".parse().unwrap();
    let now = Instant::now();
    for _ in 0..32 {
        assert!(writes.allow_at(client, now));
    }
    assert!(!writes.allow_at(client, now));
    let capped = shared.private_submissions(80);
    for _ in 0..100 {
        assert!(capped.allow_at(client, now));
    }
    assert!(!capped.allow_at(client, now));
}
