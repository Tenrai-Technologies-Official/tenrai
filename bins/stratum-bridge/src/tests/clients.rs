use super::*;
use tenrai_mining::stratum::ShareDifficulty;

const LIMITS: ClientLimits = ClientLimits {
    total: 16,
    per_ip: 4,
};

fn admission() -> Arc<ClientAdmission> {
    ClientAdmission::new(LIMITS, &ShareDifficulty::from_u64(20)).unwrap()
}

fn ip(text: &str) -> IpAddr {
    text.parse().unwrap()
}

#[test]
fn each_connection_gets_its_own_prefix() {
    let admission = admission();
    let first = admission.try_admit(ip("10.0.0.1")).unwrap();
    let second = admission.try_admit(ip("10.0.0.2")).unwrap();
    assert_ne!(first.prefix(), second.prefix());
    assert_eq!(admission.connections(), 2);
}

#[test]
fn one_address_cannot_exhaust_the_listener() {
    let admission = admission();
    let leases = (0..LIMITS.per_ip)
        .map(|_| admission.try_admit(ip("10.0.0.1")).unwrap())
        .collect::<Vec<_>>();
    assert_eq!(
        admission.try_admit(ip("10.0.0.1")).err(),
        Some(Refusal::PerIp)
    );
    assert!(admission.try_admit(ip("10.0.0.2")).is_ok());
    drop(leases);
    assert_eq!(admission.connections(), 0);
}

#[test]
fn an_ipv6_host_counts_as_one_client_per_64_block() {
    let admission = admission();
    let _leases = (0..LIMITS.per_ip)
        .map(|index| {
            admission
                .try_admit(ip(&format!("2001:db8::{index}")))
                .unwrap()
        })
        .collect::<Vec<_>>();
    assert_eq!(
        admission.try_admit(ip("2001:db8::ffff")).err(),
        Some(Refusal::PerIp)
    );
}

#[test]
fn reconnecting_in_a_loop_is_slowed_down() {
    let admission = admission();
    for _ in 0..LIMITS.per_ip {
        drop(admission.try_admit(ip("10.0.0.1")).unwrap());
    }
    assert_eq!(
        admission.try_admit(ip("10.0.0.1")).err(),
        Some(Refusal::TooFast)
    );
    assert!(admission.try_admit(ip("10.0.0.2")).is_ok());
}

#[test]
fn a_full_bridge_refuses_new_miners() {
    let admission = ClientAdmission::new(
        ClientLimits {
            total: 2,
            per_ip: 2,
        },
        &ShareDifficulty::from_u64(20),
    )
    .unwrap();
    let _first = admission.try_admit(ip("10.0.0.1")).unwrap();
    let _second = admission.try_admit(ip("10.0.0.2")).unwrap();
    assert_eq!(
        admission.try_admit(ip("10.0.0.3")).err(),
        Some(Refusal::Full)
    );
}

#[test]
fn a_released_prefix_is_reused() {
    let admission = admission();
    let prefix = admission.try_admit(ip("10.0.0.1")).unwrap().prefix();
    assert_eq!(
        admission.try_admit(ip("10.0.0.2")).unwrap().prefix(),
        prefix
    );
}

#[test]
fn the_verification_budget_refills_only_from_valid_work() {
    let admission = ClientAdmission::new(LIMITS, &ShareDifficulty::from_u64(1)).unwrap();
    let rig = ip("10.0.0.1");
    let burst = SESSION_SHARE_BURST * LIMITS.per_ip;
    for _ in 0..burst {
        assert!(admission.take_verification(rig));
    }
    assert!(!admission.take_verification(rig));
    admission.refund_verification(rig);
    assert!(admission.take_verification(rig));
    assert!(admission.take_verification(ip("10.0.0.2")));
}

#[test]
fn limits_the_nonce_prefix_cannot_hold_are_refused() {
    let rate = ShareDifficulty::from_u64(20);
    let limits = |total, per_ip| ClientLimits { total, per_ip };
    assert!(ClientAdmission::new(limits(65_536, 64), &rate).is_some());
    assert!(ClientAdmission::new(limits(65_537, 64), &rate).is_none());
    assert!(ClientAdmission::new(limits(0, 1), &rate).is_none());
}

#[test]
fn checking_real_work_spends_session_and_ip_capacity_even_after_refunds() {
    let admission = admission();
    let rig = ip("10.0.0.1");
    for _ in 0..LIMITS.per_ip {
        let mut session = admission.session_checks();
        for _ in 0..CHECK_BURST {
            assert!(admission.take_check(rig, &mut session));
            admission.refund_verification(rig);
        }
        assert!(!admission.take_check(rig, &mut session));
    }
    let mut session = admission.session_checks();
    assert!(!admission.take_check(rig, &mut session));
    assert!(admission.take_check(ip("10.0.0.2"), &mut session));
}
