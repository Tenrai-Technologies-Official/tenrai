use super::*;

fn policy() -> BanPolicy {
    BanPolicy {
        duration: Duration::from_secs(600),
        invalid_percent: 50,
        check_shares: 20,
        strikes: 3,
    }
}

fn ip(text: &str) -> IpAddr {
    text.parse().unwrap()
}

#[test]
fn strikes_ban_an_address_and_its_ipv6_block() {
    let bans = Bans::new(Some(policy()));
    let rig = ip("2001:db8::1");
    assert!(!bans.strike(rig, "wrong password"));
    assert!(!bans.strike(rig, "wrong password"));
    assert!(bans.strike(rig, "wrong password"));
    assert!(bans.is_banned(ip("2001:db8::2")));
    assert!(!bans.is_banned(ip("2001:db8:0:1::1")));
    assert_eq!(bans.active(), 1);
}

#[test]
fn nothing_is_banned_without_a_policy_or_on_loopback() {
    let off = Bans::new(None);
    for _ in 0..10 {
        assert!(!off.strike(ip("203.0.113.9"), "junk"));
    }
    assert!(!off.is_banned(ip("203.0.113.9")));

    let on = Bans::new(Some(policy()));
    assert!(!on.ban(ip("127.0.0.1"), "junk"));
    assert!(!on.ban(ip("::ffff:127.0.0.1"), "junk"));
    assert!(!on.is_banned(ip("127.0.0.1")));
}

#[test]
fn a_batch_with_too_many_invalid_shares_bans_early() {
    let policy = policy();
    let mut judge = ShareJudge::default();
    for _ in 0..9 {
        assert!(judge.record(false, &policy).is_none());
    }
    assert_eq!(
        judge.record(false, &policy).as_deref(),
        Some("10 of 10 shares invalid")
    );
}

#[test]
fn an_honest_miner_with_rare_errors_is_never_banned() {
    let policy = policy();
    let mut judge = ShareJudge::default();
    for share in 0..10_000 {
        assert!(judge.record(share % 5 != 0, &policy).is_none());
    }
}
