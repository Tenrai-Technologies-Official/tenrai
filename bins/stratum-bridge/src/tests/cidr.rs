use super::*;

fn ip(text: &str) -> IpAddr {
    text.parse().unwrap()
}

#[test]
fn ranges_match_their_network_only() {
    let lan: IpRange = "192.168.1.0/24".parse().unwrap();
    assert!(lan.contains(ip("192.168.1.77")));
    assert!(!lan.contains(ip("192.168.2.1")));
    assert!(lan.contains(ip("::ffff:192.168.1.5")));
    assert_eq!(lan.to_string(), "192.168.1.0/24");

    let host: IpRange = "10.0.0.7".parse().unwrap();
    assert!(host.contains(ip("10.0.0.7")) && !host.contains(ip("10.0.0.8")));

    let v6: IpRange = "2001:db8::/32".parse().unwrap();
    assert!(v6.contains(ip("2001:db8:1::1")) && !v6.contains(ip("2001:db9::1")));
    assert!(!v6.contains(ip("192.168.1.1")));

    let everyone: IpRange = "0.0.0.0/0".parse().unwrap();
    assert!(everyone.contains(ip("8.8.8.8")));
}

#[test]
fn bad_ranges_are_refused() {
    for text in [
        "",
        "192.168.1.0/33",
        "fe80::/129",
        "host.example",
        "10.0.0.0/x",
    ] {
        assert!(text.parse::<IpRange>().is_err(), "{text}");
    }
}

#[test]
fn ipv6_clients_are_counted_per_64_block() {
    assert_eq!(
        client_key(ip("2001:db8:1:2:aaaa::1")),
        client_key(ip("2001:db8:1:2:bbbb::9"))
    );
    assert_ne!(
        client_key(ip("2001:db8:1:2::1")),
        client_key(ip("2001:db8:1:3::1"))
    );
    assert_eq!(client_key(ip("::ffff:10.1.2.3")), ip("10.1.2.3"));
}
