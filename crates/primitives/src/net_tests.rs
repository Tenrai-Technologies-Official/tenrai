use super::*;

#[test]
fn an_ip_alone_takes_the_default_port() {
    assert_eq!(
        bind_address("0.0.0.0", 28_700),
        "0.0.0.0:28700".parse().ok()
    );
    assert_eq!(bind_address("0.0.0.0:9", 28_700), "0.0.0.0:9".parse().ok());
    assert_eq!(bind_address("::", 28_700), "[::]:28700".parse().ok());
    assert_eq!(bind_address("[::1]", 28_700), "[::1]:28700".parse().ok());
    assert_eq!(bind_address("[::1]:9", 28_700), "[::1]:9".parse().ok());
    assert_eq!(bind_address("node.example", 28_700), None);
    assert_eq!(bind_address("0.0.0.0:0", 28_700), None);
}

#[test]
fn a_name_is_a_host_and_a_malformed_address_is_not() {
    assert_eq!(
        host_port("node.example", 28_700),
        Some((Host::Name("node.example"), 28_700))
    );
    assert_eq!(
        host_port("node.example:9", 28_700),
        Some((Host::Name("node.example"), 9))
    );
    assert_eq!(
        host_port("localhost", 28_700),
        Some((Host::Name("localhost"), 28_700))
    );
    for malformed in [
        "",
        "999.1.1.1",
        "1.2.3",
        "node..example",
        "-node.example",
        "node.example:0",
        "node.example:70000",
        "node.example:port",
        "http://node.example",
        "node example",
        "/ip4/1.2.3.4/tcp/9",
    ] {
        assert_eq!(host_port(malformed, 28_700), None, "{malformed}");
    }
}

#[test]
fn a_host_alone_is_plain_http_on_the_default_port() {
    assert_eq!(http_origin("127.0.0.1", 28_702), "http://127.0.0.1:28702");
    assert_eq!(http_origin(" localhost:9 ", 28_702), "http://localhost:9");
    assert_eq!(http_origin("::1", 28_701), "http://[::1]:28701");
    assert_eq!(
        http_origin("https://node.example", 28_701),
        "https://node.example"
    );
    assert_eq!(http_origin("node example", 28_701), "node example");
}
