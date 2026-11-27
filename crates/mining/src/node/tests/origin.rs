use super::*;

#[test]
fn local_nodes_may_use_plain_http() {
    assert_eq!(
        node_url("http://127.0.0.1:28702").unwrap().as_str(),
        "http://127.0.0.1:28702/"
    );
    assert!(node_url("http://localhost:28702/").is_ok());
    assert!(node_url("http://[::1]:28702").is_ok());
}

#[test]
fn remote_or_decorated_urls_are_refused() {
    assert!(node_url("http://node.example").is_err());
    assert!(node_url("https://node.example/path").is_err());
    assert!(node_url("https://user:pass@node.example").is_err());
    assert!(node_url("https://node.example/?q=1").is_err());
    assert!(node_url("ftp://127.0.0.1").is_err());
    assert!(node_url("https://node.example").is_ok());
}

#[test]
fn endpoints_join_onto_the_origin() {
    let node = node_url("http://127.0.0.1:28702").unwrap();
    assert_eq!(
        endpoint(&node, "v1/mining/templates").as_str(),
        "http://127.0.0.1:28702/v1/mining/templates"
    );
}
