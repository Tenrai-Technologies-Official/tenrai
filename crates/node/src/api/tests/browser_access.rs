use super::*;

fn headers(origin: Option<&str>) -> HeaderMap {
    let mut headers = HeaderMap::new();
    if let Some(origin) = origin {
        headers.insert(header::ORIGIN, origin.parse().unwrap());
    }
    headers
}

#[test]
fn browser_access_defaults_to_no_web_pages() {
    let access = BrowserAccess::default();
    assert!(access.permits(&headers(None)));
    assert!(!access.permits(&headers(Some("https://wallet.example"))));
    assert!(access.is_empty());
}

#[test]
fn origins_are_normalized_and_deduplicated() {
    let access = BrowserAccess::from_origins(vec![
        "https://Wallet.Example:443/".into(),
        "https://wallet.example".into(),
    ])
    .unwrap();

    assert!(access.permits(&headers(None)));
    assert!(access.permits(&headers(Some("https://wallet.example"))));
    assert!(!access.permits(&headers(Some("https://other.example"))));
    assert!(!access.is_empty());
}

#[test]
fn origins_reject_wildcards_and_non_origins() {
    assert!(matches!(
        BrowserAccess::from_origins(vec!["*".into()]),
        Err(BrowserAccessError::Wildcard)
    ));
    assert!(matches!(
        BrowserAccess::from_origins(vec!["https://wallet.example/path".into()]),
        Err(BrowserAccessError::Invalid)
    ));
    assert!(matches!(
        BrowserAccess::from_origins(vec!["file:///wallet".into()]),
        Err(BrowserAccessError::Invalid)
    ));
}
