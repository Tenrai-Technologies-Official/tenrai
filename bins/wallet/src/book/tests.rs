use super::*;
use std::sync::atomic::{AtomicU64, Ordering};

static NEXT: AtomicU64 = AtomicU64::new(0);

fn temp() -> PathBuf {
    let serial = NEXT.fetch_add(1, Ordering::Relaxed);
    std::env::temp_dir().join(format!("tenrai-book-{}-{serial}.json", std::process::id()))
}

#[test]
fn issued_addresses_and_labels_survive_a_reload() {
    let path = temp();
    let mut book = Book::load(&path).unwrap();
    assert_eq!(book.issued(0), None);
    book.issue(0, 4, Some("customer 17".to_owned()));
    book.issue(0, 2, None);
    book.issue(3, 0, None);
    book.save().unwrap();

    let reloaded = Book::load(&path).unwrap();
    assert_eq!(reloaded.issued(0), Some(4));
    assert_eq!(reloaded.issued(3), Some(0));
    assert_eq!(reloaded.label(0, 4), Some("customer 17"));
    assert_eq!(reloaded.label(0, 2), None);
    let _ = std::fs::remove_file(path);
}

#[test]
fn the_first_scan_goes_deep_and_later_ones_start_past_what_it_found() {
    let path = temp();
    let mut book = Book::load(&path).unwrap();
    let first = Scan {
        receive: None,
        change: None,
        gap: RESTORE_GAP_LIMIT,
    };
    assert_eq!(book.scan(0), first);
    assert!(book.record_scan(0, Some(57), None));
    assert!(!book.record_scan(0, Some(12), None));
    book.issue(0, 70, None);
    book.save().unwrap();

    let reloaded = Book::load(&path).unwrap();
    let later = Scan {
        receive: Some(70),
        change: None,
        gap: GAP_LIMIT,
    };
    assert_eq!(reloaded.scan(0), later);
    assert_eq!(reloaded.scan(1), first);
    let _ = std::fs::remove_file(path);
}

#[test]
fn the_address_mode_is_kept_per_account() {
    let path = temp();
    let mut book = Book::load(&path).unwrap();
    assert!(!book.fresh_addresses(0));
    book.set_fresh_addresses(2, true);
    book.save().unwrap();
    let reloaded = Book::load(&path).unwrap();
    assert!(reloaded.fresh_addresses(2));
    assert!(!reloaded.fresh_addresses(0));
    let _ = std::fs::remove_file(path);
}

#[test]
fn a_label_can_be_changed_and_removed() {
    let mut book = Book::load(&temp()).unwrap();
    book.set_label(1, 9, Some("shop".to_owned()));
    assert_eq!(book.label(1, 9), Some("shop"));
    book.set_label(1, 9, None);
    assert_eq!(book.label(1, 9), None);
    assert_eq!(book.issued(1), None);
}

#[test]
fn labels_are_short_printable_text() {
    assert!(check_label("order 42").is_ok());
    assert!(check_label("").is_err());
    assert!(check_label("   ").is_err());
    assert!(check_label("a\nb").is_err());
    assert!(check_label("a\u{202e}b").is_err());
    assert!(check_label(&"x".repeat(65)).is_err());
}

#[test]
fn a_foreign_file_is_refused() {
    let path = temp();
    std::fs::write(&path, b"{\"format\":2,\"accounts\":{}}").unwrap();
    assert!(Book::load(&path).is_err());
    std::fs::write(
        &path,
        b"{\"format\":1,\"accounts\":{\"0\":{\"issued\":1,\"labels\":{\"1\":\"a\\u0007\"}}}}",
    )
    .unwrap();
    assert!(Book::load(&path).is_err());
    let _ = std::fs::remove_file(path);
}
