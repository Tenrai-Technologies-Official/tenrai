use super::*;

#[test]
fn empty_root_is_distinct_from_one_empty_item() {
    let empty_tree = collection_root(PARENTS_COLLECTION_DOMAIN, &[]).unwrap();
    let empty_item = collection_root(PARENTS_COLLECTION_DOMAIN, &[b"" as &[u8]]).unwrap();
    assert_ne!(empty_tree, empty_item);
}

#[test]
fn order_count_and_domain_are_committed() {
    let ordered = collection_root(PARENTS_COLLECTION_DOMAIN, &[b"a", b"b", b"c"]).unwrap();
    assert_eq!(
        ordered.to_hex(),
        "abb85a261554d17c7bcce9ee911f7101cd423d53eae3f66c5fadab0f46a34065f79641393298d30af4f0749430a77caa"
    );
    assert_ne!(
        ordered,
        collection_root(PARENTS_COLLECTION_DOMAIN, &[b"a", b"c", b"b"]).unwrap()
    );
    assert_ne!(
        ordered,
        collection_root(PARENTS_COLLECTION_DOMAIN, &[b"a", b"b", b"c", b""]).unwrap()
    );
    assert_ne!(
        ordered,
        collection_root(PAYLOAD_COLLECTION_DOMAIN, &[b"a", b"b", b"c"]).unwrap()
    );
}
