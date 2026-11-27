use super::*;

fn id(index: u64) -> Hash384 {
    tenrai_primitives::sha384_domain_hash(b"TRAI_PENDING_RELEASE_TEST", &[&index.to_be_bytes()])
}

#[test]
fn every_inserted_id_is_found_until_its_height_is_forgotten() {
    let mut pending = PendingReleases::default();
    for height in 0..100_u64 {
        let ids = (height * 1_000..height * 1_000 + 1_000)
            .map(id)
            .collect::<Vec<_>>();
        pending.insert(height, &ids);
    }
    assert!((0..100_000).map(id).all(|id| pending.may_contain(&id)));
    pending.forget_below(64);
    assert!((64_000..100_000).map(id).all(|id| pending.may_contain(&id)));
    let wrong = (1_000_000..1_100_000)
        .map(id)
        .filter(|id| pending.may_contain(id))
        .count();
    assert!(wrong < 2_000, "{wrong} of 100000 others look pending");
}
