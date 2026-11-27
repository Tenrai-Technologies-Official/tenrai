use super::*;

fn id_of(number: u64) -> Hash384 {
    tenrai_primitives::sha384_domain_hash(b"earlier nodes test", &[&number.to_be_bytes()])
}

#[test]
fn every_node_put_in_is_held_and_few_others_are_named() {
    // Test the filter at its nominal capacity of eight bits per node first.
    // Packages normally reserve space for about twice their actual node count.
    let mut held = EarlierNodes::for_nodes(100_000);
    (0..100_000).for_each(|number| held.insert(id_of(number)));
    assert!((0..100_000).all(|number| held.may_hold(id_of(number))));
    let wrong = (100_000..200_000)
        .filter(|number| held.may_hold(id_of(*number)))
        .count();
    assert!(wrong < 3_000, "{wrong} of 100,000 named wrongly");

    let mut roomy = EarlierNodes::for_nodes(200_000);
    (0..100_000).for_each(|number| roomy.insert(id_of(number)));
    let wrong = (100_000..200_000)
        .filter(|number| roomy.may_hold(id_of(*number)))
        .count();
    assert!(wrong < 500, "{wrong} of 100,000 named wrongly");
}

#[test]
fn more_nodes_than_it_was_made_for_still_never_miss_one() {
    let mut held = EarlierNodes::for_nodes(1_000);
    (0..20_000).for_each(|number| held.insert(id_of(number)));
    assert!((0..20_000).all(|number| held.may_hold(id_of(number))));
}

#[test]
fn its_size_has_a_bound() {
    assert_eq!(EarlierNodes::for_nodes(0).bytes(), 8);
    assert_eq!(EarlierNodes::for_nodes(u64::MAX).bytes(), 64 << 20);
    assert_eq!(EarlierNodes::for_nodes(1_000_000).bytes(), 1_000_000);
}
