use super::*;

fn id(marker: u8) -> Hash384 {
    Hash384([marker; 48])
}

#[test]
fn a_block_replaces_the_tips_it_names() {
    let mut tips = WorkTips::default();
    assert!(
        tips.parents(10, 96).ids().is_empty(),
        "parentless is the only candidate"
    );
    tips.accept(id(2), 10, &[]);
    tips.accept(id(1), 10, &[]);
    assert_eq!(tips.parents(10, 96).ids(), [id(1), id(2)]);
    tips.accept(id(3), 11, &[id(1), id(2)]);
    assert_eq!(tips.parents(11, 96).ids(), [id(3)]);
}

#[test]
fn only_the_newest_blocks_stay_tips_and_in_canonical_order() {
    let mut tips = WorkTips::default();
    for marker in (0..=MAX_PARENTS as u8).rev() {
        tips.accept(id(marker), 5, &[]);
    }
    let parents = tips.parents(5, 96);
    assert_eq!(parents.ids().len(), MAX_PARENTS);
    assert!(!parents.ids().contains(&id(MAX_PARENTS as u8)));
    assert!(parents.ids().windows(2).all(|pair| pair[0] < pair[1]));
}

#[test]
fn tips_outside_the_registration_window_are_dropped() {
    let mut tips = WorkTips::default();
    tips.accept(id(1), 10, &[]);
    tips.accept(id(2), 50, &[]);
    assert_eq!(tips.parents(106, 96).ids(), [id(1), id(2)]);
    assert_eq!(tips.parents(107, 96).ids(), [id(2)]);
    assert!(tips.parents(200, 96).ids().is_empty());
}
