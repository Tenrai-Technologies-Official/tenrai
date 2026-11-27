use super::*;

#[test]
fn every_menu_entry_has_its_own_number_and_a_way_back() {
    for menu in [START, MAIN, STAKING, TOOLS] {
        let mut keys = menu.iter().map(|(key, _)| *key).collect::<Vec<_>>();
        assert!(keys.contains(&"0"));
        keys.sort_unstable();
        keys.dedup();
        assert_eq!(keys.len(), menu.len());
    }
}

#[test]
fn staking_menu_exposes_the_manual_heartbeat_recovery_path() {
    assert!(STAKING.iter().any(|(key, _)| *key == "12"));
    assert!(STAKING.iter().any(|(key, _)| *key == "13"));
}

#[test]
fn yes_and_no_accept_short_answers_and_the_default() {
    assert_eq!(prompt::answer("", true), Some(true));
    assert_eq!(prompt::answer("", false), Some(false));
    assert_eq!(prompt::answer("Y", false), Some(true));
    assert_eq!(prompt::answer("no", true), Some(false));
    assert_eq!(prompt::answer("maybe", true), None);
}
