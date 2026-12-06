use super::*;
use crate::rocks::state_release::PrecheckedState;
use std::sync::Arc;

#[test]
fn an_install_waits_for_the_check_of_its_own_state_while_it_runs() {
    use std::time::{Duration, Instant};
    let path = test_directory("precheck-wait");
    let identity =
        StoreIdentity::new(Hash384([1; 48]), Hash384([2; 48]), Hash384([3; 48])).unwrap();
    let store = TraiDagStore::open(&path, identity).unwrap();
    let history = &store.state_history;
    let after = vec![2; 8];
    let writes: Arc<[StateWrite]> = [StateWrite::new(Hash384([7; 48]), vec![1])].into();
    let pause = Duration::from_millis(50);
    let patience = Duration::from_secs(10);

    let head = vec![1; 8];
    std::thread::scope(|scope| {
        let running = history
            .begin_precheck(&head, &after, writes.clone())
            .expect("no install asked");
        assert!(
            history
                .begin_precheck(&head, &after, writes.clone())
                .is_none()
        );
        scope.spawn(move || {
            std::thread::sleep(pause);
            running.finish(PrecheckedState::new(None, None));
        });
        let started = Instant::now();
        assert!(
            history
                .take_prechecked(&head, &after, &writes, patience)
                .is_some()
        );
        assert!(started.elapsed() >= pause);
    });
    assert!(!history.holds_prechecked(), "the install took the check");
    assert!(
        history
            .begin_precheck(&head, &after, writes.clone())
            .is_none()
    );

    // Dropping the precheck lets the install continue.
    let head = vec![5; 8];
    std::thread::scope(|scope| {
        let running = history
            .begin_precheck(&head, &after, writes.clone())
            .expect("no install asked");
        scope.spawn(move || {
            std::thread::sleep(pause);
            drop(running);
        });
        let started = Instant::now();
        assert!(
            history
                .take_prechecked(&head, &after, &writes, patience)
                .is_none()
        );
        assert!(started.elapsed() >= pause && started.elapsed() < patience);
    });

    let head = vec![6; 8];
    history
        .begin_precheck(&[4; 8], &after, writes.clone())
        .expect("no install asked")
        .finish(PrecheckedState::new(None, None));
    let other = history
        .begin_precheck(&[3; 8], &after, writes.clone())
        .expect("no install asked");
    let started = Instant::now();
    assert!(
        history
            .take_prechecked(&head, &after, &writes, patience)
            .is_none()
    );
    assert!(started.elapsed() < Duration::from_secs(1));
    assert!(
        !history.holds_prechecked(),
        "a result for another state is dropped"
    );
    drop(other);
    drop(store);
    remove_test_directory(path);
}

#[test]
fn an_install_only_reuses_prechecks_of_identical_writes() {
    let path = test_directory("precheck-writes");
    let identity =
        StoreIdentity::new(Hash384([1; 48]), Hash384([2; 48]), Hash384([3; 48])).unwrap();
    let store = TraiDagStore::open(&path, identity).unwrap();
    let history = &store.state_history;
    let id = Hash384([7; 48]);
    let writes = [StateWrite::new(id, vec![1])];
    let different = [StateWrite::new(id, vec![2])];
    let wait = std::time::Duration::from_secs(10);

    for (head, requested, matches) in [([1; 8], &writes, true), ([2; 8], &different, false)] {
        let after = [3; 8];
        let running = history
            .begin_precheck(&head, &after, writes.as_slice().into())
            .unwrap();
        running.finish(PrecheckedState::new(None, None));
        assert_eq!(
            history
                .take_prechecked(&head, &after, requested, wait)
                .is_some(),
            matches
        );
    }

    drop(store);
    remove_test_directory(path);
}
