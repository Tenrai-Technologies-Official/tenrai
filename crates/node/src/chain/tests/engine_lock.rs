use super::*;
use std::sync::Arc;
use std::sync::atomic::AtomicBool;
use std::time::{Duration, Instant};

#[test]
fn readers_and_writers_take_it_as_a_plain_lock() {
    for install_turn in [false, true] {
        plain_lock(EngineLock::with_install_turn(1_u64, install_turn));
    }
}

fn plain_lock(lock: EngineLock<u64>) {
    *lock.write().unwrap() += 1;
    assert_eq!(*lock.read().unwrap(), 2);
    {
        let first = lock.read().unwrap();
        let second = lock.try_read().unwrap();
        assert_eq!((*first, *second), (2, 2));
        assert!(matches!(lock.try_write(), Err(TryLockError::WouldBlock)));
    }
    *lock.try_write().unwrap() += 1;
    *lock.write_first().unwrap() += 1;
    assert_eq!(*lock.read().unwrap(), 4);
}

#[test]
fn the_turn_is_off_by_default() {
    assert!(!EngineLock::new(0_u8).install_turn);
}

#[test]
fn a_writer_that_goes_first_is_not_kept_out_by_one_that_takes_the_lock_again_and_again() {
    let lock = Arc::new(EngineLock::with_install_turn(0_u64, true));
    let stop = Arc::new(AtomicBool::new(false));
    // Admissions: one thread that lets go of the lock and takes it again at once.
    let admitting = {
        let (lock, stop) = (Arc::clone(&lock), Arc::clone(&stop));
        std::thread::spawn(move || {
            while !stop.load(Ordering::Acquire) {
                let mut value = lock.write().unwrap();
                *value += 1;
                std::thread::sleep(Duration::from_micros(200));
            }
        })
    };
    std::thread::sleep(Duration::from_millis(20));
    let mut longest = Duration::ZERO;
    for _ in 0..50 {
        let asked = Instant::now();
        let value = lock.write_first().unwrap();
        longest = longest.max(asked.elapsed());
        drop(value);
        std::thread::sleep(Duration::from_millis(2));
    }
    stop.store(true, Ordering::Release);
    admitting.join().unwrap();
    assert!(*lock.read().unwrap() > 0, "the admissions ran meanwhile");
    assert!(
        longest < Duration::from_millis(100),
        "the install waited {longest:?} for its turn"
    );
}

#[test]
fn while_a_writer_waits_to_go_first_the_others_wait_behind_it() {
    let lock = Arc::new(EngineLock::with_install_turn(0_u64, true));
    let held = lock.read().unwrap();
    let installing = {
        let lock = Arc::clone(&lock);
        std::thread::spawn(move || {
            *lock.write_first().unwrap() = 1;
        })
    };
    // New readers queue behind an install that is waiting for a reader.
    let waiting = Instant::now();
    while lock.first.load(Ordering::Acquire) == 0 {
        assert!(
            waiting.elapsed() < Duration::from_secs(10),
            "the install never asked"
        );
        std::thread::yield_now();
    }
    assert!(matches!(lock.try_read(), Err(TryLockError::WouldBlock)));
    assert!(matches!(lock.try_write(), Err(TryLockError::WouldBlock)));
    let behind = {
        let lock = Arc::clone(&lock);
        std::thread::spawn(move || *lock.read().unwrap())
    };
    drop(held);
    installing.join().unwrap();
    assert_eq!(
        behind.join().unwrap(),
        1,
        "the reader behind it saw the install"
    );
}

#[test]
fn an_install_shows_while_it_waits_for_the_lock_and_while_it_holds_it() {
    for install_turn in [false, true] {
        let lock = Arc::new(EngineLock::with_install_turn(0_u64, install_turn));
        assert!(!lock.installing());
        let reader = lock.read().unwrap();
        let (taken_tx, taken_rx) = std::sync::mpsc::channel();
        let (release_tx, release_rx) = std::sync::mpsc::channel::<()>();
        let install = {
            let lock = Arc::clone(&lock);
            std::thread::spawn(move || {
                let mut value = lock.write_first().unwrap();
                *value = 1;
                taken_tx.send(()).unwrap();
                release_rx.recv().unwrap();
            })
        };
        let asked = Instant::now();
        while !lock.installing() {
            assert!(
                asked.elapsed() < Duration::from_secs(10),
                "the install never asked"
            );
            std::thread::yield_now();
        }
        drop(reader);
        taken_rx.recv().unwrap();
        assert!(lock.installing(), "the install holds the lock");
        release_tx.send(()).unwrap();
        install.join().unwrap();
        assert!(!lock.installing());
        assert_eq!(*lock.read().unwrap(), 1);
    }
}
