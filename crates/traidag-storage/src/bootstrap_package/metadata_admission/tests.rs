use super::*;
use std::sync::Barrier;

fn budget(bytes: u64) -> Arc<PhysicalBudget> {
    Arc::new(PhysicalBudget {
        maximum: bytes,
        used: Mutex::new(0),
    })
}

#[test]
fn parallel_physical_owners_cannot_oversubscribe_the_shared_budget() {
    let budget = budget(100);
    let entered = Arc::new(Barrier::new(21));
    let finish = Arc::new(Barrier::new(21));
    let threads = (0..20)
        .map(|_| {
            let (budget, entered, finish) = (
                Arc::clone(&budget),
                Arc::clone(&entered),
                Arc::clone(&finish),
            );
            std::thread::spawn(move || {
                let reservation = BootstrapMetadataReservation::reserve_from(budget, 10, u64::MAX);
                entered.wait();
                finish.wait();
                reservation.is_ok()
            })
        })
        .collect::<Vec<_>>();
    entered.wait();
    assert_eq!(*budget.used.lock().unwrap(), 100);
    finish.wait();
    assert_eq!(
        threads
            .into_iter()
            .map(|thread| thread.join().unwrap())
            .filter(|accepted| *accepted)
            .count(),
        10
    );
    assert_eq!(*budget.used.lock().unwrap(), 0);
}

#[test]
fn cancelled_waiters_do_not_release_a_worker_or_package_clone_that_still_owns_buffers() {
    let budget = budget(100);
    let owner = Arc::new(
        BootstrapMetadataReservation::reserve_from(Arc::clone(&budget), 80, u64::MAX).unwrap(),
    );
    let worker = Arc::clone(&owner);
    drop(owner);
    assert_eq!(*budget.used.lock().unwrap(), 80);
    assert!(BootstrapMetadataReservation::reserve_from(Arc::clone(&budget), 30, u64::MAX).is_err());
    drop(worker);
    assert_eq!(*budget.used.lock().unwrap(), 0);
}

#[test]
fn available_memory_headroom_is_required_before_retaining_a_new_buffer() {
    let budget = budget(100);
    assert!(matches!(
        BootstrapMetadataReservation::reserve_from(
            Arc::clone(&budget),
            10,
            MINIMUM_HEADROOM_BYTES + 9
        ),
        Err(BootstrapMetadataAdmissionError::Busy)
    ));
    assert_eq!(*budget.used.lock().unwrap(), 0);
    let admitted = BootstrapMetadataReservation::reserve_from(
        Arc::clone(&budget),
        10,
        MINIMUM_HEADROOM_BYTES + 10,
    )
    .unwrap();
    drop(admitted);
    assert_eq!(*budget.used.lock().unwrap(), 0);
}

#[test]
fn checked_size_math_rejects_overflow_before_an_allocation() {
    assert!(matches!(
        raw_bytes(u64::MAX, 1),
        Err(BootstrapMetadataAdmissionError::Overflow)
    ));
    if usize::BITS == 64 {
        assert!(matches!(
            manifest_bytes(usize::MAX),
            Err(BootstrapMetadataAdmissionError::Overflow)
        ));
    } else {
        assert!(manifest_bytes(usize::MAX).is_ok());
    }
}

#[test]
fn a_false_record_count_cannot_reserve_billions_of_bytes_from_a_tiny_invalid_frame() {
    let invalid = [0, 2, 255, 255, 255, 255];
    assert_eq!(decoded_bytes(&[], &invalid, u32::MAX).unwrap(), 12);
    let mut one = vec![0, 2, 0, 0, 0, 1];
    one.extend_from_slice(&[0; 11]);
    assert_eq!(
        decoded_bytes(&[], &one, 1).unwrap(),
        34 + RECORD_ALLOCATION_BYTES
    );
}

#[test]
fn unwinding_releases_reservations_even_when_the_counter_mutex_is_poisoned() {
    let budget = budget(100);
    let admitted =
        BootstrapMetadataReservation::reserve_from(Arc::clone(&budget), 80, u64::MAX).unwrap();
    let _ = std::panic::catch_unwind(|| {
        let _guard = budget.used.lock().unwrap();
        panic!("poison");
    });
    drop(admitted);
    assert_eq!(
        *budget
            .used
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner),
        0
    );
}

#[test]
fn growth_shrink_and_failed_growth_preserve_exact_physical_ownership() {
    let budget = budget(100);
    let mut owner =
        BootstrapMetadataReservation::reserve_from(Arc::clone(&budget), 80, u64::MAX).unwrap();
    owner.resize(40).unwrap();
    assert_eq!(*budget.used.lock().unwrap(), 40);
    assert!(matches!(
        owner.resize(101),
        Err(BootstrapMetadataAdmissionError::Busy)
    ));
    assert_eq!(owner.bytes(), 40);
    assert_eq!(*budget.used.lock().unwrap(), 40);
    owner.resize(0).unwrap();
    drop(owner);
    assert_eq!(*budget.used.lock().unwrap(), 0);
}

#[test]
fn nested_memory_backpressure_keeps_its_local_provenance() {
    let error = std::io::Error::other(BootstrapMetadataAdmissionError::Busy);
    assert!(BootstrapMetadataAdmissionError::is_busy_in(&error));
    assert!(!BootstrapMetadataAdmissionError::is_busy_in(
        &std::io::Error::other("peer payload malformed")
    ));
    assert!(!BootstrapMetadataAdmissionError::is_busy_in(
        &std::io::Error::from_raw_os_error(5)
    ));
    let package = crate::BootstrapBundlePackageError::MetadataAdmission(
        BootstrapMetadataAdmissionError::Busy,
    );
    assert!(BootstrapMetadataAdmissionError::is_busy_in(&package));
    let export = crate::BootstrapContinuationExportError::MetadataAdmission(
        BootstrapMetadataAdmissionError::Busy,
    );
    assert!(BootstrapMetadataAdmissionError::is_busy_in(&export));
    let recovery = crate::BootstrapRecoveryError::Continuation(
        crate::BootstrapContinuationModelError::MetadataAdmission(
            BootstrapMetadataAdmissionError::Busy,
        ),
    );
    assert!(BootstrapMetadataAdmissionError::is_busy_in(&recovery));
    let nested_io = std::io::Error::other(recovery);
    assert!(BootstrapMetadataAdmissionError::is_busy_in(&nested_io));
}

#[test]
fn concurrent_pending_reservations_cannot_spend_the_same_stale_available_memory() {
    const GIB: u64 = 1024 * 1024 * 1024;
    let budget = budget(16 * GIB);
    let ready = Arc::new(Barrier::new(3));
    let held = Arc::new(Barrier::new(3));
    let finish = Arc::new(Barrier::new(3));
    let workers = (0..2)
        .map(|_| {
            let (budget, ready, held, finish) = (
                Arc::clone(&budget),
                Arc::clone(&ready),
                Arc::clone(&held),
                Arc::clone(&finish),
            );
            std::thread::spawn(move || {
                ready.wait();
                // Both callers saw the same 9 GiB available. Neither has allocated yet.
                let owner = BootstrapMetadataReservation::reserve_from(budget, 6 * GIB, 9 * GIB);
                held.wait();
                finish.wait();
                owner.is_ok()
            })
        })
        .collect::<Vec<_>>();
    ready.wait();
    held.wait();
    assert_eq!(*budget.used.lock().unwrap(), 6 * GIB);
    finish.wait();
    assert_eq!(
        workers
            .into_iter()
            .map(|worker| worker.join().unwrap())
            .filter(|accepted| *accepted)
            .count(),
        1
    );
    assert_eq!(*budget.used.lock().unwrap(), 0);
}
