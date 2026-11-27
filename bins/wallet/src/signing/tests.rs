use super::*;
#[test]
fn a_permit_is_revoked_by_lock_even_if_a_new_unlock_follows() {
    let gate = Arc::new(SigningGate::new());
    let permit = SigningPermit {
        gate: Arc::clone(&gate),
        generation: 0,
    };
    assert!(permit.check().is_ok());
    gate.lock();
    assert!(permit.check().is_err());
    gate.unlock(None).unwrap();
    assert!(gate.check().is_ok());
    assert!(permit.check().is_err());
}
#[test]
fn reads_do_not_extend_an_absolute_lease() {
    let gate = SigningGate::new();
    gate.unlock(Some(Duration::from_secs(1))).unwrap();
    *gate.deadline.lock().unwrap() = Some(Instant::now());
    for _ in 0..3 {
        assert!(gate.check().is_err());
    }
    assert_eq!(gate.remaining_seconds(), Some(0));
}
#[test]
fn zero_or_unrepresentable_unlock_leases_are_rejected() {
    let gate = SigningGate::new();
    gate.lock();
    assert!(gate.unlock(Some(Duration::ZERO)).is_err());
    assert!(gate.unlock(Some(Duration::MAX)).is_err());
    assert!(gate.is_locked());
}
