use super::*;
use crate::chain::engine::{EngineLock, SharedCutEngine};
use crate::chain::private_tests::{
    ACTIVATION, open, private_manifest, registration, registration_frame,
};
use crate::p2p::host::{HostError, NodeHost};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Condvar, mpsc};
use std::time::Duration;

type Hook = Arc<dyn Fn() + Send + Sync>;
#[derive(Default)]
pub(crate) struct AdmissionTestHooks {
    verify: Mutex<Option<Hook>>,
    commit: Mutex<Option<Hook>>,
}
impl AdmissionTestHooks {
    pub(super) fn before_verification(&self) {
        let hook = self.verify.lock().unwrap().clone();
        if let Some(hook) = hook {
            hook();
        }
    }
    pub(super) fn before_commit(&self) {
        let hook = self.commit.lock().unwrap().clone();
        if let Some(hook) = hook {
            hook();
        }
    }
}

#[derive(Default)]
struct Latch {
    state: Mutex<(bool, bool)>,
    changed: Condvar,
}
impl Latch {
    fn block(&self) {
        let mut state = self.state.lock().unwrap();
        state.0 = true;
        self.changed.notify_all();
        while !state.1 {
            state = self.changed.wait(state).unwrap();
        }
    }
    fn wait(&self) {
        let state = self.state.lock().unwrap();
        let (state, timeout) = self
            .changed
            .wait_timeout_while(state, Duration::from_secs(10), |state| !state.0)
            .unwrap();
        assert!(
            state.0 && !timeout.timed_out(),
            "worker entered its physical verification boundary"
        );
    }
    fn release(&self) {
        let mut state = self.state.lock().unwrap();
        state.1 = true;
        self.changed.notify_all();
    }
}
struct Release(Arc<Latch>);
impl Drop for Release {
    fn drop(&mut self) {
        self.0.release();
    }
}

fn fixture(name: &str) -> (std::path::PathBuf, SharedCutEngine, NodeHost) {
    let path = crate::chain::engine::tests::directory(name);
    let manifest = private_manifest();
    let mut engine = open(&path, &manifest);
    for _ in 1..=ACTIVATION {
        engine.advance().unwrap();
    }
    let engine = Arc::new(EngineLock::new(engine));
    let host = NodeHost::new(engine.clone());
    (path, engine, host)
}
fn hook(engine: &SharedCutEngine, commit: bool) -> (Arc<Latch>, Release) {
    let latch = Arc::new(Latch::default());
    let cloned = latch.clone();
    let callback: Hook = Arc::new(move || cloned.block());
    let held = engine.read().unwrap();
    let slot = if commit {
        &held.private.hooks.commit
    } else {
        &held.private.hooks.verify
    };
    *slot.lock().unwrap() = Some(callback);
    (latch.clone(), Release(latch))
}

#[test]
fn physical_private_verification_never_holds_engine_or_reservation_locks() {
    let (path, engine, host) = fixture("private-admission-lock-progress");
    let first = registration(&engine.read().unwrap(), [0x61; 32]).1;
    let second = registration(&engine.read().unwrap(), [0x62; 32]).1;
    let first_id = registration_frame(&first).unwrap().id();
    let second_id = registration_frame(&second).unwrap().id();
    let (latch, _release) = hook(&engine, false);
    let worker_host = host.clone();
    let worker = std::thread::spawn(move || {
        worker_host.submit_private_class(PrivateAdmissionClass::Registration, &first)
    });
    latch.wait();
    {
        let held = engine
            .try_read()
            .expect("engine read progresses while verifier is paused");
        assert!(
            held.private.try_lock().is_some(),
            "the reservation mutex is outside physical proof work"
        );
    }
    assert!(
        engine.try_write().is_ok(),
        "engine writer is never queued behind the paused verifier"
    );
    let contender_host = host.clone();
    let (sent, received) = mpsc::channel();
    let contender = std::thread::spawn(move || {
        let result =
            contender_host.submit_private_class(PrivateAdmissionClass::Registration, &second);
        assert!(matches!(
            result,
            Err(HostError::Engine(CutEngineError::PrivateAdmissionBusy))
        ));
        assert!(matches!(
            contender_host.admit_private_item(Tsp2ItemId::Registration(second_id), &second),
            Ok(PrivateItemAdmission::Busy)
        ));
        sent.send(()).unwrap();
    });
    received
        .recv_timeout(Duration::from_secs(5))
        .expect("HTTP and P2P contenders return Busy without waiting for the physical verifier");
    contender.join().unwrap();
    let advancing = engine.clone();
    let (sent, received) = mpsc::channel();
    let writer = std::thread::spawn(move || {
        let outcome = advancing.write().unwrap().advance().unwrap();
        sent.send(outcome).unwrap();
    });
    received
        .recv_timeout(Duration::from_secs(10))
        .expect("a real cut installs while verification is paused");
    writer.join().unwrap();
    latch.release();
    assert_eq!(worker.join().unwrap().unwrap(), first_id);
    assert!(
        engine
            .read()
            .unwrap()
            .private
            .lock()
            .holds(Tsp2ItemId::Registration(first_id))
    );
    drop((host, engine));
    let _ = std::fs::remove_dir_all(path);
}

#[test]
fn future_private_item_skips_verification_and_is_retried_at_its_first_cut() {
    let (path, engine, host) = fixture("private-admission-future");
    let (future_path, future, future_host) = fixture("private-admission-future-source");
    future.write().unwrap().advance().unwrap();
    let bytes = registration(&future.read().unwrap(), [0x65; 32]).1;
    let frame = registration_frame(&bytes).unwrap();
    let id = Tsp2ItemId::Registration(frame.id());
    let from = frame.funding().body().valid_from_height();
    drop((future_host, future));
    let _ = std::fs::remove_dir_all(future_path);

    let verifications = Arc::new(AtomicUsize::new(0));
    {
        let held = engine.read().unwrap();
        assert_eq!(from, held.chain().finalized_head().unwrap().height() + 2);
        held.want_private_items(
            &Tsp2CutItems::new(vec![frame.id()], Vec::new()).unwrap(),
            from,
        );
        let recorded = verifications.clone();
        *held.private.hooks.verify.lock().unwrap() = Some(Arc::new(move || {
            recorded.fetch_add(1, Ordering::Relaxed);
        }));
    }
    assert!(matches!(
        host.submit_private_class(PrivateAdmissionClass::Registration, &bytes),
        Err(HostError::Engine(CutEngineError::PrivateAdmissionBusy))
    ));
    assert!(matches!(
        host.admit_private_item(id, &bytes),
        Ok(PrivateItemAdmission::Early)
    ));
    assert_eq!(verifications.load(Ordering::Relaxed), 0);
    assert!(!engine.read().unwrap().private.lock().holds(id));

    engine.write().unwrap().advance().unwrap();
    assert!(matches!(
        host.admit_private_item(id, &bytes),
        Ok(PrivateItemAdmission::Admitted)
    ));
    assert_eq!(verifications.load(Ordering::Relaxed), 1);
    assert!(engine.read().unwrap().private.lock().holds(id));
    drop((host, engine));
    let _ = std::fs::remove_dir_all(path);
}

#[test]
fn malicious_due_p2p_registration_cannot_evict_a_valid_reservation_before_verifying() {
    let (path, engine, host) = fixture("private-admission-invalid-due");
    let valid = registration(&engine.read().unwrap(), [0x71; 32]).1;
    let valid_id = registration_frame(&valid).unwrap().id();
    host.submit_private_class(PrivateAdmissionClass::Registration, &valid)
        .unwrap();
    let mut invalid = valid.clone();
    let last = invalid.len() - 1;
    invalid[last] ^= 1;
    let invalid_id = registration_frame(&invalid).unwrap().id();
    {
        let held = engine.read().unwrap();
        let next = held.chain().finalized_head().unwrap().height() + 1;
        held.want_private_items(
            &Tsp2CutItems::new(vec![invalid_id], Vec::new()).unwrap(),
            next,
        );
    }
    let (latch, _release) = hook(&engine, false);
    let worker_host = host.clone();
    let worker = std::thread::spawn(move || {
        worker_host.admit_private_item(Tsp2ItemId::Registration(invalid_id), &invalid)
    });
    latch.wait();
    assert!(engine.try_write().is_ok());
    assert!(
        engine
            .read()
            .unwrap()
            .private
            .lock()
            .holds(Tsp2ItemId::Registration(valid_id)),
        "a merely named frame cannot evict a valid funded item before signature verification"
    );
    latch.release();
    assert!(matches!(
        worker.join().unwrap(),
        Ok(PrivateItemAdmission::Invalid)
    ));
    let held = engine.read().unwrap();
    let pool = held.private.lock();
    assert!(pool.holds(Tsp2ItemId::Registration(valid_id)));
    assert!(!pool.holds(Tsp2ItemId::Registration(invalid_id)));
    drop(pool);
    drop(held);
    drop((host, engine));
    let _ = std::fs::remove_dir_all(path);
}

#[test]
fn finalized_head_race_rejects_the_checked_token_without_a_database_read_in_commit() {
    let (path, engine, host) = fixture("private-admission-stale-commit");
    let bytes = registration(&engine.read().unwrap(), [0x72; 32]).1;
    let id = registration_frame(&bytes).unwrap().id();
    let (latch, _release) = hook(&engine, true);
    let worker_host = host.clone();
    let offered = bytes.clone();
    let worker = std::thread::spawn(move || {
        worker_host.submit_private_class(PrivateAdmissionClass::Registration, &offered)
    });
    latch.wait();
    engine.write().unwrap().advance().unwrap();
    latch.release();
    assert!(matches!(
        worker.join().unwrap(),
        Err(HostError::Engine(CutEngineError::PrivateAdmissionBusy))
    ));
    {
        let held = engine.read().unwrap();
        assert!(!held.private.lock().holds(Tsp2ItemId::Registration(id)));
        *held.private.hooks.commit.lock().unwrap() = None;
    }
    assert_eq!(
        host.submit_private_class(PrivateAdmissionClass::Registration, &bytes)
            .unwrap(),
        id
    );
    drop((host, engine));
    let _ = std::fs::remove_dir_all(path);
}

#[test]
fn due_items_have_a_reserved_slot_and_each_lane_is_bounded() {
    let slots = crate::chain::private_stage::VerificationSlots::default();
    let ordinary = slots.acquire(false).unwrap();
    assert!(matches!(
        slots.acquire(false),
        Err(CutEngineError::PrivateAdmissionBusy)
    ));
    let due = slots.acquire(true).unwrap();
    assert!(matches!(
        slots.acquire(true),
        Err(CutEngineError::PrivateAdmissionBusy)
    ));
    drop(ordinary);
    assert!(slots.acquire(false).is_ok());
    drop(due);
    assert!(slots.acquire(true).is_ok());
}
