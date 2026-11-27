use super::*;
use tenrai_client_api::{AtomAmount, Hash384Hex, PendingOutput};

const ALICE: &str = "dtrai1alice";
const BOB: &str = "dtrai1bob";

fn id(marker: u8) -> Hash384 {
    Hash384([marker; 48])
}

fn seen(address: &str, marker: u8, outputs: &[(u32, u128)]) -> MempoolTxSeen {
    MempoolTxSeen {
        address: address.to_owned(),
        transaction_id: Hash384Hex::new(id(marker)),
        outputs: outputs
            .iter()
            .map(|(index, amount)| PendingOutput {
                output_index: *index,
                amount: AtomAmount::new(*amount),
            })
            .collect(),
        seen_at_millis: 1_000,
    }
}

fn removed(address: &str, marker: u8, reason: MempoolRemovalReason) -> MempoolTxRemoved {
    MempoolTxRemoved {
        address: address.to_owned(),
        transaction_id: Hash384Hex::new(id(marker)),
        reason,
        finalized_height: (reason == MempoolRemovalReason::Finalized).then_some(9),
    }
}

fn snapshot(address: &str, marker: u8, amount: u128) -> PendingPayment {
    PendingPayment {
        address: address.to_owned(),
        transaction_id: Hash384Hex::new(id(marker)),
        outputs: vec![PendingOutput {
            output_index: 0,
            amount: AtomAmount::new(amount),
        }],
    }
}

#[test]
fn a_repeated_event_changes_nothing() {
    let mut incoming = Incoming::default();
    assert!(incoming.seen(&seen(ALICE, 1, &[(0, 500)])));
    assert!(!incoming.seen(&seen(ALICE, 1, &[(0, 500)])));
    assert_eq!(incoming.len(), 1);
    assert_eq!(incoming.total(), 500);
}

#[test]
fn outputs_to_several_watched_addresses_add_up_once() {
    let mut incoming = Incoming::default();
    incoming.seen(&seen(ALICE, 1, &[(0, 500)]));
    incoming.seen(&seen(BOB, 1, &[(1, 250)]));
    incoming.seen(&seen(BOB, 1, &[(1, 250)]));
    assert_eq!(incoming.len(), 1);
    assert_eq!(incoming.get(id(1)).unwrap().amount(), 750);
}

#[test]
fn a_removal_keeps_its_reason_and_ends_the_payment() {
    for reason in [
        MempoolRemovalReason::Expired,
        MempoolRemovalReason::Evicted,
        MempoolRemovalReason::Conflict,
        MempoolRemovalReason::Rejected,
        MempoolRemovalReason::Unknown,
    ] {
        let mut incoming = Incoming::default();
        incoming.seen(&seen(ALICE, 1, &[(0, 500)]));
        assert_eq!(
            incoming.removed(&removed(ALICE, 1, reason), 2_000),
            Some(reason)
        );
        assert!(incoming.is_empty());
        assert_eq!(incoming.removed(&removed(ALICE, 1, reason), 2_000), None);
    }
}

#[test]
fn a_finalized_payment_waits_for_its_history_entry() {
    let mut incoming = Incoming::default();
    incoming.seen(&seen(ALICE, 1, &[(0, 500)]));
    assert_eq!(
        incoming.removed(&removed(ALICE, 1, MempoolRemovalReason::Finalized), 2_000),
        None
    );
    assert_eq!(
        incoming.get(id(1)).unwrap().state,
        IncomingState::Finalizing {
            since_millis: 2_000
        }
    );
    assert_eq!(
        incoming.removed(&removed(ALICE, 1, MempoolRemovalReason::Finalized), 3_000),
        None
    );
    assert_eq!(
        incoming.get(id(1)).unwrap().state,
        IncomingState::Finalizing {
            since_millis: 2_000
        }
    );
    incoming.settle(|_, _| false, 3_000);
    assert_eq!(incoming.len(), 1);
    incoming.settle(
        |transaction, index| transaction == id(1) && index == 0,
        3_000,
    );
    assert!(incoming.is_empty());
}

#[test]
fn a_finalizing_payment_without_history_lapses_after_the_grace_period() {
    let mut incoming = Incoming::default();
    incoming.seen(&seen(ALICE, 1, &[(0, 500)]));
    incoming.removed(&removed(ALICE, 1, MempoolRemovalReason::Finalized), 2_000);
    incoming.settle(|_, _| false, 2_000 + FINALIZING_GRACE_MILLIS);
    assert_eq!(incoming.len(), 1);
    incoming.settle(|_, _| false, 2_001 + FINALIZING_GRACE_MILLIS);
    assert!(incoming.is_empty());
}

#[test]
fn the_signed_snapshot_decides_for_the_addresses_it_covers() {
    let mut incoming = Incoming::default();
    incoming.seen(&seen(ALICE, 1, &[(0, 500)]));
    incoming.seen(&seen(BOB, 2, &[(0, 300)]));
    incoming.seen(&seen(ALICE, 3, &[(0, 100)]));
    incoming.removed(&removed(ALICE, 3, MempoolRemovalReason::Finalized), 2_000);
    let covered = BTreeSet::from([ALICE.to_owned()]);
    incoming.reconcile(&[snapshot(ALICE, 4, 50)], &covered, 5_000);
    assert!(incoming.get(id(1)).is_none());
    assert!(incoming.get(id(2)).is_some());
    assert!(incoming.get(id(3)).is_some());
    assert_eq!(incoming.get(id(4)).unwrap().seen_at_millis, 5_000);
    assert_eq!(incoming.total(), 450);
}

#[test]
fn reconciling_twice_with_the_same_snapshot_is_stable() {
    let mut incoming = Incoming::default();
    let covered = BTreeSet::from([ALICE.to_owned()]);
    incoming.reconcile(&[snapshot(ALICE, 1, 50)], &covered, 5_000);
    incoming.reconcile(&[snapshot(ALICE, 1, 50)], &covered, 6_000);
    assert_eq!(incoming.len(), 1);
    assert_eq!(incoming.total(), 50);
    assert_eq!(incoming.get(id(1)).unwrap().seen_at_millis, 5_000);
}

#[test]
fn a_forgotten_payment_is_gone() {
    let mut incoming = Incoming::default();
    incoming.seen(&seen(ALICE, 1, &[(0, 500)]));
    incoming.forget(id(1));
    assert!(incoming.is_empty());
}

#[test]
fn toxic_unconfirmed_overflow_and_unbounded_output_rows_are_refused_atomically() {
    let mut incoming = Incoming::default();
    assert!(incoming.record(
        tenrai_primitives::Hash384([1; 48]),
        "address1",
        std::iter::once((0, u128::MAX)),
        0
    ));
    assert!(!incoming.record(
        tenrai_primitives::Hash384([2; 48]),
        "address2",
        std::iter::once((0, 1)),
        0
    ));
    assert_eq!(incoming.total(), u128::MAX);
    assert!(!incoming.is_complete());
    assert_eq!(incoming.len(), 1);
    let mut incoming = Incoming::default();
    assert!(!incoming.record(
        tenrai_primitives::Hash384([3; 48]),
        "address3",
        (0..257).map(|index| (index, 1)),
        0
    ));
    assert!(incoming.is_empty());
    assert!(!incoming.is_complete());
}
