use super::*;
use tenrai_auth::{ML_DSA65_SIGNING_RANDOMNESS_BYTES, MlDsa65KeygenSeed};
use tenrai_primitives::SpendLock;
use tenrai_wire::{
    AnchorInput, SPEND_CONTEXT, TransactionBody, TransactionLimits, TransactionType, TxOutput,
    WireTransaction, Witness, verify_input_authorizations,
};

fn signed() -> Sent {
    let seed = MlDsa65KeygenSeed::from_bytes([201; 32]);
    let key = seed.public_key();
    let anchor = AnchorInput {
        amount: 100_000_000,
        lock: SpendLock::for_mldsa65(key.as_bytes()),
    };
    let limits = TransactionLimits {
        max_wire_bytes: MAX_WIRE_BYTES,
        max_inputs: 8,
        max_outputs: 8,
        max_operation_bytes: 10_000,
        max_witnesses: 10,
        max_signature_checks: 10,
    };
    let body = TransactionBody::new(
        2,
        Hash384([2; 48]),
        Hash384([3; 48]),
        TransactionType::Payment,
        3,
        1800,
        vec![OutPoint {
            transaction_id: Hash384([4; 48]),
            output_index: 5,
        }],
        vec![TxOutput {
            amount: 99_999_000,
            lock: anchor.lock,
        }],
        None,
        limits,
    )
    .unwrap();
    let signature = seed
        .sign(
            body.spend_message(0, anchor.amount, anchor.lock)
                .unwrap()
                .as_bytes(),
            SPEND_CONTEXT,
            [7; ML_DSA65_SIGNING_RANDOMNESS_BYTES],
        )
        .unwrap();
    let wire = WireTransaction::new(
        body,
        vec![Witness::new(*key.as_bytes(), *signature.as_bytes())],
        limits,
    )
    .unwrap();
    verify_input_authorizations(&wire, &[anchor]).unwrap();
    Sent {
        transaction_id: wire.transaction_id(),
        chain_id: wire.body().chain_id(),
        account: 0,
        kind: "payment".to_owned(),
        spends: wire.body().inputs().to_vec(),
        sent: 99_999_000,
        fee: 1000,
        change: Vec::new(),
        valid_until: 1800,
        created_at_millis: 5,
        wire: wire.canonical_bytes(),
    }
}

#[test]
fn a_real_signed_artifact_round_trips_without_changing_any_wire_byte() {
    let sent = signed();
    let bytes = sent.request_artifact().unwrap();
    assert_eq!(Sent::from_request_artifact(&bytes).unwrap(), sent);
    let mut trailing = bytes;
    trailing.push(b' ');
    assert!(Sent::from_request_artifact(&trailing).is_err());
}

#[test]
fn an_artifact_cannot_relabel_its_chain_id_inputs_or_validity() {
    let original = signed();
    let mut changed = original.clone();
    changed.chain_id = Hash384([8; 48]);
    assert!(changed.request_artifact().is_err());
    changed = original.clone();
    changed.transaction_id = Hash384([8; 48]);
    assert!(changed.request_artifact().is_err());
    changed = original.clone();
    changed.spends[0].output_index += 1;
    assert!(changed.request_artifact().is_err());
    changed = original;
    changed.valid_until += 1;
    assert!(changed.request_artifact().is_err());
    assert!(Sent::from_request_artifact(&vec![0; MAX_REQUEST_ARTIFACT_BYTES + 1]).is_err());
}

#[test]
fn a_missing_outbox_and_wire_are_restored_from_the_same_signed_artifact() {
    let sent = signed();
    let path = tests::temp("prepared_restore");
    let bytes = sent.request_artifact().unwrap();
    let mut restored = Outbox::load(&path).unwrap();
    assert!(
        restored
            .restore_prepared(&path, Sent::from_request_artifact(&bytes).unwrap())
            .unwrap()
    );
    restored.save(&path).unwrap();
    let mut reopened = Outbox::load(&path).unwrap();
    assert_eq!(
        reopened
            .entries(sent.chain_id, sent.account)
            .next()
            .unwrap(),
        &sent
    );
    assert!(!reopened.restore_prepared(&path, sent.clone()).unwrap());
    let file = wire_file(&Outbox::folder(&path), sent.transaction_id);
    fs::remove_file(&file).unwrap();
    let mut missing = Outbox::load(&path).unwrap();
    assert!(
        missing
            .entries(sent.chain_id, 0)
            .next()
            .unwrap()
            .wire
            .is_empty()
    );
    assert!(missing.restore_prepared(&path, sent.clone()).unwrap());
    missing.save(&path).unwrap();
    assert_eq!(fs::read(file).unwrap(), sent.wire);
    tests::remove(&path);
}

#[test]
fn different_held_metadata_or_wire_is_never_silently_replaced() {
    let sent = signed();
    let path = tests::temp("prepared_conflict");
    let mut held = sent.clone();
    held.created_at_millis += 1;
    let mut outbox = Outbox::default();
    outbox.add(held.clone()).unwrap();
    assert!(outbox.restore_prepared(&path, sent.clone()).is_err());
    assert_eq!(outbox.entries(sent.chain_id, 0).next().unwrap(), &held);
    outbox.forget(sent.transaction_id);
    outbox.add(sent.clone()).unwrap();
    outbox.save(&path).unwrap();
    let file = wire_file(&Outbox::folder(&path), sent.transaction_id);
    let mut corrupt = sent.wire.clone();
    let last = corrupt.len() - 1;
    corrupt[last] ^= 1;
    fs::write(&file, &corrupt).unwrap();
    assert!(outbox.restore_prepared(&path, sent).is_err());
    assert_eq!(fs::read(file).unwrap(), corrupt);
    tests::remove(&path);
}

#[test]
fn every_kind_a_wallet_sends_is_kept_and_read_back() {
    for kind in [
        "payment",
        "batch_payment",
        "validator_register",
        "validator_commission",
        "validator_heartbeat",
        "validator_endpoint",
    ] {
        let mut sent = signed();
        sent.kind = kind.to_owned();
        let bytes = sent.request_artifact().unwrap();
        assert_eq!(Sent::from_request_artifact(&bytes).unwrap(), sent, "{kind}");
        let path = tests::temp(&format!("prepared_kind_{kind}"));
        let mut outbox = Outbox::default();
        outbox.add(sent.clone()).unwrap();
        outbox.save(&path).unwrap();
        let reopened = Outbox::load(&path).unwrap();
        assert_eq!(
            reopened.entries(sent.chain_id, 0).next().unwrap(),
            &sent,
            "{kind}"
        );
        tests::remove(&path);
    }
}
