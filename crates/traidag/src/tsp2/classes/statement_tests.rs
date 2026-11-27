use super::*;
use crate::tsp2::Tsp2PublicTransferStatementError as Statement;

fn hash(marker: u8) -> Hash384 {
    Hash384([marker; 48])
}

fn prefix() -> Tsp2ClassPrefix {
    Tsp2ClassPrefix {
        protocol_version: 4,
        chain_id: hash(0x11),
        rules_hash: hash(0x13),
        suite_binding_digest: hash(0x12),
        resource_schedule_digest: hash(0x14),
        valid_from_height: 500,
        valid_until_height: 507,
        fee_atoms: 100,
        intent_nonce: [0x15; 32],
        anchor: Tsp2PublicTransferAnchor::new(499, hash(0x16), hash(0x17), hash(0x18)).unwrap(),
    }
}

fn output(commitment: u8, capsule: u8) -> Tsp2PublicTransferOutput {
    Tsp2PublicTransferOutput::new(hash(commitment), hash(capsule)).unwrap()
}

fn enter_with(
    prefix: Tsp2ClassPrefix,
    entered_atoms: u128,
    inputs_digest: Hash384,
    outputs: Vec<Tsp2PublicTransferOutput>,
) -> Result<Tsp2EnterStatement, Tsp2ClassStatementError> {
    Tsp2EnterStatement::new(prefix, entered_atoms, inputs_digest, outputs)
}

fn enter() -> Tsp2EnterStatement {
    enter_with(
        prefix(),
        3_100,
        hash(0x21),
        vec![output(0x31, 0x32), output(0x33, 0x34)],
    )
    .unwrap()
}

fn destination() -> SpendLock {
    let mut bytes = [0x41; SPEND_LOCK_BYTES];
    bytes[0] = 1;
    SpendLock::from_bytes(bytes).unwrap()
}

fn nullifier(marker: u8) -> Tsp2NoteNullifier {
    Tsp2NoteNullifier::from_hash384(hash(marker)).unwrap()
}

fn exit_with(
    amount_atoms: u128,
    nullifiers: Vec<Tsp2NoteNullifier>,
) -> Result<Tsp2ExitStatement, Tsp2ClassStatementError> {
    Tsp2ExitStatement::new(prefix(), amount_atoms, destination(), nullifiers)
}

fn exit() -> Tsp2ExitStatement {
    exit_with(2_900, vec![nullifier(0x51), nullifier(0x52)]).unwrap()
}

#[test]
fn statements_round_trip_with_the_lengths_and_fields_of_the_specification() {
    let enter = enter();
    let bytes = enter.canonical_bytes();
    assert_eq!((bytes.len(), tsp2_enter_statement_bytes(1)), (669, 573));
    assert_eq!(&bytes[..2], &[0, 1]);
    assert_eq!(&bytes[4..52], hash(0x11).as_bytes());
    assert_eq!(&bytes[212..228], &100_u128.to_be_bytes());
    assert_eq!(&bytes[364..412], hash(0x18).as_bytes());
    assert_eq!(&bytes[412..428], &3_100_u128.to_be_bytes());
    assert_eq!(&bytes[428..476], hash(0x21).as_bytes());
    assert_eq!(bytes[476], 2);
    assert_eq!(&bytes[669 - 48..], hash(0x34).as_bytes());
    assert_eq!(
        Tsp2EnterStatement::from_canonical_bytes(&bytes).unwrap(),
        enter
    );

    let exit = exit();
    let bytes = exit.canonical_bytes();
    assert_eq!((bytes.len(), tsp2_exit_statement_bytes(1)), (566, 518));
    assert_eq!(&bytes[..412], &enter.canonical_bytes()[..412]);
    assert_eq!(&bytes[412..428], &2_900_u128.to_be_bytes());
    assert_eq!(&bytes[428..469], destination().as_bytes());
    assert_eq!(bytes[469], 2);
    assert_eq!(&bytes[470..518], hash(0x51).as_bytes());
    assert_eq!(
        Tsp2ExitStatement::from_canonical_bytes(&bytes).unwrap(),
        exit
    );

    let single = exit_with(2_900, vec![nullifier(0x51)]).unwrap();
    assert_eq!(single.canonical_bytes().len(), 518);
    assert_eq!(
        Tsp2ExitStatement::from_canonical_bytes(&single.canonical_bytes()).unwrap(),
        single
    );
    let single = enter_with(prefix(), 3_100, hash(0x21), vec![output(0x31, 0x32)]).unwrap();
    assert_eq!(
        Tsp2EnterStatement::from_canonical_bytes(&single.canonical_bytes()).unwrap(),
        single
    );
}

#[test]
fn digests_are_separated_by_class_and_the_intent_leaves_the_outputs_out() {
    let enter = enter();
    let bytes = enter.canonical_bytes();
    assert_eq!(
        enter.digest(),
        sha384_domain_hash(TSP2_ENTER_STATEMENT_DOMAIN, &[&bytes])
    );
    assert_ne!(
        enter.digest(),
        sha384_domain_hash(TSP2_EXIT_STATEMENT_DOMAIN, &[&bytes])
    );

    let other_outputs = enter_with(
        prefix(),
        3_100,
        hash(0x21),
        vec![output(0x31, 0x32), output(0x33, 0x35)],
    )
    .unwrap();
    assert_eq!(
        other_outputs.intent_id().unwrap(),
        enter.intent_id().unwrap()
    );
    assert_ne!(other_outputs.digest(), enter.digest());
    let other_inputs = enter_with(prefix(), 3_100, hash(0x22), enter.outputs().to_vec()).unwrap();
    assert_ne!(
        other_inputs.intent_id().unwrap(),
        enter.intent_id().unwrap()
    );
    let other_amount = enter_with(prefix(), 3_101, hash(0x21), enter.outputs().to_vec()).unwrap();
    assert_ne!(
        other_amount.intent_id().unwrap(),
        enter.intent_id().unwrap()
    );

    let ids = enter.note_ids().unwrap();
    assert_eq!(ids.len(), 2);
    assert_ne!(ids[0], ids[1]);
    assert_eq!(ids[0], tsp2_note_id(enter.intent_id().unwrap(), 0).unwrap());
}

#[test]
fn malformed_statements_are_refused() {
    let outputs = vec![output(0x31, 0x32), output(0x33, 0x34)];
    assert_eq!(
        enter_with(prefix(), 3_100, hash(0x21), vec![]),
        Err(Tsp2ClassStatementError::UnsupportedCount(0))
    );
    let three = vec![output(0x31, 0x32), output(0x33, 0x34), output(0x35, 0x36)];
    assert_eq!(
        enter_with(prefix(), 3_100, hash(0x21), three),
        Err(Tsp2ClassStatementError::UnsupportedCount(3))
    );
    let same_note = vec![output(0x31, 0x32), output(0x31, 0x34)];
    assert_eq!(
        enter_with(prefix(), 3_100, hash(0x21), same_note),
        Err(Statement::DuplicateOutputNoteCommitment.into())
    );
    let same_capsule = vec![output(0x31, 0x32), output(0x33, 0x32)];
    assert_eq!(
        enter_with(prefix(), 3_100, hash(0x21), same_capsule),
        Err(Statement::DuplicateOutputCapsuleDigest.into())
    );
    assert_eq!(
        enter_with(prefix(), 3_100, Hash384::ZERO, outputs.clone()),
        Err(Tsp2ClassStatementError::ZeroInputsDigest)
    );
    assert_eq!(
        enter_with(prefix(), 100, hash(0x21), outputs.clone()),
        Err(Tsp2ClassStatementError::NothingEntered)
    );

    let mut changed = prefix();
    changed.fee_atoms = 0;
    assert_eq!(
        enter_with(changed, 3_100, hash(0x21), outputs.clone()),
        Err(Statement::ZeroPublicFee.into())
    );
    let mut changed = prefix();
    changed.intent_nonce = [0; 32];
    assert_eq!(
        enter_with(changed, 3_100, hash(0x21), outputs.clone()),
        Err(Tsp2TransferIdentityError::ZeroIntentNonce.into())
    );
    let mut changed = prefix();
    changed.valid_until_height = 499;
    changed.valid_from_height = 499;
    assert!(matches!(
        enter_with(changed, 3_100, hash(0x21), outputs.clone()),
        Err(Tsp2ClassStatementError::Statement(
            Statement::NoExecutableCandidateHeight { .. }
        ))
    ));
    let mut changed = prefix();
    changed.chain_id = Hash384::ZERO;
    assert_eq!(
        enter_with(changed, 3_100, hash(0x21), outputs),
        Err(Statement::ZeroChainId.into())
    );

    assert_eq!(
        exit_with(0, vec![nullifier(0x51)]),
        Err(Tsp2ClassStatementError::ZeroAmount)
    );
    assert_eq!(
        exit_with(2_900, vec![nullifier(0x52), nullifier(0x51)]),
        Err(Statement::NullifiersNotStrictlyAscending.into())
    );
    assert_eq!(
        exit_with(2_900, vec![nullifier(0x51), nullifier(0x51)]),
        Err(Statement::NullifiersNotStrictlyAscending.into())
    );
    assert_eq!(
        exit_with(
            2_900,
            vec![nullifier(0x51), nullifier(0x52), nullifier(0x53)]
        ),
        Err(Tsp2ClassStatementError::UnsupportedCount(3))
    );
}

#[test]
fn decoding_refuses_every_noncanonical_encoding() {
    let bytes = exit().canonical_bytes();
    let mut version = bytes.clone();
    version[1] = 2;
    assert_eq!(
        Tsp2ExitStatement::from_canonical_bytes(&version),
        Err(Tsp2ClassStatementError::UnsupportedVersion(2))
    );
    let mut count = bytes.clone();
    count[469] = 3;
    assert_eq!(
        Tsp2ExitStatement::from_canonical_bytes(&count),
        Err(Tsp2ClassStatementError::UnsupportedCount(3))
    );
    let mut lock = bytes.clone();
    lock[428] = 0xff;
    assert_eq!(
        Tsp2ExitStatement::from_canonical_bytes(&lock),
        Err(Tsp2ClassStatementError::UnsupportedDestination)
    );
    let mut zero = bytes.clone();
    zero[470..518].fill(0);
    assert_eq!(
        Tsp2ExitStatement::from_canonical_bytes(&zero),
        Err(Statement::ZeroNullifier.into())
    );
    let mut trailing = bytes.clone();
    trailing.push(0);
    assert!(matches!(
        Tsp2ExitStatement::from_canonical_bytes(&trailing),
        Err(Tsp2ClassStatementError::Decode(_))
    ));
    assert!(matches!(
        Tsp2ExitStatement::from_canonical_bytes(&bytes[..bytes.len() - 1]),
        Err(Tsp2ClassStatementError::Decode(_))
    ));

    let bytes = enter().canonical_bytes();
    let mut count = bytes.clone();
    count[476] = 0;
    assert_eq!(
        Tsp2EnterStatement::from_canonical_bytes(&count),
        Err(Tsp2ClassStatementError::UnsupportedCount(0))
    );
    assert!(
        Tsp2ExitStatement::from_canonical_bytes(&bytes).is_err(),
        "an ENTER decoded as an EXIT"
    );
    assert!(
        Tsp2EnterStatement::from_canonical_bytes(&exit().canonical_bytes()).is_err(),
        "an EXIT decoded as an ENTER"
    );
}

#[test]
fn execution_needs_a_height_after_the_anchor_inside_the_window() {
    let prefix = prefix();
    assert!(prefix.require_execution_height(499).is_err());
    assert!(prefix.require_execution_height(500).is_ok());
    assert!(prefix.require_execution_height(507).is_ok());
    assert!(prefix.require_execution_height(508).is_err());
}
