use super::*;
use crate::{
    IndexedSignature, NativeOperation, OutPoint, TransactionBody, TransactionLimits,
    TransactionType, TxOutput, ValidatorOverlayEndpoint, ValidatorOverlayHost,
    ValidatorOverlayRoute, Witness,
};
use std::collections::BTreeMap;
use tenrai_auth::{ML_DSA65_SIGNING_RANDOMNESS_BYTES, MlDsa65KeygenSeed};
use tenrai_primitives::{Hash384, ThresholdDescriptor};

fn limits() -> TransactionLimits {
    TransactionLimits {
        max_wire_bytes: 20_000,
        max_inputs: 8,
        max_outputs: 8,
        max_operation_bytes: 10_000,
        max_witnesses: 10,
        max_signature_checks: 10,
    }
}

fn peer_id(marker: u8) -> Vec<u8> {
    let mut peer_id = vec![0, 32];
    peer_id.extend([marker; 32]);
    peer_id
}

fn endpoint(marker: u8) -> ValidatorOverlayEndpoint {
    ValidatorOverlayEndpoint::new(
        vec![marker; 32],
        peer_id(marker.wrapping_add(1)),
        vec![
            ValidatorOverlayRoute::tcp(
                ValidatorOverlayHost::ipv4([10, 0, 0, marker]),
                4_000 + u16::from(marker),
            )
            .unwrap(),
        ],
    )
    .unwrap()
}

struct StaticKeyResolver {
    lock: SpendLock,
    public_key: [u8; MLDSA65_PUBLIC_KEY_BYTES],
}

impl Mldsa65KeyResolver for StaticKeyResolver {
    fn resolve_mldsa65_public_key(
        &self,
        lock: SpendLock,
    ) -> Option<[u8; MLDSA65_PUBLIC_KEY_BYTES]> {
        (lock == self.lock).then_some(self.public_key)
    }
}

struct MapKeyResolver(BTreeMap<SpendLock, [u8; MLDSA65_PUBLIC_KEY_BYTES]>);

impl Mldsa65KeyResolver for MapKeyResolver {
    fn resolve_mldsa65_public_key(
        &self,
        lock: SpendLock,
    ) -> Option<[u8; MLDSA65_PUBLIC_KEY_BYTES]> {
        self.0.get(&lock).copied()
    }
}

fn signed_transaction() -> (WireTransaction, AnchorInput) {
    let seed = MlDsa65KeygenSeed::from_bytes([1; 32]);
    let public_key = seed.public_key();
    let anchor = AnchorInput {
        amount: 10,
        lock: SpendLock::for_mldsa65(public_key.as_bytes()),
    };
    let body = TransactionBody::new(
        1,
        Hash384([2; 48]),
        Hash384([3; 48]),
        TransactionType::Payment,
        3,
        3,
        vec![OutPoint {
            transaction_id: Hash384([4; 48]),
            output_index: 5,
        }],
        vec![TxOutput {
            amount: 9,
            lock: SpendLock::key_mldsa65([6; 40]).unwrap(),
        }],
        None,
        limits(),
    )
    .unwrap();
    let message = body.spend_message(0, anchor.amount, anchor.lock).unwrap();
    let signature = seed
        .sign(
            message.as_bytes(),
            SPEND_CONTEXT,
            [7; ML_DSA65_SIGNING_RANDOMNESS_BYTES],
        )
        .unwrap();
    let transaction = WireTransaction::new(
        body,
        vec![Witness::new(*public_key.as_bytes(), *signature.as_bytes())],
        limits(),
    )
    .unwrap();
    (transaction, anchor)
}

fn operation_body(operation: NativeOperation) -> TransactionBody {
    TransactionBody::new(
        1,
        Hash384([2; 48]),
        Hash384([3; 48]),
        operation.transaction_type(),
        3,
        9,
        vec![OutPoint {
            transaction_id: Hash384([4; 48]),
            output_index: 5,
        }],
        vec![TxOutput {
            amount: 1,
            lock: SpendLock::key_mldsa65([6; 40]).unwrap(),
        }],
        Some(operation),
        limits(),
    )
    .unwrap()
}

fn signed_witness(
    seed: &MlDsa65KeygenSeed,
    message: Hash384,
    context: &[u8],
    randomness: u8,
) -> Witness {
    let public_key = seed.public_key();
    let signature = seed
        .sign(
            message.as_bytes(),
            context,
            [randomness; ML_DSA65_SIGNING_RANDOMNESS_BYTES],
        )
        .unwrap();
    Witness::new(public_key.to_bytes(), signature.to_bytes())
}

fn owner_witness(seed: &MlDsa65KeygenSeed, message: Hash384, randomness: u8) -> Witness {
    signed_witness(seed, message, OPERATION_CONTEXT, randomness)
}

fn possession_witness(seed: &MlDsa65KeygenSeed, message: Hash384, randomness: u8) -> Witness {
    signed_witness(seed, message, POSSESSION_CONTEXT, randomness)
}

fn input_witness(seed: &MlDsa65KeygenSeed, body: &TransactionBody) -> Witness {
    let lock = SpendLock::for_mldsa65(seed.public_key().as_bytes());
    signed_witness(
        seed,
        body.spend_message(0, 10, lock).unwrap(),
        SPEND_CONTEXT,
        11,
    )
}

fn signed_threshold_transaction(
    referenced: bool,
) -> (
    WireTransaction,
    AnchorInput,
    ThresholdDescriptor,
    MapKeyResolver,
) {
    let members = [
        MlDsa65KeygenSeed::from_bytes([71; 32]),
        MlDsa65KeygenSeed::from_bytes([72; 32]),
        MlDsa65KeygenSeed::from_bytes([73; 32]),
    ];
    let descriptor = ThresholdDescriptor::new(
        2,
        members
            .iter()
            .map(|seed| seed.public_key().to_bytes())
            .collect(),
    )
    .unwrap();
    let anchor = AnchorInput {
        amount: 20,
        lock: SpendLock::for_threshold_mldsa65(&descriptor),
    };
    let body = TransactionBody::new(
        1,
        Hash384([2; 48]),
        Hash384([3; 48]),
        TransactionType::Payment,
        3,
        3,
        vec![OutPoint {
            transaction_id: Hash384([4; 48]),
            output_index: 5,
        }],
        vec![TxOutput {
            amount: 9,
            lock: SpendLock::key_mldsa65([6; 40]).unwrap(),
        }],
        None,
        limits(),
    )
    .unwrap();
    let message = body.spend_message(0, anchor.amount, anchor.lock).unwrap();
    let signatures = [0_usize, 2]
        .into_iter()
        .map(|member_index| {
            let public_key = descriptor.members()[member_index];
            let seed = members
                .iter()
                .find(|seed| seed.public_key().to_bytes() == public_key)
                .unwrap();
            let signature = seed
                .sign(
                    message.as_bytes(),
                    SPEND_CONTEXT,
                    [u8::try_from(80 + member_index).unwrap(); ML_DSA65_SIGNING_RANDOMNESS_BYTES],
                )
                .unwrap();
            IndexedSignature::new(u8::try_from(member_index).unwrap(), signature.to_bytes())
        })
        .collect();
    let witness = if referenced {
        Witness::threshold_referenced(
            descriptor.policy(),
            descriptor
                .members()
                .iter()
                .map(SpendLock::for_mldsa65)
                .collect(),
            signatures,
        )
    } else {
        Witness::threshold_inline(descriptor.clone(), signatures)
    };
    let resolver = MapKeyResolver(
        descriptor
            .members()
            .iter()
            .map(|public_key| (SpendLock::for_mldsa65(public_key), *public_key))
            .collect(),
    );
    (
        WireTransaction::new(body, vec![witness], limits()).unwrap(),
        anchor,
        descriptor,
        resolver,
    )
}

#[test]
fn input_signature_binds_the_anchor_output() {
    let (transaction, anchor) = signed_transaction();
    assert_eq!(verify_input_authorizations(&transaction, &[anchor]), Ok(()));

    assert_eq!(
        verify_input_authorizations(
            &transaction,
            &[AnchorInput {
                amount: 11,
                lock: anchor.lock,
            }],
        ),
        Err(AuthorizationError::Signature)
    );
}

#[test]
fn mismatched_lock_is_rejected_before_signature_work() {
    let (transaction, anchor) = signed_transaction();
    assert_eq!(
        verify_input_authorizations(
            &transaction,
            &[AnchorInput {
                amount: anchor.amount,
                lock: SpendLock::key_mldsa65([8; 40]).unwrap(),
            }],
        ),
        Err(AuthorizationError::LockMismatch)
    );
}

#[test]
fn referenced_input_witness_requires_and_uses_a_resolver() {
    let (inline_transaction, anchor) = signed_transaction();
    let transaction = WireTransaction::new(
        inline_transaction.body().clone(),
        vec![Witness::referenced(
            *inline_transaction.witnesses()[0]
                .direct_signature()
                .unwrap(),
        )],
        limits(),
    )
    .unwrap();
    let public_key = MlDsa65KeygenSeed::from_bytes([1; 32])
        .public_key()
        .to_bytes();
    let resolver = StaticKeyResolver {
        lock: anchor.lock,
        public_key,
    };

    assert_eq!(
        verify_input_authorizations(&transaction, &[anchor]),
        Err(AuthorizationError::ReferencedKeyResolverRequired)
    );
    assert_eq!(
        verify_input_authorizations_with_resolver(&transaction, &[anchor], &resolver),
        Ok(())
    );
}

#[test]
fn resolver_output_must_match_the_committed_lock() {
    let (inline_transaction, anchor) = signed_transaction();
    let transaction = WireTransaction::new(
        inline_transaction.body().clone(),
        vec![Witness::referenced(
            *inline_transaction.witnesses()[0]
                .direct_signature()
                .unwrap(),
        )],
        limits(),
    )
    .unwrap();
    let resolver = StaticKeyResolver {
        lock: anchor.lock,
        public_key: MlDsa65KeygenSeed::from_bytes([2; 32])
            .public_key()
            .to_bytes(),
    };

    assert_eq!(
        verify_input_authorizations_with_resolver(&transaction, &[anchor], &resolver),
        Err(AuthorizationError::LockMismatch)
    );
}

#[test]
fn threshold_input_requires_distinct_authorized_members() {
    let (transaction, anchor, descriptor, _) = signed_threshold_transaction(false);
    assert_eq!(verify_input_authorizations(&transaction, &[anchor]), Ok(()));

    let body = transaction.body().clone();
    let message = body.spend_message(0, anchor.amount, anchor.lock).unwrap();
    let attacker = MlDsa65KeygenSeed::from_bytes([74; 32]);
    let forged = attacker
        .sign(
            message.as_bytes(),
            SPEND_CONTEXT,
            [75; ML_DSA65_SIGNING_RANDOMNESS_BYTES],
        )
        .unwrap();
    let invalid = WireTransaction::new(
        body,
        vec![Witness::threshold_inline(
            descriptor,
            vec![
                IndexedSignature::new(0, forged.to_bytes()),
                transaction.witnesses()[0].indexed_signatures().unwrap()[1].clone(),
            ],
        )],
        limits(),
    )
    .unwrap();

    assert_eq!(
        verify_input_authorizations(&invalid, &[anchor]),
        Err(AuthorizationError::Signature)
    );
}

#[test]
fn referenced_threshold_input_resolves_every_member_at_its_anchor() {
    let (transaction, anchor, _, resolver) = signed_threshold_transaction(true);

    assert_eq!(
        verify_input_authorizations(&transaction, &[anchor]),
        Err(AuthorizationError::ReferencedKeyResolverRequired)
    );
    assert_eq!(
        verify_input_authorizations_with_resolver(&transaction, &[anchor], &resolver),
        Ok(())
    );

    let mut incomplete = resolver.0.clone();
    incomplete.pop_first();
    assert_eq!(
        verify_input_authorizations_with_resolver(
            &transaction,
            &[anchor],
            &MapKeyResolver(incomplete),
        ),
        Err(AuthorizationError::ReferencedKeyUnavailable)
    );
}

#[test]
fn register_binds_the_registry_owner_and_new_consensus_key() {
    let input = MlDsa65KeygenSeed::from_bytes([21; 32]);
    let owner = MlDsa65KeygenSeed::from_bytes([22; 32]);
    let consensus = MlDsa65KeygenSeed::from_bytes([23; 32]);
    let owner_lock = SpendLock::for_mldsa65(owner.public_key().as_bytes());
    let body = operation_body(NativeOperation::Register {
        consensus_public_key: consensus.public_key().to_bytes(),
        endpoint: endpoint(23),
        owner_lock,
        reward_lock: SpendLock::key_mldsa65([24; 40]).unwrap(),
        self_bond_amount: 3,
        commission_bps: 100,
    });
    let transaction = WireTransaction::new(
        body.clone(),
        vec![
            input_witness(&input, &body),
            owner_witness(&owner, body.operation_authorization_message(0), 25),
            possession_witness(&consensus, body.proof_of_possession_message(), 26),
        ],
        limits(),
    )
    .unwrap();

    assert_eq!(verify_operation_authorizations(&transaction, None), Ok(()));
    assert_eq!(
        verify_operation_authorizations(
            &transaction,
            Some(OperationAuthorityTarget::Registry(owner_lock)),
        ),
        Err(OperationAuthorizationError::UnexpectedAuthorityTarget)
    );
}

#[test]
fn commission_binds_the_existing_registry_owner() {
    let input = MlDsa65KeygenSeed::from_bytes([31; 32]);
    let owner = MlDsa65KeygenSeed::from_bytes([32; 32]);
    let owner_lock = SpendLock::for_mldsa65(owner.public_key().as_bytes());
    let body = operation_body(NativeOperation::Commission {
        validator_id: Hash384([33; 48]),
        expected_owner_nonce: 4,
        commission_bps: 250,
    });
    let transaction = WireTransaction::new(
        body.clone(),
        vec![
            input_witness(&input, &body),
            owner_witness(&owner, body.operation_authorization_message(0), 34),
        ],
        limits(),
    )
    .unwrap();

    assert_eq!(
        verify_operation_authorizations(
            &transaction,
            Some(OperationAuthorityTarget::Registry(owner_lock)),
        ),
        Ok(())
    );
    assert_eq!(
        verify_operation_authorizations(&transaction, None),
        Err(OperationAuthorizationError::MissingAuthorityTarget)
    );
}

#[test]
fn referenced_operation_witness_requires_and_uses_a_resolver() {
    let owner = MlDsa65KeygenSeed::from_bytes([61; 32]);
    let consensus = MlDsa65KeygenSeed::from_bytes([62; 32]);
    let owner_lock = SpendLock::for_mldsa65(owner.public_key().as_bytes());
    let body = operation_body(NativeOperation::Register {
        consensus_public_key: consensus.public_key().to_bytes(),
        endpoint: endpoint(62),
        owner_lock,
        reward_lock: SpendLock::key_mldsa65([63; 40]).unwrap(),
        self_bond_amount: 3,
        commission_bps: 100,
    });
    let owner_signature = owner
        .sign(
            body.operation_authorization_message(0).as_bytes(),
            OPERATION_CONTEXT,
            [64; ML_DSA65_SIGNING_RANDOMNESS_BYTES],
        )
        .unwrap();
    let transaction = WireTransaction::new(
        body.clone(),
        vec![
            Witness::new(
                [0; MLDSA65_PUBLIC_KEY_BYTES],
                [0; crate::MLDSA65_SIGNATURE_BYTES],
            ),
            Witness::referenced(owner_signature.to_bytes()),
            possession_witness(&consensus, body.proof_of_possession_message(), 65),
        ],
        limits(),
    )
    .unwrap();
    let resolver = StaticKeyResolver {
        lock: owner_lock,
        public_key: owner.public_key().to_bytes(),
    };

    assert_eq!(
        verify_operation_authorizations(&transaction, None),
        Err(OperationAuthorizationError::ReferencedKeyResolverRequired)
    );
    assert_eq!(
        verify_operation_authorizations_with_resolver(&transaction, None, &resolver),
        Ok(())
    );
}

#[test]
fn rotate_uses_the_anchored_registry_owner_and_new_key_possession() {
    let input = MlDsa65KeygenSeed::from_bytes([31; 32]);
    let owner = MlDsa65KeygenSeed::from_bytes([32; 32]);
    let new_key = MlDsa65KeygenSeed::from_bytes([33; 32]);
    let owner_lock = SpendLock::for_mldsa65(owner.public_key().as_bytes());
    let body = operation_body(NativeOperation::Rotate {
        validator_id: Hash384([34; 48]),
        expected_owner_nonce: 7,
        new_consensus_public_key: new_key.public_key().to_bytes(),
        endpoint: endpoint(33),
    });
    let transaction = WireTransaction::new(
        body.clone(),
        vec![
            input_witness(&input, &body),
            owner_witness(&owner, body.operation_authorization_message(0), 35),
            possession_witness(&new_key, body.proof_of_possession_message(), 36),
        ],
        limits(),
    )
    .unwrap();

    assert_eq!(
        verify_operation_authorizations(
            &transaction,
            Some(OperationAuthorityTarget::Registry(owner_lock)),
        ),
        Ok(())
    );
    assert_eq!(
        verify_operation_authorizations(
            &transaction,
            Some(OperationAuthorityTarget::Position(owner_lock)),
        ),
        Err(OperationAuthorizationError::UnexpectedAuthorityTarget)
    );
    assert_eq!(
        verify_operation_authorizations(
            &transaction,
            Some(OperationAuthorityTarget::Registry(
                SpendLock::key_mldsa65([37; 40]).unwrap(),
            )),
        ),
        Err(OperationAuthorizationError::LockMismatch)
    );
}

#[test]
fn endpoint_update_binds_the_registry_owner_and_current_key_possession() {
    let input = MlDsa65KeygenSeed::from_bytes([41; 32]);
    let owner = MlDsa65KeygenSeed::from_bytes([42; 32]);
    let validator = MlDsa65KeygenSeed::from_bytes([43; 32]);
    let owner_lock = SpendLock::for_mldsa65(owner.public_key().as_bytes());
    let body = operation_body(NativeOperation::Endpoint {
        validator_id: Hash384([44; 48]),
        expected_owner_nonce: 7,
        expected_consensus_key_version: 8,
        consensus_public_key: validator.public_key().to_bytes(),
        endpoint: endpoint(43),
    });
    let transaction = WireTransaction::new(
        body.clone(),
        vec![
            input_witness(&input, &body),
            owner_witness(&owner, body.operation_authorization_message(0), 45),
            possession_witness(&validator, body.proof_of_possession_message(), 46),
        ],
        limits(),
    )
    .unwrap();

    assert_eq!(
        verify_operation_authorizations(
            &transaction,
            Some(OperationAuthorityTarget::Registry(owner_lock)),
        ),
        Ok(())
    );
    assert_eq!(
        verify_operation_authorizations(
            &transaction,
            Some(OperationAuthorityTarget::Registry(
                SpendLock::key_mldsa65([47; 40]).unwrap(),
            )),
        ),
        Err(OperationAuthorizationError::LockMismatch)
    );

    let wrong_key = MlDsa65KeygenSeed::from_bytes([48; 32]);
    let invalid = WireTransaction::new(
        body.clone(),
        vec![
            input_witness(&input, &body),
            owner_witness(&owner, body.operation_authorization_message(0), 49),
            possession_witness(&wrong_key, body.proof_of_possession_message(), 50),
        ],
        limits(),
    )
    .unwrap();
    assert_eq!(
        verify_operation_authorizations(
            &invalid,
            Some(OperationAuthorityTarget::Registry(owner_lock)),
        ),
        Err(OperationAuthorizationError::LockMismatch)
    );
}

#[test]
fn heartbeat_binds_the_registered_validator_key() {
    let funder = MlDsa65KeygenSeed::from_bytes([71; 32]);
    let validator = MlDsa65KeygenSeed::from_bytes([72; 32]);
    let body = operation_body(NativeOperation::Heartbeat {
        validator_id: Hash384([73; 48]),
        expected_consensus_key_version: 4,
        expected_heartbeat_epoch: 9,
    });
    let transaction = WireTransaction::new(
        body.clone(),
        vec![
            input_witness(&funder, &body),
            signed_witness(
                &validator,
                body.validator_heartbeat_message(),
                VALIDATOR_HEARTBEAT_CONTEXT,
                74,
            ),
        ],
        limits(),
    )
    .unwrap();

    assert_eq!(
        verify_operation_authorizations(
            &transaction,
            Some(OperationAuthorityTarget::ValidatorConsensus(
                validator.public_key().to_bytes(),
            )),
        ),
        Ok(())
    );
    assert_eq!(
        verify_operation_authorizations(
            &transaction,
            Some(OperationAuthorityTarget::ValidatorConsensus(
                MlDsa65KeygenSeed::from_bytes([75; 32])
                    .public_key()
                    .to_bytes(),
            )),
        ),
        Err(OperationAuthorizationError::LockMismatch)
    );
}

#[test]
fn evidence_has_no_extra_owner_authority() {
    let input = MlDsa65KeygenSeed::from_bytes([41; 32]);
    let body = operation_body(NativeOperation::Evidence {
        evidence: crate::EquivocationEvidence::vote(
            [42; crate::EQUIVOCATION_VOTE_BYTES],
            [43; crate::EQUIVOCATION_VOTE_BYTES],
        ),
    });
    let transaction =
        WireTransaction::new(body.clone(), vec![input_witness(&input, &body)], limits()).unwrap();

    assert_eq!(verify_operation_authorizations(&transaction, None), Ok(()));
    assert_eq!(
        verify_operation_authorizations(
            &transaction,
            Some(OperationAuthorityTarget::Position(
                SpendLock::key_mldsa65([44; 40]).unwrap(),
            )),
        ),
        Err(OperationAuthorizationError::UnexpectedAuthorityTarget)
    );
}
