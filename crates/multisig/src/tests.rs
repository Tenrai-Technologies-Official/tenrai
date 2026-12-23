use super::*;
use tenrai_auth::{ML_DSA65_SIGNING_RANDOMNESS_BYTES, MlDsa65KeygenSeed};
use tenrai_wire::{AuthorizationError, OutPoint, TxOutput};

fn limits() -> TransactionLimits {
    TransactionLimits {
        max_wire_bytes: 64 * 1024,
        max_inputs: 8,
        max_outputs: 8,
        max_operation_bytes: 0,
        max_witnesses: 8,
        max_signature_checks: 8,
    }
}

fn descriptor() -> ThresholdDescriptor {
    ThresholdDescriptor::new(
        2,
        vec![
            [1; MLDSA65_PUBLIC_KEY_BYTES],
            [2; MLDSA65_PUBLIC_KEY_BYTES],
            [3; MLDSA65_PUBLIC_KEY_BYTES],
        ],
    )
    .unwrap()
}

fn body() -> TransactionBody {
    TransactionBody::new(
        1,
        Hash384([1; 48]),
        Hash384([2; 48]),
        TransactionType::Payment,
        10,
        11,
        vec![OutPoint {
            transaction_id: Hash384([3; 48]),
            output_index: 0,
        }],
        vec![TxOutput {
            amount: 90,
            lock: SpendLock::BURN,
        }],
        None,
        limits(),
    )
    .unwrap()
}

fn unsigned(profile: MultisigWitnessProfile) -> MultisigPackage {
    MultisigPackage::new_with_profile(descriptor(), profile, body(), vec![100]).unwrap()
}

fn v1_bytes(package: &MultisigPackage) -> Vec<u8> {
    let mut encoder = Encoder::default();
    encoder.bytes(PACKAGE_MAGIC_V1);
    encoder.u16(PACKAGE_FORMAT_V1);
    encode_descriptor(&mut encoder, &package.descriptor);
    package.body.encode(&mut encoder);
    encoder.u32(u32::try_from(package.input_amounts.len()).unwrap());
    for amount in &package.input_amounts {
        encoder.u128(*amount);
    }
    encoder.u32(u32::try_from(package.signatures.len()).unwrap());
    for signature in &package.signatures {
        encoder.u32(signature.input_index);
        encoder.u8(signature.member_index);
        encoder.bytes(&signature.signature);
    }
    encoder.finish()
}

#[test]
fn v1_package_bytes_are_rejected() {
    let package = unsigned(MultisigWitnessProfile::Inline);
    let old_bytes = v1_bytes(&package);

    assert!(matches!(
        MultisigPackage::from_bytes(&old_bytes, limits()),
        Err(MultisigError::Package)
    ));
}

#[test]
fn witness_profile_is_bound_to_template_digest_and_combine_identity() {
    let descriptor = descriptor();
    let inline = MultisigPackage::new(descriptor.clone(), body(), vec![100]).unwrap();
    let referenced = MultisigPackage::new_with_profile(
        descriptor.clone(),
        MultisigWitnessProfile::referenced(&descriptor),
        body(),
        vec![100],
    )
    .unwrap();

    assert_ne!(inline.template_digest(), referenced.template_digest());
    assert!(matches!(
        MultisigPackage::combine(vec![inline, referenced]),
        Err(MultisigError::DifferentPackage)
    ));
}

struct Resolver(Vec<(SpendLock, [u8; MLDSA65_PUBLIC_KEY_BYTES])>);

impl Mldsa65KeyResolver for Resolver {
    fn resolve_mldsa65_public_key(
        &self,
        lock: SpendLock,
    ) -> Option<[u8; MLDSA65_PUBLIC_KEY_BYTES]> {
        self.0
            .iter()
            .find_map(|(candidate, public_key)| (*candidate == lock).then_some(*public_key))
    }
}

fn signed_package(
    witness_profile: impl FnOnce(&ThresholdDescriptor) -> MultisigWitnessProfile,
) -> (MultisigPackage, Resolver) {
    let mut signing_keys = Vec::new();
    for marker in [11_u8, 12, 13] {
        let seed = MlDsa65KeygenSeed::from_bytes([marker; 32]);
        signing_keys.push((seed.public_key().to_bytes(), seed));
    }
    let descriptor = ThresholdDescriptor::new(
        2,
        signing_keys
            .iter()
            .map(|(public_key, _)| *public_key)
            .collect(),
    )
    .unwrap();
    let mut package = MultisigPackage::new_with_profile(
        descriptor.clone(),
        witness_profile(&descriptor),
        body(),
        vec![100],
    )
    .unwrap();

    for (member_index, public_key) in descriptor.members().iter().take(2).enumerate() {
        let signing_key = signing_keys
            .iter()
            .find_map(|(candidate, seed)| (candidate == public_key).then_some(seed))
            .unwrap();
        let message = package
            .member_signing_messages(*public_key)
            .unwrap()
            .into_iter()
            .next()
            .unwrap();
        let signature = signing_key
            .sign(
                message.as_bytes(),
                SPEND_CONTEXT,
                [u8::try_from(member_index + 1).unwrap(); ML_DSA65_SIGNING_RANDOMNESS_BYTES],
            )
            .unwrap()
            .to_bytes();
        package = package
            .add_member_signatures(*public_key, vec![signature])
            .unwrap();
    }

    let resolver = Resolver(
        descriptor
            .members()
            .iter()
            .map(|public_key| (SpendLock::for_mldsa65(public_key), *public_key))
            .collect(),
    );
    (package, resolver)
}

#[test]
fn referenced_packages_require_and_use_a_local_resolver() {
    let (package, resolver) = signed_package(MultisigWitnessProfile::referenced);
    assert!(matches!(
        package.complete(limits()),
        Err(MultisigError::ReferencedResolverRequired)
    ));

    let encoded = package.canonical_bytes().unwrap();
    let decoded = MultisigPackage::from_bytes(&encoded, limits()).unwrap();
    assert_eq!(decoded, package);
    assert_eq!(decoded.canonical_bytes().unwrap(), encoded);

    let transaction = decoded.complete_with_resolver(limits(), &resolver).unwrap();
    let descriptor_resolved = decoded.complete_with_descriptor_resolver(limits()).unwrap();
    assert_eq!(
        descriptor_resolved.canonical_bytes(),
        transaction.canonical_bytes()
    );
    assert!(matches!(
        &transaction.witnesses()[0],
        Witness::ThresholdReferenced { .. }
    ));
    assert_eq!(
        verify_input_authorizations_with_resolver(
            &transaction,
            &[AnchorInput {
                amount: 100,
                lock: SpendLock::for_threshold_mldsa65(package.descriptor()),
            }],
            &resolver,
        ),
        Ok(())
    );

    let unavailable = Resolver(Vec::new());
    assert!(matches!(
        package.complete_with_resolver(limits(), &unavailable),
        Err(MultisigError::InvalidSignature)
    ));
    assert_eq!(
        verify_input_authorizations(
            &transaction,
            &[AnchorInput {
                amount: 100,
                lock: SpendLock::for_threshold_mldsa65(package.descriptor()),
            }]
        ),
        Err(AuthorizationError::ReferencedKeyResolverRequired)
    );
}

#[test]
fn inline_packages_keep_the_no_resolver_completion_api() {
    let (package, _) = signed_package(|_| MultisigWitnessProfile::Inline);

    let transaction = package.complete(limits()).unwrap();
    assert!(matches!(
        &transaction.witnesses()[0],
        Witness::ThresholdInline { .. }
    ));
    assert_eq!(
        verify_input_authorizations(
            &transaction,
            &[AnchorInput {
                amount: 100,
                lock: SpendLock::for_threshold_mldsa65(package.descriptor()),
            }],
        ),
        Ok(())
    );
}

#[test]
fn referenced_member_locks_must_be_canonical_and_profile_encoding_is_checked() {
    let descriptor = descriptor();
    let mut member_locks = MultisigWitnessProfile::referenced(&descriptor)
        .member_locks()
        .unwrap()
        .to_vec();
    member_locks.swap(0, 1);
    assert!(matches!(
        MultisigPackage::new_with_profile(
            descriptor.clone(),
            MultisigWitnessProfile::Referenced { member_locks },
            body(),
            vec![100],
        ),
        Err(MultisigError::Package)
    ));

    let package = unsigned(MultisigWitnessProfile::referenced(&descriptor));
    let bytes = package.canonical_bytes().unwrap();
    let decoded = MultisigPackage::from_bytes(&bytes, limits()).unwrap();
    assert_eq!(decoded, package);
    assert_eq!(decoded.canonical_bytes().unwrap(), bytes);
    assert!(matches!(
        decoded.witness_profile(),
        MultisigWitnessProfile::Referenced { .. }
    ));
    let profile_offset =
        PACKAGE_MAGIC.len() + 2 + 2 + descriptor.members().len() * MLDSA65_PUBLIC_KEY_BYTES;

    let mut unknown_profile = bytes.clone();
    unknown_profile[profile_offset] = 0xff;
    assert!(matches!(
        MultisigPackage::from_bytes(&unknown_profile, limits()),
        Err(MultisigError::Package)
    ));

    let first_lock = profile_offset + 1;
    let second_lock = first_lock + SPEND_LOCK_BYTES;
    let mut reordered_locks = bytes;
    let first = reordered_locks[first_lock..first_lock + SPEND_LOCK_BYTES].to_vec();
    let second = reordered_locks[second_lock..second_lock + SPEND_LOCK_BYTES].to_vec();
    reordered_locks[first_lock..first_lock + SPEND_LOCK_BYTES].copy_from_slice(&second);
    reordered_locks[second_lock..second_lock + SPEND_LOCK_BYTES].copy_from_slice(&first);
    assert!(matches!(
        MultisigPackage::from_bytes(&reordered_locks, limits()),
        Err(MultisigError::Package)
    ));
}

#[test]
fn each_input_has_its_own_signature_limit() {
    let signature = |input_index, member_index| PackageSignature {
        input_index,
        member_index,
        signature: [0; MLDSA65_SIGNATURE_BYTES],
    };
    let balanced = [
        signature(0, 0),
        signature(0, 1),
        signature(1, 0),
        signature(1, 2),
    ];
    validate_signature_order(&balanced, 2).unwrap();
    let uneven = [
        signature(0, 0),
        signature(0, 1),
        signature(0, 2),
        signature(1, 0),
    ];
    assert!(matches!(
        validate_signature_order(&uneven, 2),
        Err(MultisigError::Package)
    ));
}
