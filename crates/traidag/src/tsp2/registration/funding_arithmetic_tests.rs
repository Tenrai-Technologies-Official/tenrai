use super::*;
use crate::tsp2::class_admission::Tsp2TransparentInputs;
use tenrai_primitives::{NativeBranch, NativeLock, native_hash};

/// Private-transition fixtures verify recipient proofs independently of the transparent effect.
/// Their funding capability is still made by real signatures and the production admission path;
/// producer tests separately require these inputs to exist in the candidate's transparent state.
pub(crate) fn funded_authorization(
    authorization: Tsp2RecipientRegistryAuthorization,
    protocol: u16,
    height: u64,
) -> Result<Tsp2AdmittedRegistration, super::super::chain::Tsp2ArtifactError> {
    let mut fixture = Fixture::new();
    let chain = authorization.chain_id();
    let params = authorization.rules_hash();
    fixture.rules = PaymentRules::new(chain, protocol, fixture.rules.ledger()).unwrap();
    let until = height.checked_add(6).unwrap();
    let draft = fixture.signed(&authorization, 0x41, 1, height, until, 0x51);
    let fee = tsp2_registration_fee_quote(&draft, fixture.rules)
        .unwrap()
        .minimum_fee_atoms;
    let funding = fixture.signed(&authorization, 0x41, INPUT_ATOMS - fee, height, until, 0x51);
    let frame = Tsp2RegistrationFrame::new(
        authorization,
        funding,
        fixture.rules.ledger().transaction_limits(),
    )
    .unwrap();
    Tsp2AdmittedRegistration::admit_funded(
        frame,
        chain,
        params,
        fixture.rules,
        height,
        &fixture.inputs(),
    )
}

struct FixedInputs {
    amount: u128,
    lock: SpendLock,
}
impl Tsp2TransparentInputs for FixedInputs {
    fn unspent(&self, _outpoint: OutPoint) -> Result<Option<AnchorInput>, String> {
        Ok(Some(AnchorInput {
            amount: self.amount,
            lock: self.lock,
        }))
    }
    fn verify_witnesses(
        &self,
        _transaction: &WireTransaction,
        _inputs: &[AnchorInput],
    ) -> Result<(), String> {
        panic!("invalid arithmetic must fail before witness verification")
    }
}

fn overflow_frame(
    fixture: &Fixture,
    inputs: Vec<OutPoint>,
    outputs: Vec<TxOutput>,
) -> Tsp2RegistrationFrame {
    let authorization = fixture.authorization(0x32);
    let count = inputs.len();
    let body = TransactionBody::new(
        2,
        hash(1),
        fixture.rules.ledger().hash(),
        TransactionType::PrivateRegister,
        2,
        8,
        inputs,
        outputs,
        Some(NativeOperation::PrivateRegister {
            authorization_id: authorization.id(),
        }),
        fixture.rules.ledger().transaction_limits(),
    )
    .unwrap();
    let witnesses = (0..count)
        .map(|_| {
            Witness::inline(
                fixture.sponsor.public_key().to_bytes(),
                [0; tenrai_wire::MLDSA65_SIGNATURE_BYTES],
            )
        })
        .collect();
    let funding =
        WireTransaction::new(body, witnesses, fixture.rules.ledger().transaction_limits()).unwrap();
    Tsp2RegistrationFrame::new(
        authorization,
        funding,
        fixture.rules.ledger().transaction_limits(),
    )
    .unwrap()
}

#[test]
fn input_and_output_u128_sums_cannot_wrap_into_a_small_fee() {
    let fixture = Fixture::new();
    let lock = SpendLock::for_mldsa65(fixture.sponsor.public_key().as_bytes());
    let inputs = FixedInputs {
        amount: u128::MAX,
        lock,
    };
    let input_overflow = overflow_frame(
        &fixture,
        vec![Fixture::coin(0x41), Fixture::coin(0x42)],
        vec![TxOutput { amount: 1, lock }],
    );
    let result = Tsp2AdmittedRegistration::admit_funded(
        input_overflow,
        hash(1),
        hash(2),
        fixture.rules,
        2,
        &inputs,
    );
    assert!(result.unwrap_err().to_string().contains("inputs overflow"));
    let output_overflow = overflow_frame(
        &fixture,
        vec![Fixture::coin(0x41)],
        vec![
            TxOutput {
                amount: u128::MAX,
                lock,
            },
            TxOutput { amount: 1, lock },
        ],
    );
    let result = Tsp2AdmittedRegistration::admit_funded(
        output_overflow,
        hash(1),
        hash(2),
        fixture.rules,
        2,
        &inputs,
    );
    assert!(result.unwrap_err().to_string().contains("change overflows"));
    let overspend = overflow_frame(
        &fixture,
        vec![Fixture::coin(0x41)],
        vec![TxOutput { amount: 10, lock }],
    );
    let result = Tsp2AdmittedRegistration::admit_funded(
        overspend,
        hash(1),
        hash(2),
        fixture.rules,
        2,
        &FixedInputs { amount: 9, lock },
    );
    assert!(result.unwrap_err().to_string().contains("change exceeds"));
}

#[test]
fn private_registration_keeps_input_uniqueness_and_zero_operation_id_rules() {
    let fixture = Fixture::new();
    let limits = fixture.rules.ledger().transaction_limits();
    let make = |inputs, authorization_id| {
        TransactionBody::new(
            2,
            hash(1),
            fixture.rules.ledger().hash(),
            TransactionType::PrivateRegister,
            2,
            8,
            inputs,
            vec![],
            Some(NativeOperation::PrivateRegister { authorization_id }),
            limits,
        )
    };
    assert!(make(vec![Fixture::coin(0x41), Fixture::coin(0x41)], hash(1)).is_err());
    assert!(make(vec![Fixture::coin(0x42), Fixture::coin(0x41)], hash(1)).is_err());
    assert!(make(vec![], hash(1)).is_err());
    assert!(make(vec![Fixture::coin(0x41)], Hash384::ZERO).is_err());
    assert_eq!(
        tenrai_wire::operation_authority_count(TransactionType::PrivateRegister),
        0
    );
    assert_eq!(TransactionType::PrivateRegister as u8, 13);
}

fn native_frame(
    fixture: &Fixture,
    descriptor: NativeLock,
    branch: NativeBranch,
    preimage: Vec<u8>,
    from: u64,
    until: u64,
    change: u128,
) -> Tsp2RegistrationFrame {
    let authorization = fixture.authorization(0x32);
    let body = TransactionBody::new(
        2,
        hash(1),
        fixture.rules.ledger().hash(),
        TransactionType::PrivateRegister,
        from,
        until,
        vec![Fixture::coin(0x41)],
        vec![TxOutput {
            amount: change,
            lock: SpendLock::for_mldsa65(fixture.sponsor.public_key().as_bytes()),
        }],
        Some(NativeOperation::PrivateRegister {
            authorization_id: authorization.id(),
        }),
        fixture.rules.ledger().transaction_limits(),
    )
    .unwrap();
    let message = body
        .spend_message(0, INPUT_ATOMS, descriptor.lock())
        .unwrap();
    let signature = fixture
        .sponsor
        .sign(message.as_bytes(), tenrai_wire::SPEND_CONTEXT, [0x61; 32])
        .unwrap();
    let witness = Witness::native(
        descriptor,
        branch,
        preimage,
        fixture.sponsor.public_key().to_bytes(),
        signature.to_bytes(),
    )
    .unwrap();
    let funding = WireTransaction::new(
        body,
        vec![witness],
        fixture.rules.ledger().transaction_limits(),
    )
    .unwrap();
    Tsp2RegistrationFrame::new(
        authorization,
        funding,
        fixture.rules.ledger().transaction_limits(),
    )
    .unwrap()
}

#[test]
fn native_htlc_funding_preserves_claim_refund_boundaries_and_requires_the_secret() {
    let mut fixture = Fixture::new();
    let sponsor = SpendLock::for_mldsa65(fixture.sponsor.public_key().as_bytes());
    let secret = vec![0x71; 32];
    let descriptor = NativeLock::Htlc {
        claim: sponsor,
        refund: sponsor,
        hash: native_hash(&secret),
        refund_height: 10,
    };
    // Model an already finalized HTLC output at the funding outpoint.
    let update = {
        let mut overlay = fixture.utxos.overlay(&fixture.nodes);
        overlay.remove(Fixture::coin(0x41)).unwrap().unwrap();
        overlay
            .insert(
                UtxoRecord::new(
                    Fixture::coin(0x41),
                    INPUT_ATOMS,
                    descriptor.lock(),
                    0,
                    UtxoSource::Regular,
                )
                .unwrap(),
            )
            .unwrap();
        overlay.finish().unwrap()
    };
    fixture
        .nodes
        .0
        .extend(update.nodes().map(|(id, bytes)| (id, bytes.to_vec())));
    fixture.utxos = fixture.utxos.apply(&update).unwrap();
    for (branch, preimage, from, until, valid) in [
        (NativeBranch::Claim, secret.clone(), 2, 9, true),
        (NativeBranch::Claim, secret, 2, 10, false),
        (NativeBranch::Claim, vec![0x72; 32], 2, 9, false),
        (NativeBranch::Refund, vec![], 9, 10, false),
        (NativeBranch::Refund, vec![], 10, 12, true),
    ] {
        let draft = native_frame(
            &fixture,
            descriptor,
            branch,
            preimage.clone(),
            from,
            until,
            1,
        );
        let fee = tsp2_registration_fee_quote(draft.funding(), fixture.rules)
            .unwrap()
            .minimum_fee_atoms;
        let frame = native_frame(
            &fixture,
            descriptor,
            branch,
            preimage,
            from,
            until,
            INPUT_ATOMS - fee,
        );
        assert_eq!(
            Tsp2AdmittedRegistration::admit_funded(
                frame,
                hash(1),
                hash(2),
                fixture.rules,
                2,
                &fixture.inputs()
            )
            .is_ok(),
            valid,
            "{branch:?} {from}..{until}"
        );
    }
}

#[test]
fn cached_funding_cannot_bypass_a_same_protocol_ledger_fee_upgrade() {
    let mut fixture = Fixture::new();
    let current = fixture.current();
    let frame = fixture.frame(0x32, 0x41);
    let cached = fixture.admit(frame.clone());
    let mut pool = pool();
    pool.admit_funded_registration(
        frame.clone(),
        fixture.rules,
        2,
        &current,
        &fixture.nodes,
        &fixture.inputs(),
    )
    .unwrap();
    let ledger = LedgerRules::new(
        fixture.rules.ledger().transaction_limits(),
        fixture.rules.ledger().mass_rules(),
        FeeRules {
            minimum_fee_per_mass: 6,
        },
    )
    .unwrap();
    let upgraded = PaymentRules::new(
        fixture.rules.chain_id(),
        fixture.rules.protocol_version(),
        ledger,
    )
    .unwrap();
    // Keep the namespace fixed to exercise pricing directly.
    // A real profile change also changes the parameter hash.
    assert!(!cached.runs_with(upgraded));
    assert!(!cached.effect().require_payment_rules(upgraded));
    assert!(
        Tsp2AdmittedRegistration::admit_funded(
            frame,
            hash(1),
            hash(2),
            upgraded,
            2,
            &fixture.inputs()
        )
        .is_err(),
        "a fresh validator refuses the old ledger binding too"
    );
    assert!(
        pool.select_registrations(
            16,
            2,
            upgraded,
            &current,
            &fixture.nodes,
            |_| true,
            |_| true
        )
        .unwrap()
        .is_empty(),
        "a cached local proposal must skip it"
    );
    fixture.rules = upgraded;
    let fresh = fixture.admit(fixture.frame(0x32, 0x41));
    assert!(fresh.runs_with(upgraded));
    assert!(fresh.effect().require_payment_rules(upgraded));
    assert!(fresh.fee_atoms() > cached.fee_atoms());
}

#[test]
fn registration_signature_and_wire_caps_survive_a_more_permissive_ledger() {
    use tenrai_primitives::ThresholdPolicy;
    use tenrai_wire::IndexedSignature;
    let fixture = Fixture::new();
    let authorization = fixture.authorization(0x32);
    let mut limits = fixture.rules.ledger().transaction_limits();
    limits.max_signature_checks = 20;
    limits.max_wire_bytes = 200_000;
    let body = TransactionBody::new(
        2,
        hash(1),
        fixture.rules.ledger().hash(),
        TransactionType::PrivateRegister,
        2,
        8,
        (0x41..0x45).map(Fixture::coin).collect(),
        vec![],
        Some(NativeOperation::PrivateRegister {
            authorization_id: authorization.id(),
        }),
        limits,
    )
    .unwrap();
    let mut members: Vec<_> = (1..=5)
        .map(|marker| {
            SpendLock::for_mldsa65(&[marker; tenrai_primitives::MLDSA65_PUBLIC_KEY_BYTES])
        })
        .collect();
    members.sort_unstable();
    let witnesses = (0..4)
        .map(|_| {
            Witness::threshold_referenced(
                ThresholdPolicy::ThreeOfFive,
                members.clone(),
                (0..3)
                    .map(|index| {
                        IndexedSignature::new(index, [0; tenrai_wire::MLDSA65_SIGNATURE_BYTES])
                    })
                    .collect(),
            )
        })
        .collect();
    let funding = WireTransaction::new(body, witnesses, limits).unwrap();
    assert_eq!(funding.signature_check_count(), 12);
    assert!(
        funding.canonical_bytes().len()
            < super::super::registration_frame::TSP2_REGISTRATION_MAX_FUNDING_BYTES
    );
    assert!(Tsp2RegistrationFrame::new(authorization, funding, limits).is_err());
    assert_eq!(
        super::super::registration_frame::TSP2_REGISTRATION_MAX_CUT_SIGNATURE_CHECKS,
        176
    );
    assert_eq!(
        super::super::registration_frame::TSP2_REGISTRATION_MAX_CUT_BYTES,
        859_904
    );
}
