use std::collections::BTreeMap;

use rand_core::{CryptoRng, Error as RngError, RngCore};
use tenrai_auth::{MlDsa65KeygenSeed, MlKem768KeyPair};
use tenrai_primitives::{Hash384, SpendLock};
use tenrai_wire::{
    AnchorInput, NativeOperation, OutPoint, TransactionBody, TransactionType, TxOutput,
    WireTransaction, Witness,
};

use super::chain::{Tsp2ChainState, Tsp2CutOutcome, Tsp2CutStatements, run_private_stage};
use super::class_admission::{Tsp2AdmittedRegistration, Tsp2FinalizedInputs};
use super::cut_transition::Tsp2CutTransition;
use super::private_pool::{Tsp2PoolError, Tsp2PoolLimits, Tsp2PrivatePool};
use super::profile::Tsp2Profile;
use super::registration_frame::{TSP2_REGISTRATION_FRAME_FIXED_BYTES, Tsp2RegistrationFrame};
use super::registration_funding::{TSP2_REGISTRATION_RECOVERY_BYTES, tsp2_registration_fee_quote};
use super::{
    Tsp2OwnerAuthorizationCommitment, Tsp2RecipientRecord, Tsp2RecipientRegistryAuthorization,
};
use crate::ordered_index::{OrderedIndexError, OrderedIndexNodeReader};
use crate::patricia::{MapError, NodeReader};
use crate::{
    AvailabilityQueue, FeeRules, FinalizedHead, KeyRegistry, LedgerRules, PaymentRules,
    StateCommitment, TransactionLimits, TransactionMassRules, UtxoMap, UtxoRecord, UtxoSource,
};

#[path = "funding_arithmetic_tests.rs"]
mod arithmetic;
pub(crate) use arithmetic::funded_authorization;

pub(crate) const INPUT_ATOMS: u128 = 100_000_000;
pub(crate) fn hash(marker: u8) -> Hash384 {
    Hash384([marker; 48])
}

// Public deterministic fixtures only. No owner files, chain databases or proof generation.
struct FixtureRng;
impl RngCore for FixtureRng {
    fn next_u32(&mut self) -> u32 {
        0x0707_0707
    }
    fn next_u64(&mut self) -> u64 {
        0x0707_0707_0707_0707
    }
    fn fill_bytes(&mut self, bytes: &mut [u8]) {
        bytes.fill(7);
    }
    fn try_fill_bytes(&mut self, bytes: &mut [u8]) -> Result<(), RngError> {
        self.fill_bytes(bytes);
        Ok(())
    }
}
impl CryptoRng for FixtureRng {}

#[derive(Default)]
pub(crate) struct Nodes(pub(crate) BTreeMap<Hash384, Vec<u8>>);
impl NodeReader for Nodes {
    fn read_node(&self, id: Hash384) -> Result<Option<Vec<u8>>, MapError> {
        Ok(self.0.get(&id).cloned())
    }
}
impl OrderedIndexNodeReader for Nodes {
    fn read_ordered_index_node(&self, id: Hash384) -> Result<Option<Vec<u8>>, OrderedIndexError> {
        Ok(self.0.get(&id).cloned())
    }
}

pub(crate) struct Fixture {
    pub(crate) rules: PaymentRules,
    pub(crate) sponsor: MlDsa65KeygenSeed,
    pub(crate) utxos: UtxoMap,
    pub(crate) keys: KeyRegistry,
    pub(crate) nodes: Nodes,
}

impl Fixture {
    pub(crate) fn new() -> Self {
        let limits = TransactionLimits {
            max_wire_bytes: 47_104,
            max_inputs: 8,
            max_outputs: 8,
            max_operation_bytes: 10_000,
            max_witnesses: 10,
            max_signature_checks: 10,
        };
        let ledger = LedgerRules::new(
            limits,
            TransactionMassRules {
                wire_byte_mass: 2,
                input_mass: 3,
                output_mass: 5,
                witness_mass: 7,
                operation_byte_mass: 11,
                payload_byte_mass: 13,
            },
            FeeRules {
                minimum_fee_per_mass: 3,
            },
        )
        .unwrap();
        let rules = PaymentRules::new(hash(1), 2, ledger).unwrap();
        let sponsor = MlDsa65KeygenSeed::from_bytes([0x31; 32]);
        let mut nodes = Nodes::default();
        let mut utxos = UtxoMap::empty();
        for marker in [0x41, 0x42] {
            let update = utxos
                .insert(
                    &nodes,
                    UtxoRecord::new(
                        Self::coin(marker),
                        INPUT_ATOMS,
                        SpendLock::for_mldsa65(sponsor.public_key().as_bytes()),
                        0,
                        UtxoSource::Genesis,
                    )
                    .unwrap(),
                )
                .unwrap();
            nodes
                .0
                .extend(update.nodes().map(|(id, bytes)| (id, bytes.to_vec())));
            utxos = utxos.apply(&update).unwrap();
        }
        Self {
            rules,
            sponsor,
            utxos,
            keys: KeyRegistry::empty(),
            nodes,
        }
    }

    pub(crate) fn coin(marker: u8) -> OutPoint {
        OutPoint {
            transaction_id: hash(marker),
            output_index: 0,
        }
    }

    pub(crate) fn inputs(&self) -> Tsp2FinalizedInputs<'_, Nodes, Nodes> {
        Tsp2FinalizedInputs {
            utxos: &self.utxos,
            utxo_reader: &self.nodes,
            key_registry: &self.keys,
            key_reader: &self.nodes,
        }
    }

    pub(crate) fn authorization(&self, owner: u8) -> Tsp2RecipientRegistryAuthorization {
        let kem = MlKem768KeyPair::generate(&mut FixtureRng);
        let record = Tsp2RecipientRecord::new(
            kem.public_key().to_bytes(),
            Tsp2OwnerAuthorizationCommitment::from_hash384(hash(owner)).unwrap(),
        )
        .unwrap();
        Tsp2RecipientRegistryAuthorization::sign(
            hash(1),
            hash(2),
            record,
            &MlDsa65KeygenSeed::from_bytes([owner; 32]),
            [owner; 32],
        )
        .unwrap()
    }

    pub(crate) fn signed(
        &self,
        authorization: &Tsp2RecipientRegistryAuthorization,
        marker: u8,
        change: u128,
        from: u64,
        until: u64,
        randomness: u8,
    ) -> WireTransaction {
        let body = TransactionBody::new(
            self.rules.protocol_version(),
            self.rules.chain_id(),
            self.rules.ledger().hash(),
            TransactionType::PrivateRegister,
            from,
            until,
            vec![Self::coin(marker)],
            vec![TxOutput {
                amount: change,
                lock: SpendLock::for_mldsa65(self.sponsor.public_key().as_bytes()),
            }],
            Some(NativeOperation::PrivateRegister {
                authorization_id: authorization.id(),
            }),
            self.rules.ledger().transaction_limits(),
        )
        .unwrap();
        let input = self
            .utxos
            .get(&self.nodes, Self::coin(marker))
            .unwrap()
            .unwrap();
        let message = body.spend_message(0, input.amount(), input.lock()).unwrap();
        let signature = self
            .sponsor
            .sign(
                message.as_bytes(),
                tenrai_wire::SPEND_CONTEXT,
                [randomness; 32],
            )
            .unwrap();
        WireTransaction::new(
            body,
            vec![Witness::inline(
                self.sponsor.public_key().to_bytes(),
                signature.to_bytes(),
            )],
            self.rules.ledger().transaction_limits(),
        )
        .unwrap()
    }

    pub(crate) fn frame(&self, owner: u8, marker: u8) -> Tsp2RegistrationFrame {
        let authorization = self.authorization(owner);
        let draft = self.signed(&authorization, marker, 1, 2, 8, 0x51);
        let fee = tsp2_registration_fee_quote(&draft, self.rules)
            .unwrap()
            .minimum_fee_atoms;
        let funding = self.signed(&authorization, marker, INPUT_ATOMS - fee, 2, 8, 0x51);
        Tsp2RegistrationFrame::new(
            authorization,
            funding,
            self.rules.ledger().transaction_limits(),
        )
        .unwrap()
    }

    pub(crate) fn admit(&self, frame: Tsp2RegistrationFrame) -> Tsp2AdmittedRegistration {
        Tsp2AdmittedRegistration::admit_funded(
            frame,
            hash(1),
            hash(2),
            self.rules,
            2,
            &self.inputs(),
        )
        .unwrap()
    }

    pub(crate) fn current(&self) -> Tsp2ChainState {
        let initial = Tsp2CutTransition::activation().unwrap();
        let state = StateCommitment::new(
            2,
            1,
            self.utxos.commitment(&self.nodes).unwrap(),
            hash(21),
            AvailabilityQueue::empty_root(),
            hash(22),
            hash(23),
            self.keys.root(),
            hash(25),
            crate::pos::PendingExitQueue::empty().root(),
            hash(26),
            hash(27),
            hash(28),
            hash(29),
            hash(30),
            hash(31),
            initial.extension.root(),
            hash(2),
        );
        let head = FinalizedHead::test_head(hash(1), 2, 1, hash(3), state.root(), hash(4), hash(2));
        let values: BTreeMap<Hash384, Vec<u8>> = [
            (
                initial.extension.root(),
                initial.extension.canonical_bytes().to_vec(),
            ),
            (
                initial.note_log.state_commitment(),
                initial.note_log.canonical_bytes().to_vec(),
            ),
            (
                initial.registry.root(),
                initial.registry.canonical_bytes().to_vec(),
            ),
            (initial.lane.root(), initial.lane.canonical_bytes().to_vec()),
        ]
        .into_iter()
        .collect();
        Tsp2ChainState::read(head, state, |id| values.get(&id).cloned()).unwrap()
    }

    pub(crate) fn outcome(&self, registrations: &[&Tsp2AdmittedRegistration]) -> Tsp2CutOutcome {
        run_private_stage(
            Tsp2Profile::release(),
            Some(&self.current()),
            Tsp2CutStatements {
                registrations,
                transfers: &[],
                enters: &[],
                exits: &[],
            },
            &self.nodes,
        )
        .unwrap()
    }
}

fn pool() -> Tsp2PrivatePool {
    Tsp2PrivatePool::new(
        Tsp2PoolLimits {
            max_statements: 8,
            max_bytes: 1 << 20,
            max_registrations: 8,
        },
        2,
    )
}

#[test]
fn unfunded_owner_authorization_cannot_admit_permanent_growth() {
    let fixture = Fixture::new();
    assert!(
        Tsp2RegistrationFrame::from_canonical_bytes(
            &fixture.authorization(0x32).encode(),
            fixture.rules.ledger().transaction_limits()
        )
        .is_err()
    );
}

#[test]
fn self_funding_and_sponsored_fresh_owners_verify_real_signatures_and_exact_change() {
    let fixture = Fixture::new();
    for owner in [0x31, 0x32] {
        let frame = fixture.frame(owner, 0x41);
        let authorization_id = frame.authorization().id();
        let expected = frame.authorization().owner();
        let fee = tsp2_registration_fee_quote(frame.funding(), fixture.rules).unwrap();
        let admitted = fixture.admit(frame.clone());
        assert_eq!(admitted.owner(), expected);
        assert_eq!(admitted.authorization_id(), authorization_id);
        assert_eq!(admitted.id(), frame.id());
        assert_ne!(admitted.id(), authorization_id);
        assert_eq!(admitted.encode(), frame.canonical_bytes());
        assert_eq!(admitted.fee_atoms(), fee.minimum_fee_atoms);
        assert_eq!(
            admitted.funding().body().outputs()[0].amount + admitted.fee_atoms(),
            INPUT_ATOMS
        );
        assert_eq!(admitted.key_records().len(), 1);
        assert_eq!(
            admitted.anchor_inputs(),
            &[AnchorInput {
                amount: INPUT_ATOMS,
                lock: SpendLock::for_mldsa65(fixture.sponsor.public_key().as_bytes())
            }]
        );
        let outcome = fixture.outcome(&[&admitted]);
        assert_eq!(outcome.records().len(), 1);
        assert_eq!(outcome.confidential_atoms(), 0);
        assert_eq!(outcome.burned_fee_atoms(), admitted.fee_atoms() / 2);
        assert_eq!(
            outcome.burned_fee_atoms() + outcome.distributable_fee_atoms(),
            admitted.fee_atoms()
        );
        assert_eq!(outcome.executed(), &[frame.id()]);
        assert_eq!(
            outcome.registration_funding()[0].transaction(),
            frame.funding()
        );
    }
}

#[test]
fn registration_quote_accounts_for_wire_owner_signature_and_potential_durable_input_keys() {
    let fixture = Fixture::new();
    let frame = fixture.frame(0x32, 0x41);
    let quote = tsp2_registration_fee_quote(frame.funding(), fixture.rules).unwrap();
    let funding_mass = fixture
        .rules
        .ledger()
        .mass_rules()
        .mass(frame.funding())
        .unwrap();
    let recovery =
        TSP2_REGISTRATION_RECOVERY_BYTES + tenrai_primitives::MLDSA65_PUBLIC_KEY_BYTES as u64;
    let expected = u128::from(funding_mass)
        + TSP2_REGISTRATION_FRAME_FIXED_BYTES as u128 * 2
        + 7
        + u128::from(recovery);
    assert_eq!(
        (quote.logical_mass, quote.recovery_bytes),
        (expected, recovery)
    );
    assert_eq!(
        quote.minimum_fee_atoms,
        expected * 3 * super::TSP2_PRIVATE_FEE_MULTIPLIER
    );
    let ledger = LedgerRules::new(
        fixture.rules.ledger().transaction_limits(),
        fixture.rules.ledger().mass_rules(),
        FeeRules {
            minimum_fee_per_mass: u128::MAX,
        },
    )
    .unwrap();
    assert!(
        tsp2_registration_fee_quote(
            frame.funding(),
            PaymentRules::new(hash(1), 2, ledger).unwrap()
        )
        .is_err()
    );
}

#[test]
fn the_full_frame_is_canonical_bounded_and_commits_funding_witness_bytes() {
    let fixture = Fixture::new();
    let frame = fixture.frame(0x32, 0x41);
    let bytes = frame.canonical_bytes();
    let limits = fixture.rules.ledger().transaction_limits();
    assert_eq!(
        Tsp2RegistrationFrame::from_canonical_bytes(&bytes, limits),
        Ok(frame.clone())
    );
    for length in 0..bytes.len() {
        let result = std::panic::catch_unwind(|| {
            Tsp2RegistrationFrame::from_canonical_bytes(&bytes[..length], limits)
        });
        assert!(
            result.is_ok() && result.unwrap().is_err(),
            "truncated prefix {length}"
        );
    }
    for changed in [
        {
            let mut data = bytes.clone();
            data.extend_from_slice(&[0]);
            data
        },
        {
            let mut data = bytes.clone();
            data[..2].copy_from_slice(&2_u16.to_be_bytes());
            data
        },
        {
            let mut data = bytes.clone();
            let at = 2 + super::TSP2_RECIPIENT_REGISTRY_AUTHORIZATION_BYTES;
            data[at..at + 4].copy_from_slice(&u32::MAX.to_be_bytes());
            data
        },
        vec![0; limits.max_wire_bytes + TSP2_REGISTRATION_FRAME_FIXED_BYTES + 1],
    ] {
        assert!(Tsp2RegistrationFrame::from_canonical_bytes(&changed, limits).is_err());
    }
    let changed = Tsp2RegistrationFrame::new(
        frame.authorization().clone(),
        fixture.signed(
            frame.authorization(),
            0x41,
            frame.funding().body().outputs()[0].amount,
            2,
            8,
            0x52,
        ),
        limits,
    )
    .unwrap();
    assert_eq!(changed.authorization().id(), frame.authorization().id());
    assert_eq!(
        changed.funding().transaction_id(),
        frame.funding().transaction_id()
    );
    assert_ne!(changed.id(), frame.id());
    fixture.admit(changed);
}

#[test]
fn funding_cannot_be_rebound_to_another_recipient_or_extracted_as_a_payment() {
    let fixture = Fixture::new();
    let frame = fixture.frame(0x32, 0x41);
    assert!(
        Tsp2RegistrationFrame::new(
            fixture.authorization(0x33),
            frame.funding().clone(),
            fixture.rules.ledger().transaction_limits()
        )
        .is_err()
    );
    let original = frame.funding().body();
    let payment = TransactionBody::new(
        2,
        hash(1),
        fixture.rules.ledger().hash(),
        TransactionType::Payment,
        2,
        8,
        original.inputs().to_vec(),
        original.outputs().to_vec(),
        None,
        fixture.rules.ledger().transaction_limits(),
    )
    .unwrap();
    let payment = WireTransaction::new(
        payment,
        frame.funding().witnesses().to_vec(),
        fixture.rules.ledger().transaction_limits(),
    )
    .unwrap();
    assert!(
        Tsp2RegistrationFrame::new(
            frame.authorization().clone(),
            payment,
            fixture.rules.ledger().transaction_limits()
        )
        .is_err()
    );
    let body_limits = crate::WorkBodyLimits {
        max_body_bytes: 47_104,
        max_transactions: 10,
        max_authorizations: 10,
        max_transparent_payload_bytes: 1024,
        transaction_limits: fixture.rules.ledger().transaction_limits(),
    };
    assert!(matches!(
        crate::WorkBody::new(
            crate::ParentSet::new(Vec::new()).unwrap(),
            vec![frame.funding().clone()],
            body_limits
        ),
        Err(crate::WorkBodyError::PrivateEnterTransaction)
    ));
}

#[test]
fn insufficient_fee_foreign_rules_and_tampered_signatures_fail_closed() {
    let fixture = Fixture::new();
    let frame = fixture.frame(0x32, 0x41);
    let insufficient = fixture.signed(frame.authorization(), 0x41, INPUT_ATOMS - 1, 2, 8, 0x51);
    let insufficient = Tsp2RegistrationFrame::new(
        frame.authorization().clone(),
        insufficient,
        fixture.rules.ledger().transaction_limits(),
    )
    .unwrap();
    assert!(
        Tsp2AdmittedRegistration::admit_funded(
            insufficient,
            hash(1),
            hash(2),
            fixture.rules,
            2,
            &fixture.inputs()
        )
        .is_err()
    );
    assert!(
        Tsp2AdmittedRegistration::admit_funded(
            frame.clone(),
            hash(9),
            hash(2),
            fixture.rules,
            2,
            &fixture.inputs()
        )
        .is_err()
    );
    assert!(
        Tsp2AdmittedRegistration::admit_funded(
            frame.clone(),
            hash(1),
            hash(9),
            fixture.rules,
            2,
            &fixture.inputs()
        )
        .is_err()
    );
    assert!(
        Tsp2AdmittedRegistration::admit_funded(
            frame.clone(),
            hash(1),
            hash(2),
            fixture.rules,
            9,
            &fixture.inputs()
        )
        .is_err()
    );
    let mut wire = frame.funding().canonical_bytes();
    *wire.last_mut().unwrap() ^= 1;
    let tampered =
        WireTransaction::from_bytes(&wire, fixture.rules.ledger().transaction_limits()).unwrap();
    let tampered = Tsp2RegistrationFrame::new(
        frame.authorization().clone(),
        tampered,
        fixture.rules.ledger().transaction_limits(),
    )
    .unwrap();
    assert!(
        Tsp2AdmittedRegistration::admit_funded(
            tampered,
            hash(1),
            hash(2),
            fixture.rules,
            2,
            &fixture.inputs()
        )
        .is_err()
    );
}

#[test]
fn pool_reserves_funding_inputs_counts_all_bytes_and_skips_prefix_conflicts() {
    let fixture = Fixture::new();
    let current = fixture.current();
    let first = fixture.frame(0x32, 0x41);
    let first_bytes = first.canonical_bytes().len() as u64;
    let second = fixture.frame(0x33, 0x42);
    let mut pool = pool();
    pool.admit_funded_registration(
        first.clone(),
        fixture.rules,
        2,
        &current,
        &fixture.nodes,
        &fixture.inputs(),
    )
    .unwrap();
    assert_eq!(pool.bytes(), first_bytes);
    assert_eq!(
        pool.admit_funded_registration(
            fixture.frame(0x34, 0x41),
            fixture.rules,
            2,
            &current,
            &fixture.nodes,
            &fixture.inputs()
        ),
        Err(Tsp2PoolError::InputInPool)
    );
    pool.admit_funded_registration(
        second.clone(),
        fixture.rules,
        2,
        &current,
        &fixture.nodes,
        &fixture.inputs(),
    )
    .unwrap();
    let selected = pool
        .select_registrations(
            16,
            2,
            fixture.rules,
            &current,
            &fixture.nodes,
            |_| true,
            |input| input == Fixture::coin(0x42),
        )
        .unwrap();
    assert_eq!(selected.len(), 1);
    assert_eq!(selected[0].id(), second.id());
    assert!(
        pool.select_registrations(
            16,
            1,
            fixture.rules,
            &current,
            &fixture.nodes,
            |_| true,
            |_| true
        )
        .unwrap()
        .is_empty()
    );
    assert!(
        pool.select_registrations(
            16,
            9,
            fixture.rules,
            &current,
            &fixture.nodes,
            |_| true,
            |_| true
        )
        .unwrap()
        .is_empty()
    );
    assert_eq!(pool.remove_spending([Fixture::coin(0x41)]), 1);
    assert_eq!(pool.bytes(), second.canonical_bytes().len() as u64);
    assert_eq!(pool.remove_expired(9), 1);
    assert_eq!(
        (
            pool.registrations(),
            pool.bytes(),
            pool.enter_inputs().count()
        ),
        (0, 0, 0)
    );
}

#[test]
fn duplicate_registration_and_out_of_window_funding_cannot_execute() {
    let fixture = Fixture::new();
    let first = fixture.admit(fixture.frame(0x32, 0x41));
    let same_owner = fixture.admit(fixture.frame(0x32, 0x42));
    for registrations in [vec![&first, &first], vec![&first, &same_owner]] {
        assert!(
            run_private_stage(
                Tsp2Profile::release(),
                Some(&fixture.current()),
                Tsp2CutStatements {
                    registrations: &registrations,
                    transfers: &[],
                    enters: &[],
                    exits: &[],
                },
                &fixture.nodes
            )
            .is_err()
        );
    }
    let authorization = fixture.authorization(0x33);
    let future = fixture.signed(
        &authorization,
        0x41,
        INPUT_ATOMS - first.fee_atoms(),
        3,
        8,
        0x51,
    );
    let future = fixture.admit(
        Tsp2RegistrationFrame::new(
            authorization,
            future,
            fixture.rules.ledger().transaction_limits(),
        )
        .unwrap(),
    );
    assert!(
        run_private_stage(
            Tsp2Profile::release(),
            Some(&fixture.current()),
            Tsp2CutStatements {
                registrations: &[&future],
                transfers: &[],
                enters: &[],
                exits: &[],
            },
            &fixture.nodes
        )
        .is_err()
    );
}
