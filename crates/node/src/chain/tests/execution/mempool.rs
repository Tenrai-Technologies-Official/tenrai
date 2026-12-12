use super::*;
use std::time::Duration;
use tenrai_primitives::{Hash384, SpendLock, params::consensus::MAX_TRANSACTION_VALIDITY_CUTS};
use tenrai_traidag::transaction::{EQUIVOCATION_VOTE_BYTES, EquivocationEvidence};
use tenrai_traidag::{
    MLDSA65_SIGNATURE_BYTES, NativeOperation, OpaquePayload, OperatingWorkProfile, TransactionBody,
    TransactionLimits, TransactionMassRules, TransactionType, TxOutput, Witness,
};

#[path = "mempool/expiry.rs"]
mod expiry;
#[path = "mempool/lingering.rs"]
mod lingering;
#[path = "mempool/parking.rs"]
mod parking;
#[path = "mempool/slots.rs"]
mod slots;
#[path = "mempool/templates.rs"]
mod templates;

fn transaction_limits() -> TransactionLimits {
    TransactionLimits {
        max_wire_bytes: 46 * 1024,
        max_inputs: 8,
        max_outputs: 8,
        max_operation_bytes: 10_000,
        max_witnesses: 10,
        max_signature_checks: 10,
    }
}

fn mass_rules() -> WorkMassRules {
    WorkMassRules {
        base_body_mass: 1,
        parent_mass: 2,
        max_payload_mass: 96_000,
        transaction: TransactionMassRules {
            wire_byte_mass: 1,
            input_mass: 2,
            output_mass: 3,
            witness_mass: 4,
            operation_byte_mass: 5,
            payload_byte_mass: 6,
        },
    }
}

fn body_limits() -> WorkBodyLimits {
    WorkBodyLimits {
        max_body_bytes: 46 * 1024,
        max_transactions: 10,
        max_authorizations: 10,
        max_transparent_payload_bytes: 8 * 1024,
        transaction_limits: transaction_limits(),
    }
}

fn fit() -> TransactionFit {
    transaction_fit(body_limits(), mass_rules()).unwrap()
}

fn transaction(marker: u32) -> WireTransaction {
    transaction_until(marker, 1 + MAX_TRANSACTION_VALIDITY_CUTS)
}

fn transaction_until(marker: u32, valid_until_height: u64) -> WireTransaction {
    transaction_with_input(marker, marker, valid_until_height)
}

fn transaction_with_input(
    input_marker: u32,
    output_marker: u32,
    valid_until_height: u64,
) -> WireTransaction {
    transaction_with_input_and_payload(
        input_marker,
        output_marker,
        valid_until_height,
        OpaquePayload::empty(),
    )
}

fn transaction_with_input_and_payload(
    input_marker: u32,
    output_marker: u32,
    valid_until_height: u64,
    payload: OpaquePayload,
) -> WireTransaction {
    let mut input_id = [0_u8; 48];
    input_id[..4].copy_from_slice(&input_marker.to_be_bytes());
    let marker_byte = output_marker as u8;
    let body = TransactionBody::with_payload(
        1,
        Hash384([1; 48]),
        Hash384([2; 48]),
        TransactionType::Payment,
        1,
        valid_until_height,
        vec![OutPoint {
            transaction_id: Hash384(input_id),
            output_index: 0,
        }],
        vec![TxOutput {
            amount: 1,
            lock: SpendLock::key_mldsa65([marker_byte.wrapping_add(1); 40]).unwrap(),
        }],
        payload,
        None,
        transaction_limits(),
    )
    .unwrap();
    WireTransaction::new(
        body,
        vec![Witness::referenced([marker_byte; MLDSA65_SIGNATURE_BYTES])],
        transaction_limits(),
    )
    .unwrap()
}

fn pool(count: usize) -> Mempool {
    let mut pool = Mempool::new(count.max(4_096), 32 * 1024 * 1024, 32 * 1024 * 1024, fit());
    for marker in 1..=count {
        let transaction = transaction(u32::try_from(marker).unwrap());
        let bytes = transaction.canonical_bytes();
        let mass = mass_rules().transaction.mass(&transaction).unwrap();
        pool.accept_admitted(
            transaction,
            bytes.len(),
            mass,
            MempoolFee::for_test(1, mass),
        )
        .unwrap();
    }
    pool
}

fn lease(pool: &Mempool, held: &BTreeMap<Hash384, usize>, now: Instant) -> TemplateLease {
    lease_with_capacity(
        pool,
        held,
        template_lease_capacity(OperatingWorkProfile::testnet_100()).unwrap(),
        10,
        now,
    )
}

fn scheduling(leases: usize) -> TemplateScheduling {
    TemplateScheduling {
        leases,
        ..template_scheduling(OperatingWorkProfile::testnet_100()).unwrap()
    }
}

fn lease_with_capacity(
    pool: &Mempool,
    held: &BTreeMap<Hash384, usize>,
    lease_capacity: usize,
    limit: usize,
    now: Instant,
) -> TemplateLease {
    pool.template_book().replace_held(held);
    pool.lease_template_at(
        TemplateRequest {
            parents: &ParentSet::new(Vec::new()).unwrap(),
            limit,
            body_limits: body_limits(),
            mass_rules: mass_rules(),
            scheduling: scheduling(lease_capacity),
            slot: None,
        },
        None,
        now,
    )
    .unwrap()
}

fn ids(lease: &TemplateLease) -> BTreeSet<Hash384> {
    lease
        .body
        .transactions()
        .iter()
        .map(WireTransaction::transaction_id)
        .collect()
}

fn admit_with_fee(pool: &mut Mempool, marker: u32, fee_atoms: u128) -> Hash384 {
    let transaction = transaction(marker);
    let transaction_id = transaction.transaction_id();
    let bytes = transaction.canonical_bytes();
    let mass = mass_rules().transaction.mass(&transaction).unwrap();
    pool.accept_admitted(
        transaction,
        bytes.len(),
        mass,
        MempoolFee::for_test(fee_atoms, mass),
    )
    .unwrap();
    transaction_id
}
