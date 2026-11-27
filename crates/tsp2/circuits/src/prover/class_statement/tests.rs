use circuits::context::Context;
use stwo::core::fields::{m31::M31, qm31::QM31};

use super::*;
use crate::hash::sha384::digest_bytes_to_claim;
use crate::relation::full::FullRelationHistoricAnchor;
use circuit_common::N_RESERVED;

fn context() -> FullRelationStatementContext {
    FullRelationStatementContext {
        chain_id: [0x11; DIGEST],
        suite_binding_digest: [0x12; DIGEST],
        protocol_version: 4,
        rules_hash: [0x13; DIGEST],
        resource_schedule_digest: [0x14; DIGEST],
        valid_from_height: 500,
        valid_until_height: 507,
        intent_nonce: [0x15; 32],
        historic_anchor: FullRelationHistoricAnchor {
            height: 499,
            cut_id: [0x16; DIGEST],
            state_root: [0x17; DIGEST],
            private_state_root: [0x18; DIGEST],
        },
    }
}

fn limbs(value: u128) -> [u16; LIMBS] {
    std::array::from_fn(|limb| (value >> (16 * limb)) as u16)
}

fn enter() -> EnterStatement<2> {
    EnterStatement {
        context: context(),
        fee: limbs(100),
        entered: limbs(3_100),
        inputs_digest: [0x21; DIGEST],
        outputs: [
            [[0x31; DIGEST], [0x32; DIGEST]],
            [[0x33; DIGEST], [0x34; DIGEST]],
        ],
    }
}

fn exit() -> ExitStatement<2> {
    ExitStatement {
        context: context(),
        fee: limbs(100),
        amount: limbs(2_900),
        destination: [0x41; DESTINATION_LOCK_BYTES],
        nullifiers: [[0x51; DIGEST], [0x52; DIGEST]],
    }
}

#[test]
fn both_statements_share_the_transfer_prefix_and_place_every_field() {
    let bytes = enter().bytes();
    assert_eq!((bytes.len(), enter_statement_bytes(1)), (669, 573));
    assert_eq!(&bytes[..2], &[0, 1]);
    assert_eq!(&bytes[CHAIN_ID..CHAIN_ID + DIGEST], &[0x11; DIGEST]);
    assert_eq!(&bytes[FEE..FEE + VALUE_BYTES], &value_bytes(limbs(100)));
    assert_eq!(
        &bytes[ANCHOR_PRIVATE_STATE_ROOT..PREFIX_BYTES],
        &[0x18; DIGEST]
    );
    assert_eq!(
        &bytes[ENTERED..ENTERED + VALUE_BYTES],
        &value_bytes(limbs(3_100))
    );
    assert_eq!(
        &bytes[INPUTS_DIGEST..INPUTS_DIGEST + DIGEST],
        &[0x21; DIGEST]
    );
    assert_eq!(bytes[OUTPUT_COUNT], 2);
    assert_eq!(&bytes[bytes.len() - DIGEST..], &[0x34; DIGEST]);

    let bytes = exit().bytes();
    assert_eq!((bytes.len(), exit_statement_bytes(1)), (566, 518));
    assert_eq!(&bytes[..PREFIX_BYTES], &enter().bytes()[..PREFIX_BYTES]);
    assert_eq!(
        &bytes[DESTINATION..DESTINATION + DESTINATION_LOCK_BYTES],
        &[0x41; 41]
    );
    assert_eq!(bytes[SOURCE_COUNT], 2);
    assert_eq!(&bytes[NULLIFIERS..NULLIFIERS + DIGEST], &[0x51; DIGEST]);
}

#[test]
fn the_class_separates_digests_and_the_intent_leaves_the_outputs_out() {
    let enter = enter();
    assert_ne!(
        enter.digest(),
        domain_hash_reference(EXIT_STATEMENT_DOMAIN, &[&enter.bytes()])
    );
    let mut other_outputs = enter;
    other_outputs.outputs[1][1][0] ^= 1;
    assert_eq!(other_outputs.intent(), enter.intent());
    assert_ne!(other_outputs.digest(), enter.digest());
    let changes: [fn(&mut EnterStatement<2>); 5] = [
        |s| s.inputs_digest[0] ^= 1,
        |s| s.entered[0] ^= 1,
        |s| s.fee[0] ^= 1,
        |s| s.context.intent_nonce[3] ^= 1,
        |s| s.context.historic_anchor.private_state_root[0] ^= 1,
    ];
    for change in changes {
        let mut changed = enter;
        change(&mut changed);
        assert_ne!(changed.intent(), enter.intent());
    }
}

#[test]
fn the_circuit_hashes_the_statement_it_is_given() {
    let statement = exit();
    let mut context = Context::<QM31>::new(N_RESERVED);
    let constrained = constrain_class_statement(
        &mut context,
        &statement.bytes(),
        EXIT_STATEMENT_DOMAIN,
        SOURCE_COUNT,
        2,
    );
    let digest: Vec<u8> = constrained
        .digest
        .iter()
        .map(|byte| {
            byte.iter().enumerate().fold(0_u8, |value, (bit, var)| {
                let set = context.values()[var.idx] != QM31::from(M31::from(0_u32));
                value | (u8::from(set) << (7 - bit))
            })
        })
        .collect();
    assert_eq!(digest, statement.digest());
    let claim = digest_bytes_to_claim(&mut context, &constrained.digest);
    context.set_outputs(&claim);
    assert!(context.finalize(false).is_circuit_valid());
}

#[test]
fn a_wrong_version_count_or_a_zero_fee_breaks_the_circuit() {
    let valid = |bytes: &[u8], count| {
        let mut context = Context::<QM31>::new(N_RESERVED);
        let constrained = constrain_class_statement(
            &mut context,
            bytes,
            EXIT_STATEMENT_DOMAIN,
            SOURCE_COUNT,
            count,
        );
        let claim = digest_bytes_to_claim(&mut context, &constrained.digest);
        context.set_outputs(&claim);
        context.finalize(false).is_circuit_valid()
    };
    let bytes = exit().bytes();
    assert!(valid(&bytes, 2));
    assert!(!valid(&bytes, 1));
    let mut version = bytes.clone();
    version[1] = 2;
    assert!(!valid(&version, 2));
    let mut zero_fee = exit();
    zero_fee.fee = [0; LIMBS];
    assert!(!valid(&zero_fee.bytes(), 2));
}
