//! Reproduce public, insecure test-wallet vectors and UTXO proofs. These entropy values are test
//! fixtures. Never fund these keys on a real chain.
use serde_json::json;
use std::{error::Error, path::PathBuf};
use tenrai_auth::{Mldsa65DerivationPath, WalletRoot, derive_mldsa65_keygen_seed};
use tenrai_primitives::{
    Address, AddressNetwork, Hash384, NativeBranch, NativeLock, SpendLock, native_hash,
};
use tenrai_traidag::{
    AnchorInput, AvailabilityQueue, OutPoint, SPEND_CONTEXT, StateCommitment, TransactionBody,
    TransactionType, TxOutput, UtxoMap, UtxoMemoryNodeStore, UtxoRecord, UtxoSource,
    WireTransaction, Witness, consensus_profile::canonical, encode_utxo_membership_proof,
    verify_input_authorizations,
};

fn main() -> Result<(), Box<dyn Error>> {
    let destination = std::env::args_os().nth(1).map(PathBuf::from);
    let path = Mldsa65DerivationPath::new(0, 0, 0)?;
    let claim = derive_mldsa65_keygen_seed(&WalletRoot::new(&[0; 32], "")?, path)?;
    let refund = derive_mldsa65_keygen_seed(&WalletRoot::new(&[1; 32], "")?, path)?;
    let owner = SpendLock::for_mldsa65(claim.public_key().as_bytes());
    let refund_lock = SpendLock::for_mldsa65(refund.public_key().as_bytes());
    let address = |lock| Address::new(lock).to_text(AddressNetwork::Testnet);
    let secret = [0xa5; 32];
    let hash = native_hash(&secret);
    let descriptors = [
        NativeLock::Timelock {
            owner,
            not_before_height: 101,
        },
        NativeLock::Hashlock { owner, hash },
        NativeLock::Htlc {
            claim: owner,
            refund: refund_lock,
            hash,
            refund_height: 200,
        },
        NativeLock::Htlc {
            claim: owner,
            refund: refund_lock,
            hash,
            refund_height: 100,
        },
    ];
    let records = descriptors
        .iter()
        .enumerate()
        .map(|(index, descriptor)| {
            UtxoRecord::new(
                OutPoint {
                    transaction_id: Hash384([7; 48]),
                    output_index: index as u32,
                },
                1_000_000,
                descriptor.lock(),
                0,
                UtxoSource::Regular,
            )
        })
        .collect::<Result<Vec<_>, _>>()?;
    let mut store = UtxoMemoryNodeStore::default();
    let mut map = UtxoMap::empty();
    for record in &records {
        let update = map.insert(&store, *record)?;
        map = map.apply_to_memory_store(&mut store, &update)?;
    }
    let id = |marker| Hash384([marker; 48]);
    let state = StateCommitment::new(
        2,
        100,
        map.commitment(&store)?,
        id(1),
        AvailabilityQueue::empty_root(),
        id(2),
        id(3),
        id(4),
        id(5),
        id(6),
        id(7),
        id(8),
        id(9),
        id(10),
        id(11),
        id(12),
        id(13),
        id(14),
    );
    let anchor = json!({"height":100,"cut_id":id(4).to_hex(),"state_root":state.root().to_hex(),"validator_set_id":id(6).to_hex()});
    let ledger = canonical::ledger()?;
    let limits = ledger.transaction_limits();
    let mass_rules = ledger.mass_rules();
    let manifest = json!({
        "api_version":1,"network":"testnet100","chain_id":id(1).to_hex(),"protocol_version":2,
        "params_hash":id(2).to_hex(),"ledger_rules_hash":ledger.hash().to_hex(),"finalized":anchor,
        "transaction_limits":{"max_wire_bytes":limits.max_wire_bytes,"max_inputs":limits.max_inputs,
            "max_outputs":limits.max_outputs,"max_operation_bytes":limits.max_operation_bytes,
            "max_witnesses":limits.max_witnesses,"max_signature_checks":limits.max_signature_checks},
        "transaction_mass_rules":{"wire_byte_mass":mass_rules.wire_byte_mass,"input_mass":mass_rules.input_mass,
            "output_mass":mass_rules.output_mass,"witness_mass":mass_rules.witness_mass,
            "operation_byte_mass":mass_rules.operation_byte_mass,"payload_byte_mass":mass_rules.payload_byte_mass},
        "minimum_fee_per_mass":ledger.fee_rules().minimum_fee_per_mass.to_string(),"max_transaction_mass":95999,
        "max_transparent_payload_bytes":1024,"max_validity_cuts":1800,
    });
    let mut cases = Vec::new();
    for (index, (descriptor, record)) in descriptors.iter().zip(&records).enumerate() {
        let is_refund = index == 3;
        let signer = if is_refund { &refund } else { &claim };
        let branch = if is_refund {
            NativeBranch::Refund
        } else {
            NativeBranch::Claim
        };
        let preimage = if index == 0 || is_refund {
            vec![]
        } else {
            secret.to_vec()
        };
        let until = if index == 2 { 199 } else { 1900 };
        let make_body = |amount| {
            TransactionBody::new(
                2,
                id(1),
                ledger.hash(),
                TransactionType::Payment,
                101,
                until,
                vec![record.outpoint()],
                vec![TxOutput {
                    amount,
                    lock: owner,
                }],
                None,
                limits,
            )
        };
        let dummy = Witness::native(
            *descriptor,
            branch,
            preimage.clone(),
            signer.public_key().to_bytes(),
            [0; 3309],
        )?;
        let quote = WireTransaction::new(make_body(record.amount())?, vec![dummy], limits)?;
        let fee = u128::from(mass_rules.mass(&quote)?) * ledger.fee_rules().minimum_fee_per_mass;
        let body = make_body(
            record
                .amount()
                .checked_sub(fee)
                .ok_or("insufficient fixture amount")?,
        )?;
        let message = body.spend_message(0, record.amount(), record.lock())?;
        let signature = signer.sign(message.as_bytes(), SPEND_CONTEXT, [9; 32])?;
        let transaction = WireTransaction::new(
            body,
            vec![Witness::native(
                *descriptor,
                branch,
                preimage.clone(),
                signer.public_key().to_bytes(),
                signature.to_bytes(),
            )?],
            limits,
        )?;
        verify_input_authorizations(
            &transaction,
            &[AnchorInput {
                amount: record.amount(),
                lock: record.lock(),
            }],
        )?;
        let outpoint = json!({"transaction_id":record.outpoint().transaction_id.to_hex(),"output_index":record.outpoint().output_index});
        let proof = map.prove(&store, record.outpoint())?;
        tenrai_traidag::verify_finalized_utxo_membership(
            state.root(),
            100,
            &state.encode(),
            record.outpoint(),
            &record.encode(),
            &encode_utxo_membership_proof(&proof),
        )?;
        let response = json!({"api_version":1,"network":"testnet100","chain_id":id(1).to_hex(),
            "anchor":anchor,"state_commitment":hex::encode(state.encode()),
            "proofs":[{"outpoint":outpoint,"record":hex::encode(record.encode()),
                "proof":hex::encode(encode_utxo_membership_proof(&proof))}]});
        let request = match descriptor {
            NativeLock::Timelock { .. } => {
                json!({"type":"timelock","owner_address":address(owner),"unlock_height":"101"})
            }
            NativeLock::Hashlock { .. } => {
                json!({"type":"hashlock","owner_address":address(owner),"hash_hex":hex::encode(hash)})
            }
            NativeLock::Htlc { refund_height, .. } => {
                json!({"type":"htlc","claim_address":address(owner),"refund_address":address(refund_lock),"hash_hex":hex::encode(hash),"refund_height":refund_height.to_string()})
            }
        };
        let name = [
            "timelock-boundary",
            "hashlock-claim",
            "htlc-claim",
            "htlc-refund",
        ][index];
        cases.push(json!({"name":name,
            "request":request,"descriptor_hex":hex::encode(descriptor.canonical_bytes()),
            "address":address(record.lock()),"lock_hex":hex::encode(record.lock().as_bytes()),
            "outpoint":outpoint,"amount":record.amount().to_string(),"created_finalized_height":0,
            "proof_response":response,"keygen_seed_hex":hex::encode(signer.as_bytes()),
            "wallet_entropy_hex":hex::encode([u8::from(is_refund);32]),
            "public_key_hex":hex::encode(signer.public_key().as_bytes()),
            "spend":{"branch":if is_refund {"refund"} else {"claim"},"preimage_hex":hex::encode(preimage),
                "destination":address(owner),"expected_txid":transaction.transaction_id().to_hex(),
                "expected_message_hex":message.to_hex(),"expected_body_hex":hex::encode(transaction.body().canonical_bytes()),
                "rust_wire_hex":hex::encode(transaction.canonical_bytes()),"fee":fee.to_string()}}));
    }
    let bytes = serde_json::to_vec_pretty(
        &json!({"format":1,"test_only":true,"manifest":manifest,"cases":cases}),
    )?;
    match destination {
        Some(path) => {
            if let Some(parent) = path.parent() {
                std::fs::create_dir_all(parent)?;
            }
            std::fs::write(path, bytes)?;
        }
        None => println!("{}", String::from_utf8(bytes)?),
    }
    Ok(())
}
