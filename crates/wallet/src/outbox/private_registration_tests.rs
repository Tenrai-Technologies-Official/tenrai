use super::*;
use rand_core::{CryptoRng, Error as RngError, RngCore};
use tenrai_auth::{MlDsa65KeygenSeed, MlKem768KeyPair};
use tenrai_primitives::{Address, AddressNetwork, SpendLock};
use tenrai_traidag::tsp2::wallet::{Tsp2RegistrationFundingCoin, Tsp2RegistrationFundingPlan};
use tenrai_traidag::tsp2::{
    Tsp2OwnerAuthorizationCommitment, Tsp2RecipientRecord, Tsp2RecipientRegistryAuthorization,
};
use tenrai_traidag::{FeeRules, LedgerRules, PaymentRules};
use tenrai_wire::{SPEND_CONTEXT, TransactionMassRules, Witness};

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

fn signed() -> Sent {
    let sponsor = MlDsa65KeygenSeed::from_bytes([0x71; 32]);
    let owner = MlDsa65KeygenSeed::from_bytes([0x72; 32]);
    let chain = Hash384([1; 48]);
    let params = Hash384([2; 48]);
    let kem = MlKem768KeyPair::generate(&mut FixtureRng);
    let record = Tsp2RecipientRecord::new(
        kem.public_key().to_bytes(),
        Tsp2OwnerAuthorizationCommitment::from_hash384(Hash384([3; 48])).unwrap(),
    )
    .unwrap();
    let authorization =
        Tsp2RecipientRegistryAuthorization::sign(chain, params, record, &owner, [0x73; 32])
            .unwrap();
    let ledger = LedgerRules::new(
        limits(),
        TransactionMassRules {
            wire_byte_mass: 1,
            input_mass: 1,
            output_mass: 1,
            witness_mass: 1,
            operation_byte_mass: 1,
            payload_byte_mass: 1,
        },
        FeeRules {
            minimum_fee_per_mass: 1,
        },
    )
    .unwrap();
    let rules = PaymentRules::new(chain, 2, ledger).unwrap();
    let lock = SpendLock::for_mldsa65(sponsor.public_key().as_bytes());
    let coin = Tsp2RegistrationFundingCoin {
        outpoint: OutPoint {
            transaction_id: Hash384([4; 48]),
            output_index: 0,
        },
        amount_atoms: 100_000_000,
        lock,
        public_key: sponsor.public_key().to_bytes(),
    };
    let plan = Tsp2RegistrationFundingPlan::new(
        authorization,
        params,
        rules,
        vec![coin.clone()],
        lock,
        2,
        8,
        1_000_000,
    )
    .unwrap();
    let message = plan
        .body()
        .spend_message(0, coin.amount_atoms, coin.lock)
        .unwrap();
    let signature = sponsor
        .sign(message.as_bytes(), SPEND_CONTEXT, [0x74; 32])
        .unwrap();
    let funding = WireTransaction::new(
        plan.body().clone(),
        vec![Witness::inline(coin.public_key, signature.to_bytes())],
        limits(),
    )
    .unwrap();
    let frame = plan.finish(funding).unwrap();
    Sent {
        transaction_id: frame.funding().transaction_id(),
        chain_id: chain,
        account: 0,
        kind: PRIVATE_REGISTRATION_KIND.to_owned(),
        spends: vec![coin.outpoint],
        sent: 0,
        fee: plan.fee_atoms(),
        change: vec![ChangeOutput {
            address: Address::new(lock).to_text(AddressNetwork::Development),
            amount: plan.change_atoms(),
            change_index: Some(7),
        }],
        valid_until: 8,
        created_at_millis: 9,
        wire: frame.canonical_bytes(),
    }
}

#[test]
fn funded_artifact_round_trips_the_complete_frame_and_reserves_exact_inputs() {
    let sent = signed();
    let frame = sent.registration_frame().unwrap().unwrap();
    let bytes = sent.request_artifact().unwrap();
    let json: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(json["artifact_type"], "funded_registration");
    assert_eq!(
        json["record"]["private_registration_frame_id"],
        frame.id().to_hex()
    );
    assert_eq!(Sent::from_request_artifact(&bytes).unwrap(), sent);
    assert_eq!(frame.funding().transaction_id(), sent.transaction_id);
    let path = super::super::tests::temp("private-registration");
    let mut outbox = Outbox::default();
    outbox.add(sent.clone()).unwrap();
    outbox.save(&path).unwrap();
    let reopened = Outbox::load(&path).unwrap();
    assert_eq!(
        reopened
            .entries(sent.chain_id, sent.account)
            .next()
            .unwrap(),
        &sent
    );
    assert!(
        reopened
            .reserved_on_chain(sent.chain_id)
            .contains(&sent.spends[0])
    );
    super::super::tests::remove(&path);
}

#[test]
fn corrupted_frame_sidecar_is_refused_without_releasing_existing_reservations() {
    let sent = signed();
    let path = super::super::tests::temp("private-registration-corrupt");
    let mut outbox = Outbox::default();
    outbox.add(sent.clone()).unwrap();
    outbox.save(&path).unwrap();
    let file = wire_file(&Outbox::folder(&path), sent.transaction_id);
    let mut corrupt = sent.wire.clone();
    *corrupt.last_mut().unwrap() ^= 1;
    fs::write(&file, &corrupt).unwrap();
    assert!(outbox.reload(&path).is_err());
    assert!(Outbox::load(&path).is_err());
    assert_eq!(
        outbox.entries(sent.chain_id, sent.account).next().unwrap(),
        &sent
    );
    assert!(
        outbox
            .reserved_on_chain(sent.chain_id)
            .contains(&sent.spends[0])
    );
    super::super::tests::remove(&path);
}

#[test]
fn missing_frame_can_be_restored_from_the_same_archived_request_without_resigning() {
    let sent = signed();
    let artifact = sent.request_artifact().unwrap();
    let path = super::super::tests::temp("private-registration-recover");
    let mut outbox = Outbox::default();
    outbox.add(sent.clone()).unwrap();
    outbox.save(&path).unwrap();
    fs::remove_file(wire_file(&Outbox::folder(&path), sent.transaction_id)).unwrap();
    let mut reopened = Outbox::load(&path).unwrap();
    assert!(
        reopened
            .entries(sent.chain_id, sent.account)
            .next()
            .unwrap()
            .wire
            .is_empty()
    );
    assert!(
        reopened
            .reserved_on_chain(sent.chain_id)
            .contains(&sent.spends[0])
    );
    let recovered = Sent::from_request_artifact(&artifact).unwrap();
    assert!(reopened.restore_prepared(&path, recovered).unwrap());
    reopened.save(&path).unwrap();
    assert_eq!(
        Outbox::load(&path)
            .unwrap()
            .entries(sent.chain_id, sent.account)
            .next()
            .unwrap(),
        &sent
    );
    super::super::tests::remove(&path);
}

#[test]
fn pending_kind_identity_inputs_validity_and_change_cannot_be_substituted() {
    let sent = signed();
    let mut changed = sent.clone();
    changed.transaction_id = Hash384([9; 48]);
    assert!(changed.request_artifact().is_err());
    changed = sent.clone();
    changed.spends[0].output_index = 9;
    assert!(changed.request_artifact().is_err());
    changed = sent.clone();
    changed.valid_until += 1;
    assert!(changed.request_artifact().is_err());
    changed = sent.clone();
    changed.change[0].amount += 1;
    assert!(changed.request_artifact().is_err());
    changed = sent.clone();
    changed.sent = 1;
    assert!(changed.request_artifact().is_err());
    changed = sent.clone();
    changed.kind = "payment".to_owned();
    assert!(changed.request_artifact().is_err());
    let frame = sent.registration_frame().unwrap().unwrap();
    changed.wire = frame.funding().canonical_bytes();
    assert!(
        changed.request_artifact().is_err(),
        "standalone funding never uses a normal pending route"
    );
    let mut json: serde_json::Value =
        serde_json::from_slice(&sent.request_artifact().unwrap()).unwrap();
    json["record"]["private_registration_frame_id"] =
        serde_json::Value::String(Hash384([8; 48]).to_hex());
    assert!(Sent::from_request_artifact(&serde_json::to_vec(&json).unwrap()).is_err());
}
