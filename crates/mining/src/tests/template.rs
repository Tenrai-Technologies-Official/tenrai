use super::*;
use tenrai_traidag::ParentSet;

fn payout(marker: u8) -> RewardLock {
    RewardLock::key_mldsa65([marker; 40]).unwrap()
}

fn response(chain_id: Hash384, lock: RewardLock) -> TemplateResponse {
    let rules = execution_rules(
        Network::Development,
        chain_id,
        Hash384([1; 48]),
        WORK_TRANSACTIONS,
    )
    .unwrap();
    let body = WorkBody::new(
        ParentSet::new(Vec::new()).unwrap(),
        Vec::new(),
        rules.work_body(),
    )
    .unwrap();
    TemplateResponse {
        job_id: Hash384([2; 48]).to_hex(),
        chain_id: chain_id.to_hex(),
        pow_algorithm_id: TENQ_ALGORITHM_ID,
        spec_revision: TENQ_SPEC_REVISION,
        work_ref: Hash384([3; 48]).to_hex(),
        target: hex::encode([u8::MAX; 32]),
        registration_height: 1,
        registration_window_end: 5,
        parents_root: body.parents_root().to_hex(),
        payload_root: body.payload_root().to_hex(),
        payload_length: u32::try_from(body.encode().len()).unwrap(),
        payload_mass: rules.work_mass().payload_mass(&body).unwrap(),
        reward_lock: hex::encode(lock.as_bytes()),
        body_hex: hex::encode(body.encode()),
    }
}

#[test]
fn template_binds_every_header_commitment() {
    let chain_id = Hash384([9; 48]);
    let lock = payout(4);
    let template = MiningTemplate::from_response(
        response(chain_id, lock),
        lock,
        chain_id,
        Network::Development,
        [7; 32],
    )
    .unwrap();
    let candidate = template.candidate_header([8; 32]);
    assert_eq!(candidate.nonce(), [8; 32]);
    assert_eq!(candidate.extranonce(), [7; 32]);
    assert_eq!(candidate.chain_id(), chain_id);
    assert_eq!(candidate.payload_root(), template.header().payload_root());
    assert_eq!(template.body_hex(), hex::encode(template.body().encode()));
}

#[test]
fn oversized_template_body_is_rejected_before_hex_decoding() {
    let chain_id = Hash384([9; 48]);
    let lock = payout(4);
    let mut oversized = response(chain_id, lock);
    // Non-hex input distinguishes an early resource bound from the decoder.
    oversized.body_hex = "z".repeat(tenrai_primitives::params::consensus::WORK_BODY_BYTES * 2 + 2);
    assert!(matches!(
        MiningTemplate::from_response(oversized, lock, chain_id, Network::Development, [0; 32]),
        Err(TemplateError::Body)
    ));
}

#[test]
fn a_template_can_be_paid_to_another_miner() {
    let chain_id = Hash384([9; 48]);
    let lock = payout(4);
    let template = MiningTemplate::from_response(
        response(chain_id, lock),
        lock,
        chain_id,
        Network::Development,
        [7; 32],
    )
    .unwrap();
    let other = template.with_payout(payout(5), [8; 32]).unwrap();
    assert_eq!(other.header().reward_lock(), payout(5));
    assert_eq!(other.header().extranonce(), [8; 32]);
    assert!(other.same_work(&template));
    let rules = execution_rules(
        Network::Development,
        chain_id,
        Hash384([1; 48]),
        WORK_TRANSACTIONS,
    )
    .unwrap();
    other
        .body()
        .validate_header(other.header(), rules.work_mass())
        .unwrap();
    assert!(matches!(
        template.with_payout(RewardLock::native_v1([7; 40]), [0; 32]),
        Err(TemplateError::RewardLockProfile)
    ));
}

#[test]
fn same_work_ignores_the_job_id_and_extranonce() {
    let chain_id = Hash384([9; 48]);
    let lock = payout(4);
    let build = |job: u8, extranonce: u8, mass_bump: u64| {
        let mut wire = response(chain_id, lock);
        wire.job_id = Hash384([job; 48]).to_hex();
        wire.target = hex::encode([0x0f_u8.wrapping_add(mass_bump as u8); 32]);
        MiningTemplate::from_response(wire, lock, chain_id, Network::Development, [extranonce; 32])
            .unwrap()
    };
    assert!(build(1, 1, 0).same_work(&build(2, 2, 0)));
    assert!(!build(1, 1, 0).same_work(&build(1, 1, 1)));
}

#[test]
fn same_work_rejects_a_template_with_new_parents() {
    let chain_id = Hash384([9; 48]);
    let lock = payout(4);
    let first = MiningTemplate::from_response(
        response(chain_id, lock),
        lock,
        chain_id,
        Network::Development,
        [1; 32],
    )
    .unwrap();
    let mut later = first.clone();
    later.header = WorkHeader::new(
        first.header.chain_id(),
        first.header.work_ref(),
        Hash384([8; 48]),
        first.header.payload_root(),
        first.header.payload_length(),
        first.header.payload_mass(),
        first.header.reward_lock(),
        [0; 32],
        first.header.extranonce(),
    )
    .unwrap();

    assert!(!first.same_work(&later));
}

#[test]
fn template_rejects_wrong_payout_chain_and_commitment() {
    let chain_id = Hash384([9; 48]);
    let lock = payout(4);
    assert!(matches!(
        MiningTemplate::from_response(
            response(chain_id, lock),
            payout(5),
            chain_id,
            Network::Development,
            [0; 32],
        ),
        Err(TemplateError::Payout)
    ));
    assert!(matches!(
        MiningTemplate::from_response(
            response(chain_id, lock),
            lock,
            Hash384([8; 48]),
            Network::Development,
            [0; 32],
        ),
        Err(TemplateError::ChainId)
    ));
    let mut bad = response(chain_id, lock);
    bad.payload_mass = bad.payload_mass.saturating_add(1);
    assert!(matches!(
        MiningTemplate::from_response(bad, lock, chain_id, Network::Development, [0; 32]),
        Err(TemplateError::BodyCommitment)
    ));

    let mut other = response(chain_id, lock);
    other.pow_algorithm_id = TENQ_ALGORITHM_ID + 1;
    other.spec_revision = TENQ_SPEC_REVISION + 1;
    assert!(matches!(
        MiningTemplate::from_response(other, lock, chain_id, Network::Development, [0; 32]),
        Err(TemplateError::UnsupportedTenq { algorithm_id, spec_revision })
            if algorithm_id == TENQ_ALGORITHM_ID + 1 && spec_revision == TENQ_SPEC_REVISION + 1
    ));
}
