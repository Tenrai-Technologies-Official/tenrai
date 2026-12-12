use super::*;
use crate::chain::engine::CutEngine;
use tenrai_traidag::{WorkBody, WorkHeader};

fn mined_on_a_template(
    shared: &EngineLock<CutEngine>,
    payout: SpendLock,
) -> (WorkHeader, WorkBody) {
    let node = shared.read().unwrap();
    let template = node.work_template(payout, 10).unwrap();
    let anchor = node.work_anchor().unwrap();
    let rules = node
        .chain()
        .rules()
        .at(anchor.finalized_height() + 1)
        .execution_rules();
    let body =
        WorkBody::from_bytes(&hex::decode(&template.body_hex).unwrap(), rules.work_body()).unwrap();
    let payload_length = u32::try_from(body.encode().len()).unwrap();
    let payload_mass = rules.work_mass().payload_mass(&body).unwrap();
    let chain_id = rules.chain_id();
    let header_for = |nonce: u32| {
        let mut nonce_bytes = [0_u8; 32];
        nonce_bytes[..4].copy_from_slice(&nonce.to_be_bytes());
        WorkHeader::new(
            chain_id,
            anchor.work_ref(),
            body.parents_root(),
            body.payload_root(),
            payload_length,
            payload_mass,
            RewardLock::from_bytes(*payout.as_bytes()).unwrap(),
            nonce_bytes,
            [0; 32],
        )
        .unwrap()
    };
    // Allow the head read to wait for cut installation or state expiry.
    let check = loop {
        match node.live_work_precheck(&header_for(0)) {
            Err(crate::chain::engine::CutEngineError::Chain(
                crate::chain::bootstrap::ChainStoreError::FinalizedState(
                    tenrai_traidag_storage::FinalizedStateStoreError::Busy,
                ),
            )) => std::thread::sleep(std::time::Duration::from_millis(1)),
            check => break check.unwrap(),
        }
    };
    drop(node);
    let (cache, tenq_anchor) = check.unwrap_or_else(|| {
        shared
            .write()
            .unwrap()
            .prepare_live_header(&header_for(0))
            .unwrap()
    });
    let header = (0_u32..)
        .map(header_for)
        .find(|header| cache.verify(header, tenq_anchor).is_ok())
        .unwrap();
    (header, body)
}

#[test]
fn a_block_mined_on_a_template_and_taken_through_the_api_parks_its_lease() {
    let (host, spends, _, path) = competing_spends("parked-template-lease", 1);
    host.submit_transaction_bytes(&spends[0].canonical_bytes())
        .unwrap();
    let shared = host.shared_engine();
    let (header, body) = mined_on_a_template(&shared, SpendLock::key_mldsa65([0x42; 40]).unwrap());
    assert_eq!(
        body.transactions().len(),
        1,
        "the template carries the payment"
    );
    assert_eq!(
        shared.read().unwrap().mempool().template_lease_counts(),
        (1, 0)
    );

    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
    assert_eq!(
        host.submit_mined_work(header, body, deadline).unwrap(),
        Acceptance::Accepted
    );
    let node = shared.read().unwrap();
    assert_eq!(
        node.mempool().template_lease_counts(),
        (0, 1),
        "the lease of the held block no longer counts"
    );
    let next = node
        .work_template(SpendLock::key_mldsa65([0x43; 40]).unwrap(), 10)
        .unwrap();
    let rules = node
        .chain()
        .rules()
        .at(node.work_anchor().unwrap().finalized_height() + 1)
        .execution_rules();
    let next =
        WorkBody::from_bytes(&hex::decode(&next.body_hex).unwrap(), rules.work_body()).unwrap();
    assert!(
        next.transactions().is_empty(),
        "the payment goes to no second template"
    );

    drop(node);
    drop((host, shared));
    let _ = std::fs::remove_dir_all(path);
}
