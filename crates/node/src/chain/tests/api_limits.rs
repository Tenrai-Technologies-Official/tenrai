use super::*;

#[test]
fn each_lane_rejects_work_when_its_budget_is_full() {
    let admission = RpcAdmission::new(RpcLimits {
        status_slots: 1,
        state_query_slots: 1,
        proof_query_slots: 1,
        stake_query_slots: 1,
        submit_slots: 1,
        mining_slots: 1,
        mining_template_slots: 1,
        event_stream_slots: 1,
        transaction_status_stream_slots: 1,
        ..RpcLimits::default()
    })
    .unwrap();

    let block = admission.try_acquire(RpcLane::Mining).unwrap();
    assert!(admission.try_acquire(RpcLane::Mining).is_err());
    let template = admission.try_acquire(RpcLane::MiningTemplate).unwrap();
    assert!(admission.try_acquire(RpcLane::MiningTemplate).is_err());
    drop((block, template));

    let status = admission.try_acquire(RpcLane::Status).unwrap();
    assert!(admission.try_acquire(RpcLane::Status).is_err());
    assert!(admission.try_acquire(RpcLane::StateQuery).is_ok());
    let stake = admission.try_acquire(RpcLane::StakeQuery).unwrap();
    assert!(admission.try_acquire(RpcLane::StakeQuery).is_err());
    drop(stake);
    drop(status);
    assert!(admission.try_acquire(RpcLane::Status).is_ok());

    let proof = admission.try_acquire(RpcLane::ProofQuery).unwrap();
    assert!(admission.try_acquire(RpcLane::ProofQuery).is_err());
    drop(proof);
}

#[test]
fn websocket_lanes_are_independent_per_rpc_state() {
    let limits = RpcLimits {
        event_stream_slots: 1,
        transaction_status_stream_slots: 1,
        ..RpcLimits::default()
    };
    let first = RpcAdmission::new(limits).unwrap();
    let second = RpcAdmission::new(limits).unwrap();

    let event = first.try_acquire(RpcLane::EventStream).unwrap();
    assert!(first.try_acquire(RpcLane::EventStream).is_err());
    assert!(first.try_acquire(RpcLane::TransactionStatusStream).is_ok());
    assert!(second.try_acquire(RpcLane::EventStream).is_ok());
    drop(event);
    assert!(first.try_acquire(RpcLane::EventStream).is_ok());
}

#[test]
fn existing_configuration_uses_websocket_defaults() {
    let limits: RpcLimits = serde_json::from_str(
        r#"{
                "status_slots": 8,
                "state_query_slots": 3,
                "submit_slots": 2,
                "mining_slots": 1
            }"#,
    )
    .unwrap();

    assert_eq!(
        limits.mining_template_slots,
        default_mining_template_slots()
    );
    assert_eq!(limits.event_stream_slots, default_event_stream_slots());
    assert_eq!(limits.event_replay_slots, default_event_replay_slots());
    assert_eq!(limits.proof_query_slots, default_proof_query_slots());
    assert_eq!(limits.stake_query_slots, default_stake_query_slots());
    assert_eq!(
        limits.transaction_status_stream_slots,
        default_transaction_status_stream_slots()
    );
    assert_eq!(
        limits.per_ip_requests_per_second,
        default_per_ip_requests_per_second()
    );
    assert_eq!(limits.per_ip_request_burst, default_per_ip_request_burst());
    assert_eq!(
        limits.per_ip_bucket_entries,
        default_per_ip_bucket_entries()
    );
    assert_eq!(limits.per_ip_stream_slots, default_per_ip_stream_slots());
}

#[test]
fn configuration_rejects_unsafe_capacities() {
    assert_eq!(
        RpcLimits {
            proof_query_slots: 0,
            ..RpcLimits::default()
        }
        .validate(),
        Err(RpcLimitsError::Zero)
    );
    assert_eq!(
        RpcLimits {
            event_stream_slots: 0,
            ..RpcLimits::default()
        }
        .validate(),
        Err(RpcLimitsError::Zero)
    );
    assert_eq!(
        RpcLimits {
            transaction_status_stream_slots: params::RPC_MAX_LANE_SLOTS + 1,
            ..RpcLimits::default()
        }
        .validate(),
        Err(RpcLimitsError::TooLarge)
    );
    assert_eq!(
        RpcLimits {
            stake_query_slots: 0,
            ..RpcLimits::default()
        }
        .validate(),
        Err(RpcLimitsError::Zero)
    );
    assert_eq!(
        RpcLimits {
            per_ip_requests_per_second: 10,
            per_ip_request_burst: 0,
            ..RpcLimits::default()
        }
        .validate(),
        Err(RpcLimitsError::Zero)
    );
    assert_eq!(
        RpcLimits {
            per_ip_bucket_entries: params::RPC_MAX_PER_IP_BUCKET_ENTRIES + 1,
            ..RpcLimits::default()
        }
        .validate(),
        Err(RpcLimitsError::TooLarge)
    );
    assert!(
        RpcLimits {
            per_ip_stream_slots: 0,
            ..RpcLimits::default()
        }
        .validate()
        .is_ok()
    );
    assert_eq!(
        RpcLimits {
            per_ip_requests_per_second: 10,
            per_ip_bucket_entries: 0,
            ..RpcLimits::default()
        }
        .validate(),
        Err(RpcLimitsError::Zero)
    );
    assert_eq!(
        RpcLimits {
            per_ip_stream_slots: params::RPC_MAX_PER_IP_STREAM_SLOTS + 1,
            ..RpcLimits::default()
        }
        .validate(),
        Err(RpcLimitsError::TooLarge)
    );
}

#[test]
fn private_rate_defaults_and_overrides_are_bounded() {
    let defaults: RpcLimits = serde_json::from_str("{}").unwrap();
    assert_eq!(defaults, RpcLimits::default());
    assert_eq!(defaults.per_ip_private_submissions_per_second, 4);
    let mut limits: RpcLimits =
        serde_json::from_str(r#"{"per_ip_private_submissions_per_second":16}"#).unwrap();
    assert_eq!(
        limits
            .validate()
            .unwrap()
            .per_ip_private_submissions_per_second,
        16
    );
    limits.per_ip_private_submissions_per_second = 0;
    assert_eq!(limits.validate(), Err(RpcLimitsError::Zero));
    limits.per_ip_private_submissions_per_second = params::RPC_MAX_PER_IP_REQUESTS_PER_SECOND + 1;
    assert_eq!(limits.validate(), Err(RpcLimitsError::TooLarge));
}
