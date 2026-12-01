use super::*;

fn overlay_endpoint(marker: u8) -> tenrai_wire::ValidatorOverlayEndpoint {
    let mut peer_id = vec![0, 32];
    peer_id.extend([marker; 32]);
    tenrai_wire::ValidatorOverlayEndpoint::new(
        vec![marker; 32],
        peer_id,
        vec![
            tenrai_wire::ValidatorOverlayRoute::tcp(
                tenrai_wire::ValidatorOverlayHost::ipv4([198, 51, 100, marker]),
                4_200,
            )
            .unwrap(),
        ],
    )
    .unwrap()
}

pub(super) fn paying(coins: &[Coin], amount: u128, registered: &BTreeSet<SpendLock>) -> Vec<u8> {
    let fixture = fixture();
    let wallet = &fixture.wallet;
    let mut payment = request(coins, lock(wallet, AddressBranch::Change, 0));
    payment.payments = vec![TxOutput {
        amount,
        lock: lock(wallet, AddressBranch::Receive, 9),
    }];
    let mut markers = plan_with_registered_locks(&rules(), &payment, registered)
        .unwrap()
        .inputs
        .iter()
        .map(|coin| coin.outpoint.transaction_id.0[0])
        .collect::<Vec<_>>();
    markers.sort_unstable();
    markers
}

#[test]
fn one_address_pays_alone_before_addresses_are_mixed() {
    let fixture = fixture();
    let wallet = &fixture.wallet;
    let none = BTreeSet::new();
    let coins = [
        coin_at(wallet, 0x21, 700_000, AddressBranch::Receive, 0),
        coin_at(wallet, 0x22, 700_000, AddressBranch::Receive, 0),
        coin_at(wallet, 0x23, 900_000, AddressBranch::Receive, 1),
    ];
    assert_eq!(paying(&coins, 1_200_000, &none), vec![0x21, 0x22]);
    assert_eq!(paying(&coins, 1_500_000, &none), vec![0x21, 0x23]);
    let with_large = [
        coins[0],
        coins[1],
        coin_at(wallet, 0x24, 5_000_000, AddressBranch::Receive, 2),
    ];
    assert_eq!(paying(&with_large, 1_200_000, &none), vec![0x24]);
}

#[test]
fn the_last_input_is_the_smallest_that_still_pays() {
    let fixture = fixture();
    let wallet = &fixture.wallet;
    let coins = [
        coin(wallet, 0x31, 5_000_000),
        coin(wallet, 0x32, 3_000_000),
        coin(wallet, 0x33, 1_200_000),
        coin(wallet, 0x34, 900_000),
    ];
    assert_eq!(
        paying(&coins, 5_500_000, &BTreeSet::new()),
        vec![0x31, 0x34]
    );
}

#[test]
fn a_registered_key_is_preferred_when_it_costs_no_extra_input() {
    let fixture = fixture();
    let wallet = &fixture.wallet;
    let registered = BTreeSet::from([lock(wallet, AddressBranch::Receive, 1)]);
    let coins = [
        coin_at(wallet, 0x41, 2_000_000, AddressBranch::Receive, 0),
        coin_at(wallet, 0x42, 2_500_000, AddressBranch::Receive, 1),
    ];
    assert_eq!(paying(&coins, 1_000_000, &registered), vec![0x42]);
    assert_eq!(paying(&coins, 1_000_000, &BTreeSet::new()), vec![0x41]);
}

#[test]
fn compounding_merges_coins_and_skips_dust() {
    let fixture = fixture();
    let wallet = &fixture.wallet;
    let rules = rules();
    let mut coins = (0..20)
        .map(|marker| coin(wallet, marker, 400_000))
        .collect::<Vec<_>>();
    coins.push(coin(wallet, 0xee, 3));
    let destination = lock(wallet, AddressBranch::Receive, 0);
    let (plans, skipped) =
        compound(&rules, &coins, destination, FeePolicy::PerMass(2), 40).unwrap();
    assert_eq!(plans.len(), 2);
    assert_eq!(skipped, 0);
    for planned in &plans {
        assert!(planned.inputs.len() <= 16);
        assert_eq!(planned.body.outputs().len(), 1);
        assert_eq!(balance(planned), planned.fee);
        sign(&rules, planned, wallet, None).unwrap();
    }
    let dust = [coin(wallet, 0x01, 3), coin(wallet, 0x02, 4)];
    let (plans, skipped) = compound(&rules, &dust, destination, FeePolicy::PerMass(2), 40).unwrap();
    assert!(plans.is_empty());
    assert_eq!(skipped, 2);
}

#[test]
fn compounding_signs_eight_inputs_with_one_registered_key() {
    let fixture = fixture();
    let wallet = &fixture.wallet;
    let rules = rules();
    let coins = (0..8)
        .map(|marker| coin(wallet, marker, 400_000))
        .collect::<Vec<_>>();
    let destination = coins[0].lock;
    let batch = compound_with_registered_locks_limited(
        &rules,
        &coins,
        destination,
        FeePolicy::PerMass(2),
        40,
        &BTreeSet::from([destination]),
        1,
        2,
    )
    .unwrap();
    let mut plan = batch.plans.into_iter().next().unwrap();
    assert_eq!(plan.inputs.len(), 8);
    assert!(
        plan.input_witness_profiles
            .iter()
            .all(|profile| matches!(profile, WitnessProfile::Referenced))
    );
    let signed = sign(&rules, &plan, wallet, None).unwrap();
    assert_eq!(signed.transaction.witnesses().len(), plan.inputs.len());

    plan.inputs[7].path = path(AddressBranch::Receive, 1);
    assert!(matches!(
        sign(&rules, &plan, wallet, None),
        Err(SpendError::Verification)
    ));
}

#[test]
fn compounding_uses_a_fee_paying_coin_to_absorb_dust() {
    let fixture = fixture();
    let wallet = &fixture.wallet;
    let rules = rules();
    let mut coins = (0..16)
        .map(|marker| coin(wallet, marker, 3))
        .collect::<Vec<_>>();
    let fee_payer = coin(wallet, 0xee, 1_000_000);
    coins.push(fee_payer);
    let destination = lock(wallet, AddressBranch::Receive, 0);

    let (plans, skipped) =
        compound(&rules, &coins, destination, FeePolicy::PerMass(2), 40).unwrap();

    assert_eq!(plans.len(), 1);
    assert_eq!(skipped, 1);
    let planned = &plans[0];
    assert_eq!(planned.inputs.len(), 16);
    assert!(
        planned
            .inputs
            .iter()
            .any(|coin| coin.outpoint == fee_payer.outpoint)
    );
    assert_eq!(balance(planned), planned.fee);
    sign(&rules, planned, wallet, None).unwrap();
}

#[test]
fn compounding_refuses_an_overflowing_coin_total() {
    let fixture = fixture();
    let wallet = &fixture.wallet;
    let coins = [coin(wallet, 0x11, u128::MAX), coin(wallet, 0x12, u128::MAX)];
    let result = compound(
        &rules(),
        &coins,
        lock(wallet, AddressBranch::Receive, 0),
        FeePolicy::PerMass(2),
        40,
    );
    assert!(matches!(result, Err(SpendError::Arithmetic)));
}

#[test]
fn a_stake_reserves_its_amount_and_carries_the_owner_signature() {
    let fixture = fixture();
    let wallet = &fixture.wallet;
    let rules = rules();
    let coins = [coin(wallet, 0x11, 900_000)];
    let owner = lock(wallet, AddressBranch::Receive, 0);
    let mut stake = request(&coins, lock(wallet, AddressBranch::Change, 0));
    stake.reserved = 500_000;
    stake.operation = Some(bond(Hash384([9; 48]), owner, owner, 500_000));
    let planned = plan(&rules, &stake).unwrap();
    assert_eq!(balance(&planned), planned.fee);
    assert!(sign(&rules, &planned, wallet, None).is_err());
    let signed = sign(
        &rules,
        &planned,
        wallet,
        Some((path(AddressBranch::Receive, 0), owner)),
    )
    .unwrap();
    assert_eq!(signed.transaction.witnesses().len(), 2);
}

#[test]
fn an_automatic_heartbeat_uses_only_the_dedicated_fee_key() {
    let rules = rules();
    let fee_key = MlDsa65KeygenSeed::from_bytes([0x41; 32]);
    let validator_key = MlDsa65KeygenSeed::from_bytes([0x42; 32]);
    let fee_lock = SpendLock::for_mldsa65(fee_key.public_key().as_bytes());
    let reserve = HeartbeatFeeCoin {
        outpoint: OutPoint {
            transaction_id: Hash384([0x11; 48]),
            output_index: 0,
        },
        amount: 5_000_000,
    };
    let validator_id = Hash384([0x19; 48]);

    let planned = plan_heartbeat(&rules, reserve, &fee_key, 1, validator_id, 7, 12).unwrap();
    match planned.body.operation() {
        Some(NativeOperation::Heartbeat {
            validator_id: id,
            expected_consensus_key_version,
            expected_heartbeat_epoch,
        }) => {
            assert_eq!(*id, validator_id);
            assert_eq!(*expected_consensus_key_version, 7);
            assert_eq!(*expected_heartbeat_epoch, 12);
        }
        _ => panic!("planned transaction is not a heartbeat"),
    }
    assert_eq!(planned.inputs.len(), 1);
    assert_eq!(planned.inputs[0].outpoint, reserve.outpoint);
    assert!(planned.inputs.iter().all(|coin| coin.lock == fee_lock));
    assert!(
        planned
            .body
            .outputs()
            .iter()
            .all(|output| output.lock == fee_lock)
    );
    assert_eq!(planned.body.outputs().len(), 1);
    assert!(
        planned
            .input_witness_profiles()
            .iter()
            .all(|profile| *profile == WitnessProfile::Inline)
    );
    assert!(
        planned.fee
            >= u128::from(planned.mass)
                .checked_mul(rules.minimum_fee_per_mass())
                .unwrap()
    );

    let signed = sign_heartbeat_with_keys(&rules, &planned, &fee_key, &validator_key).unwrap();
    let anchors = planned
        .inputs
        .iter()
        .map(|coin| AnchorInput {
            amount: coin.amount,
            lock: coin.lock,
        })
        .collect::<Vec<_>>();
    assert!(tenrai_wire::verify_input_authorizations(&signed.transaction, &anchors).is_ok());
    assert!(
        verify_operation_authorizations(
            &signed.transaction,
            Some(OperationAuthorityTarget::ValidatorConsensus(
                validator_key.public_key().to_bytes(),
            )),
        )
        .is_ok()
    );
    assert_eq!(signed.mass, planned.mass);
    assert!(
        signed
            .transaction
            .witnesses()
            .iter()
            .all(|witness| !witness.is_referenced())
    );
}

#[test]
fn an_automatic_heartbeat_keeps_a_single_fee_reserve() {
    let rules = rules();
    let fee_key = MlDsa65KeygenSeed::from_bytes([0x41; 32]);
    let reserve = HeartbeatFeeCoin {
        outpoint: OutPoint {
            transaction_id: Hash384([0xfe; 48]),
            output_index: 0,
        },
        amount: 5_000_000,
    };

    let planned = plan_heartbeat(&rules, reserve, &fee_key, 1, Hash384([0x19; 48]), 7, 12).unwrap();

    assert_eq!(planned.inputs.len(), 1);
    assert_eq!(planned.inputs[0].outpoint, reserve.outpoint);
    assert_eq!(planned.body.outputs().len(), 1);
}

/// What a validator's fee address pays each epoch on mainnet at the fee floor: 304 body bytes, the
/// fee key's and the validator key's inline witnesses of 5,262 bytes each, two signature checks and
/// a 64-byte operation. The genesis funding of the fee addresses and the node's low-reserve warning
/// build on it.
#[test]
fn a_mainnet_heartbeat_at_the_fee_floor_costs_11_165_atoms() {
    let manifest = tenrai_traidag::GenesisManifest::from_json(include_bytes!(
        "../../../../../config/mainnet.traidag.json"
    ))
    .unwrap();
    let (schedule, _) = manifest.build().unwrap();
    let rules = Rules::from_profile(schedule.at(1), 0).unwrap();
    let fee_key = MlDsa65KeygenSeed::from_bytes([0x41; 32]);
    let validator_key = MlDsa65KeygenSeed::from_bytes([0x42; 32]);
    let reserve = HeartbeatFeeCoin {
        outpoint: OutPoint {
            transaction_id: Hash384([0xfe; 48]),
            output_index: 0,
        },
        amount: 10_000_000_000,
    };

    let floor = rules.minimum_fee_per_mass();
    let planned =
        plan_heartbeat(&rules, reserve, &fee_key, floor, Hash384([0x19; 48]), 0, 0).unwrap();
    let signed = sign_heartbeat_with_keys(&rules, &planned, &fee_key, &validator_key).unwrap();

    assert_eq!(floor, 1);
    assert_eq!(signed.transaction.canonical_bytes().len(), 10_832);
    assert_eq!(signed.mass, 11_165);
    assert_eq!(planned.fee, 11_165);
    assert_eq!(
        signed.transaction.body().outputs()[0].amount,
        10_000_000_000 - 11_165
    );
}

#[test]
fn an_automatic_heartbeat_refuses_a_plan_with_another_fee_key() {
    let rules = rules();
    let fee_key = MlDsa65KeygenSeed::from_bytes([0x41; 32]);
    let validator_key = MlDsa65KeygenSeed::from_bytes([0x42; 32]);
    let other_key = MlDsa65KeygenSeed::from_bytes([0x43; 32]);
    let other_lock = SpendLock::for_mldsa65(other_key.public_key().as_bytes());
    let coins = [Coin {
        outpoint: OutPoint {
            transaction_id: Hash384([0x11; 48]),
            output_index: 0,
        },
        amount: 5_000_000,
        lock: other_lock,
        path: DerivationPath::DEFAULT,
    }];
    let request = Request {
        coins: &coins,
        payments: Vec::new(),
        reserved: 0,
        released: 0,
        change: other_lock,
        policy: FeePolicy::PerMass(2),
        payload: Vec::new(),
        operation: Some(heartbeat(Hash384([0x19; 48]), 7, 12)),
        valid_from: rules.finalized_height,
        sweep: None,
        subtract_fee: false,
    };
    let planned = plan(&rules, &request).unwrap();

    assert!(matches!(
        sign_heartbeat_with_keys(&rules, &planned, &fee_key, &validator_key),
        Err(SpendError::HeartbeatFeeKey)
    ));
}

#[test]
fn an_automatic_heartbeat_refuses_referenced_fee_witnesses() {
    let rules = rules();
    let fee_key = MlDsa65KeygenSeed::from_bytes([0x41; 32]);
    let validator_key = MlDsa65KeygenSeed::from_bytes([0x42; 32]);
    let reserve = HeartbeatFeeCoin {
        outpoint: OutPoint {
            transaction_id: Hash384([0x11; 48]),
            output_index: 0,
        },
        amount: 5_000_000,
    };
    let mut planned =
        plan_heartbeat(&rules, reserve, &fee_key, 2, Hash384([0x19; 48]), 7, 12).unwrap();
    planned.input_witness_profiles[0] = WitnessProfile::Referenced;

    assert!(matches!(
        sign_heartbeat_with_keys(&rules, &planned, &fee_key, &validator_key),
        Err(SpendError::HeartbeatReferencedWitness)
    ));
}

fn fee_reserve() -> HeartbeatFeeCoin {
    HeartbeatFeeCoin {
        outpoint: OutPoint {
            transaction_id: Hash384([0xfe; 48]),
            output_index: 0,
        },
        amount: 5_000_000,
    }
}

pub(super) fn evidence() -> EquivocationEvidence {
    EquivocationEvidence::vote(
        [1; tenrai_wire::EQUIVOCATION_VOTE_BYTES],
        [2; tenrai_wire::EQUIVOCATION_VOTE_BYTES],
    )
}

#[test]
fn an_equivocation_report_is_paid_from_the_fee_reserve_alone() {
    let rules = rules();
    let fee_key = MlDsa65KeygenSeed::from_bytes([0x41; 32]);
    let fee_lock = SpendLock::for_mldsa65(fee_key.public_key().as_bytes());

    let planned = plan_evidence(&rules, fee_reserve(), &fee_key, 2, evidence()).unwrap();
    let signed = sign_evidence_with_key(&rules, &planned, &fee_key).unwrap();

    let body = signed.transaction.body();
    assert_eq!(body.transaction_type(), TransactionType::Evidence);
    assert_eq!(body.inputs(), [fee_reserve().outpoint]);
    assert_eq!(body.outputs().len(), 1);
    assert_eq!(body.outputs()[0].lock, fee_lock);
    assert_eq!(
        signed.transaction.witnesses().len(),
        1,
        "evidence carries no operation authority"
    );
    assert!(verify_operation_authorizations(&signed.transaction, None).is_ok());
    assert_eq!(signed.mass, planned.mass);
}

#[test]
fn an_equivocation_report_refuses_a_heartbeat_plan() {
    let rules = rules();
    let fee_key = MlDsa65KeygenSeed::from_bytes([0x41; 32]);
    let planned = plan_heartbeat(
        &rules,
        fee_reserve(),
        &fee_key,
        2,
        Hash384([0x19; 48]),
        7,
        12,
    )
    .unwrap();

    assert!(matches!(
        sign_evidence_with_key(&rules, &planned, &fee_key),
        Err(SpendError::EvidenceOperation)
    ));
}

#[test]
fn validator_registration_carries_owner_and_possession_witnesses() {
    let fixture = fixture();
    let wallet = &fixture.wallet;
    let rules = rules();
    let coins = [coin(wallet, 0x11, 900_000)];
    let owner_path = path(AddressBranch::Receive, 0);
    let owner = lock(wallet, AddressBranch::Receive, 0);
    let consensus_path = path(AddressBranch::Change, 1);
    let consensus_public_key = wallet.public_key_at(consensus_path).unwrap().to_bytes();
    let mut register = request(&coins, lock(wallet, AddressBranch::Change, 0));
    register.reserved = 500_000;
    register.operation = Some(tenrai_wire::NativeOperation::Register {
        consensus_public_key,
        endpoint: overlay_endpoint(31),
        owner_lock: owner,
        reward_lock: owner,
        self_bond_amount: 500_000,
        commission_bps: 100,
    });
    let planned = plan(&rules, &register).unwrap();

    assert!(matches!(
        sign(&rules, &planned, wallet, Some((owner_path, owner))),
        Err(SpendError::Verification)
    ));
    let signed = sign_with_operation_signers(
        &rules,
        &planned,
        wallet,
        OperationSigners::owner_and_possession(owner_path, owner, consensus_path),
    )
    .unwrap();

    assert_eq!(
        signed.transaction.witnesses().len(),
        planned.inputs.len() + 2
    );
    assert_eq!(
        tenrai_wire::verify_operation_authorizations(&signed.transaction, None),
        Ok(())
    );
}

#[test]
fn validator_rotation_requires_the_announced_possession_key() {
    let fixture = fixture();
    let wallet = &fixture.wallet;
    let rules = rules();
    let coins = [coin(wallet, 0x11, 900_000)];
    let owner_path = path(AddressBranch::Receive, 0);
    let owner = lock(wallet, AddressBranch::Receive, 0);
    let consensus_path = path(AddressBranch::Change, 1);
    let new_consensus_public_key = wallet.public_key_at(consensus_path).unwrap().to_bytes();
    let mut rotate = request(&coins, lock(wallet, AddressBranch::Change, 0));
    rotate.operation = Some(tenrai_wire::NativeOperation::Rotate {
        validator_id: Hash384([0x90; 48]),
        expected_owner_nonce: 4,
        new_consensus_public_key,
        endpoint: overlay_endpoint(32),
    });
    let planned = plan(&rules, &rotate).unwrap();

    assert!(matches!(
        sign_with_operation_signers(
            &rules,
            &planned,
            wallet,
            OperationSigners::owner_and_possession(
                owner_path,
                owner,
                path(AddressBranch::Change, 2),
            ),
        ),
        Err(SpendError::Verification)
    ));
    let signed = sign_with_operation_signers(
        &rules,
        &planned,
        wallet,
        OperationSigners::owner_and_possession(owner_path, owner, consensus_path),
    )
    .unwrap();

    assert_eq!(
        tenrai_wire::verify_operation_authorizations(
            &signed.transaction,
            Some(tenrai_wire::OperationAuthorityTarget::Registry(owner)),
        ),
        Ok(())
    );
}

#[test]
fn operation_input_limits_reserve_every_authority_witness() {
    let mut rules = rules();
    rules.limits.max_inputs = 18;
    rules.limits.max_witnesses = 18;
    rules.limits.max_signature_checks = 18;

    assert_eq!(rules.input_limit(0), 18);
    assert_eq!(rules.input_limit(1), 17);
    assert_eq!(rules.input_limit(2), 16);
}

#[test]
fn a_withdrawal_releases_its_principal_into_the_outputs() {
    let fixture = fixture();
    let wallet = &fixture.wallet;
    let rules = rules();
    let coins = [coin(wallet, 0x11, 60_000)];
    let owner = lock(wallet, AddressBranch::Receive, 0);
    let mut exit = request(&coins, lock(wallet, AddressBranch::Change, 0));
    exit.released = 5_000_000;
    exit.operation = Some(withdraw(Hash384([8; 48]), 3));
    let planned = plan(&rules, &exit).unwrap();
    assert_eq!(balance(&planned), planned.fee);
    let outputs = planned
        .body
        .outputs()
        .iter()
        .map(|output| output.amount)
        .sum::<u128>();
    assert!(outputs > 5_000_000);
    sign(
        &rules,
        &planned,
        wallet,
        Some((path(AddressBranch::Receive, 0), owner)),
    )
    .unwrap();
}

#[test]
fn an_oversized_payload_is_refused_before_building() {
    let fixture = fixture();
    let wallet = &fixture.wallet;
    let coins = [coin(wallet, 0x11, 500_000)];
    let mut payment = request(&coins, lock(wallet, AddressBranch::Change, 0));
    payment.payments = vec![TxOutput {
        amount: 1_000,
        lock: lock(wallet, AddressBranch::Receive, 5),
    }];
    payment.payload = vec![0x41; 1_025];
    assert!(matches!(
        plan(&rules(), &payment),
        Err(SpendError::Payload(1_024))
    ));
    payment.payload = vec![0x41; 1_024];
    let planned = plan(&rules(), &payment).unwrap();
    sign(&rules(), &planned, wallet, None).unwrap();
}
