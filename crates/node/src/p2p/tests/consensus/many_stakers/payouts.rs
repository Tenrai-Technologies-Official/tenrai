use super::*;

/// Cuts at the registration cap that settle work rewards alongside the third day's stake payout.
const WIDE_CUTS: u64 = 24;
const RESTART_AFTER: usize = 12;

struct Staked {
    position: Hash384,
    owner: usize,
    change: (OutPoint, u128),
}

/// Accrues the subsidy until one block can fund the remaining delegations.
fn earn(pair: &mut Pair, fixture: &FundedGenesis, atoms: u128) -> Funded {
    let started = Instant::now();
    let from = pair.height();
    loop {
        let carry = pair
            .full
            .chain()
            .issuance()
            .unwrap()
            .unminted_work_carry_atoms;
        if carry >= atoms {
            break;
        }
        if pair.height().is_multiple_of(DAY_CUTS) {
            println!(
                "the work subsidy carried {carry} of {atoms} atoms by cut {}, {:.0} s",
                pair.height(),
                started.elapsed().as_secs_f64()
            );
        }
        pair.advance();
    }
    let carried = pair.height();
    let block = pair.mine_reward_to(lock_of(&fixture.spenders[0]));
    let reward = loop {
        pair.advance();
        let summary = pair
            .full
            .chain()
            .store()
            .cut_summary(pair.height())
            .unwrap()
            .expect("an installed cut has a summary");
        if let Some(reward) = summary.rewards().iter().find(|paid| paid.block_id == block) {
            break *reward;
        }
    };
    pair.costs.print("the carried work subsidy");
    println!(
        "the work subsidy carried from cut {from} to {carried}, {:.0} s; one block was paid {} atoms at cut {}",
        started.elapsed().as_secs_f64(),
        reward.amount,
        pair.height()
    );
    assert!(reward.amount >= atoms);
    Funded {
        outpoint: OutPoint {
            transaction_id: reward.transaction_id,
            output_index: reward.output_index,
        },
        amount: reward.amount,
        owner: 0,
    }
}

/// Deterministic test inputs shared by the payout phases.
struct Setup {
    layout: Layout,
    delegators: usize,
    load_blocks: usize,
    load_payers: usize,
    outputs: usize,
    plan: Funding,
    fixture: FundedGenesis,
    members: Vec<Validator>,
}

fn setup() -> Setup {
    let layout = Layout::from_env();
    let delegators = layout.delegators();
    println!(
        "{SEATS} validators, {} positions, at most {} a validator",
        layout.positions(),
        layout.limit
    );
    let load_blocks = setting("TENRAI_STAKERS_LOAD", 0);
    let load_payers = load_blocks * PAYMENTS_PER_BODY * LOAD_GAP;
    // Also fund the limit test, slash report and payment lanes.
    let outputs = delegators + 2 + load_payers;
    let plan = layout.funded_by(outputs, genesis_funds());
    let (mut fixture, members) = committee_manifest(
        Network::Development,
        SPENDERS,
        plan.per_spender(),
        SEATS,
        layout.bond,
    );
    fixture.manifest.cuts_per_day = Some(DAY_CUTS);
    Setup {
        layout,
        delegators,
        load_blocks,
        load_payers,
        outputs,
        plan,
        fixture,
        members,
    }
}

/// Funds from genesis and, if needed, mines a block to cover the shortfall.
pub(super) fn fund_phase(phase: &mut Phase) {
    let Setup {
        outputs,
        plan,
        fixture,
        members,
        ..
    } = setup();
    phase.same_manifest(&fixture.manifest_json);
    let (full_path, pruned_path) = (phase.path("stakers-full"), phase.path("stakers-pruned"));
    for path in [&full_path, &pruned_path] {
        let _ = std::fs::remove_dir_all(path);
    }
    let full = ChainStore::open(&full_path, &fixture.manifest).unwrap();
    let pruned = ChainStore::open_with_storage_mode(
        &pruned_path,
        &fixture.manifest,
        crate::StorageConfig::pruned(1).unwrap(),
    )
    .unwrap();
    let (full_seats, pruned_seats) = (seats_of(&full, &members), seats_of(&pruned, &members));
    let mut pair = Pair {
        full: CutEngine::new(full, full_seats).unwrap(),
        pruned: CutEngine::new(pruned, pruned_seats).unwrap(),
        salt: 0,
        costs: Costs::default(),
        spenders: &fixture.spenders,
        load: None,
        blocks: BTreeMap::new(),
        wide: 0,
        proposals: Proposals::default(),
    };
    pair.pruned.keep_state_history_cuts(0);
    pair.advance();
    let threads = std::thread::available_parallelism().map_or(4, std::num::NonZeroUsize::get);
    let (_, dataset) = build_dataset(&mut pair.full, threads);
    share_dataset(&mut pair.pruned, std::sync::Arc::clone(&dataset));
    print_memory("with the dataset");

    let started = Instant::now();
    let genesis = (plan.genesis.as_slice(), KeyProfile::FirstUse);
    let wanted = plan.genesis_outputs.min(outputs);
    let inputs = fund(&mut pair, &fixture, seed_inputs(&fixture), genesis, wanted);
    println!(
        "the genesis funded {} outputs through {:?} in {:.0} s, up to cut {}",
        inputs.len(),
        plan.genesis,
        started.elapsed().as_secs_f64(),
        pair.height()
    );
    pair.costs.cuts.clear();
    phase.set("inputs", funded_json(&inputs));
    // Wait for work subsidy, then delegate at the start of an accounting day.
    let next = match plan.earned_atoms() {
        Some(atoms) => {
            let reward = earn(&mut pair, &fixture, atoms);
            phase.set("reward", funded_json(&[reward]));
            "earned"
        }
        None => {
            assert!(inputs.len() >= outputs, "{} outputs", inputs.len());
            phase.set("start", 0);
            "stake"
        }
    };
    phase.set("salt", pair.salt);
    phase.set("blocks", mined_json(&pair.blocks));
    drop(pair);
    phase.next(next);
}

/// Fans out the mined reward before the next accounting day.
pub(super) fn earned_phase(phase: &mut Phase) {
    let Setup {
        outputs,
        plan,
        fixture,
        members,
        ..
    } = setup();
    phase.same_manifest(&fixture.manifest_json);
    let (full_path, pruned_path) = (phase.path("stakers-full"), phase.path("stakers-pruned"));
    let mut inputs = funded_from(phase.value("inputs"));
    let reward = funded_from(phase.value("reward"));
    let (mut pair, _dataset) = Pair::reopened(
        (&full_path, &pruned_path),
        (&fixture.manifest, &members),
        &fixture.spenders,
        (
            u32::try_from(phase.number("salt")).unwrap(),
            mined_from(phase.value("blocks")),
        ),
    );
    pair.compare(pair.height());
    let widths = plan.earned.as_deref().expect("a layout past the genesis");
    let started = Instant::now();
    let rest = outputs - inputs.len();
    let earned = (widths, KeyProfile::Registered);
    inputs.extend(fund(&mut pair, &fixture, reward, earned, rest));
    println!(
        "the reward funded {} outputs through {widths:?} in {:.0} s, up to cut {}",
        plan.earned_outputs(),
        started.elapsed().as_secs_f64(),
        pair.height()
    );
    let start = pair.height().div_ceil(DAY_CUTS) * DAY_CUTS;
    while pair.height() < start {
        pair.advance();
    }
    pair.costs.print("up to the start of a day");
    assert!(inputs.len() >= outputs, "{} outputs", inputs.len());
    phase.set("start", start);
    phase.set("salt", pair.salt);
    phase.set("blocks", mined_json(&pair.blocks));
    phase.set("inputs", funded_json(&inputs));
    drop(pair);
    phase.next("stake");
}

/// Checks payouts through delegation, exits, restart and slashing.
pub(super) fn stake_phase(phase: &mut Phase) {
    let Setup {
        layout,
        delegators,
        load_blocks,
        load_payers,
        fixture,
        members,
        ..
    } = setup();
    phase.same_manifest(&fixture.manifest_json);
    let (full_path, pruned_path) = (phase.path("stakers-full"), phase.path("stakers-pruned"));
    let start = phase.number("start");
    let mut inputs = funded_from(phase.value("inputs"));
    let (mut pair, dataset) = Pair::reopened(
        (&full_path, &pruned_path),
        (&fixture.manifest, &members),
        &fixture.spenders,
        (
            u32::try_from(phase.number("salt")).unwrap(),
            mined_from(phase.value("blocks")),
        ),
    );
    pair.compare(pair.height());
    let payers = inputs.split_off(delegators + 2);
    let payers = payers.into_iter().take(load_payers).collect::<Vec<_>>();

    let profile = pair.full.chain().rules().genesis();
    let from = pair.height() + 1;
    let bond = |index: usize, input: &Funded, change: u128| {
        let seed = &fixture.spenders[input.owner].seed;
        let lock = SpendLock::for_mldsa65(seed.public_key().as_bytes());
        signed(
            profile,
            from,
            seed,
            (input.outpoint, input.amount),
            change,
            NativeOperation::Bond {
                validator_id: members[index].validator_id,
                owner_lock: lock,
                reward_lock: lock,
                amount: layout.minimum,
            },
        )
    };
    let fee = fee_of(profile, &bond(0, &inputs[0], 1));
    let change_of = |input: &Funded| input.amount - layout.minimum - fee;
    let started = Instant::now();
    let bonds = sign_all(&inputs[..delegators], |index, input| {
        bond(layout.validator_of(index), input, change_of(input))
    });
    println!(
        "{delegators} delegations signed in {:.1} s",
        started.elapsed().as_secs_f64()
    );
    let started = Instant::now();
    pair.register(&bonds);
    println!(
        "bonded in {:.0} s up to cut {}",
        started.elapsed().as_secs_f64(),
        pair.height()
    );
    pair.costs.print("bonding");
    print_memory("bonded");

    let held = positions(pair.full.chain());
    assert_eq!(
        held.len(),
        layout.positions(),
        "each delegation is a position"
    );
    let mut per_validator = BTreeMap::<Hash384, usize>::new();
    for position in &held {
        *per_validator.entry(position.validator_id()).or_default() += 1;
    }
    for (index, member) in members.iter().enumerate() {
        assert_eq!(
            per_validator[&member.validator_id],
            layout.positions_of(index),
            "validator {index}"
        );
    }
    let held = held
        .into_iter()
        .map(|position| (position.position_id(), position))
        .collect::<BTreeMap<_, _>>();

    // The first delegation above the validator's position limit stays unbonded.
    let at_limit = (0..SEATS)
        .find(|index| layout.positions_of(*index) == layout.limit)
        .expect("a validator at its limit");
    let extra = bond(
        at_limit,
        &inputs[delegators],
        change_of(&inputs[delegators]),
    );
    pair.mine(&[extra], PER_BODY);
    for _ in 0..3 {
        pair.advance();
    }
    assert_eq!(
        positions(pair.full.chain()).len(),
        layout.positions(),
        "a validator at its limit takes no further position"
    );

    // The second day's pool includes every position and pays out after the day closes.
    assert!(pair.height() < start + DAY_CUTS, "bonded on the first day");
    let interval = |pair: &Pair, cut: u64| {
        let rules = pair.full.chain().rules();
        rules.at(cut).days().interval_of_cut(cut).unwrap()
    };
    let second = interval(&pair, start + DAY_CUTS + 1);
    let window = tenrai_primitives::params::consensus::REGISTRATION_WINDOW_HEIGHTS;
    while pair.height() < start + 2 * DAY_CUTS + 1 - window {
        pair.advance();
    }
    pair.costs.print("the first day and most of the second");
    if load_blocks > 0 {
        pair.load = Some(Load {
            payers,
            next: 0,
            per_cut: load_blocks * PAYMENTS_PER_BODY,
        });
    }
    let paid = pair.paid_after(start + 2 * DAY_CUTS, second, layout.positions());
    paid.print("the second day");
    paid.check(layout.positions());
    assert_eq!(
        paid.records.keys().copied().collect::<BTreeSet<_>>(),
        held.keys().copied().collect::<BTreeSet<_>>(),
        "every position is paid, and only positions"
    );
    assert!(
        paid.first > start + 2 * DAY_CUTS,
        "paid after the day ended"
    );
    print_memory("paid");

    // Equal stake earns the same payout across validators.
    let delegated = paid
        .records
        .iter()
        .filter(|(id, _)| held[*id].kind() == StakePositionKind::Delegated)
        .map(|(_, paid)| paid[0])
        .collect::<Vec<_>>();
    let (low, high) = (
        *delegated.iter().min().unwrap(),
        *delegated.iter().max().unwrap(),
    );
    assert!(low > 0, "a delegation earns");
    assert!(high - low <= 2, "delegations earn alike: {low} to {high}");

    // Use each bond's change to pay its exit fee.
    let exits = setting("TENRAI_STAKERS_EXITS", 1_024).min(delegators);
    let rules = pair.full.chain().rules().genesis().execution_rules();
    let staked = (0..exits)
        .map(|index| {
            let id = bonds[index].transaction_id();
            Staked {
                position: stake_position_id(rules.chain_id(), id, 0),
                owner: inputs[index].owner,
                change: (
                    OutPoint {
                        transaction_id: id,
                        output_index: 0,
                    },
                    change_of(&inputs[index]),
                ),
            }
        })
        .collect::<Vec<_>>();
    let from = pair.height() + 1;
    let unbonds = sign_all(&staked, |_, staked| {
        let position = held[&staked.position];
        let seed = &fixture.spenders[staked.owner].seed;
        let unbond = |change| {
            signed(
                profile,
                from,
                seed,
                staked.change,
                change,
                NativeOperation::Unbond {
                    position_id: staked.position,
                    expected_position_nonce: position.position_nonce(),
                },
            )
        };
        let fee = fee_of(profile, &unbond(staked.change.1 - 1));
        unbond(staked.change.1 - fee)
    });
    pair.costs.cuts.clear();
    pair.register(&unbonds);
    let bound = pair.height() + (exits as u64).div_ceil(256) + 8;
    while pair.height() < bound
        && positions(pair.full.chain())
            .iter()
            .filter(|position| position.reward_exit_height().is_some())
            .count()
            < exits
    {
        pair.advance();
    }
    pair.costs.print("exits");
    let left = positions(pair.full.chain())
        .iter()
        .filter(|position| position.reward_exit_height().is_some())
        .count();
    println!("{left} positions left by cut {}", pair.height());
    assert_eq!(left, exits, "every exit took effect");

    // Exiting positions earn a partial third day. Pause payment load to measure settlement.
    let load = pair.load.take();
    while pair.height() < start + 3 * DAY_CUTS + 1 - window {
        pair.advance();
    }
    pair.costs.print("most of the third day");
    pair.load = load;
    // At the registration cap, each block pays a distinct miner during stake settlement.
    let registration_cap = profile_for(Network::Development)
        .admission()
        .registration_limits()
        .blocks as usize;
    pair.wide = registration_cap.saturating_sub(load_blocks);
    for _ in 0..WIDE_CUTS {
        pair.advance();
    }
    pair.wide = 0;
    pair.costs.print("cuts at the registration cap");
    let third = interval(&pair, start + 2 * DAY_CUTS + 1);
    pair.up_to_the_end_of(start + 3 * DAY_CUTS);
    let mut paid = Paid::default();
    pair.pay(
        &mut paid,
        start + 3 * DAY_CUTS,
        third,
        layout.positions(),
        RESTART_AFTER,
    );
    let reopen = Reopen {
        full_path: full_path.clone(),
        pruned_path: pruned_path.clone(),
        manifest: &fixture.manifest,
        members: &members,
        dataset: std::sync::Arc::clone(&dataset),
    };
    pair = pair.restart(&reopen);
    pair.pay(
        &mut paid,
        start + 3 * DAY_CUTS,
        third,
        layout.positions(),
        usize::MAX,
    );
    pair.costs.print(&format!(
        "paying, with a restart after {RESTART_AFTER} cuts"
    ));
    paid.print("the third day, with the exits");
    paid.check_bounds();
    let left_behind = paid.accrued - paid.total();
    let leaving = staked
        .iter()
        .map(|staked| staked.position)
        .collect::<BTreeSet<_>>();
    let stayed = paid
        .records
        .iter()
        .filter(|(id, _)| {
            held[*id].kind() == StakePositionKind::Delegated && !leaving.contains(*id)
        })
        .map(|(_, paid)| paid[0])
        .max()
        .unwrap();
    let most_of_those_who_left = staked
        .iter()
        .filter_map(|staked| paid.records.get(&staked.position))
        .map(|paid| paid[0])
        .max()
        .unwrap_or(0);
    println!(
        "who stayed earned {stayed}, who left at most {most_of_those_who_left}, {left_behind} atoms go on to the next pool"
    );
    assert!(
        most_of_those_who_left < stayed / 4,
        "who left early in the day earns a small part of it"
    );
    // The cut after the last payout credits the remainder to the open pool.
    pair.advance();
    pair.advance();
    let chain = pair.full.chain();
    let view = chain
        .store()
        .finalized_state(chain.genesis(), chain.rules())
        .unwrap();
    let next_pool = view
        .settlement_state()
        .unwrap()
        .stake_pool(&view.state_nodes(), third + 1)
        .unwrap()
        .expect("the next pool is open");
    assert!(
        next_pool.accrued_atoms() >= left_behind,
        "what the day left behind went on to the next pool"
    );
    print_memory("before the slash");

    // Slashing at the position limit exercises the largest single-operation update.
    let chain = pair.full.chain();
    let view = chain
        .store()
        .finalized_state(chain.genesis(), chain.rules())
        .unwrap();
    let committee = view.active_committee().unwrap();
    let signer = committee
        .active()
        .iter()
        .position(|member| member.validator_id == members[at_limit].validator_id)
        .expect("the validator sits");
    let height = pair.height();
    let vote = |value: u8| {
        Vote::sign(
            VoteBody::new(
                chain.rules().at(height).execution_rules().chain_id(),
                chain
                    .rules()
                    .at(height)
                    .execution_rules()
                    .protocol_version(),
                committee.validator_set_id(),
                height,
                0,
                VotePhase::Precommit,
                Hash384([value; 48]),
            ),
            u32::try_from(signer).unwrap(),
            &members[at_limit].seed,
            [value; 32],
        )
        .unwrap()
        .encode()
    };
    let (first, second) = (vote(0x41), vote(0x42));
    let evidence = if first < second {
        EquivocationEvidence::vote(first, second)
    } else {
        EquivocationEvidence::vote(second, first)
    };
    let reporter = &inputs[delegators + 1];
    let report = evidence_report(profile, height + 1, pair.spenders, reporter, evidence);
    pair.costs.cuts.clear();
    pair.mine(&[report], PER_BODY);
    for _ in 0..3 {
        pair.advance();
    }
    pair.costs.print("the slash");
    let validators_left = positions(pair.full.chain())
        .iter()
        .filter(|position| {
            position.validator_id() == members[at_limit].validator_id
                && position.lifecycle() == tenrai_traidag::StakePositionLifecycle::Bonded
        })
        .count();
    println!("{validators_left} bonded positions left on the slashed validator");
    assert_eq!(validators_left, 0, "the slash took all its positions");
    print_memory("at the end");
    print_store("full node", pair.full.chain());
    print_store("pruned node", pair.pruned.chain());

    let payouts = profile_for(Network::Development)
        .execution_limits()
        .max_blocks as usize;
    let work = check_work_rewards(pair.full.chain(), &pair.blocks, pair.height(), payouts);
    work.print("the miners");
    assert!(
        work.most_in_a_cut >= registration_cap,
        "a cut paid a whole anchor at the registration cap"
    );
    assert!(work.both > 0, "cuts paid miners and stakers alike");
    assert!(
        work.split_cuts > 0,
        "cuts with every fee known were split half and half"
    );
    let (_, unexplained) = pair.proposals.print();
    assert_eq!(
        unexplained, 0,
        "the pruned node's own proposals differ only after a late cut of its own"
    );

    drop(pair);
    phase.next("done");
}
