use super::*;

/// A new validator's registration, paid and bonded from `input`.
fn registration(
    profile: ConsensusProfile,
    from: u64,
    owner: &MlDsa65KeygenSeed,
    consensus: &MlDsa65KeygenSeed,
    marker: u8,
    (input, amount): (OutPoint, u128),
) -> WireTransaction {
    let rules = profile.execution_rules();
    let limits = rules.ledger().transaction_limits();
    let lock = SpendLock::for_mldsa65(owner.public_key().as_bytes());
    let operation = NativeOperation::Register {
        consensus_public_key: consensus.public_key().to_bytes(),
        endpoint: validator_endpoint(marker),
        owner_lock: lock,
        reward_lock: lock,
        self_bond_amount: BOND,
        commission_bps: 100,
    };
    let body = TransactionBody::new(
        rules.protocol_version(),
        rules.chain_id(),
        rules.ledger().hash(),
        operation.transaction_type(),
        from,
        from + 64,
        vec![input],
        vec![TxOutput {
            amount: amount - BOND - FEE_MARGIN / 2,
            lock,
        }],
        Some(operation),
        limits,
    )
    .unwrap();
    let sign = |seed: &MlDsa65KeygenSeed, message: Hash384, context: &[u8], salt: u8| {
        let signature = seed.sign(message.as_bytes(), context, [salt; 32]).unwrap();
        Witness::inline(seed.public_key().to_bytes(), signature.to_bytes())
    };
    let spend = body.spend_message(0, amount, lock).unwrap();
    let authority = body.operation_authorization_message(0);
    let possession = body.proof_of_possession_message();
    WireTransaction::new(
        body,
        vec![
            sign(owner, spend, SPEND_CONTEXT, 0x71),
            sign(owner, authority, OPERATION_CONTEXT, 0x72),
            sign(consensus, possession, POSSESSION_CONTEXT, 0x73),
        ],
        limits,
    )
    .unwrap()
}

pub(super) struct Joined {
    pub(super) path: PathBuf,
    pub(super) fixture: FundedGenesis,
    /// The consensus key and ID of each validator, those from genesis first.
    pub(super) keys: Vec<MlDsa65KeygenSeed>,
    pub(super) ids: Vec<Hash384>,
    /// What pays each validator's heartbeats, and its spender.
    pub(super) coins: Vec<(usize, OutPoint, u128)>,
    pub(super) node: CutEngine,
}

/// 64 equal validators from genesis, `count` more of the same stake registered on the first day.
pub(super) fn with_validators_joining(label: &str, count: usize) -> Joined {
    let (mut fixture, members) = committee_manifest(
        Network::Development,
        SEATS as usize + 2 * count,
        BOND + FEE_MARGIN,
        SEATS as usize,
        BOND,
    );
    fixture.manifest.cuts_per_day = Some(DAY_CUTS);
    let path = directory(label);
    let chain = ChainStore::open(&path, &fixture.manifest).unwrap();
    let seats = seats_of(&chain, &members);
    let mut node = CutEngine::new(chain, seats).unwrap();
    node.advance_seated_for_test().unwrap();

    let new_keys = (0..count)
        .map(|index| {
            let mut seed = [0x5c; 32];
            seed[..8].copy_from_slice(&(index as u64).to_be_bytes());
            MlDsa65KeygenSeed::from_bytes(seed)
        })
        .collect::<Vec<_>>();
    let profile = node.chain().rules().genesis();
    let from = node.chain().finalized_head().unwrap().height() + 1;
    let funded = genesis_outpoints(&fixture);
    let registrations = funded[..count]
        .iter()
        .copied()
        .map(|(owner, outpoint, amount)| {
            registration(
                profile,
                from,
                &fixture.spenders[owner].seed,
                &new_keys[owner],
                u8::try_from(SEATS as usize + owner + 1).unwrap(),
                (outpoint, amount),
            )
        })
        .collect::<Vec<_>>();
    for (salt, part) in (0_u32..).zip(registrations.chunks(2)) {
        mine_body(&mut node, from, part.to_vec(), salt);
    }
    for _ in 0..3 {
        node.advance_seated_for_test().unwrap();
    }
    let chain_id = profile.execution_rules().chain_id();
    let ids = members
        .iter()
        .map(|member| member.validator_id)
        .chain(
            registrations
                .iter()
                .map(|registered| validator_id(chain_id, registered.transaction_id())),
        )
        .collect();
    let keys = members
        .iter()
        .map(|member| MlDsa65KeygenSeed::from_bytes(*member.seed.as_bytes()))
        .chain(new_keys)
        .collect();
    let coins = funded[count..].to_vec();
    Joined {
        path,
        fixture,
        keys,
        ids,
        coins,
        node,
    }
}

impl Joined {
    /// A sign of life of every validator but `absent`, on the chain before this returns.
    pub(super) fn heartbeats(&mut self, absent: Option<usize>, salt: u32) {
        let chain = self.node.chain();
        let rules = chain.rules().genesis().execution_rules();
        let from = chain.finalized_head().unwrap().height();
        let mut transactions = Vec::new();
        for index in (0..self.ids.len()).filter(|index| Some(*index) != absent) {
            let consensus = &self.keys[index];
            let (spender, coin, amount) = self.coins[index];
            let payer = &self.fixture.spenders[spender].seed;
            let lock = SpendLock::for_mldsa65(payer.public_key().as_bytes());
            let snapshot = chain
                .validator_heartbeat_snapshot(
                    self.ids[index],
                    &consensus.public_key().to_bytes(),
                    &[],
                )
                .unwrap();
            let build = |change: u128| {
                let body = TransactionBody::new(
                    rules.protocol_version(),
                    rules.chain_id(),
                    rules.ledger().hash(),
                    TransactionType::Heartbeat,
                    from,
                    from + MAX_TRANSACTION_VALIDITY_CUTS,
                    vec![coin],
                    vec![TxOutput {
                        amount: change,
                        lock,
                    }],
                    Some(NativeOperation::Heartbeat {
                        validator_id: self.ids[index],
                        expected_consensus_key_version: snapshot
                            .validator()
                            .consensus_key_version(),
                        expected_heartbeat_epoch: snapshot.validator().last_heartbeat_epoch(),
                    }),
                    rules.ledger().transaction_limits(),
                )
                .unwrap();
                let spend = body.spend_message(0, amount, lock).unwrap();
                let spend = payer
                    .sign(spend.as_bytes(), SPEND_CONTEXT, [0x3c; 32])
                    .unwrap();
                let alive = body.validator_heartbeat_message();
                let alive = consensus
                    .sign(alive.as_bytes(), VALIDATOR_HEARTBEAT_CONTEXT, [0x3d; 32])
                    .unwrap();
                WireTransaction::new(
                    body,
                    vec![
                        Witness::inline(payer.public_key().to_bytes(), spend.to_bytes()),
                        Witness::inline(consensus.public_key().to_bytes(), alive.to_bytes()),
                    ],
                    rules.ledger().transaction_limits(),
                )
                .unwrap()
            };
            let fee = u128::from(rules.ledger().mass_rules().mass(&build(amount)).unwrap())
                * rules.ledger().fee_rules().minimum_fee_per_mass;
            let transaction = build(amount - fee);
            self.coins[index] = (
                spender,
                OutPoint {
                    transaction_id: transaction.transaction_id(),
                    output_index: 0,
                },
                amount - fee,
            );
            transactions.push(transaction);
        }
        let registration = from + 1;
        for (offset, part) in (salt..).zip(transactions.chunks(4)) {
            mine_body(&mut self.node, registration, part.to_vec(), offset);
        }
        for _ in 0..3 {
            self.node.advance_seated_for_test().unwrap();
        }
    }

    /// A smallest delegation to `validator` from what pays the heartbeats of the validator at `payer`.
    pub(super) fn delegate(&mut self, payer: usize, validator: Hash384) {
        let chain = self.node.chain();
        let from = chain.finalized_head().unwrap().height() + 1;
        let (spender, coin, amount) = self.coins[payer];
        let seed = &self.fixture.spenders[spender].seed;
        let lock = SpendLock::for_mldsa65(seed.public_key().as_bytes());
        let change = amount - MIN_DELEGATION_ATOMS - FEE_MARGIN / 8;
        let bond = signed(
            chain.rules().genesis(),
            from,
            seed,
            (coin, amount),
            change,
            NativeOperation::Bond {
                validator_id: validator,
                owner_lock: lock,
                reward_lock: lock,
                amount: MIN_DELEGATION_ATOMS,
            },
        );
        self.coins[payer] = (
            spender,
            OutPoint {
                transaction_id: bond.transaction_id(),
                output_index: 0,
            },
            change,
        );
        mine_body(&mut self.node, from, vec![bond], 3_000);
        for _ in 0..3 {
            self.node.advance_seated_for_test().unwrap();
        }
    }

    pub(super) fn advance_to(&mut self, height: u64) {
        while self.node.chain().finalized_head().unwrap().height() < height {
            self.node.advance_seated_for_test().unwrap();
        }
    }
}
