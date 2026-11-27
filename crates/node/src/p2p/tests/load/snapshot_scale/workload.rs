use super::*;

/// Fee for a first spend with eight outputs and a 20% margin.
pub(super) fn payment_fee(node: &CutEngine, fixture: &FundedGenesis, coin: &Funded) -> u128 {
    let height = node.chain().finalized_head().unwrap().height() + 1;
    let profile = node.chain().rules().at(height);
    let probe = fan_out(
        profile,
        &fixture.spenders,
        coin,
        MAX_OUTPUTS,
        0,
        KeyProfile::FirstUse,
    );
    let ledger = profile.execution_rules().ledger();
    u128::from(ledger.mass_rules().mass(&probe).unwrap())
        * ledger.fee_rules().minimum_fee_per_mass
        * 12
        / 10
}

/// Signs payments in parallel. First spends split the input. Later spends keep one output
/// and send the rest to new addresses.
fn signed_round(
    node: &CutEngine,
    fixture: &FundedGenesis,
    picks: &[Coin],
    fee: u128,
    first_lock: u64,
) -> Vec<(WireTransaction, Vec<Coin>)> {
    let height = node.chain().finalized_head().unwrap().height() + 1;
    let profile = node.chain().rules().at(height);
    signed_round_at(
        height,
        profile,
        fixture,
        picks,
        fee,
        first_lock,
        SPEND_GAP_CUTS,
    )
}

pub(super) fn signed_round_at(
    height: u64,
    profile: tenrai_traidag::ConsensusProfile,
    fixture: &FundedGenesis,
    picks: &[Coin],
    fee: u128,
    first_lock: u64,
    gap: u64,
) -> Vec<(WireTransaction, Vec<Coin>)> {
    let sign = |position: usize, coin: &Coin| {
        let input = &coin.payer.input;
        let new_coin = |transaction: &WireTransaction, index: u32, amount: u128| Coin {
            payer: Payer {
                input: Funded {
                    outpoint: OutPoint {
                        transaction_id: transaction.transaction_id(),
                        output_index: index,
                    },
                    amount,
                    owner: input.owner,
                },
                first: false,
            },
            ready_at: height + gap,
        };
        if coin.payer.first {
            // Seed coins register a key. Later splits use the registered key at this round's height.
            let transaction = if coin.ready_at == 0 {
                fan_out(
                    profile,
                    &fixture.spenders,
                    input,
                    MAX_OUTPUTS,
                    fee,
                    KeyProfile::FirstUse,
                )
            } else {
                fan_out_at(
                    profile,
                    &fixture.spenders,
                    input,
                    MAX_OUTPUTS,
                    fee,
                    KeyProfile::Registered,
                    height,
                )
            };
            let coins = outputs_of(&transaction)
                .into_iter()
                .map(|(index, amount)| new_coin(&transaction, index, amount))
                .collect();
            return (transaction, coins);
        }
        let dust = payment_outputs() as u64 - 1;
        let change = input.amount - fee - u128::from(dust) * DUST;
        let mut outputs = vec![TxOutput {
            amount: change,
            lock: lock_of(&fixture.spenders[input.owner]),
        }];
        for offset in 0..dust {
            let number = first_lock + position as u64 * dust + offset;
            let mut commitment = [0xd5_u8; 40];
            commitment[..8].copy_from_slice(&number.to_be_bytes());
            outputs.push(TxOutput {
                amount: DUST,
                lock: SpendLock::key_mldsa65(commitment).unwrap(),
            });
        }
        let transaction = payment(
            profile,
            &fixture.spenders,
            input,
            outputs,
            height,
            KeyProfile::Registered,
        );
        let coin = new_coin(&transaction, 0, change);
        (transaction, vec![coin])
    };
    let threads = std::thread::available_parallelism().map_or(4, |count| count.get());
    let per_thread = picks.len().div_ceil(threads).max(1);
    let sign = &sign;
    std::thread::scope(|scope| {
        let workers: Vec<_> = picks
            .chunks(per_thread)
            .enumerate()
            .map(|(chunk, coins)| {
                scope.spawn(move || {
                    // Keep simulated wallet signing below the node's thread priority.
                    tenrai_platform::step_back_this_thread();
                    coins
                        .iter()
                        .enumerate()
                        .map(|(index, coin)| sign(chunk * per_thread + index, coin))
                        .collect::<Vec<_>>()
                })
            })
            .collect();
        workers
            .into_iter()
            .flat_map(|worker| worker.join().expect("the signer finishes"))
            .collect()
    })
}

/// Mines on the starting tips and returns the included payments.
pub(super) fn mine_cut(node: &mut CutEngine) -> usize {
    let height = node.chain().finalized_head().unwrap().height();
    let (_, tips) = template_body(node, SpendLock::key_mldsa65([0; 40]).unwrap(), 0);
    let mut placed = 0;
    for block in 0..BLOCKS {
        placed += mine(
            node,
            tips.parents(),
            (block % MINERS as usize) as u8,
            WORK_TRANSACTIONS as usize,
            (height << 16) | block as u64,
        );
    }
    placed
}

/// Includes the round in the registration seed because pipelined rounds can share a head.
pub(super) fn round_entropy(head: u64, number: u64, round: u64) -> [u8; 32] {
    let mut entropy = [0xe1_u8; 32];
    entropy[..8].copy_from_slice(&head.to_be_bytes());
    entropy[8..16].copy_from_slice(&number.to_be_bytes());
    if round > 0 {
        entropy[16..24].copy_from_slice(&round.to_be_bytes());
    }
    entropy
}

/// Seeds the chain with a private note spend and registered accounts.
pub(super) fn start_chain(node: &mut CutEngine, deposit: &Funded, fixture: &FundedGenesis) {
    while node.chain().finalized_head().unwrap().height() <= ACTIVATION {
        node.advance_detailed().unwrap();
    }
    for entropy in STATEMENT_ACCOUNTS {
        let (_, signed) = registration(node, entropy);
        node.admit_private_registration(&signed).unwrap();
    }
    node.advance_detailed().unwrap();
    let enter = proven_enter_of(
        node,
        deposit.outpoint,
        &fixture.spenders[deposit.owner].seed,
        deposit.amount,
    );
    node.admit_private_enter(&enter).unwrap();
    node.advance_detailed().unwrap();
    node.admit_private_transfer(&proven_transfer(node)).unwrap();
    node.advance_detailed().unwrap();
}

impl Grower {
    pub(super) fn open(dir: &Path, fixture: FundedGenesis, node: &CutEngine) -> Self {
        let mut inputs = seed_inputs(&fixture);
        let deposit = inputs
            .pop()
            .expect("the last spender funds the first notes");
        let (mut coins, created) = read_coins(&dir.join(COINS)).unwrap_or_else(|| {
            (
                inputs
                    .into_iter()
                    .map(|input| Coin {
                        payer: Payer { input, first: true },
                        ready_at: 0,
                    })
                    .collect(),
                SPENDERS as u64,
            )
        });
        // A stopped run may have saved change for payments that never executed.
        // Drop missing coins once due. Keep coins whose execution height is still ahead.
        let head = node.chain().finalized_head().unwrap().height();
        let held = held_by(node);
        let saved = coins.len();
        coins.retain(|coin| coin.ready_at > head || held(coin.payer.input.outpoint));
        let later = coins.iter().filter(|coin| coin.ready_at > head).count();
        println!(
            "coins at height {head}: {} of {saved} saved held by the state, {later} still to come, {} left out",
            coins.len() - later,
            saved - coins.len()
        );
        // A restart can leave the coin file behind finality. Recover current change from the UTXO set.
        if head > 0 && later == 0 && coins.len() < SPENDERS {
            let walking = Instant::now();
            coins = discover_payer_coins(node, &fixture, &deposit);
            println!(
                "coins at height {head}: {} of the payers found by a walk of the outputs in {:.0} s",
                coins.len(),
                walking.elapsed().as_secs_f64()
            );
        }
        // Split enough inputs to refill the pool. Ordinary payments return only one coin.
        let target = SPENDERS * MAX_OUTPUTS;
        let short = target.saturating_sub(coins.len());
        let wanted = short.div_ceil(MAX_OUTPUTS - 1);
        let mut splits = 0;
        for coin in coins.iter_mut() {
            if splits == wanted {
                break;
            }
            if !coin.payer.first && coin.ready_at <= head {
                coin.payer.first = true;
                splits += 1;
            }
        }
        if short > 0 {
            println!(
                "the pool is {short} coins short of {target}: the next spends of {splits} coins split each into {MAX_OUTPUTS}"
            );
        }
        // Reuse saved sponsor coins to avoid a full UTXO scan.
        let store = node.chain().database_path().to_owned();
        let mut sponsors: Vec<_> = read_sponsors(&dir.join(SPONSORS))
            .into_iter()
            .filter(|(_, outpoint)| held(*outpoint))
            .collect();
        let mut lanes: std::collections::BTreeSet<u8> =
            sponsors.iter().map(|(lane, _)| *lane).collect();
        println!(
            "sponsor coins at height {head}: {} saved held by the state, in {} lanes",
            sponsors.len(),
            lanes.len()
        );
        // Recover unsaved sponsor change from the retained registrations.
        if lanes.len() < funded_sponsor_lanes(node) {
            for coin in retained_sponsor_changes(node, 256) {
                if !sponsors.contains(&coin) {
                    sponsors.push(coin);
                }
            }
            lanes = sponsors.iter().map(|(lane, _)| *lane).collect();
            println!(
                "sponsor coins at height {head}: {} in {} lanes with the change of the registrations still held",
                sponsors.len(),
                lanes.len()
            );
        }
        // Discover the remaining sponsor lanes before resuming payments.
        if lanes.len() < funded_sponsor_lanes(node) {
            let started = Instant::now();
            let found = discover_sponsor_coins(node);
            let found_lanes: std::collections::BTreeSet<u8> =
                found.iter().map(|(lane, _)| *lane).collect();
            println!(
                "sponsor coins at height {head}: {} in {} lanes, found by one walk of every output in {:.0} s",
                found.len(),
                found_lanes.len(),
                started.elapsed().as_secs_f64()
            );
        } else {
            remember_sponsor_coins(&store, sponsors);
        }
        let payments = std::env::var("TENRAI_SCALE_PAYMENTS")
            .ok()
            .and_then(|value| value.parse().ok())
            .unwrap_or(BLOCKS * WORK_TRANSACTIONS as usize);
        Self {
            fixture,
            deposit,
            coins,
            created,
            fee: 0,
            payments,
            refused: 0,
            paid: 0,
            paid_outputs: VecDeque::new(),
            spent_coins: VecDeque::new(),
            round: [Duration::ZERO; 3],
            rounds: 0,
            payments_offered: 0,
            short_rounds: 0,
            payment_retries: 0,
            lost_coins: 0,
            never_made: 0,
            refusal_reasons: BTreeMap::new(),
            blocks: BlockTally::default(),
            store,
        }
    }

    /// Counts net payment outputs and one reward per block in a full cut.
    pub(super) fn outputs_per_cut(&self) -> u64 {
        (BLOCKS as u64) + (self.payments as u64) * (payment_outputs() as u64 - 1)
    }

    /// The next cut's registrations and payments, signed and in the pool.
    pub(super) fn admit_round(&mut self, node: &mut CutEngine) {
        let head = node.chain().finalized_head().unwrap().height();
        if self.fee == 0 {
            self.fee = payment_fee(node, &self.fixture, &self.deposit);
        }
        let registering = Instant::now();
        for number in 0..REGISTRATIONS_PER_CUT {
            let (_, signed) = registration(node, round_entropy(head, number, 0));
            node.admit_private_registration(&signed).unwrap();
        }
        let picks = self.pick(head, held_by(node));
        self.round[0] = registering.elapsed();
        let signing = Instant::now();
        let signed = signed_round(node, &self.fixture, &picks, self.fee, self.created);
        self.round[1] = signing.elapsed();
        let admitting = Instant::now();
        for (pick, (transaction, change)) in picks.into_iter().zip(signed) {
            let admitted = node
                .admit_transaction_bytes(&transaction.canonical_bytes())
                .map(drop)
                .map_err(|error| error.to_string());
            self.settle(head, pick, &transaction, change, admitted);
        }
        self.round[2] = admitting.elapsed();
    }

    /// Selects up to one round of spendable coins at `head`.
    pub(super) fn pick(&mut self, head: u64, held: impl Fn(OutPoint) -> bool) -> Vec<Coin> {
        let mut picks = Vec::with_capacity(self.payments);
        let mut later = VecDeque::new();
        while picks.len() < self.payments {
            match self.coins.pop_front() {
                Some(coin) if coin.ready_at <= head && held(coin.payer.input.outpoint) => {
                    picks.push(coin)
                }
                Some(coin) if coin.ready_at <= head => self.never_made += 1,
                Some(coin) => later.push_back(coin),
                None => break,
            }
        }
        later.append(&mut self.coins);
        self.coins = later;
        picks
    }

    /// Queues change for accepted payments and returns refused inputs to the coin pool.
    pub(super) fn settle(
        &mut self,
        head: u64,
        pick: Coin,
        transaction: &WireTransaction,
        change: Vec<Coin>,
        admitted: Result<(), String>,
    ) {
        match admitted {
            Ok(()) => {
                self.coins.extend(change);
                self.remember(&pick, transaction);
            }
            Err(error) => {
                self.refused += 1;
                if self.refused <= 8 {
                    println!("cut {head}: a payment was refused: {error}");
                }
                // Bounded, in case a reason names its payment.
                let reasons = &mut self.refusal_reasons;
                let reason = if reasons.len() < 16 || reasons.contains_key(&error) {
                    error
                } else {
                    "another reason".to_string()
                };
                *reasons.entry(reason).or_default() += 1;
                self.coins.push_back(Coin {
                    ready_at: head + 2,
                    ..pick
                });
            }
        }
    }

    fn remember(&mut self, pick: &Coin, transaction: &WireTransaction) {
        self.spent_coins.push_back(pick.payer.input.outpoint);
        if self.spent_coins.len() > SAMPLES {
            self.spent_coins.pop_front();
        }
        let output = transaction.body().outputs().last().expect("a payment pays");
        self.paid_outputs.push_back((
            OutPoint {
                transaction_id: transaction.transaction_id(),
                output_index: transaction.body().outputs().len() as u32 - 1,
            },
            output.amount,
            output.lock,
        ));
        if self.paid_outputs.len() > SAMPLES {
            self.paid_outputs.pop_front();
        }
    }

    /// Reserves a coin for a private statement outside the payment round.
    pub(super) fn take_ready_coin(
        &mut self,
        head: u64,
        held: impl Fn(OutPoint) -> bool,
    ) -> Option<Funded> {
        let index = self
            .coins
            .iter()
            .position(|coin| coin.ready_at <= head && held(coin.payer.input.outpoint))?;
        self.coins.remove(index).map(|coin| coin.payer.input)
    }

    pub(super) fn placed(&mut self, placed: usize) {
        self.created += placed as u64 * (payment_outputs() as u64 - 1) + BLOCKS as u64;
        self.paid += placed as u64;
    }

    pub(super) fn save(&self, dir: &Path) {
        write_coins(
            &dir.join(COINS),
            &self.coins,
            Some(&self.deposit),
            self.created,
        );
        write_sponsors(&dir.join(SPONSORS), &known_sponsor_coins(&self.store));
    }

    /// Records the expected UTXOs after the last payments finalize.
    pub(super) fn write_expected(&self, dir: &Path) {
        let mut text = String::new();
        for coin in &self.coins {
            let input = &coin.payer.input;
            text.push_str(&format!(
                "holds {} {} {} {}\n",
                input.outpoint.transaction_id.to_hex(),
                input.outpoint.output_index,
                input.amount,
                hex::encode(lock_of(&self.fixture.spenders[input.owner]).as_bytes()),
            ));
        }
        for (outpoint, amount, lock) in &self.paid_outputs {
            text.push_str(&format!(
                "holds {} {} {amount} {}\n",
                outpoint.transaction_id.to_hex(),
                outpoint.output_index,
                hex::encode(lock.as_bytes()),
            ));
        }
        for outpoint in &self.spent_coins {
            text.push_str(&format!(
                "spent {} {}\n",
                outpoint.transaction_id.to_hex(),
                outpoint.output_index,
            ));
        }
        std::fs::write(dir.join(EXPECTED), text).unwrap();
    }
}
