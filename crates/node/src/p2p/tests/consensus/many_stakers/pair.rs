use super::*;

/// Load cuts used as a baseline before payout starts.
const LOAD_LEAD: u64 = 32;

/// Cut timings for one phase on the full node.
#[derive(Default)]
pub(super) struct Costs {
    pub(super) cuts: Vec<(CutTiming, Duration, u64, u64)>,
}

impl Costs {
    pub(super) fn note(&mut self, outcome: &CutOutcome, took: Duration) {
        self.cuts.push((
            outcome.timing,
            took,
            outcome.batch.bytes(),
            outcome.head.height(),
        ));
    }

    pub(super) fn print(&mut self, name: &str) {
        if self.cuts.is_empty() {
            return;
        }
        let share = |part: fn(&(CutTiming, Duration, u64, u64)) -> Duration| {
            let mut millis = self
                .cuts
                .iter()
                .map(|cut| part(cut).as_millis())
                .collect::<Vec<_>>();
            millis.sort_unstable();
            format!("{}/{}", millis[millis.len() / 2], millis[millis.len() - 1])
        };
        let bytes = self.cuts.iter().map(|cut| cut.2).sum::<u64>();
        let slowest = self
            .cuts
            .iter()
            .max_by_key(|cut| cut.1)
            .map_or(0, |cut| cut.3);
        println!(
            "{name}: {} cuts, median/slowest ms: cut {}, build {}, certify {}, install {}, slowest at cut {slowest}, {:.1} KiB written a cut",
            self.cuts.len(),
            share(|cut| cut.1),
            share(|cut| cut.0.build),
            share(|cut| cut.0.certify),
            share(|cut| cut.0.install),
            bytes as f64 / self.cuts.len() as f64 / 1_024.0,
        );
        self.cuts.clear();
    }
}

/// Rotating payers that spend the change from their previous payment.
pub(super) struct Load {
    pub(super) payers: Vec<Funded>,
    pub(super) next: usize,
    pub(super) per_cut: usize,
}

/// A full and a pruned node fed the same blocks, compared after every cut.
pub(super) struct Pair<'a> {
    pub(super) full: CutEngine,
    pub(super) pruned: CutEngine,
    pub(super) salt: u32,
    pub(super) costs: Costs,
    pub(super) spenders: &'a [Spender],
    pub(super) load: Option<Load>,
    /// Mined blocks with distinct reward recipients.
    pub(super) blocks: BTreeMap<Hash384, Mined>,
    /// Empty blocks each cut adds beside its payments, up to the registration cap.
    pub(super) wide: usize,
    pub(super) proposals: Proposals,
}

/// Proposal differences between the on-time leader and the pruned node's local cut pace.
#[derive(Default)]
pub(super) struct Proposals {
    pub(super) differing: Vec<(u64, usize, usize, (bool, bool))>,
    /// The most blocks one cut registered.
    pub(super) most_registered: usize,
}

impl Proposals {
    fn note(&mut self, height: u64, named: &[Hash384], own: &[Hash384], late: (bool, bool)) {
        if self.differing.is_empty() {
            let first = named.iter().zip(own).position(|(a, b)| a != b);
            println!(
                "own proposals differ first at cut {height}: certified {} blocks, the pruned node's own {}, first other at {first:?}, late full {} pruned {}",
                named.len(),
                own.len(),
                late.0,
                late.1
            );
        }
        self.differing.push((height, named.len(), own.len(), late));
    }

    /// Counts differences during late and on-time proposals, in that order.
    pub(super) fn print(&self) -> (usize, usize) {
        let paced = self
            .differing
            .iter()
            .filter(|(_, _, _, (_, pruned))| *pruned)
            .count();
        let unexplained = self.differing.len() - paced;
        println!(
            "own proposals: {} cuts where the pruned node would have named other blocks, {paced} after a late cut of its own, {unexplained} on time; at most {} blocks registered in a cut",
            self.differing.len(),
            self.most_registered
        );
        (paced, unexplained)
    }
}

/// The blocks a cut registered, in order.
fn registered(outcome: &CutOutcome) -> Vec<Hash384> {
    outcome
        .payload
        .registrations
        .iter()
        .map(|work| work.header.block_id())
        .collect()
}

/// What a cut's certificate signs and who signed it; ML-DSA signatures themselves are randomized.
fn certified(outcome: &CutOutcome) -> (tenrai_traidag::VoteBody, Vec<u32>) {
    let certificate = &outcome.payload.certificate;
    (
        certificate.body(),
        certificate
            .signatures()
            .iter()
            .map(|signature| signature.signer_index)
            .collect(),
    )
}

/// Persisted stores and shared inputs for a restart.
pub(super) struct Reopen<'m> {
    pub(super) full_path: std::path::PathBuf,
    pub(super) pruned_path: std::path::PathBuf,
    pub(super) manifest: &'m crate::genesis::manifest::GenesisManifest,
    pub(super) members: &'m [super::super::load_fixture::Validator],
    pub(super) dataset: std::sync::Arc<Vec<u32>>,
}

impl Pair<'_> {
    pub(super) fn height(&self) -> u64 {
        self.full.chain().finalized_head().unwrap().height()
    }

    /// Mines `transactions` into blocks registered with the next cut, on both nodes.
    pub(super) fn mine(&mut self, transactions: &[WireTransaction], per_body: usize) {
        self.mine_paying(transactions, per_body, None);
    }

    /// [`Self::mine`] where every transaction pays `fee`, an even amount: its work half is exact.
    fn mine_paying(
        &mut self,
        transactions: &[WireTransaction],
        per_body: usize,
        fee: Option<u128>,
    ) {
        let registration = self.height() + 1;
        for body in transactions.chunks(per_body) {
            let fees = fee.map(|fee| fee * body.len() as u128);
            self.mine_one(registration, body.to_vec(), fees);
        }
    }

    /// One block, its reward to an address of its own.
    fn mine_one(&mut self, registration: u64, body: Vec<WireTransaction>, fees: Option<u128>) {
        let payout = payout_of(u64::from(self.salt));
        let lock = SpendLock::key_mldsa65(payout).unwrap();
        let (header, body) = mine_body_paying(&mut self.full, registration, body, self.salt, lock);
        self.salt += 1;
        self.blocks.insert(
            header.block_id(),
            Mined {
                registered_at: registration,
                payout,
                fees: fees.map(|fees| (fees, fees / 2)),
            },
        );
        self.pruned
            .pool_mut()
            .admit_raw_at(registration, header, body)
            .expect("the pruned node takes the same block");
    }

    /// Mines the funding reward. The caller spends it before the final reward check.
    pub(super) fn mine_reward_to(&mut self, lock: SpendLock) -> Hash384 {
        let registration = self.height() + 1;
        let (header, body) =
            mine_body_paying(&mut self.full, registration, Vec::new(), self.salt, lock);
        self.salt += 1;
        let block = header.block_id();
        self.pruned
            .pool_mut()
            .admit_raw_at(registration, header, body)
            .expect("the pruned node takes the same block");
        block
    }

    /// The payments of one cut, signed and mined beforehand so that they cost the cut nothing.
    pub(super) fn load_blocks(&mut self) {
        let Some(mut load) = self.load.take() else {
            return;
        };
        let profile = self.full.chain().rules().genesis();
        let from = self.height() + 1;
        let count = load.payers.len();
        // A payer pays again only once its last change is in the anchor.
        let candidates = (0..count.min(2 * load.per_cut))
            .map(|offset| (load.next + offset) % count)
            .collect::<Vec<_>>();
        let outpoints = candidates
            .iter()
            .map(|payer| load.payers[*payer].outpoint)
            .collect::<Vec<_>>();
        let ready = unspent(self.full.chain(), &outpoints);
        let mut chosen = Vec::with_capacity(load.per_cut);
        let mut looked = 0;
        for (payer, ready) in candidates.iter().zip(ready) {
            if chosen.len() == load.per_cut {
                break;
            }
            looked += 1;
            if ready {
                chosen.push(*payer);
            }
        }
        let spenders = self.spenders;
        let payers = &load.payers;
        let payments = sign_all(&chosen, |_, payer| {
            let input = &payers[*payer];
            let owner = &spenders[input.owner];
            let outputs = vec![
                TxOutput {
                    amount: PAID_IN_LOAD,
                    lock: lock_of(&spenders[(input.owner + 1) % spenders.len()]),
                },
                TxOutput {
                    amount: input.amount - PAID_IN_LOAD - LOAD_FEE,
                    lock: lock_of(owner),
                },
            ];
            payment(
                profile,
                spenders,
                input,
                outputs,
                from,
                KeyProfile::Registered,
            )
        });
        for (payer, payment) in chosen.iter().zip(&payments) {
            let input = &mut load.payers[*payer];
            input.outpoint = OutPoint {
                transaction_id: payment.transaction_id(),
                output_index: 1,
            };
            input.amount -= PAID_IN_LOAD + LOAD_FEE;
        }
        load.next = (load.next + looked) % count;
        self.load = Some(load);
        self.mine_paying(&payments, PAYMENTS_PER_BODY, Some(LOAD_FEE));
    }

    pub(super) fn advance(&mut self) {
        self.mine_next();
        self.install_next();
    }

    pub(super) fn mine_next(&mut self) {
        self.load_blocks();
        let registration = self.height() + 1;
        for _ in 0..self.wide {
            self.mine_one(registration, Vec::new(), Some(0));
        }
    }

    /// Applies the leader's certified cut on both nodes and records local proposal differences.
    pub(super) fn install_next(&mut self) {
        let height = self.height() + 1;
        let late = (
            self.full.cut_pace_late_for_test(),
            self.pruned.cut_pace_late_for_test(),
        );
        // Mining between cuts advances the harness clock. Certify with the on-time leader.
        self.full.set_cut_pace_late_for_test(false);
        let own = self.pruned.local_proposal_for_test().unwrap();
        let started = Instant::now();
        let receipt = self.full.seated_receipt_for_test().unwrap();
        let named = receipt
            .outcome()
            .descriptors()
            .iter()
            .map(|descriptor| descriptor.block_id())
            .collect::<Vec<_>>();
        let outcome = self
            .full
            .advance_with_receipt_for_test(started, receipt.clone())
            .unwrap();
        self.costs.note(&outcome, started.elapsed());
        let followed = self
            .pruned
            .advance_with_receipt_for_test(Instant::now(), receipt)
            .unwrap();
        if own != named {
            self.proposals.note(height, &named, &own, late);
        }
        let blocks = registered(&outcome);
        self.proposals.most_registered = self.proposals.most_registered.max(blocks.len());
        assert_eq!(
            blocks,
            registered(&followed),
            "the full and the pruned node registered other blocks at {height}"
        );
        assert_eq!(
            certified(&outcome),
            certified(&followed),
            "the full and the pruned node certified other cuts at {height}"
        );
        self.compare(height);
        if height.is_multiple_of(64) {
            let chain = self.pruned.chain();
            let policy = tenrai_traidag_storage::PruningPolicy::new(
                1,
                u32::try_from(86_400_000 / DAY_CUTS).unwrap(),
            )
            .unwrap();
            let limits = crate::chain::snapshot_limits::retention_limits().unwrap();
            while chain
                .store()
                .maintain_retention(chain.genesis(), chain.rules(), policy, limits)
                .unwrap()
                .pruning_pending()
            {}
        }
    }

    /// Compares finalized heads and all state roots across both storage modes.
    pub(super) fn compare(&self, height: u64) {
        assert_eq!(
            self.full.chain().finalized_head().unwrap(),
            self.pruned.chain().finalized_head().unwrap(),
            "the full and the pruned node finalized other cuts at {height}"
        );
        assert_eq!(
            paid_state(self.full.chain()),
            paid_state(self.pruned.chain()),
            "the full and the pruned node differ at {height}"
        );
    }

    /// Registers `transactions` over as many cuts as they take, and runs them.
    pub(super) fn register(&mut self, transactions: &[WireTransaction]) {
        let mut per_cut = blocks_per_cut(self.full.chain(), &transactions[..PER_BODY]);
        // Beside full blocks of payments, each kind takes half of what a cut registers.
        let payments = self.load.as_ref().map(|load| load.per_cut);
        if let Some(load) = &mut self.load {
            load.per_cut /= 2;
            per_cut /= 2;
        }
        for part in transactions.chunks(per_cut * PER_BODY) {
            self.mine(part, PER_BODY);
            self.advance();
        }
        if let (Some(load), Some(payments)) = (&mut self.load, payments) {
            load.per_cut = payments;
        }
        // A block registered in one cut runs in the next.
        self.advance();
        self.advance();
    }

    /// Goes on until `expected` positions were paid for one day, starting after `height`.
    pub(super) fn paid_after(&mut self, height: u64, interval: u64, expected: usize) -> Paid {
        self.up_to_the_end_of(height);
        let mut paid = Paid::default();
        self.pay(&mut paid, height, interval, expected, usize::MAX);
        self.costs.print("paying");
        paid
    }

    /// Runs to the day end at `height`, timing its last cuts apart.
    pub(super) fn up_to_the_end_of(&mut self, height: u64) {
        while self.height() < height - LOAD_LEAD {
            self.advance();
        }
        self.costs.print("cuts before the end of the day");
        while self.height() < height {
            self.advance();
        }
        self.costs.print("the last cuts of the day");
    }

    /// Pays the day that ended at `height` into `paid` until `expected` positions were paid, or
    /// until `cuts` more cuts paid stakers.
    pub(super) fn pay(
        &mut self,
        paid: &mut Paid,
        height: u64,
        interval: u64,
        expected: usize,
        cuts: usize,
    ) {
        let bound = height + 512;
        let mut paying = 0;
        while self.height() < bound && paid.records.len() < expected && paying < cuts {
            self.advance();
            let chain = self.full.chain();
            let at = self.height();
            let summary = chain.store().cut_summary(at).unwrap().expect("a summary");
            let payouts = summary.stake_payouts();
            if payouts.is_empty() {
                continue;
            }
            if paid.first == 0 {
                paid.first = at;
                let view = chain
                    .store()
                    .finalized_state(chain.genesis(), chain.rules())
                    .unwrap();
                paid.accrued = view
                    .settlement_state()
                    .unwrap()
                    .stake_pool(&view.state_nodes(), interval)
                    .unwrap()
                    .expect("the pool is being paid")
                    .accrued_atoms();
            }
            paid.last = at;
            paid.most_in_a_cut = paid.most_in_a_cut.max(payouts.len());
            paying += 1;
            for payout in payouts {
                paid.records
                    .entry(payout.position_id)
                    .or_default()
                    .push(payout.amount);
            }
        }
    }

    pub(super) fn restart(self, reopen: &Reopen<'_>) -> Self {
        let Self {
            full,
            pruned,
            salt,
            costs,
            spenders,
            load,
            blocks,
            wide,
            proposals,
        } = self;
        drop((full, pruned));
        let (full, pruned) = engines(
            (&reopen.full_path, &reopen.pruned_path),
            (reopen.manifest, reopen.members),
        );
        let mut pair = Self {
            full,
            pruned,
            salt,
            costs,
            spenders,
            load,
            blocks,
            wide,
            proposals,
        };
        pair.pruned.keep_state_history_cuts(0);
        share_dataset(&mut pair.full, std::sync::Arc::clone(&reopen.dataset));
        share_dataset(&mut pair.pruned, std::sync::Arc::clone(&reopen.dataset));
        pair
    }
}

impl<'a> Pair<'a> {
    /// Reopens the prior phase's stores and rebuilds the shared dataset.
    pub(super) fn reopened(
        paths: (&std::path::Path, &std::path::Path),
        opened: (&crate::genesis::manifest::GenesisManifest, &[Validator]),
        spenders: &'a [Spender],
        (salt, blocks): (u32, BTreeMap<Hash384, Mined>),
    ) -> (Self, std::sync::Arc<Vec<u32>>) {
        let (full, pruned) = engines(paths, opened);
        let mut pair = Self {
            full,
            pruned,
            salt,
            costs: Costs::default(),
            spenders,
            load: None,
            blocks,
            wide: 0,
            proposals: Proposals::default(),
        };
        pair.pruned.keep_state_history_cuts(0);
        let threads = std::thread::available_parallelism().map_or(4, std::num::NonZeroUsize::get);
        let (_, dataset) = build_dataset(&mut pair.full, threads);
        share_dataset(&mut pair.pruned, std::sync::Arc::clone(&dataset));
        (pair, dataset)
    }
}

/// Both engines on their stores, each with its seats in the committee.
fn engines(
    (full_path, pruned_path): (&std::path::Path, &std::path::Path),
    (manifest, members): (&crate::genesis::manifest::GenesisManifest, &[Validator]),
) -> (CutEngine, CutEngine) {
    let full = ChainStore::open(full_path, manifest).unwrap();
    let pruned = ChainStore::open_with_storage_mode(
        pruned_path,
        manifest,
        crate::StorageConfig::pruned(1).unwrap(),
    )
    .unwrap();
    let (full_seats, pruned_seats) = (seats_of(&full, members), seats_of(&pruned, members));
    (
        CutEngine::new(full, full_seats).unwrap(),
        CutEngine::new(pruned, pruned_seats).unwrap(),
    )
}

#[derive(Default)]
pub(super) struct Paid {
    pub(super) records: BTreeMap<Hash384, Vec<u128>>,
    pub(super) first: u64,
    pub(super) last: u64,
    pub(super) most_in_a_cut: usize,
    pub(super) accrued: u128,
}

impl Paid {
    pub(super) fn total(&self) -> u128 {
        self.records.values().flatten().sum()
    }

    pub(super) fn print(&self, name: &str) {
        println!(
            "{name}: {} positions paid from cut {} to {} ({} cuts), at most {} in a cut, {} of {} atoms",
            self.records.len(),
            self.first,
            self.last,
            self.last - self.first + 1,
            self.most_in_a_cut,
            self.total(),
            self.accrued,
        );
    }

    /// No position twice, at most a cut's records, nothing beyond the pool.
    pub(super) fn check_bounds(&self) {
        assert!(self.records.values().all(|paid| paid.len() == 1));
        let records = profile_for(Network::Development)
            .rule_set_parameters()
            .max_stake_payout_records();
        assert!(
            self.most_in_a_cut <= records as usize,
            "a cut pays at most {records} records"
        );
        assert!(
            self.total() <= self.accrued,
            "a payout never exceeds its pool"
        );
    }

    /// With nobody leaving, less than an atom a position stays behind.
    pub(super) fn check(&self, positions: usize) {
        self.check_bounds();
        assert!(
            self.accrued - self.total() < positions as u128,
            "less than an atom a position stays behind"
        );
    }
}

pub(super) fn print_memory(name: &str) {
    if let Some(stats) = process_stats::sample() {
        println!(
            "{name}: memory {} MiB, peak {} MiB, cpu {:.0} s, {} MiB written",
            stats.rss_bytes >> 20,
            stats.peak_rss_bytes >> 20,
            stats.cpu_millis as f64 / 1_000.0,
            stats.write_bytes >> 20,
        );
    }
}

pub(super) fn print_store(name: &str, chain: &ChainStore) {
    chain.store().flush_and_compact_for_measurement().unwrap();
    let mut columns = chain.store().column_sizes_for_measurement().unwrap();
    columns.sort_by_key(|(_, bytes)| std::cmp::Reverse(*bytes));
    let top = columns
        .iter()
        .take(6)
        .map(|(name, bytes)| format!("{name} {}", bytes >> 20))
        .collect::<Vec<_>>()
        .join(", ");
    println!(
        "{name}: {} MiB in columns; {top}",
        columns.iter().map(|(_, bytes)| *bytes).sum::<u64>() >> 20
    );
}
