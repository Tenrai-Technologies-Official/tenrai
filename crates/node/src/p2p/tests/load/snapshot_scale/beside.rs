use super::*;
use crate::chain::engine::EngineLock;
use crate::chain::finality::PrefixWorker;
use crate::chain::private_tests::registration_for;
use crate::p2p::host::{Acceptance, HostError, NodeHost};

// The earliest; change is spent only once the node reports its payment executed.
const BESIDE_SPEND_GAP_CUTS: u64 = 3;
const SUBMITTERS: usize = 8;
// The API's SUBMIT_ENGINE_WAIT and MINING_ENGINE_WAIT; whatever comes back busy is handed in again.
const PAYMENT_WAIT: Duration = Duration::from_secs(2);
const BLOCK_WAIT: Duration = Duration::from_secs(1);

/// TENRAI_SCALE_MINERS=distinct: every block pays a miner of its own, and the end of a serve
/// checks each of their rewards.
pub(super) fn distinct_miners() -> bool {
    static DISTINCT: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
    *DISTINCT.get_or_init(|| std::env::var("TENRAI_SCALE_MINERS").as_deref() == Ok("distinct"))
}

/// TENRAI_SCALE_WIDE=<blocks>: empty blocks each cut adds beside the payments, toward the
/// registration cap.
fn wide_blocks() -> usize {
    static WIDE: std::sync::OnceLock<usize> = std::sync::OnceLock::new();
    *WIDE.get_or_init(|| {
        std::env::var("TENRAI_SCALE_WIDE").map_or(0, |blocks| blocks.parse().unwrap())
    })
}

impl Grower {
    pub(super) fn admit_round_beside(&mut self, shared: &EngineLock<CutEngine>, host: &NodeHost) {
        let (head, chain_id, rules_hash, profile, fee, picks) = {
            let node = shared.read().unwrap();
            let head = node.chain().finalized_head().unwrap();
            let fee = (self.fee == 0).then(|| payment_fee(&node, &self.fixture, &self.deposit));
            let picks = self.pick_executed(
                head.height(),
                |id| node.local_transaction_status(id),
                held_by(&node),
            );
            (
                head.height(),
                node.chain().rules().genesis().execution_rules().chain_id(),
                head.params_hash(),
                node.chain().rules().at(head.height() + 1),
                fee,
                picks,
            )
        };
        if let Some(fee) = fee {
            self.fee = fee;
        }
        // Two rounds may see the same head, so their registrations count the rounds too.
        self.rounds += 1;
        let rounds = self.rounds;
        let registering = Instant::now();
        // The users' wallets prove on their own machines: behind the node's threads here.
        let registrations = std::thread::scope(|scope| {
            let wallets: Vec<_> = (0..REGISTRATIONS_PER_CUT)
                .map(|number| {
                    scope.spawn(move || {
                        tenrai_platform::step_back_this_thread();
                        let entropy = round_entropy(head, number, rounds);
                        registration_for(chain_id, rules_hash, entropy).1
                    })
                })
                .collect();
            wallets
                .into_iter()
                .map(|wallet| wallet.join().expect("the wallet signs"))
                .collect::<Vec<_>>()
        });
        for authorization_bytes in registrations {
            let authorization =
                tenrai_traidag::tsp2::Tsp2RecipientRegistryAuthorization::from_bytes(
                    &authorization_bytes,
                )
                .unwrap();
            let signed = {
                let node = shared.read().unwrap();
                let preferred = authorization.owner().as_bytes()[0];
                crate::chain::private_tests::fund_registration(&node, authorization, preferred)
                    .canonical_bytes()
            };
            // While a cut build holds the private pool the API answers 503 and a wallet asks again.
            let asked = Instant::now();
            loop {
                let admitted = shared.read().unwrap().admit_private_registration(&signed);
                match admitted {
                    Err(CutEngineError::PrivateAdmissionBusy)
                        if asked.elapsed() < Duration::from_secs(30) =>
                    {
                        std::thread::sleep(Duration::from_millis(50));
                    }
                    admitted => {
                        admitted.unwrap();
                        break;
                    }
                }
            }
        }
        self.payments_offered += picks.len() as u64;
        if picks.len() < self.payments {
            self.short_rounds += 1;
        }
        self.round[0] = registering.elapsed();
        let signing = Instant::now();
        let signed = signed_round_at(
            head + 1,
            profile,
            &self.fixture,
            &picks,
            self.fee,
            self.created,
            BESIDE_SPEND_GAP_CUTS,
        );
        self.round[1] = signing.elapsed();
        let admitting = Instant::now();
        let per_submitter = signed.len().div_ceil(SUBMITTERS).max(1);
        let (admitted, retries) = std::thread::scope(|scope| {
            let submitters: Vec<_> = signed
                .chunks(per_submitter)
                .map(|payments| {
                    scope.spawn(move || {
                        let mut retries = 0;
                        let admitted = payments
                            .iter()
                            .map(|(transaction, _)| submit_payment(host, transaction, &mut retries))
                            .collect::<Vec<_>>();
                        (admitted, retries)
                    })
                })
                .collect();
            submitters
                .into_iter()
                .fold((Vec::new(), 0), |(mut all, retries), submitter| {
                    let (admitted, more) = submitter.join().expect("the submitter finishes");
                    all.extend(admitted);
                    (all, retries + more)
                })
        });
        self.payment_retries += retries;
        for ((pick, (transaction, change)), admitted) in picks.into_iter().zip(signed).zip(admitted)
        {
            self.settle(head, pick, &transaction, change, admitted);
        }
        self.round[2] = admitting.elapsed();
    }

    pub(super) fn load_report(&self) -> Vec<String> {
        let blocks = &self.blocks;
        let mut lines = vec![format!(
            "load: {} rounds; payments offered {} (target {} a round), admitted {}, refused {}, \
             busy retries {}, coins lost {}; blocks offered {} (target {} a round), accepted {}, \
             known {}, refused {}, underfilled {}, payments in them {}, busy retries {}",
            self.rounds,
            self.payments_offered,
            self.payments,
            self.payments_offered.saturating_sub(self.refused),
            self.refused,
            self.payment_retries,
            self.lost_coins,
            blocks.offered,
            BLOCKS,
            blocks.accepted,
            blocks.known,
            blocks.refused,
            blocks.underfilled,
            blocks.payments_placed,
            blocks.retries,
        )];
        for (count, what) in [
            (
                self.short_rounds,
                format!("rounds had fewer than {} coins ready", self.payments),
            ),
            (
                self.lost_coins,
                "coins were lost: the payment that made each failed".to_string(),
            ),
            (
                self.never_made,
                "saved coins of an earlier run were never made".to_string(),
            ),
            (
                (self.rounds * BLOCKS as u64).saturating_sub(blocks.offered),
                "blocks were never offered".to_string(),
            ),
            (blocks.known, "blocks were known already".to_string()),
            (blocks.refused, "blocks were refused".to_string()),
            (
                blocks.underfilled,
                format!("blocks held fewer than {WORK_TRANSACTIONS} payments"),
            ),
        ] {
            if count > 0 {
                lines.push(format!("LOAD DEVIATION: {count} {what}"));
            }
        }
        for (reason, count) in &self.refusal_reasons {
            lines.push(format!(
                "LOAD DEVIATION: {count} payments were refused: {reason}"
            ));
        }
        lines
    }

    // A coin the node does not track is from an earlier run, and final.
    fn pick_executed(
        &mut self,
        head: u64,
        status: impl Fn(Hash384) -> Option<tenrai_client_api::TransactionStatus>,
        held: impl Fn(OutPoint) -> bool,
    ) -> Vec<Coin> {
        use tenrai_client_api::TransactionLifecycle::{Failed, Finalized};
        let mut picks = Vec::with_capacity(self.payments);
        let mut later = VecDeque::new();
        while picks.len() < self.payments {
            let Some(coin) = self.coins.pop_front() else {
                break;
            };
            if coin.ready_at > head {
                later.push_back(coin);
                continue;
            }
            let made_by = status(coin.payer.input.outpoint.transaction_id);
            match made_by.map(|status| (status.lifecycle, status.failure)) {
                None if !held(coin.payer.input.outpoint) => self.never_made += 1,
                None | Some((Finalized, None)) => picks.push(coin),
                Some((Failed, _) | (_, Some(_))) => self.lost_coins += 1,
                Some(_) => later.push_back(coin),
            }
        }
        later.append(&mut self.coins);
        self.coins = later;
        picks
    }
}

#[derive(Default)]
pub(super) struct BlockTally {
    offered: u64,
    accepted: u64,
    known: u64,
    refused: u64,
    underfilled: u64,
    payments_placed: u64,
    retries: u64,
    /// The empty blocks beside the payments, and with distinct miners every block accepted.
    empty: u64,
    mined: BTreeMap<Hash384, crate::p2p::work_rewards::Mined>,
}

impl BlockTally {
    fn refuse(&mut self, why: &dyn std::fmt::Display) -> usize {
        self.refused += 1;
        if self.refused <= 8 {
            println!("a mined block was refused: {why}");
        }
        0
    }

    fn add(&mut self, other: &Self) {
        self.offered += other.offered;
        self.accepted += other.accepted;
        self.known += other.known;
        self.refused += other.refused;
        self.underfilled += other.underfilled;
        self.payments_placed += other.payments_placed;
        self.retries += other.retries;
        self.empty += other.empty;
        self.mined
            .extend(other.mined.iter().map(|(id, block)| (*id, *block)));
    }
}

impl Grower {
    /// With distinct miners: every reward of the blocks mined in this serve, checked once the
    /// last of them could be paid.
    pub(super) fn check_miners(&self, dir: &Path, host: &NodeHost, head: u64) {
        if !distinct_miners() {
            return;
        }
        let started = Instant::now();
        let chain = host.chain_store().unwrap();
        let payouts = chain.rules().at(head).execution_limits().max_blocks as usize;
        let work =
            crate::p2p::work_rewards::check_work_rewards(&chain, &self.blocks.mined, head, payouts);
        work.print("the miners");
        report(
            dir,
            "miners",
            started,
            &[format!(
                "{} blocks paid, {} mined in this serve each to its own address ({} empty), at most {} in a cut, {} anchors shared alike, {} cuts paid miners and stakers",
                work.blocks,
                work.mined,
                self.blocks.empty,
                work.most_in_a_cut,
                work.anchors,
                work.both
            )],
        );
    }
}

pub(super) fn mine_cut_beside(
    shared: &EngineLock<CutEngine>,
    host: &NodeHost,
    round: u64,
    tally: &mut BlockTally,
) -> usize {
    let (height, tips) = {
        let node = shared.read().unwrap();
        let height = node.chain().finalized_head().unwrap().height();
        let (_, tips) = template_body(&node, SpendLock::key_mldsa65([0; 40]).unwrap(), 0);
        (height, tips)
    };
    let mined = std::thread::scope(|scope| {
        let miners: Vec<_> = (0..MINERS)
            .map(|miner| {
                let tips = &tips;
                scope.spawn(move || {
                    super::super::MINING.with(|mining| mining.set([Duration::ZERO; 3]));
                    let mut tally = BlockTally::default();
                    let placed = (0..BLOCKS + wide_blocks())
                        .filter(|block| block % MINERS as usize == miner as usize)
                        .map(|block| {
                            let salt = (round << 48) | (height << 16) | block as u64;
                            let payments = if block < BLOCKS {
                                WORK_TRANSACTIONS as usize
                            } else {
                                0
                            };
                            let parents = tips.parents();
                            mine_beside(shared, host, parents, (miner, payments), salt, &mut tally)
                        })
                        .sum::<usize>();
                    (
                        placed,
                        tally,
                        super::super::MINING.with(std::cell::Cell::get),
                    )
                })
            })
            .collect();
        miners
            .into_iter()
            .map(|miner| miner.join().expect("the miner finishes"))
            .collect::<Vec<_>>()
    });
    let mut placed = 0;
    let mut spent = [Duration::ZERO; 3];
    for (miner_placed, miner_tally, miner_spent) in &mined {
        placed += miner_placed;
        tally.add(miner_tally);
        for (total, part) in spent.iter_mut().zip(miner_spent) {
            *total += *part;
        }
    }
    // The miners ran side by side: what one of them spent on each part, on average.
    super::super::MINING.with(|mining| {
        let mut parts = mining.get();
        for (part, total) in parts.iter_mut().zip(spent) {
            *part += total / u32::from(MINERS);
        }
        mining.set(parts);
    });
    placed
}

fn mine_beside(
    shared: &EngineLock<CutEngine>,
    host: &NodeHost,
    parents: &ParentSet,
    (miner, payments): (u8, usize),
    salt: u64,
    tally: &mut BlockTally,
) -> usize {
    let commitment = if distinct_miners() {
        crate::p2p::work_rewards::payout_of(salt)
    } else {
        [miner; 40]
    };
    let payout = SpendLock::key_mldsa65(commitment).unwrap();
    let templating = Instant::now();
    let (body, header_for, check, registered_at) = {
        let node = shared.read().unwrap();
        let (registration_height, leased) = template_body(&node, payout, payments);
        let rules = node
            .chain()
            .rules()
            .at(registration_height)
            .execution_rules();
        let body = WorkBody::new(
            parents.clone(),
            leased.transactions().to_vec(),
            rules.work_body(),
        )
        .expect("the body fits the limits");
        let payload_length = u32::try_from(body.encode().len()).unwrap();
        let payload_mass = rules.work_mass().payload_mass(&body).unwrap();
        let (chain_id, anchor) = (rules.chain_id(), node.work_anchor().expect("an anchor"));
        let (parents_root, payload_root) = (body.parents_root(), body.payload_root());
        let mut extra = [0_u8; 32];
        extra[..8].copy_from_slice(&salt.to_be_bytes());
        let header_for = move |nonce: u32| {
            let mut nonce_bytes = [0_u8; 32];
            nonce_bytes[..4].copy_from_slice(&nonce.to_be_bytes());
            WorkHeader::new(
                chain_id,
                anchor.work_ref(),
                parents_root,
                payload_root,
                payload_length,
                payload_mass,
                RewardLock::from_bytes(*payout.as_bytes()).unwrap(),
                nonce_bytes,
                extra,
            )
            .unwrap()
        };
        let check = node.live_work_precheck(&header_for(0));
        (body, header_for, check, registration_height)
    };
    tally.offered += 1;
    let check = match check {
        Ok(check) => check,
        Err(error) => {
            spent_on(0, templating);
            return tally.refuse(&error);
        }
    };
    // A new epoch has no cache yet; the node's admission would build it under the write lock too.
    let (cache, tenq_anchor) = check.unwrap_or_else(|| {
        shared
            .write()
            .unwrap()
            .prepare_live_header(&header_for(0))
            .expect("the node prepares the proof-of-work cache of its anchor")
    });
    spent_on(0, templating);
    let searching = Instant::now();
    let header = (0_u32..)
        .map(&header_for)
        .find(|header| match cache.verify(header, tenq_anchor) {
            Ok(_) => true,
            Err(tenrai_traidag::TenQError::TargetNotMet) => false,
            Err(error) => panic!("the proof-of-work check failed: {error}"),
        })
        .expect("a nonce meets the target");
    spent_on(1, searching);
    let handing_in = Instant::now();
    let placed = body.transactions().len();
    let handed_in = loop {
        match host.submit_mined_work(header.clone(), body.clone(), Instant::now() + BLOCK_WAIT) {
            Err(HostError::Busy) => tally.retries += 1,
            handed_in => break handed_in,
        }
    };
    spent_on(2, handing_in);
    match handed_in {
        Ok(Acceptance::Accepted) => {
            tally.accepted += 1;
            tally.payments_placed += placed as u64;
            if payments == 0 {
                tally.empty += 1;
            } else if placed < WORK_TRANSACTIONS as usize {
                tally.underfilled += 1;
            }
            if distinct_miners() {
                let mined = crate::p2p::work_rewards::Mined {
                    registered_at,
                    payout: commitment,
                    fees: None,
                };
                tally.mined.insert(header.block_id(), mined);
            }
            placed
        }
        Ok(Acceptance::Known) => {
            tally.known += 1;
            println!(
                "a mined block was known already: {}",
                header.block_id().to_hex()
            );
            0
        }
        Err(error) => tally.refuse(&error),
    }
}

fn submit_payment(
    host: &NodeHost,
    transaction: &WireTransaction,
    retries: &mut u64,
) -> Result<(), String> {
    loop {
        let submitted = host
            .decode_transaction_candidate(&transaction.canonical_bytes())
            .and_then(|candidate| {
                host.submit_public_transaction(
                    candidate.submitted_here(),
                    Instant::now() + PAYMENT_WAIT,
                )
            });
        match submitted {
            Err(HostError::Busy) => *retries += 1,
            submitted => return submitted.map(drop).map_err(|error| error.to_string()),
        }
    }
}

pub(super) fn print_harness_parts(parts: &mut [Vec<Duration>; 6]) {
    for (label, part) in [
        "the harness's private registrations",
        "signing the payments (users)",
        "admitting the payments (node)",
        "block templates (node)",
        "nonce search (miners)",
        "admitting the blocks (node)",
    ]
    .iter()
    .zip(parts)
    {
        println!("  {label}: {}", super::grow_and_export::spread_ms(part));
    }
}

// What a validator's finality service starts once a cut is final.
pub(super) fn run_prefix_ahead(shared: &EngineLock<CutEngine>, prefixes: &PrefixWorker) {
    let node = shared.read().unwrap();
    match node.next_prefix_run() {
        Ok(Some(run)) => prefixes.request(run),
        Ok(None) => {
            if let Ok(paths) = node.next_cut_paths() {
                prefixes.request_paths(paths);
            }
        }
        Err(_) => {}
    }
}
