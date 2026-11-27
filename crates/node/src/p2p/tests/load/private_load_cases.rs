use super::*;

fn corpus_binding(manifest: &tenrai_traidag::GenesisManifest, load: PrivateLoad) -> String {
    let (rules, genesis) = manifest.build().unwrap();
    let genesis_id = genesis.descriptor().genesis_id();
    format!(
        "funded-registration-corpus-v1\n{} payments {} blocks {}\ngenesis {}\nrules {}\nprivate {}\nregistration {}\n",
        load.fixture(),
        load.payments,
        load.blocks,
        genesis_id.to_hex(),
        rules.digest(genesis_id).to_hex(),
        Tsp2Profile::release().digest().to_hex(),
        tenrai_traidag::tsp2::tsp2_registration_funding_rules_digest().to_hex()
    )
}

fn corpus_digest(binding: &str, corpus: &[(Tsp2StatementClass, Vec<u8>)]) -> String {
    let mut hashes = Vec::with_capacity(corpus.len() * 49);
    for (class, bytes) in corpus {
        hashes.push(*class as u8);
        hashes.extend_from_slice(
            tenrai_primitives::sha384_domain_hash(b"TRAI_TEST_PRIVATE_CORPUS_FRAME_V1", &[bytes])
                .as_bytes(),
        );
    }
    tenrai_primitives::sha384_domain_hash(
        b"TRAI_TEST_PRIVATE_CORPUS_BINDING_V1",
        &[binding.as_bytes(), &hashes],
    )
    .to_hex()
}

/// Runs the cuts up to the anchor of the measured statements and proves them: two registrations,
/// then ENTERs that leave the notes the measured transfers and EXITs spend.
fn prove_run(
    classes: &[Tsp2StatementClass],
    preparing: usize,
    fixture: &FundedGenesis,
    depositors: &[Funded],
    leader: &mut CutEngine,
    follower: &mut CutEngine,
) -> Vec<(Tsp2StatementClass, Vec<u8>)> {
    let mut setup = BTreeMap::new();
    let mut step = |leader: &mut CutEngine, follower: &mut CutEngine| {
        let outcome = leader.advance_detailed().unwrap();
        follow(leader, follower, &outcome, &mut setup);
        outcome
    };
    for _ in 1..=ACTIVATION {
        step(leader, follower);
    }
    let chain_id = leader
        .chain()
        .rules()
        .genesis()
        .execution_rules()
        .chain_id();
    let sender = account(SENDER_ENTROPY, chain_id);
    let receiver = account(RECEIVER_ENTROPY, chain_id);
    let rules_hash = leader.chain().finalized_head().unwrap().params_hash();
    for wallet in [&sender, &receiver] {
        let registration = wallet
            .registration(rules_hash, [0x33; ML_DSA65_SIGNING_RANDOMNESS_BYTES])
            .unwrap();
        let registration =
            crate::chain::private_tests::fund_registration(leader, registration, 0x33);
        leader
            .admit_private_registration(&registration.canonical_bytes())
            .unwrap();
    }
    assert_eq!(
        step(leader, follower).payload.private.registrations().len(),
        2
    );

    // The notes the measured transfers and EXITs spend.
    let started = Instant::now();
    let first = anchor(leader);
    let recipient = paths(leader, &first, &[&sender]);
    let frames: Vec<Vec<u8>> = depositors[..preparing]
        .iter()
        .map(|input| {
            enter(
                leader,
                &first,
                &recipient[0],
                input,
                &depositor(fixture, input),
            )
        })
        .collect();
    for chunk in frames.chunks(TSP2_MAX_TRANSFERS_PER_CUT as usize) {
        for frame in chunk {
            leader.admit_private_enter(frame).unwrap();
        }
        assert_eq!(
            step(leader, follower).payload.private.statements().len(),
            chunk.len()
        );
    }
    let prepared = started.elapsed();

    // Every measured statement, proven against one anchor.
    let started = Instant::now();
    let second = anchor(leader);
    let recipients = paths(leader, &second, &[&sender, &receiver]);
    let wallet = scanned(leader, &[&sender]);
    let mut notes = wallet
        .notes()
        .map(|note| note.leaf_index())
        .collect::<Vec<_>>()
        .into_iter();
    let mut fresh = depositors[preparing..].iter();
    let corpus: Vec<(Tsp2StatementClass, Vec<u8>)> = classes
        .iter()
        .map(|class| {
            let bytes = match class {
                Tsp2StatementClass::Enter => {
                    let input = fresh.next().expect("a depositor per ENTER");
                    enter(
                        leader,
                        &second,
                        &recipients[0],
                        input,
                        &depositor(fixture, input),
                    )
                }
                Tsp2StatementClass::Transfer => {
                    let sources = [notes.next().expect("a note"), notes.next().expect("a note")];
                    transfer(&wallet, &sender, &second, &recipients, sources)
                }
                Tsp2StatementClass::Exit => exit(
                    &wallet,
                    &sender,
                    &second,
                    &recipients[0],
                    notes.next().expect("a note"),
                ),
            };
            (*class, bytes)
        })
        .collect();
    println!(
        "{preparing} ENTERs made the notes in {:.0} s; {} statements proven in {:.0} s",
        prepared.as_secs_f64(),
        corpus.len(),
        started.elapsed().as_secs_f64(),
    );
    corpus
}

#[test]
#[ignore = "measurement with the production prover; run with --release --ignored --nocapture"]
pub(super) fn private_load() {
    let load = PrivateLoad::from_env();
    let classes = load.classes();
    let count = |class: Tsp2StatementClass| classes.iter().filter(|item| **item == class).count();
    let (enters, transfers, exits) = (
        count(Tsp2StatementClass::Enter),
        count(Tsp2StatementClass::Transfer),
        count(Tsp2StatementClass::Exit),
    );
    // Each ENTER before the run leaves two notes of the sender: two per transfer, one per EXIT.
    let preparing = (2 * transfers + exits).div_ceil(2);
    let mut fixture = funded(load.payers + preparing + enters, FUNDING);
    crate::chain::private_tests::fund_registration_sponsors(&mut fixture.manifest);
    fixture.manifest.upgrades = vec![ManifestUpgrade {
        height: ACTIVATION,
        protocol_version: tenrai_traidag::GENESIS_PROTOCOL_VERSION + 1,
        params: "development-private".into(),
    }];
    let (paying, mut depositors): (Vec<Funded>, Vec<Funded>) = seed_inputs(&fixture)
        .into_iter()
        .partition(|input| input.owner < load.payers);
    let mut payers: Vec<Payer> = paying
        .into_iter()
        .map(|input| Payer { input, first: true })
        .collect();
    payers.sort_by_key(|payer| payer.input.owner);
    depositors.sort_by_key(|input| input.owner);

    let base = store_directory();
    std::fs::create_dir_all(&base).unwrap();
    let (leader_path, follower_path) = (base.join("leader"), base.join("follower"));
    let saved = std::env::var_os("TENRAI_LOAD_CORPUS").map(PathBuf::from);
    let binding = corpus_binding(&fixture.manifest, load);
    let corpus = match saved
        .as_deref()
        .filter(|directory| directory.join("statements").is_dir())
    {
        Some(directory) => {
            let kept = std::fs::read_to_string(directory.join("fixture.txt")).unwrap();
            assert_eq!(
                kept, binding,
                "the saved corpus has another genesis, rule set, profile, or load; use a fresh corpus directory"
            );
            let corpus = saved_statements(directory);
            assert_eq!(
                std::fs::read_to_string(directory.join("corpus-digest.txt")).unwrap(),
                corpus_digest(&binding, &corpus),
                "a canonical statement or proof changed since the corpus was generated"
            );
            copy_tree(&directory.join("leader"), &leader_path);
            copy_tree(&directory.join("follower"), &follower_path);
            println!("measuring the statements saved in {}", directory.display());
            corpus
        }
        None => {
            let mut leader = open(&leader_path, &fixture.manifest);
            let mut follower = open(&follower_path, &fixture.manifest);
            let corpus = prove_run(
                &classes,
                preparing,
                &fixture,
                &depositors,
                &mut leader,
                &mut follower,
            );
            drop((leader, follower));
            if let Some(directory) = saved.as_deref() {
                copy_tree(&leader_path, &directory.join("leader"));
                copy_tree(&follower_path, &directory.join("follower"));
                save_statements(directory, &corpus);
                std::fs::write(directory.join("fixture.txt"), &binding).unwrap();
                std::fs::write(
                    directory.join("corpus-digest.txt"),
                    corpus_digest(&binding, &corpus),
                )
                .unwrap();
                println!(
                    "saved the stores at the anchor and the statements in {}",
                    directory.display()
                );
            }
            corpus
        }
    };
    let order: Vec<Tsp2StatementClass> = corpus.iter().map(|(class, _)| *class).collect();
    assert_eq!(order, classes, "the statements run in the measured order");
    let statement_bytes: usize = corpus.iter().map(|(_, bytes)| bytes.len()).sum();

    let mut leader = open(&leader_path, &fixture.manifest);
    let mut follower = open(&follower_path, &fixture.manifest);
    let (dataset_millis, dataset) = build_dataset(&mut leader, 4);
    share_dataset(&mut follower, dataset);

    let mut salt = 0_u64;
    let mut payers = fan_out_payers(
        &mut leader,
        &mut follower,
        &fixture,
        load,
        payers,
        &mut salt,
    );
    let per_body = load.payments.div_ceil(load.blocks);
    let mut kinds = [Kind::default(), Kind::default()];
    let mut timeline = Vec::with_capacity(2 * load.cuts);
    let mut admitted: BTreeMap<Tsp2StatementClass, Vec<Duration>> = BTreeMap::new();
    let mut verified: BTreeMap<Tsp2StatementClass, Vec<Duration>> = BTreeMap::new();
    let mut corpus = corpus.into_iter();
    let mut cut = 0_usize;
    let started = Instant::now();
    for round in 0..load.cuts {
        // The order alternates, so a drift in the machine's load falls on both kinds alike.
        let order = if round % 2 == 0 {
            [false, true]
        } else {
            [true, false]
        };
        for private in order {
            let signed = if load.payments > 0 {
                signed_payments(
                    &leader,
                    &fixture,
                    &mut payers,
                    cut * load.payments,
                    load.payments,
                )
            } else {
                Vec::new()
            };
            cut += 1;
            let before = process_stats::sample().unwrap_or_default();
            let admitting = Instant::now();
            admit_payments(&mut leader, &signed);
            let paid = admitting.elapsed();
            let mining = Instant::now();
            let placed = mine_blocks(&mut leader, load, per_body, &mut salt);
            let mined = mining.elapsed();
            if private {
                for (class, bytes) in corpus.by_ref().take(load.statements) {
                    let admitting = Instant::now();
                    admit(&leader, class, &bytes);
                    admitted.entry(class).or_default().push(admitting.elapsed());
                }
            }
            let outcome = leader.advance_detailed().unwrap();
            let (fetched, followed) = follow(&leader, &mut follower, &outcome, &mut verified);
            let after = process_stats::sample().unwrap_or_default();
            let used = after.since(before);
            let ran = outcome.payload.private.statements().len();
            assert_eq!(
                ran,
                if private { load.statements } else { 0 },
                "the cut runs what was pooled"
            );
            let kind = &mut kinds[usize::from(private)];
            kind.payments.push(paid);
            kind.blocks.push(mined);
            kind.builds.push(outcome.timing.build);
            kind.certifies.push(outcome.timing.certify);
            kind.installs.push(outcome.timing.install);
            kind.follows.push(followed);
            kind.placed += placed;
            kind.fetched += fetched;
            kind.cpu_millis += used.cpu_millis;
            kind.read_bytes += used.read_bytes;
            kind.write_bytes += used.write_bytes;
            kind.rss_bytes = kind.rss_bytes.max(after.rss_bytes);
            timeline.push(Measured {
                height: outcome.head.height(),
                private,
                build: outcome.timing.build,
                install: outcome.timing.install,
                follow: followed,
                write_bytes: used.write_bytes,
                unix_millis: std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .unwrap()
                    .as_millis(),
            });
        }
    }
    let elapsed = started.elapsed();

    assert_eq!(
        follower.chain().finalized_head().unwrap(),
        leader.chain().finalized_head().unwrap()
    );
    assert_eq!(
        follower.private_state().unwrap(),
        leader.private_state().unwrap()
    );
    assert_eq!(
        balanced(&follower),
        balanced(&leader),
        "both hold the same supply"
    );

    println!(
        "private load {load:?}: {} statements ({enters} ENTERs, {transfers} transfers, {exits} EXITs, {:.1} MiB); dataset {dataset_millis} ms; run {:.1} s; stores in {}",
        classes.len(),
        statement_bytes as f64 / 1_048_576.0,
        elapsed.as_secs_f64(),
        base.display(),
    );
    report("transparent only", &kinds[0]);
    report(
        &format!("with {} private statements", load.statements),
        &kinds[1],
    );
    for (label, times) in [
        ("leader admission", &admitted),
        ("follower admission", &verified),
    ] {
        for (class, values) in times {
            println!("{label} of a {class:?}: ms {}", spread(values));
        }
    }
    println!("height  private  build ms  install ms  follower ms  written KiB  unix ms");
    for cut in &timeline {
        println!(
            "{:>6}  {:<7}  {:>8.1}  {:>10.1}  {:>11.1}  {:>11.0}  {}",
            cut.height,
            if cut.private { "yes" } else { "no" },
            cut.build.as_secs_f64() * 1000.0,
            cut.install.as_secs_f64() * 1000.0,
            cut.follow.as_secs_f64() * 1000.0,
            cut.write_bytes as f64 / 1024.0,
            cut.unix_millis,
        );
    }

    for (label, node, path) in [
        ("leader", &leader, &leader_path),
        ("follower", &follower, &follower_path),
    ] {
        let store = node.chain().store();
        store
            .flush_and_compact_for_measurement()
            .expect("the store flushes and compacts");
        let wal = store
            .rocks_property("rocksdb.dbstats")
            .and_then(|stats| {
                stats
                    .lines()
                    .find(|line| line.starts_with("Cumulative WAL"))
                    .map(str::to_owned)
            })
            .unwrap_or_default();
        println!(
            "{label}: {:.1} MiB on disk; {wal}",
            directory_bytes(path) as f64 / 1_048_576.0
        );
        for (name, bytes) in store.column_sizes_for_measurement().unwrap() {
            if bytes >= 1_048_576 {
                println!("  {name:<34} {:>9.1} MiB", bytes as f64 / 1_048_576.0);
            }
        }
    }

    drop((leader, follower));
    if std::env::var_os("TENRAI_LOAD_DIR").is_none() {
        let _ = std::fs::remove_dir_all(&base);
    }
}
