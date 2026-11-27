use super::*;
use crate::chain::engine::EngineLock;

#[test]
#[ignore = "acceptance: a package, five validators and authenticated TCP with short days; two phases of about 35 minutes"]
fn a_validator_started_from_a_package_carries_the_quorum() {
    joins_from_a_package("package-join", crate::StorageConfig::default());
}

/// What pruned storage asks of a validator, whatever `tenraid` allows: the same, with its old cuts
/// going all along.
#[test]
#[ignore = "acceptance: a package, five validators and authenticated TCP with short days; two phases of about 35 minutes"]
fn a_validator_on_pruned_storage_started_from_a_package_carries_the_quorum() {
    joins_from_a_package(
        "package-join-pruned",
        crate::StorageConfig::pruned(1).unwrap(),
    );
}

/// The first phase stops every node here, once the registration is final.
const JOIN_SPLIT: u64 = JOIN_DAY_CUTS * 3 / 2;

fn joins_from_a_package(name: &'static str, storage: crate::StorageConfig) {
    let _exclusive = crate::p2p::swarm_socket_tests::exclusive();
    crate::p2p::swarm_socket_tests::trace();
    std::thread::Builder::new()
        .stack_size(16 * 1024 * 1024)
        .spawn(move || {
            in_phases(name, |phases| {
                crate::p2p::swarm_socket_tests::runtime().block_on(join_phase(phases, storage))
            })
        })
        .unwrap()
        .join()
        .unwrap();
}

async fn join_phase(phases: &mut Phases, storage: crate::StorageConfig) {
    let joining = Joining::new(phases);
    match phases.stage().as_str() {
        "start" => registers(phases, joining, storage).await,
        "registered" => carries_the_quorum(phases, joining, storage).await,
        stage => panic!("the join has no phase {stage}"),
    }
}

struct Joining {
    fixture: Fixture,
    owner: MlDsa65KeygenSeed,
    bond: u128,
    funding: u128,
    input: OutPoint,
    old_members: Vec<SwarmPeer>,
}

impl Joining {
    fn new(phases: &mut Phases) -> Self {
        let mut fixture = Fixture::in_phases(MEMBERS, phases);
        fixture.manifest.cuts_per_day = Some(JOIN_DAY_CUTS);
        // The new member bonds as much as each old one.
        let owner = MlDsa65KeygenSeed::from_bytes([0xb7; 32]);
        let bond = fixture.committee.active()[0].weight;
        let funding = bond + 1_000_000_000;
        let owner_address = Address::from_mldsa65_public_key(owner.public_key().as_bytes())
            .to_text(AddressNetwork::Development);
        let treasury = fixture
            .manifest
            .allocations
            .iter_mut()
            .max_by_key(|entry| entry.amount)
            .unwrap();
        treasury.amount -= funding;
        fixture.manifest.allocations.push(ManifestAllocation {
            address: owner_address,
            amount: funding,
        });
        let (rules, genesis) = fixture.manifest.build().unwrap();
        crate::p2p::bootstrap_client::test_roots::trust(genesis.descriptor().genesis_id());
        phases.same_genesis(genesis.descriptor().genesis_id());
        let lock = SpendLock::for_mldsa65(owner.public_key().as_bytes());
        let network = fixture.manifest.network().unwrap();
        let allocations = fixture
            .manifest
            .allocations
            .iter()
            .map(|entry| {
                let lock = Address::parse_for_network(&entry.address, network.address_network())
                    .unwrap()
                    .lock();
                GenesisAllocation::new(lock, entry.amount).unwrap()
            })
            .collect();
        let set = GenesisAllocationManifest::new(rules.genesis().emission(), allocations).unwrap();
        let index = set
            .allocations()
            .iter()
            .position(|allocation| allocation.lock == lock)
            .unwrap();
        let input = set.outpoint(index).unwrap();
        fixture.committee = genesis.bundle().committee(rules.genesis()).unwrap();
        let old_members = fixture.public_peers();
        Self {
            fixture,
            owner,
            bond,
            funding,
            input,
            old_members,
        }
    }

    fn provider(&self, phases: &mut Phases) -> (JoinHandle<()>, SwarmPeer) {
        let path = phases.path("provider");
        let address = phases.address("provider");
        let provider = NodeHost::new(Arc::new(EngineLock::new(
            CutEngine::new(
                ChainStore::open(&path, &self.fixture.manifest).unwrap(),
                Vec::new(),
            )
            .unwrap(),
        )));
        let mut settings = config(
            vec![address.clone()],
            self.old_members.clone(),
            "bootstrap",
            true,
        );
        settings.serve_snapshot_packages(path.join("packages"));
        let served = path.clone();
        let swarm = tokio::spawn(async move {
            let _ = run_public_swarm(provider, served, settings).await;
        });
        let identity = identity(&path);
        let peer = SwarmPeer {
            peer_id: identity.peer_id,
            node_identity: identity.node_identity,
            addresses: vec![pinned(&address, identity.peer_id)],
        };
        (swarm, peer)
    }
}

struct NewMember {
    finality: JoinHandle<Result<(), FinalityError>>,
    overlay: JoinHandle<std::io::Result<()>>,
    public: JoinHandle<std::io::Result<()>>,
}

impl NewMember {
    fn start(
        joined: &NodeHost,
        phases: &mut Phases,
        mut peers: Vec<SwarmPeer>,
        provider: &SwarmPeer,
    ) -> (Self, tenrai_traidag::ValidatorOverlayEndpoint) {
        let client = phases.path("joiner");
        let overlay_address = phases.address("joiner-overlay");
        let endpoint =
            prepare_validator_overlay_endpoint(&client, &[overlay_address.to_string()]).unwrap();
        let rules = joined.chain_store().unwrap().rules();
        let finality = attach_finality_service(
            joined.clone(),
            CommitteeSeat {
                signer_index: 0,
                seed: MlDsa65KeygenSeed::from_bytes([0xb8; 32]),
            },
            FinalityConfig::for_rules(rules).unwrap(),
        )
        .unwrap();
        let mut overlay = ValidatorOverlayConfig::from_settings(ValidatorOverlaySettings {
            listen_addrs: vec![overlay_address.to_string()],
        })
        .unwrap();
        overlay.set_private_addresses(true);
        let overlay = attach_validator_overlay(joined.clone(), &client, overlay).unwrap();
        let finality = finality.spawn().unwrap();
        let overlay = overlay.spawn().unwrap();
        peers.push(provider.clone());
        let settings = config(
            vec![phases.address("joiner-public")],
            peers,
            "standard",
            true,
        );
        let public_node = joined.clone();
        let public =
            tokio::spawn(async move { run_public_swarm(public_node, client, settings).await });
        (
            Self {
                finality,
                overlay,
                public,
            },
            endpoint,
        )
    }

    fn signing(&self) {
        assert!(
            !self.finality.is_finished(),
            "the new member's finality service ended"
        );
    }

    async fn stop(self) {
        for task in [&self.overlay, &self.public] {
            task.abort();
        }
        self.finality.abort();
        let _ = self.finality.await;
        let _ = self.overlay.await;
        let _ = self.public.await;
    }
}

fn pruned_retention(chain: &ChainStore, storage: crate::StorageConfig) -> Option<JoinHandle<()>> {
    storage.prune_days().map(|_| {
        let chain = chain.clone();
        tokio::spawn(async move {
            let policy = tenrai_traidag_storage::PruningPolicy::new(
                1,
                u32::try_from(86_400_000 / JOIN_DAY_CUTS).unwrap(),
            )
            .unwrap();
            let limits = crate::chain::snapshot_limits::retention_limits().unwrap();
            loop {
                sleep(Duration::from_secs(5)).await;
                let chain = chain.clone();
                tokio::task::spawn_blocking(move || {
                    chain
                        .store()
                        .maintain_retention(chain.genesis(), chain.rules(), policy, limits)
                        .unwrap();
                })
                .await
                .unwrap();
            }
        })
    })
}

fn old_key_refused(chain: &ChainStore) {
    assert!(matches!(
        chain.require_validator_signer_continuity(seat(0).seed.public_key().as_bytes()),
        Err(crate::chain::bootstrap::ChainStoreError::ValidatorSafetyRecoveryRequired)
    ));
}

fn finalized_coin(node: &NodeHost, point: OutPoint) -> Option<tenrai_traidag::UtxoRecord> {
    let chain = node.chain_store().unwrap();
    let view = chain
        .store()
        .finalized_state(chain.genesis(), chain.rules())
        .unwrap();
    tenrai_traidag::UtxoMap::from_root(view.state().utxo().root())
        .get(&view.state_nodes(), point)
        .unwrap()
}

async fn registers(phases: &mut Phases, joining: Joining, storage: crate::StorageConfig) {
    let (rules, genesis) = joining.fixture.manifest.build().unwrap();
    let mut nodes = (0..MEMBERS)
        .map(|index| Some(joining.fixture.start(index)))
        .collect::<Vec<_>>();
    let (provider_swarm, provider_peer) = joining.provider(phases);

    // The new node takes the first package there is.
    let client = phases.path("joiner");
    let deadline = Instant::now() + JOIN_TIMEOUT;
    let started = loop {
        assert!(Instant::now() < deadline, "no package within the time");
        match crate::try_start_compiled_mainnet_peer_bootstrap(
            &client,
            rules,
            genesis.clone(),
            storage,
            vec![provider_peer.clone()],
            crate::p2p::snapshot_start_tests::options(),
        )
        .await
        {
            Ok(Some(started)) => break started,
            Ok(None) | Err(_) => sleep(Duration::from_secs(5)).await,
        }
    };
    let joined = NodeHost::new(started.into_parts().0);
    let chain = joined.chain_store().unwrap();
    let snapshot = chain
        .recovery_snapshot_anchor()
        .expect("it started from a package");
    println!(
        "the new node starts at the package of height {}",
        snapshot.height()
    );
    phases.set("package", snapshot.height());
    let retention = pruned_retention(&chain, storage);

    // An old member's key stays refused on this store; the new key has signed nothing.
    old_key_refused(&chain);
    let (member, endpoint) =
        NewMember::start(&joined, phases, joining.old_members.clone(), &provider_peer);

    // It registers through its own node, and a miner takes the registration.
    let consensus = MlDsa65KeygenSeed::from_bytes([0xb8; 32]);
    let registration = registration_of(
        &joined,
        &joining.owner,
        &consensus,
        endpoint,
        (joining.input, joining.funding),
        joining.bond,
    );
    joined
        .submit_transaction_bytes(&registration.canonical_bytes())
        .unwrap();
    let deadline = Instant::now() + JOIN_TIMEOUT;
    while finalized_coin(&joined, joining.input).is_some()
        || joined.head().unwrap().height() < JOIN_SPLIT
    {
        assert!(
            Instant::now() < deadline,
            "the registration never became final"
        );
        for running in nodes.iter().flatten() {
            running.healthy();
        }
        member.signing();
        let _ = mine_the_pool(&joined);
        sleep(Duration::from_millis(500)).await;
    }
    println!(
        "the registration is final; every node stops at about height {}",
        joined.head().unwrap().height()
    );

    member.stop().await;
    if let Some(retention) = retention {
        assert!(!retention.is_finished(), "the retention passes ended");
        retention.abort();
        let _ = retention.await;
    }
    provider_swarm.abort();
    let _ = provider_swarm.await;
    for running in nodes.iter_mut().filter_map(Option::take) {
        running.stop().await;
    }
    phases.next("registered");
}

async fn carries_the_quorum(phases: &mut Phases, joining: Joining, storage: crate::StorageConfig) {
    let mut nodes = (0..MEMBERS)
        .map(|index| Some(joining.fixture.start(index)))
        .collect::<Vec<_>>();
    let (provider_swarm, provider_peer) = joining.provider(phases);
    let client = phases.path("joiner");
    let joined =
        crate::p2p::snapshot_start_tests::opened(&client, &joining.fixture.manifest, storage).await;
    let chain = joined.chain_store().unwrap();
    assert_eq!(
        chain
            .recovery_snapshot_anchor()
            .expect("the store it started from the package")
            .height(),
        phases.number("package")
    );
    assert!(
        finalized_coin(&joined, joining.input).is_none(),
        "the registration stays final"
    );
    let retention = pruned_retention(&chain, storage);
    old_key_refused(&chain);
    let (member, _) =
        NewMember::start(&joined, phases, joining.old_members.clone(), &provider_peer);

    let consensus = MlDsa65KeygenSeed::from_bytes([0xb8; 32]);
    let key = consensus.public_key().to_bytes();
    let deadline = Instant::now() + JOIN_TIMEOUT;
    let signer = loop {
        assert!(
            Instant::now() < deadline,
            "the new key never came into the committee"
        );
        if let Some(signer) = signer_index_of(&joined, &key) {
            break signer;
        }
        for running in nodes.iter().flatten() {
            running.healthy();
        }
        member.signing();
        let _ = mine_the_pool(&joined);
        sleep(Duration::from_millis(500)).await;
    };
    let member_since = joined.head().unwrap().height();
    println!("the new key signs as member {signer} from about height {member_since}");

    // With one old member down, four of five are needed: no cut without the new member.
    nodes[3].take().unwrap().stop().await;
    let without = max_height(&nodes);
    let until = without + 8;
    let deadline = Instant::now() + JOIN_TIMEOUT;
    while joined.head().unwrap().height() < until {
        assert!(
            Instant::now() < deadline,
            "the chain stalled at {} without the fourth member",
            joined.head().unwrap().height()
        );
        sleep(Duration::from_millis(200)).await;
    }
    let mut signed = 0;
    for height in without + 2..=until {
        let cut = joined.cuts_from(height, 1).unwrap().remove(0);
        let signers: Vec<u32> = cut
            .certificate
            .signatures()
            .iter()
            .map(|signature| signature.signer_index)
            .collect();
        assert!(
            signers.contains(&signer),
            "the cut at {height} went without it: {signers:?}"
        );
        signed += 1;
    }
    let state = joined.finalized_roots().unwrap();
    for running in nodes.iter().flatten() {
        let height = joined.head().unwrap().height();
        let deadline = Instant::now() + JOIN_TIMEOUT;
        while running.node.head().unwrap().height() < height {
            assert!(Instant::now() < deadline, "an old member fell behind");
            sleep(Duration::from_millis(100)).await;
        }
        let cut = running.node.cuts_from(until, 1).unwrap().remove(0);
        assert_eq!(
            cut.candidate.id(),
            joined.cuts_from(until, 1).unwrap().remove(0).candidate.id()
        );
    }
    println!(
        "decentralized-finality join PASS: {signed} cuts carry the new member, roots {state:?}"
    );
    if let Some(retention) = retention {
        assert!(!retention.is_finished(), "the retention passes ended");
        retention.abort();
        let _ = retention.await;
        println!(
            "pruned: floor {}, old cuts gone below {}",
            chain.storage_status().unwrap().body_history_floor,
            chain.store().history_retirement_cursor().unwrap(),
        );
    }

    member.stop().await;
    provider_swarm.abort();
    let _ = provider_swarm.await;
    for running in nodes.iter_mut().filter_map(Option::take) {
        running.stop().await;
    }
    phases.next("done");
}
