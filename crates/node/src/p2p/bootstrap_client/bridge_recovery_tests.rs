use super::*;
use crate::p2p::bootstrap_wire::{
    BootstrapSnapshotBridgeChunk, BootstrapSnapshotBridgeOffer, BootstrapSnapshotBridgeOffers,
    MAX_BOOTSTRAP_CHUNK_BYTES,
};
use futures_util::future::BoxFuture;
use libp2p::PeerId;
use std::{
    fs,
    path::PathBuf,
    sync::{
        Arc, Mutex,
        atomic::{AtomicU64, Ordering},
    },
    time::{SystemTime, UNIX_EPOCH},
};
use tenrai_primitives::Hash384;
use tokio::sync::Barrier;

static NEXT_DIRECTORY: AtomicU64 = AtomicU64::new(0);

struct RotatingChunkTransport {
    blackhole: PeerId,
    requests: Mutex<Vec<PeerId>>,
}

impl BootstrapTransport for RotatingChunkTransport {
    fn request<'a>(
        &'a self,
        peer: PeerId,
        request: BootstrapRequest,
    ) -> BoxFuture<'a, Result<BootstrapResponse, BootstrapTransportError>> {
        Box::pin(async move {
            self.requests.lock().unwrap().push(peer);
            let BootstrapRequest::SnapshotBridge(request) = request else {
                return Err(BootstrapTransportError::Rejected);
            };
            if peer == self.blackhole {
                return Err(BootstrapTransportError::Unavailable);
            }
            let length = request.expected_chunk_bytes().unwrap();
            let chunk = BootstrapSnapshotBridgeChunk::new(request, vec![0xA5; length]).unwrap();
            Ok(BootstrapResponse::SnapshotBridge(chunk))
        })
    }
}

struct BlackholeChunkTransport {
    requests: Mutex<Vec<PeerId>>,
}

#[derive(Default)]
struct CountingAdmission {
    admissions: usize,
    releases: usize,
}

impl SnapshotBridgeAdmission for CountingAdmission {
    fn admit_bridge(
        &mut self,
        _: BootstrapSnapshotBridgeRequest,
    ) -> Result<(), SnapshotBridgeAdmissionError> {
        self.admissions += 1;
        Ok(())
    }

    fn release_bridge(&mut self, _: BootstrapSnapshotBridgeRequest) {
        self.releases += 1;
    }
}

impl BootstrapTransport for BlackholeChunkTransport {
    fn request<'a>(
        &'a self,
        peer: PeerId,
        request: BootstrapRequest,
    ) -> BoxFuture<'a, Result<BootstrapResponse, BootstrapTransportError>> {
        Box::pin(async move {
            self.requests.lock().unwrap().push(peer);
            let BootstrapRequest::SnapshotBridge(_) = request else {
                return Err(BootstrapTransportError::Rejected);
            };
            std::future::pending::<()>().await;
            unreachable!("blackhole bridge request completed")
        })
    }
}

struct ConcurrentOfferTransport {
    gate: Arc<Barrier>,
}

struct AlternateOfferTransport {
    alternative: BootstrapSnapshotBridgeRequest,
    bridge_requests: Mutex<Vec<BootstrapSnapshotBridgeRequest>>,
}

struct StageAwareAdmission {
    data_dir: PathBuf,
    first: BootstrapSnapshotBridgeRequest,
    alternative: BootstrapSnapshotBridgeRequest,
    admitted: Vec<BootstrapSnapshotBridgeRequest>,
    released: Vec<BootstrapSnapshotBridgeRequest>,
}

impl SnapshotBridgeAdmission for StageAwareAdmission {
    fn admit_bridge(
        &mut self,
        descriptor: BootstrapSnapshotBridgeRequest,
    ) -> Result<(), SnapshotBridgeAdmissionError> {
        if descriptor == self.alternative {
            assert_eq!(self.released, vec![self.first]);
            assert_eq!(
                SnapshotBridgeStage::existing_request(&self.data_dir).unwrap(),
                None
            );
        }
        self.admitted.push(descriptor);
        Ok(())
    }

    fn release_bridge(&mut self, descriptor: BootstrapSnapshotBridgeRequest) {
        self.released.push(descriptor);
    }
}

impl BootstrapTransport for ConcurrentOfferTransport {
    fn request<'a>(
        &'a self,
        _: PeerId,
        request: BootstrapRequest,
    ) -> BoxFuture<'a, Result<BootstrapResponse, BootstrapTransportError>> {
        Box::pin(async move {
            let BootstrapRequest::SnapshotBridgeOffers(request) = request else {
                return Err(BootstrapTransportError::Rejected);
            };
            self.gate.wait().await;
            let offer =
                BootstrapSnapshotBridgeOffer::new(head(8, 12), Hash384([31; 48]), 1).unwrap();
            let offers = BootstrapSnapshotBridgeOffers::new(request, vec![offer]).unwrap();
            Ok(BootstrapResponse::SnapshotBridgeOffers(offers))
        })
    }
}

impl BootstrapTransport for AlternateOfferTransport {
    fn request<'a>(
        &'a self,
        _: PeerId,
        request: BootstrapRequest,
    ) -> BoxFuture<'a, Result<BootstrapResponse, BootstrapTransportError>> {
        Box::pin(async move {
            match request {
                BootstrapRequest::SnapshotBridgeOffers(query) => {
                    let offer = BootstrapSnapshotBridgeOffer::new(
                        self.alternative.target_head(),
                        self.alternative.commitment(),
                        self.alternative.encoded_bytes(),
                    )
                    .unwrap();
                    let offers = BootstrapSnapshotBridgeOffers::new(query, vec![offer]).unwrap();
                    Ok(BootstrapResponse::SnapshotBridgeOffers(offers))
                }
                BootstrapRequest::SnapshotBridge(request) => {
                    self.bridge_requests.lock().unwrap().push(request);
                    Err(BootstrapTransportError::Rejected)
                }
                _ => Err(BootstrapTransportError::Rejected),
            }
        })
    }
}

fn directory(label: &str) -> PathBuf {
    let sequence = NEXT_DIRECTORY.fetch_add(1, Ordering::Relaxed);
    let path = std::env::temp_dir().join(format!(
        "tenrai-bridge-recovery-{label}-{}-{sequence}",
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("test clock is after the Unix epoch")
            .as_nanos()
    ));
    fs::create_dir(&path).unwrap();
    path
}

fn head(height: u64, marker: u8) -> FinalizedHead {
    let mut encoded = [0_u8; tenrai_traidag::FINALIZED_HEAD_RECORD_BYTES];
    encoded[0..48].copy_from_slice(Hash384([1; 48]).as_bytes());
    encoded[48..50].copy_from_slice(&1_u16.to_be_bytes());
    encoded[50..58].copy_from_slice(&height.to_be_bytes());
    encoded[58..66].copy_from_slice(&height.to_be_bytes());
    encoded[66..114].copy_from_slice(Hash384([marker; 48]).as_bytes());
    encoded[114..162].copy_from_slice(Hash384([marker.wrapping_add(1); 48]).as_bytes());
    encoded[162..210].copy_from_slice(Hash384([marker.wrapping_add(2); 48]).as_bytes());
    encoded[210..258].copy_from_slice(Hash384([2; 48]).as_bytes());
    FinalizedHead::decode_record(&encoded).unwrap().into_head()
}

fn request(bytes: u64, marker: u8) -> BootstrapSnapshotBridgeRequest {
    BootstrapSnapshotBridgeRequest::new(head(7, 11), head(8, 12), Hash384([marker; 48]), bytes, 0)
        .unwrap()
}

fn descriptor_head(descriptor: GenesisDescriptor, height: u64, marker: u8) -> FinalizedHead {
    let mut encoded = descriptor.finalized_head().encode();
    encoded[50..58].copy_from_slice(&height.to_be_bytes());
    encoded[58..66].copy_from_slice(&height.to_be_bytes());
    encoded[66..114].copy_from_slice(Hash384([marker; 48]).as_bytes());
    encoded[114..162].copy_from_slice(Hash384([marker.wrapping_add(1); 48]).as_bytes());
    encoded[162..210].copy_from_slice(Hash384([marker.wrapping_add(2); 48]).as_bytes());
    FinalizedHead::decode_record(&encoded).unwrap().into_head()
}

#[test]
fn only_the_compiled_genesis_of_the_local_network_can_seed_a_height_zero_bridge() {
    let manifest = tenrai_traidag::GenesisManifest::from_json(include_bytes!(
        "../../../../../config/mainnet.traidag.json"
    ))
    .unwrap();
    let (rules, genesis) = manifest.build().unwrap();
    let descriptor = genesis.descriptor();
    let source = SnapshotBridgeSource::compiled_genesis(rules, &genesis).unwrap();

    assert_eq!(source.head(), descriptor.finalized_head());
    assert!(
        SnapshotBridgeRecoveryCoordinator::new(
            rules,
            descriptor,
            source,
            CertifiedSnapshotBridgeLimits::standard(),
        )
        .is_ok()
    );

    let ordinary_zero_anchor = tenrai_traidag::compiled_mainnet_trusted_genesis_finality_bundle()
        .unwrap()
        .verified_anchor()
        .unwrap();
    assert!(matches!(
        SnapshotBridgeRecoveryCoordinator::new(
            rules,
            descriptor,
            SnapshotBridgeSource::Anchor(ordinary_zero_anchor),
            CertifiedSnapshotBridgeLimits::standard(),
        ),
        Err(SnapshotBridgeRecoveryError::SourceIdentity)
    ));

    let development = tenrai_traidag::GenesisManifest::from_json(include_bytes!(
        "../../../../../config/development.traidag.json"
    ))
    .unwrap();
    let (development_rules, development_genesis) = development.build().unwrap();
    let source =
        SnapshotBridgeSource::compiled_genesis(development_rules, &development_genesis).unwrap();
    assert_eq!(
        source.head(),
        development_genesis.descriptor().finalized_head()
    );

    // A development chain of another genesis is not this build's root.
    let (other_rules, other_genesis) = crate::chain::restart_tests::funded_manifest()
        .manifest
        .build()
        .unwrap();
    assert!(matches!(
        SnapshotBridgeSource::compiled_genesis(other_rules, &other_genesis),
        Err(SnapshotBridgeRecoveryError::CompiledGenesisMismatch)
    ));
}

#[test]
fn stale_stage_cleanup_never_requires_new_disk_admission() {
    let data_dir = directory("stale-stage");
    let request = request(4, 17);
    let _stage = SnapshotBridgeStage::prepare(&data_dir, request).unwrap();
    let mut admission = CountingAdmission::default();

    SnapshotBridgeRecoveryCoordinator::discard_stage_and_release(
        &data_dir,
        request,
        &mut admission,
    )
    .unwrap();

    assert_eq!(admission.admissions, 0);
    assert_eq!(admission.releases, 1);
    assert_eq!(
        SnapshotBridgeStage::existing_request(&data_dir).unwrap(),
        None
    );
    let _ = fs::remove_dir_all(data_dir);
}

#[test]
fn unavailable_stages_are_discarded_before_releasing_admission() {
    let empty_dir = directory("empty-unavailable");
    let empty_request = request(1, 21);
    let mut empty_stage = SnapshotBridgeStage::prepare(&empty_dir, empty_request).unwrap();
    let mut empty_admission = CountingAdmission::default();

    SnapshotBridgeRecoveryCoordinator::discard_unavailable_stage(
        &mut empty_stage,
        empty_request,
        &mut empty_admission,
    )
    .unwrap();

    assert_eq!(empty_admission.releases, 1);
    assert_eq!(
        SnapshotBridgeStage::existing_request(&empty_dir).unwrap(),
        None
    );
    let _ = fs::remove_dir_all(empty_dir);

    let partial_dir = directory("partial-unavailable");
    let partial_request = request(1, 22);
    let mut partial_stage = SnapshotBridgeStage::prepare(&partial_dir, partial_request).unwrap();
    partial_stage.append(partial_request, &[0xA5]).unwrap();
    let mut partial_admission = CountingAdmission::default();

    SnapshotBridgeRecoveryCoordinator::discard_unavailable_stage(
        &mut partial_stage,
        partial_request,
        &mut partial_admission,
    )
    .unwrap();

    assert_eq!(partial_admission.releases, 1);
    assert_eq!(
        SnapshotBridgeStage::existing_request(&partial_dir).unwrap(),
        None
    );
    let _ = fs::remove_dir_all(partial_dir);
}

#[test]
fn failed_stage_prepare_releases_only_an_unstaged_admission() {
    let data_dir = directory("prepare-admission");
    let existing = request(1, 23);
    let requested = request(1, 24);
    let _stage = SnapshotBridgeStage::prepare(&data_dir, existing).unwrap();
    let mut admission = CountingAdmission::default();

    assert!(SnapshotBridgeStage::prepare(&data_dir, requested).is_err());
    SnapshotBridgeRecoveryCoordinator::release_admission_after_failed_prepare(
        &data_dir,
        requested,
        &mut admission,
    );

    assert_eq!(admission.releases, 1);
    assert_eq!(
        SnapshotBridgeStage::existing_request(&data_dir).unwrap(),
        Some(existing)
    );

    SnapshotBridgeRecoveryCoordinator::release_admission_after_failed_prepare(
        &data_dir,
        existing,
        &mut admission,
    );
    assert_eq!(admission.releases, 1);
    let _ = fs::remove_dir_all(data_dir);
}

#[tokio::test]
async fn unavailable_partial_stage_yields_to_a_discovered_alternative() {
    let (rules, genesis) = crate::chain::engine::tests::manifest().build().unwrap();
    let descriptor = genesis.descriptor();
    let source_head = descriptor_head(descriptor, 7, 31);
    let source = SnapshotBridgeSource::Checkpoint(TrustedFinalizedCheckpoint::for_test(
        descriptor.genesis_id(),
        source_head,
    ));
    let coordinator = SnapshotBridgeRecoveryCoordinator::new(
        rules,
        descriptor,
        source,
        CertifiedSnapshotBridgeLimits::standard(),
    )
    .unwrap();
    let chunk_bytes = u64::try_from(MAX_BOOTSTRAP_CHUNK_BYTES).unwrap();
    let first = BootstrapSnapshotBridgeRequest::new(
        source_head,
        descriptor_head(descriptor, 8, 32),
        Hash384([33; 48]),
        chunk_bytes.checked_add(1).unwrap(),
        0,
    )
    .unwrap();
    let alternative = BootstrapSnapshotBridgeRequest::new(
        source_head,
        descriptor_head(descriptor, 9, 34),
        Hash384([35; 48]),
        1,
        0,
    )
    .unwrap();
    let data_dir = directory("partial-alternative");
    let mut stage = SnapshotBridgeStage::prepare(&data_dir, first).unwrap();
    let partial = vec![0xA5; MAX_BOOTSTRAP_CHUNK_BYTES];
    stage.append(first, &partial).unwrap();
    let transport = AlternateOfferTransport {
        alternative,
        bridge_requests: Mutex::new(Vec::new()),
    };
    let mut admission = StageAwareAdmission {
        data_dir: data_dir.clone(),
        first,
        alternative,
        admitted: Vec::new(),
        released: Vec::new(),
    };

    let result = coordinator
        .recover_best_from_pinned_with_admission(
            &transport,
            &[PeerId::random()],
            &data_dir,
            &mut admission,
        )
        .await;

    assert!(matches!(
        result,
        Err(SnapshotBridgeRecoveryError::Unavailable)
    ));
    assert_eq!(admission.admitted, vec![first, alternative]);
    assert_eq!(admission.released, vec![first, alternative]);
    assert_eq!(
        transport.bridge_requests.lock().unwrap().as_slice(),
        &[
            BootstrapSnapshotBridgeRequest::new(
                first.source_head(),
                first.target_head(),
                first.commitment(),
                first.encoded_bytes(),
                chunk_bytes,
            )
            .unwrap(),
            alternative,
        ]
    );
    assert_eq!(
        SnapshotBridgeStage::existing_request(&data_dir).unwrap(),
        None
    );
    let _ = fs::remove_dir_all(data_dir);
}

#[tokio::test]
async fn unavailable_provider_is_not_retried_for_later_chunks() {
    let mut peers = vec![PeerId::random(), PeerId::random(), PeerId::random()];
    peers.sort_unstable();
    let blackhole = peers[0];
    let transport = RotatingChunkTransport {
        blackhole,
        requests: Mutex::new(Vec::new()),
    };
    let mut providers = BridgeProviders::new(peers.clone());
    let chunk_bytes = u64::try_from(MAX_BOOTSTRAP_CHUNK_BYTES).unwrap();
    let first = request(chunk_bytes.checked_mul(2).unwrap(), 19);
    let second = BootstrapSnapshotBridgeRequest::new(
        first.source_head(),
        first.target_head(),
        first.commitment(),
        first.encoded_bytes(),
        chunk_bytes,
    )
    .unwrap();

    request_bridge_chunk(&transport, &mut providers, first)
        .await
        .unwrap();
    request_bridge_chunk(&transport, &mut providers, second)
        .await
        .unwrap();

    assert_eq!(
        transport.requests.lock().unwrap().as_slice(),
        &[blackhole, peers[1], peers[2]]
    );
}

#[tokio::test]
async fn bridge_downloads_keep_configured_provider_order() {
    let mut peers = [PeerId::random(), PeerId::random()];
    peers.sort_unstable();
    peers.reverse();
    let primary = peers[0];
    let fallback = peers[1];
    let peers =
        normalized_peers_with_limit(&[primary, fallback, primary], MAX_BOOTSTRAP_PEERS).unwrap();
    let transport = RotatingChunkTransport {
        blackhole: primary,
        requests: Mutex::new(Vec::new()),
    };
    let mut providers = BridgeProviders::new(peers);

    request_bridge_chunk(&transport, &mut providers, request(1, 27))
        .await
        .unwrap();

    assert_eq!(
        transport.requests.lock().unwrap().as_slice(),
        &[primary, fallback]
    );
}

#[tokio::test(start_paused = true)]
async fn blackholes_share_one_chunk_deadline() {
    let peers = vec![PeerId::random(), PeerId::random(), PeerId::random()];
    let transport = BlackholeChunkTransport {
        requests: Mutex::new(Vec::new()),
    };
    let mut providers = BridgeProviders::new(peers.clone());
    let started = tokio::time::Instant::now();
    let result = tokio::time::timeout(
        BRIDGE_REQUEST_TIMEOUT * 2,
        request_bridge_chunk(&transport, &mut providers, request(1, 20)),
    )
    .await
    .expect("blackholes share the bounded chunk deadline");

    assert!(matches!(
        result,
        Err(SnapshotBridgeRecoveryError::Unavailable)
    ));
    let waited = started.elapsed();
    assert!(
        (BRIDGE_REQUEST_TIMEOUT..BRIDGE_REQUEST_TIMEOUT + BRIDGE_HEDGE_DELAY).contains(&waited),
        "waited {waited:?}"
    );
    assert_eq!(transport.requests.lock().unwrap().len(), peers.len());
}

#[tokio::test]
async fn bridge_offer_discovery_queries_peers_concurrently() {
    let peers = vec![PeerId::random(), PeerId::random()];
    let transport = ConcurrentOfferTransport {
        gate: Arc::new(Barrier::new(peers.len())),
    };
    let query = BootstrapSnapshotBridgeOffersRequest::new(
        Hash384([1; 48]),
        Hash384([2; 48]),
        head(7, 11),
        u8::try_from(MAX_BOOTSTRAP_BRIDGE_OFFERS).unwrap(),
    )
    .unwrap();
    let candidates = tokio::time::timeout(
        Duration::from_secs(1),
        request_bridge_offers(&transport, &peers, query),
    )
    .await
    .expect("bridge offer discovery ran requests concurrently")
    .unwrap();

    assert_eq!(candidates.len(), 1);
}

/// Answers every offer request except those to `silent`, which it never answers.
struct SilentOfferTransport {
    silent: PeerId,
}

impl BootstrapTransport for SilentOfferTransport {
    fn request<'a>(
        &'a self,
        peer: PeerId,
        request: BootstrapRequest,
    ) -> BoxFuture<'a, Result<BootstrapResponse, BootstrapTransportError>> {
        Box::pin(async move {
            let BootstrapRequest::SnapshotBridgeOffers(request) = request else {
                return Err(BootstrapTransportError::Rejected);
            };
            if peer == self.silent {
                std::future::pending::<()>().await;
            }
            let offer =
                BootstrapSnapshotBridgeOffer::new(head(8, 12), Hash384([31; 48]), 1).unwrap();
            let offers = BootstrapSnapshotBridgeOffers::new(request, vec![offer]).unwrap();
            Ok(BootstrapResponse::SnapshotBridgeOffers(offers))
        })
    }
}

/// A walk from genesis asks for offers at every epoch end, so a peer that never answers may
/// hold up the others only for the grace, not for the whole request timeout.
#[tokio::test(start_paused = true)]
async fn a_silent_peer_holds_bridge_offers_only_for_the_grace() {
    let silent = PeerId::random();
    let transport = SilentOfferTransport { silent };
    let query = BootstrapSnapshotBridgeOffersRequest::new(
        Hash384([1; 48]),
        Hash384([2; 48]),
        head(7, 11),
        u8::try_from(MAX_BOOTSTRAP_BRIDGE_OFFERS).unwrap(),
    )
    .unwrap();
    let started = tokio::time::Instant::now();
    let candidates = request_bridge_offers(&transport, &[silent, PeerId::random()], query)
        .await
        .unwrap();

    assert_eq!(candidates.len(), 1);
    let waited = started.elapsed();
    assert!(
        (BRIDGE_OFFER_GRACE..BRIDGE_REQUEST_TIMEOUT).contains(&waited),
        "waited {waited:?}"
    );
}

/// Offers each peer's own bridge: validators build their bridges from the signatures each of them
/// gathered, so the same epoch end may come as different bytes from different peers.
struct BridgePerPeer(Vec<(PeerId, u8)>);

impl BootstrapTransport for BridgePerPeer {
    fn request<'a>(
        &'a self,
        peer: PeerId,
        request: BootstrapRequest,
    ) -> BoxFuture<'a, Result<BootstrapResponse, BootstrapTransportError>> {
        Box::pin(async move {
            let BootstrapRequest::SnapshotBridgeOffers(request) = request else {
                return Err(BootstrapTransportError::Rejected);
            };
            let marker = self
                .0
                .iter()
                .find(|(known, _)| *known == peer)
                .map(|(_, marker)| *marker)
                .expect("each peer has a bridge");
            let offer =
                BootstrapSnapshotBridgeOffer::new(head(8, 12), Hash384([marker; 48]), 1).unwrap();
            let offers = BootstrapSnapshotBridgeOffers::new(request, vec![offer]).unwrap();
            Ok(BootstrapResponse::SnapshotBridgeOffers(offers))
        })
    }
}

/// A peer that holds other bytes for an epoch end refuses the chunks of a bridge it did not offer,
/// and the refusal keeps it away for minutes, so each offered bridge names only the peers that
/// offered exactly it, in the configured order.
#[tokio::test(start_paused = true)]
async fn each_offered_bridge_names_only_the_peers_that_offered_it() {
    let peers = [PeerId::random(), PeerId::random(), PeerId::random()];
    let transport = BridgePerPeer(vec![(peers[0], 31), (peers[1], 32), (peers[2], 31)]);
    let query = BootstrapSnapshotBridgeOffersRequest::new(
        Hash384([1; 48]),
        Hash384([2; 48]),
        head(7, 11),
        u8::try_from(MAX_BOOTSTRAP_BRIDGE_OFFERS).unwrap(),
    )
    .unwrap();
    let mut offered = request_bridge_offers(&transport, &peers, query)
        .await
        .unwrap();
    offered.sort_by(|left, right| {
        left.request
            .commitment()
            .as_bytes()
            .cmp(right.request.commitment().as_bytes())
    });

    assert_eq!(
        offered,
        vec![
            OfferedBridge {
                request: request(1, 31),
                peers: vec![peers[0], peers[2]],
            },
            OfferedBridge {
                request: request(1, 32),
                peers: vec![peers[1]],
            },
        ]
    );
}

#[test]
fn bridge_discovery_accepts_the_configured_pool_bound_and_rejects_an_excessive_pool() {
    let peers = (0..crate::p2p::bootstrap_sync::MAX_PINNED_BOOTSTRAP_PEERS + 1)
        .map(|_| PeerId::random())
        .collect::<Vec<_>>();
    assert_eq!(
        normalized_peers_with_limit(&peers[..48], 48).unwrap().len(),
        48
    );
    assert!(matches!(
        normalized_peers_with_limit(&peers, 48),
        Err(SnapshotBridgeRecoveryError::PeerLimit)
    ));
}

/// How one peer answers the offer request of `OfferAnswers`.
#[derive(Clone, Copy, Debug)]
enum OfferAnswer {
    /// It refuses, as a provider without a bridge from this head does with `Unavailable`.
    Refuses(BootstrapReject),
    Fails(BootstrapTransportError),
    /// It never answers.
    Never,
}

/// Answers each peer's offer request as its entry says.
struct OfferAnswers(Vec<(PeerId, OfferAnswer)>);

impl BootstrapTransport for OfferAnswers {
    fn request<'a>(
        &'a self,
        peer: PeerId,
        request: BootstrapRequest,
    ) -> BoxFuture<'a, Result<BootstrapResponse, BootstrapTransportError>> {
        Box::pin(async move {
            if !matches!(request, BootstrapRequest::SnapshotBridgeOffers(_)) {
                return Err(BootstrapTransportError::Rejected);
            }
            let answer = self
                .0
                .iter()
                .find(|(known, _)| *known == peer)
                .map(|(_, answer)| *answer)
                .expect("each peer has an answer");
            match answer {
                OfferAnswer::Refuses(reason) => Ok(BootstrapResponse::Reject(reason)),
                OfferAnswer::Fails(error) => Err(error),
                OfferAnswer::Never => std::future::pending().await,
            }
        })
    }
}

/// Peers that could not be reached, were busy or never answered may answer later, so a walk asks
/// them again; once a peer answered, even that it holds nothing from here, the walk ends there.
#[tokio::test(start_paused = true)]
async fn bridge_offers_tell_peers_that_gave_no_answer_from_peers_that_hold_nothing() {
    use BootstrapTransportError::{Busy, NotHeld, Rejected, Unavailable};
    use OfferAnswer::{Fails, Never, Refuses};
    let query = BootstrapSnapshotBridgeOffersRequest::new(
        Hash384([1; 48]),
        Hash384([2; 48]),
        head(7, 11),
        u8::try_from(MAX_BOOTSTRAP_BRIDGE_OFFERS).unwrap(),
    )
    .unwrap();
    let (first, second) = (PeerId::random(), PeerId::random());
    for (answers, unanswered) in [
        ([Fails(Unavailable), Fails(Busy)], true),
        ([Fails(Unavailable), Never], true),
        ([Refuses(BootstrapReject::Busy), Never], true),
        ([Fails(Unavailable), Fails(NotHeld)], false),
        ([Never, Refuses(BootstrapReject::Unavailable)], false),
        (
            [Fails(Rejected), Refuses(BootstrapReject::InvalidRequest)],
            false,
        ),
    ] {
        let transport = OfferAnswers(vec![(first, answers[0]), (second, answers[1])]);
        let result = request_bridge_offers(&transport, &[first, second], query).await;
        let told = match result {
            Err(SnapshotBridgeRecoveryError::Unreachable) => true,
            Err(SnapshotBridgeRecoveryError::Unavailable) => false,
            other => panic!("{answers:?}: {other:?}"),
        };
        assert_eq!(told, unanswered, "{answers:?}");
    }
}
