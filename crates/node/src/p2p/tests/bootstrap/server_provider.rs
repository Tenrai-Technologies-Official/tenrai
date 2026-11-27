use super::*;

fn served(fixture: &Fixture) -> (TraiDagChainStore, BootstrapPackageResponder) {
    let chain = TraiDagChainStore::open(&fixture.source_path, &manifest()).unwrap();
    chain.store().require_retention_provider().unwrap();
    let responder = responder(fixture).with_stored_bridges(chain.clone());
    let (target, manifest) = responder.retention_package().unwrap();
    chain
        .store()
        .record_retention_package_install(target.height(), manifest)
        .unwrap();
    chain
        .store()
        .publish_retention_provider(chain.genesis(), chain.rules(), target, manifest)
        .unwrap();
    (chain, responder)
}

fn first_segment_request(
    fixture: &Fixture,
    responder: &BootstrapPackageResponder,
) -> (tenrai_traidag::SegmentDescriptor, BootstrapArtifactRequest) {
    let descriptor = package(fixture)
        .manifest()
        .segments()
        .iter()
        .copied()
        .find(|descriptor| descriptor.encoded_bytes() > 0)
        .unwrap();
    let offered = offer(responder, fixture);
    let request = BootstrapArtifactRequest::new(
        offered.package_id(),
        BootstrapArtifact::Segment {
            namespace: descriptor.namespace(),
            index: descriptor.index(),
        },
        BootstrapArtifactDescriptor::for_segment(descriptor).unwrap(),
        0,
    )
    .unwrap();
    (descriptor, request)
}

#[test]
fn a_valid_package_publication_survives_restart_and_serves_the_raw_catch_up_tail() {
    let fixture = fixture_with("provider-ready-restart", 3);
    let (chain, responder) = served(&fixture);
    let binding = responder.retention_package().unwrap();
    assert_eq!(
        chain.store().retained_provider_package().unwrap(),
        Some((binding.0.height(), binding.1))
    );
    let (_, request) = first_segment_request(&fixture, &responder);
    assert!(matches!(
        responder.respond(BootstrapRequest::Artifact(request)),
        BootstrapResponse::Artifact(_)
    ));
    for height in 1..=3 {
        assert!(
            chain
                .store()
                .historical_cut(chain.genesis(), chain.rules(), height)
                .unwrap()
                .is_some()
        );
    }
    drop(responder);
    drop(chain);
    let reopened = TraiDagChainStore::open(&fixture.source_path, &manifest()).unwrap();
    reopened.store().require_retention_provider().unwrap();
    assert_eq!(
        reopened.store().retained_provider_package().unwrap(),
        Some((binding.0.height(), binding.1))
    );
    let responder = responder_for_reopen(&fixture, &reopened);
    assert!(matches!(
        responder.respond(BootstrapRequest::Offer(offer_request(&fixture))),
        BootstrapResponse::Offer(_)
    ));
}

fn responder_for_reopen(fixture: &Fixture, chain: &TraiDagChainStore) -> BootstrapPackageResponder {
    let provider = responder(fixture).with_stored_bridges(chain.clone());
    let (target, manifest) = provider.retention_package().unwrap();
    chain
        .store()
        .publish_retention_provider(chain.genesis(), chain.rules(), target, manifest)
        .unwrap();
    provider
}

#[test]
fn same_length_segment_corruption_disables_the_package_and_is_remembered_after_restart() {
    let fixture = fixture("provider-corrupt-delivery");
    let (chain, responder) = served(&fixture);
    let (descriptor, request) = first_segment_request(&fixture, &responder);
    let path = fixture.package_path.join("segments").join(format!(
        "{:02x}-{:08x}.bin",
        descriptor.namespace().as_byte(),
        descriptor.index(),
    ));
    let mut bytes = std::fs::read(&path).unwrap();
    bytes[0] ^= 1;
    std::fs::write(&path, &bytes).unwrap();
    assert!(matches!(
        responder.respond(BootstrapRequest::Artifact(request)),
        BootstrapResponse::Reject(_)
    ));
    assert!(matches!(
        responder.respond(BootstrapRequest::Offer(offer_request(&fixture))),
        BootstrapResponse::Reject(_)
    ));
    let (height, commitment) = chain.store().retained_provider_package().unwrap().unwrap();
    assert!(
        chain
            .store()
            .retention_provider_rejected(height, commitment)
            .unwrap()
    );
    drop(responder);
    drop(chain);
    let reopened = TraiDagChainStore::open(&fixture.source_path, &manifest()).unwrap();
    assert!(
        reopened
            .store()
            .retention_provider_rejected(height, commitment)
            .unwrap()
    );
}

#[test]
fn a_remote_descriptor_mismatch_does_not_reject_the_healthy_provider() {
    let fixture = fixture("provider-invalid-client");
    let (chain, responder) = served(&fixture);
    let (_, valid) = first_segment_request(&fixture, &responder);
    let invalid = BootstrapArtifactRequest::new(
        valid.package_id(),
        valid.artifact(),
        BootstrapArtifactDescriptor::new(Hash384([199; 48]), valid.descriptor().encoded_bytes())
            .unwrap(),
        0,
    )
    .unwrap();
    assert!(matches!(
        responder.respond(BootstrapRequest::Artifact(invalid)),
        BootstrapResponse::Reject(_)
    ));
    let (height, manifest) = chain.store().retained_provider_package().unwrap().unwrap();
    assert!(
        !chain
            .store()
            .retention_provider_rejected(height, manifest)
            .unwrap()
    );
    assert!(matches!(
        responder.respond(BootstrapRequest::Artifact(valid)),
        BootstrapResponse::Artifact(_)
    ));
}

#[test]
fn cleanup_cannot_race_a_stale_responder_into_a_ready_publication() {
    let fixture = fixture("provider-cleanup-publication-race");
    let chain = TraiDagChainStore::open(&fixture.source_path, &manifest()).unwrap();
    chain.store().require_retention_provider().unwrap();
    let responder = responder(&fixture).with_stored_bridges(chain.clone());
    let (target, commitment) = responder.retention_package().unwrap();
    chain
        .store()
        .record_retention_package_install(target.height(), commitment)
        .unwrap();
    let lifecycle = chain.store().retention_package_lifecycle().unwrap();
    let publisher = chain.clone();
    let (started, ready) = std::sync::mpsc::channel();
    let (finished, result) = std::sync::mpsc::channel();
    let thread = std::thread::spawn(move || {
        started.send(()).unwrap();
        finished
            .send(publisher.store().publish_retention_provider(
                publisher.genesis(),
                publisher.rules(),
                target,
                commitment,
            ))
            .unwrap();
    });
    ready.recv().unwrap();
    assert!(matches!(
        result.recv_timeout(std::time::Duration::from_millis(50)),
        Err(std::sync::mpsc::RecvTimeoutError::Timeout)
    ));
    std::fs::remove_dir_all(&fixture.package_path).unwrap();
    chain
        .store()
        .forget_removed_provider_package(target.height())
        .unwrap();
    drop(lifecycle);
    assert!(
        result
            .recv_timeout(std::time::Duration::from_secs(5))
            .unwrap()
            .is_err()
    );
    thread.join().unwrap();
    assert_eq!(chain.store().retained_provider_package().unwrap(), None);
}
