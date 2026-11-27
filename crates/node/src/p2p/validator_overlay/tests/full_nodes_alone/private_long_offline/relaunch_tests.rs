use super::*;

/// This reproduces the actual InboxUnavailable failure without a prover or a long offline run:
/// a paid registration is admitted while producers are stopped, then the SAME engines and
/// private pools resume through fresh host channels and three real independent TCP signers.
#[test]
fn fresh_runtime_channels_keep_pending_private_work_across_two_real_three_validator_relaunches() {
    let _exclusive = exclusive();
    trace();
    std::thread::Builder::new()
        .stack_size(16 * 1024 * 1024)
        .spawn(|| {
            runtime().block_on(async {
                let (fixture, _, _) = fixture();
                let mut nodes = (0..3)
                    .map(|index| Some(fixture.start(index)))
                    .collect::<Vec<_>>();
                wait_height(&nodes, 3, Instant::now() + PHASE).await;
                pause(&mut nodes).await;
                let retained = nodes[0].as_ref().unwrap().node.shared_engine();
                let bytes = {
                    let engine = retained.read().unwrap();
                    registration(&engine, STATEMENT_ACCOUNTS[0]).1
                };
                let id = submit(
                    &nodes[0].as_ref().unwrap().node,
                    PrivateAdmissionClass::Registration,
                    bytes,
                )
                .await;
                assert_eq!(retained.read().unwrap().private_pool_counts().1, 1);
                resume(&fixture, &mut nodes).await;
                assert!(Arc::ptr_eq(
                    &retained,
                    &nodes[0].as_ref().unwrap().node.shared_engine()
                ));
                wait_items(&nodes, &[Tsp2ItemId::Registration(id)]).await;
                let first = pause(&mut nodes).await;
                genuine_three_qc(&nodes, first);
                for running in nodes.iter().flatten() {
                    let shared = running.node.shared_engine();
                    let engine = shared.read().unwrap();
                    assert_eq!(engine.private_state().unwrap().unwrap().record_count(), 1);
                    balanced(&engine);
                }
                resume(&fixture, &mut nodes).await;
                wait_height(&nodes, first + 2, Instant::now() + PHASE).await;
                let second = pause(&mut nodes).await;
                genuine_three_qc(&nodes, second);
                for running in nodes.iter().flatten() {
                    let shared = running.node.shared_engine();
                    let engine = shared.read().unwrap();
                    assert_eq!(engine.private_state().unwrap().unwrap().record_count(), 1);
                    balanced(&engine);
                }
                assert!(Arc::ptr_eq(
                    &retained,
                    &nodes[0].as_ref().unwrap().node.shared_engine()
                ));
                drop(retained);
                for running in nodes.iter_mut().filter_map(Option::take) {
                    running.stop().await;
                }
            })
        })
        .unwrap()
        .join()
        .unwrap();
}
