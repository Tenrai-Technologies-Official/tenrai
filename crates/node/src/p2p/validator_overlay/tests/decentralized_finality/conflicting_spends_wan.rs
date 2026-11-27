//! Controlled transport delay surrounds the real encrypted public and validator TCP lanes.
//! This is separate from the existing 150ms local-arrival case.
use super::*;
use crate::p2p::transport::wan_tests::{NodeEndpoints, WanMesh};

fn endpoints(fixture: &Fixture) -> Vec<NodeEndpoints> {
    fixture
        .paths
        .iter()
        .enumerate()
        .map(|(index, path)| {
            let public = identity(path).peer_id;
            let overlay = crate::p2p::identity::load_or_create_validator_overlay_host_key(path)
                .unwrap()
                .public()
                .to_peer_id();
            NodeEndpoints {
                public: (public, fixture.public_addresses[index].clone()),
                overlay: (overlay, fixture.overlay_addresses[index].clone()),
            }
        })
        .collect()
}

async fn authenticated(nodes: &[Option<Running>]) {
    let until = Instant::now() + PHASE_TIMEOUT;
    loop {
        for running in nodes.iter().flatten() {
            running.healthy();
        }
        if nodes.iter().flatten().all(|running| {
            running
                .node
                .network_status()
                .peers
                .iter()
                .any(|peer| peer.authenticated)
        }) {
            return;
        }
        assert!(
            Instant::now() < until,
            "WAN public TCP peers did not authenticate"
        );
        sleep(Duration::from_millis(50)).await;
    }
}

async fn quiet(nodes: &mut [Option<Running>]) -> u64 {
    quiesce(nodes).await;
    let deadline = Instant::now() + PHASE_TIMEOUT;
    let mut previous = None;
    let mut unchanged = Instant::now();
    loop {
        let heads = nodes
            .iter()
            .flatten()
            .map(|running| running.node.head().unwrap())
            .collect::<Vec<_>>();
        if previous.as_ref() != Some(&heads) {
            previous = Some(heads.clone());
            unchanged = Instant::now();
        }
        if heads.iter().all(|head| *head == heads[0])
            && unchanged.elapsed() >= Duration::from_secs(3)
        {
            return heads[0].height();
        }
        assert!(
            Instant::now() < deadline,
            "WAN in-flight certified cuts never drained"
        );
        sleep(Duration::from_millis(100)).await;
    }
}

#[test]
#[ignore = "acceptance: three independent validators, bidirectional TCP delay/jitter, real link partition, conflicting payments and durable restart"]
fn three_wan_tcp_validators_keep_conflicting_spends_and_replays_conserved_across_partition_and_restart()
 {
    let _exclusive = crate::p2p::swarm_socket_tests::exclusive();
    crate::p2p::swarm_socket_tests::trace();
    crate::p2p::swarm_socket_tests::runtime().block_on(async{
        let (fixture,owner,input)=funded_fixture();
        let mesh=WanMesh::start(&endpoints(&fixture)).await.unwrap();
        let mut nodes=(0..3).map(|index|Some(fixture.start(index))).collect::<Vec<_>>();
        checkpoint(&nodes,&[0,1,2],2,&fixture.committee).await;
        authenticated(&nodes).await;
        let anchor_height=2;
        let before_partition=max_height(&nodes);
        let isolated_before=nodes[2].as_ref().unwrap().node.head().unwrap().height();
        mesh.isolate(2,true);
        let disconnected=Instant::now()+Duration::from_secs(5);
        while !mesh.isolation_drained(2){
            assert!(Instant::now()<disconnected,"partition did not close its live physical TCP jobs");
            sleep(Duration::from_millis(20)).await;
        }
        // The 4+3 side exceeds the unchanged two-thirds finality quorum; the isolated3/10
        // cannot certify a new cut alone. Availability still obeys the production coverage rule.
        let weights=fixture.committee.active().iter().map(|member|member.weight).collect::<Vec<_>>();
        assert!(weights[0]+weights[1]>=fixture.committee.quorum_weight());
        assert!(weights[2]<fixture.committee.quorum_weight());
        let transactions={
            let shared=nodes[0].as_ref().unwrap().node.shared_engine();
            let engine=shared.read().unwrap();
            [0x75,0x76].map(|marker|signed_payment_to(&engine,input,FUNDING,&owner,
                anchor_height+1,SpendLock::key_mldsa65([marker;40]).unwrap()))
        };
        assert_ne!(transactions[0].transaction_id(),transactions[1].transaction_id());
        assert_eq!(transactions[0].body().inputs(),transactions[1].body().inputs());
        let expected_fee=FUNDING-transactions[0].body().outputs()[0].amount;
        assert_eq!(FUNDING-transactions[1].body().outputs()[0].amount,expected_fee);
        let work_rules=fixture.manifest.build().unwrap().0.genesis().execution_rules().work_body();
        let bodies=transactions.each_ref().map(|transaction|WorkBody::new(
            ParentSet::new(Vec::new()).unwrap(),vec![transaction.clone()],work_rules).unwrap());
        // Independent local miners enter rival valid spends during a real transport partition.
        // Every subsequent availability/finality signature and body fetch uses delayed TCP.
        let first=mine(&nodes[0].as_ref().unwrap().node,bodies[0].clone(),0x71);
        let rival=mine(&nodes[1].as_ref().unwrap().node,bodies[1].clone(),0x72);
        let copy=mine(&nodes[2].as_ref().unwrap().node,bodies[0].clone(),0x73);
        let blocks=[&first,&rival,&copy].map(|work|work.header.block_id());
        assert_eq!(blocks.iter().collect::<std::collections::BTreeSet<_>>().len(),3);
        sleep(Duration::from_secs(10)).await;
        for running in nodes.iter().flatten(){
            running.healthy();
            let chain=running.node.chain_store().unwrap();
            let view=chain.store().finalized_state(chain.genesis(),chain.rules()).unwrap();
            assert_value_conserved(&view);
        }
        let isolated_height=nodes[2].as_ref().unwrap().node.head().unwrap().height();
        assert!(isolated_height<=before_partition+1,
            "an isolated3/10 signer advanced past the bounded pre-partition in-flight cut");
        assert!(isolated_height>=isolated_before);
        mesh.isolate(2,false);
        authenticated(&nodes).await;
        let execution_deadline=Instant::now()+PHASE_TIMEOUT;
        loop {
            for running in nodes.iter().flatten(){running.healthy();}
            if nodes.iter().flatten().all(|running|{
                let chain=running.node.chain_store().unwrap();
                transactions.iter().all(|transaction|chain.store()
                    .finalized_transaction_location(transaction.transaction_id()).unwrap().is_some())
            }){break;}
            assert!(Instant::now()<execution_deadline,"conflicting WAN work did not converge after reconnect");
            sleep(Duration::from_millis(100)).await;
        }
        let executed=max_height(&nodes);
        checkpoint(&nodes,&[0,1,2],executed,&fixture.committee).await;
        let expected=outcomes(&nodes[0].as_ref().unwrap().node,&transactions);
        for running in nodes.iter().flatten(){
            spent_once(&running.node,input,&transactions);
            assert_eq!(outcomes(&running.node,&transactions),expected);
        }
        let rate=fixture.manifest.build().unwrap().0.genesis().operating_work().rate();
        let window=u64::from(rate.target_cut_interval_millis())
            .checked_mul(tenrai_primitives::params::consensus::REGISTRATION_WINDOW_HEIGHTS).unwrap();
        let reward_deadline=Instant::now()+Duration::from_millis(window*2)+PHASE_TIMEOUT;
        loop {
            for running in nodes.iter().flatten(){running.healthy();}
            if nodes.iter().flatten().all(|running|{
                let chain=running.node.chain_store().unwrap();
                blocks.iter().all(|block|chain.store().paid_work_reward(*block).unwrap().is_some())
            }){break;}
            assert!(Instant::now()<reward_deadline,"WAN work rewards did not mature under the unchanged protocol window");
            sleep(Duration::from_millis(100)).await;
        }
        // Losing the 4/10 anchor leaves 3+3 below the unchanged quorum. No side may
        // certify beyond a cut whose signatures were already in flight at partition.
        let before_anchor_loss=max_height(&nodes);
        mesh.isolate(0,true);
        sleep(Duration::from_secs(10)).await;
        for running in nodes.iter().flatten(){running.healthy();}
        assert!(max_height(&nodes)<=before_anchor_loss+1,
            "the4/10 versus3+3 partition certified beyond its in-flight cut");
        mesh.isolate(0,false);
        checkpoint(&nodes,&[0,1,2],before_anchor_loss+3,&fixture.committee).await;
        let stable_height=quiet(&mut nodes).await;
        let stable=nodes[0].as_ref().unwrap().node.head().unwrap();
        let replay_cut=nodes[0].as_ref().unwrap().node.cuts_from(executed,1).unwrap().remove(0);
        for running in nodes.iter().flatten(){
            for transaction in &transactions {
                assert!(running.node.submit_transaction_bytes(&transaction.canonical_bytes()).is_err(),
                    "a replayed spent-input transaction entered the mempool");
            }
            for work in [&first,&rival,&copy]{
                assert!(!matches!(running.node.submit_live_work(work.header.clone(),work.body.clone()),
                    Ok(Acceptance::Accepted)),"replayed work was accepted as new money");
            }
            assert_eq!(running.node.submit_cut(replay_cut.clone()).unwrap(),Acceptance::Known);
            assert_eq!(running.node.head().unwrap(),stable);
            spent_once(&running.node,input,&transactions);
            fee_once(&running.node,stable_height,&blocks,&transactions,expected_fee);
            assert_eq!(outcomes(&running.node,&transactions),expected);
        }
        for running in &mut nodes{running.take().unwrap().stop().await;}
        for (index,slot) in nodes.iter_mut().enumerate().take(3){
            let host=fixture.reopen_after_stop(index).await;
            assert_eq!(host.head().unwrap(),stable,"restart changed a committed root");
            spent_once(&host,input,&transactions);
            fee_once(&host,stable_height,&blocks,&transactions,expected_fee);
            let rules=host.chain_store().unwrap().rules();
            *slot=Some(fixture.run_on(index,host,rules));
        }
        checkpoint(&nodes,&[0,1,2],stable_height+2,&fixture.committee).await;
        for running in nodes.iter().flatten(){
            spent_once(&running.node,input,&transactions);
            fee_once(&running.node,stable_height+2,&blocks,&transactions,expected_fee);
            assert_eq!(outcomes(&running.node,&transactions),expected);
        }
        mesh.assert_exercised();
        let transport=mesh.evidence();
        for running in &mut nodes{running.take().unwrap().stop().await;}
        // Exercise the normal exclusive-lock reopen after all real physical owners have drained.
        for index in 0..3{drop(fixture.reopen_after_stop(index).await);}
        mesh.close().await;
        for path in &fixture.paths{std::fs::remove_dir_all(path).unwrap();}
        println!("WAN-conflicting-spends PASS {}",json!({"independent_signers":3,
            "weight_ratio":[4,3,3],"actual_weights_atoms":weights.iter().map(u128::to_string).collect::<Vec<_>>(),
            "quorum_atoms":fixture.committee.quorum_weight().to_string(),"keys_per_engine":1,
            "transport":"TLS and ML-DSA authenticated TCP, public and validator lanes",
            "impairment":"transparent bounded TCP-payload delay/jitter and third-node bidirectional disconnect",
            "third_node_partition_seconds":10,"anchor_partition_seconds":10,"isolated_height":isolated_height,
            "expected_effective_payments":1,"distinct_work_blocks":3,
            "fee_atoms":expected_fee.to_string(),"same_db_restart":true,"proxy":transport}));
    });
}
