use super::mesh_tests::{
    PHASE_TIMEOUT, Validator, cleanup, connected, drive, drive_for, publish, routed, run, seed,
    start,
};
use super::transport_tests::overlay_swarm;
use super::*;
use libp2p::swarm::ConnectionId;

/// A new public address: packets to the old one get lost, so the validator's connections go
/// silent, and it comes back from a new socket with the same keys. Nobody changes a setting.
/// The old swarm is returned and must stay alive, unpolled, for its connections to stay silent.
fn readdress(validators: &mut [Validator], index: usize) -> Swarm<Behaviour> {
    let validator = &mut validators[index];
    let rules = validator.node.rules().expect("the test rules");
    let chain_id = validator.node.chain_id().expect("the test chain ID");
    let fresh = overlay_swarm(
        validator.host.clone(),
        chain_id,
        rules.genesis().into(),
        seed(index),
        Arc::clone(&validator.state.gate),
    );
    let silent = std::mem::replace(&mut validator.swarm, fresh);
    let peers = validator.state.sessions.keys().copied().collect::<Vec<_>>();
    for peer in peers {
        remove_peer(&mut validator.state, peer);
    }
    validator.state.dial_backoff.clear();
    validator.state.missing_since.clear();
    silent
}

fn link(validators: &[Validator], at: usize, to: usize) -> Option<ConnectionId> {
    validators[at]
        .state
        .sessions
        .get(&validators[to].peer)
        .map(|session| session.connection)
}

#[test]
fn the_highest_closed_validator_rejoins_from_a_new_address_on_its_own() {
    run(async {
        let open = vec![0, 1];
        let mut validators = start(&open, &vec![open.clone(); 4]).await;
        let meshed = drive(&mut validators, |validators| {
            connected(validators, 0, 3)
                && connected(validators, 1, 3)
                && routed(validators, 2, 0, 3)
                && routed(validators, 3, 0, 2)
        })
        .await;
        assert!(
            meshed,
            "the open validators forward between the closed ones"
        );
        let before = [link(&validators, 0, 3), link(&validators, 1, 3)];

        let silent = readdress(&mut validators, 3);
        let rejoined = drive(&mut validators, |validators| {
            [link(validators, 0, 3), link(validators, 1, 3)]
                .iter()
                .zip(&before)
                .all(|(now, old)| now.is_some() && now != old)
                && routed(validators, 2, 0, 3)
                && routed(validators, 3, 0, 2)
        })
        .await;
        assert!(
            rejoined,
            "both open validators took the new connections over the silent ones"
        );

        let forward = publish(&mut validators, 3, 7);
        let back = publish(&mut validators, 2, 8);
        let delivered = drive(&mut validators, |validators| {
            validators[2].received.contains(&forward)
                && validators[0].received.contains(&forward)
                && validators[3].received.contains(&back)
        })
        .await;
        assert!(delivered, "votes flow again in both directions");
        drop(silent);
        cleanup(validators);
    });
}

/// Who is connected to whom and who forwards what for whom, for failed assertions.
fn describe(validators: &[Validator]) -> String {
    let count = validators.len();
    let mut text = String::new();
    for at in 0..count {
        let peers = (0..count)
            .filter(|&to| to != at && connected(validators, at, to))
            .collect::<Vec<_>>();
        text.push_str(&format!("{at} connected to {peers:?}; "));
    }
    for via in 0..count {
        for from in 0..count {
            for to in 0..count {
                if from != to && from != via && to != via && routed(validators, from, via, to) {
                    text.push_str(&format!("{via} forwards {from}->{to}; "));
                }
            }
        }
    }
    text
}

#[test]
fn an_open_validator_whose_route_went_stale_is_still_heard() {
    run(async {
        let open = vec![0, 1];
        let mut validators = start(&open, &vec![open.clone(); 4]).await;
        let meshed = drive(&mut validators, |validators| {
            [(0, 1), (0, 2), (0, 3), (1, 2), (1, 3)]
                .into_iter()
                .all(|(left, right)| connected(validators, left, right))
        })
        .await;
        assert!(meshed, "everyone reaches both open validators");
        let before = link(&validators, 0, 1);

        // Validator 1 has the higher peer ID and stops answering on all routes.
        // The other validators detect the loss on a failed ping or request.
        let silent = readdress(&mut validators, 1);
        let converged = drive_for(&mut validators, PHASE_TIMEOUT * 3, |validators| {
            link(validators, 0, 1).is_some_and(|now| Some(now) != before)
                && [2, 3].into_iter().all(|closed| {
                    routed(validators, 1, 0, closed) && routed(validators, closed, 0, 1)
                })
        })
        .await;
        assert!(
            converged,
            "the moved validator is reached through the other open one: {}",
            describe(&validators)
        );

        let from_moved = publish(&mut validators, 1, 9);
        let to_moved = publish(&mut validators, 3, 10);
        let delivered = drive(&mut validators, |validators| {
            [0, 2, 3]
                .into_iter()
                .all(|index| validators[index].received.contains(&from_moved))
                && validators[1].received.contains(&to_moved)
        })
        .await;
        assert!(
            delivered,
            "votes flow both ways after the move: {}",
            describe(&validators)
        );
        drop(silent);
        cleanup(validators);
    });
}
