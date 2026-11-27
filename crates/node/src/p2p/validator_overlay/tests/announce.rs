use super::*;
use crate::p2p::{
    node_auth::NodeAuthenticator,
    validator_address::{test_committee, unix_now},
};
use libp2p::PeerId;
use tenrai_auth::MlDsa65KeygenSeed;

const VALIDATOR: Hash384 = Hash384([0x71; 48]);

struct Setup {
    node: NodeHost,
    path: PathBuf,
    signer: Arc<NodeAuthenticator>,
    chain_id: Hash384,
}

fn setup(label: &str) -> Setup {
    let path = crate::chain::engine::tests::directory(label);
    let node = crate::p2p::swarm_socket_tests::open(&path);
    let signer = Arc::new(NodeAuthenticator::new(MlDsa65KeygenSeed::from_bytes(
        [0x72; 32],
    )));
    let chain_id = node.chain_id().unwrap();
    node.validator_addresses().set_committee(&test_committee(
        chain_id,
        &[(VALIDATOR, signer.identity_id(), PeerId::random())],
    ));
    Setup {
        node,
        path,
        signer,
        chain_id,
    }
}

impl Setup {
    fn announcer(&self) -> Announcer {
        Announcer::new(Arc::clone(&self.signer), self.chain_id, Some(&self.path))
    }

    fn held(&self) -> Option<Arc<AddressRecord>> {
        self.node.validator_addresses().record(&VALIDATOR)
    }

    fn finish(self) {
        drop(self.node);
        let _ = std::fs::remove_dir_all(self.path);
    }
}

fn circuit() -> Multiaddr {
    format!(
        "/ip4/203.0.113.40/tcp/28700/p2p/{}/p2p-circuit",
        PeerId::random()
    )
    .parse()
    .unwrap()
}

#[test]
fn changed_addresses_are_announced_once_they_settle() {
    let setup = setup("announce-settle");
    let mut announcer = setup.announcer();
    let (start, unix) = (Instant::now(), unix_now());
    let addresses = vec![circuit()];

    announcer.tick(&setup.node, Some(VALIDATOR), Vec::new(), start, unix);
    assert!(setup.held().is_none(), "nothing to announce yet");
    announcer.tick(&setup.node, Some(VALIDATOR), addresses.clone(), start, unix);
    assert!(setup.held().is_none(), "a change settles first");

    announcer.tick(
        &setup.node,
        Some(VALIDATOR),
        addresses.clone(),
        start + SETTLE,
        unix,
    );
    let record = setup.held().expect("the settled change is announced");
    assert_eq!(record.addresses(), addresses.as_slice());
    assert!(record.signature_is_valid());

    announcer.tick(
        &setup.node,
        Some(VALIDATOR),
        addresses.clone(),
        start + 2 * SETTLE,
        unix + 60,
    );
    assert_eq!(setup.held().unwrap().sequence(), record.sequence());
    announcer.tick(
        &setup.node,
        Some(VALIDATOR),
        addresses,
        start + 3 * SETTLE,
        unix + REFRESH_SECS,
    );
    assert!(setup.held().unwrap().sequence() > record.sequence());
    setup.finish();
}

#[test]
fn a_quick_second_change_is_dated_after_the_record_interval() {
    let setup = setup("announce-interval");
    let mut announcer = setup.announcer();
    let (start, unix) = (Instant::now(), unix_now());
    announcer.tick(&setup.node, Some(VALIDATOR), vec![circuit()], start, unix);
    announcer.tick(
        &setup.node,
        Some(VALIDATOR),
        vec![circuit()],
        start + SETTLE,
        unix,
    );
    let first = setup.held().unwrap();

    let changed = vec![circuit(), circuit()];
    announcer.tick(
        &setup.node,
        Some(VALIDATOR),
        changed.clone(),
        start + SETTLE,
        unix + 1,
    );
    announcer.tick(
        &setup.node,
        Some(VALIDATOR),
        changed.clone(),
        start + 2 * SETTLE,
        unix + 3,
    );

    let second = setup.held().unwrap();
    assert_eq!(second.addresses(), changed.as_slice());
    assert_eq!(
        second.issued_at(),
        first.issued_at() + MIN_RECORD_INTERVAL_SECS
    );
    setup.finish();
}

#[test]
fn a_restarted_validator_outranks_its_earlier_record_even_with_its_clock_behind() {
    let setup = setup("announce-restart");
    let (start, unix) = (Instant::now(), unix_now());
    let mut before = setup.announcer();
    before.tick(&setup.node, Some(VALIDATOR), vec![circuit()], start, unix);
    before.tick(
        &setup.node,
        Some(VALIDATOR),
        vec![circuit()],
        start + SETTLE,
        unix,
    );
    let first = setup.held().unwrap();

    let fresh = self::setup("announce-restart-fresh");
    let mut after = setup.announcer();
    let moved = vec![circuit()];
    after.tick(
        &fresh.node,
        Some(VALIDATOR),
        moved.clone(),
        start,
        unix - 100,
    );
    after.tick(
        &fresh.node,
        Some(VALIDATOR),
        moved.clone(),
        start + SETTLE,
        unix - 100,
    );

    let second = fresh.held().expect("the fresh node holds the new record");
    assert!(second.sequence() > first.sequence());
    assert_eq!(second.addresses(), moved.as_slice());
    fresh.finish();
    setup.finish();
}
