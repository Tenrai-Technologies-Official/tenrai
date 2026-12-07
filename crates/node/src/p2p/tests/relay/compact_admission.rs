use crate::chain::engine::EngineLock;
use crate::chain::engine::tests::{TEST_MINER_TAG, directory};
use crate::chain::engine::{CutEngine, CutEngineError};
use crate::chain::follow::RawWorkPayload;
use crate::chain::restart_tests::{
    FundedManifest, funded_manifest, reopen_with_manifest, signed_payment,
};
use crate::chain::work_pool::WorkPoolError;
use crate::p2p::compact_work::{CompactWork, LiveWork};
use crate::p2p::host::{Acceptance, LiveWorkAdmission, NodeHost, is_peer_misconduct};
use std::path::PathBuf;
use std::sync::Arc;
use tenrai_primitives::SpendLock;
use tenrai_traidag::transaction::SPEND_CONTEXT;
use tenrai_traidag::{
    ParentSet, RewardLock, TenQError, WireTransaction, Witness, WorkBody, WorkBodyLimits,
    WorkHeader, WorkRegistrationError, tag_extranonce,
};

pub(crate) struct Node {
    engine: CutEngine,
    fixture: FundedManifest,
    pub(crate) path: PathBuf,
}

impl Node {
    pub(crate) fn funded(label: &str) -> Self {
        let fixture = funded_manifest();
        let path = directory(label);
        let mut engine = reopen_with_manifest(&path, &fixture.manifest).unwrap();
        engine.advance().unwrap();
        Self {
            engine,
            fixture,
            path,
        }
    }

    /// A second node on the same chain, copied while neither store is open.
    pub(crate) fn twin(self, label: &str) -> (Self, Self) {
        let Self { engine, path, .. } = self;
        drop(engine);
        let copy = directory(label);
        crate::p2p::swarm_socket_tests::copy_store(&path, &copy);
        let open = |path: PathBuf| {
            let fixture = funded_manifest();
            let engine = reopen_with_manifest(&path, &fixture.manifest).unwrap();
            Self {
                engine,
                fixture,
                path,
            }
        };
        (open(path), open(copy))
    }

    fn limits(&self) -> WorkBodyLimits {
        self.engine
            .chain()
            .rules()
            .genesis()
            .execution_rules()
            .work_body()
    }

    pub(crate) fn payment(&self) -> WireTransaction {
        signed_payment(
            &self.engine,
            self.fixture.outpoint,
            self.fixture.amount,
            &self.fixture.owner,
        )
    }

    /// The same payment with another valid signature: one transaction ID, another witness ID.
    fn resigned(&self, payment: &WireTransaction) -> WireTransaction {
        let owner = &self.fixture.owner;
        let lock = SpendLock::for_mldsa65(owner.public_key().as_bytes());
        let message = payment
            .body()
            .spend_message(0, self.fixture.amount, lock)
            .unwrap();
        let signature = owner
            .sign(message.as_bytes(), SPEND_CONTEXT, [0x3d; 32])
            .unwrap();
        WireTransaction::new(
            payment.body().clone(),
            vec![Witness::inline(
                owner.public_key().to_bytes(),
                signature.to_bytes(),
            )],
            self.limits().transaction_limits,
        )
        .unwrap()
    }

    pub(crate) fn pool(&mut self, transaction: &WireTransaction) {
        self.engine
            .admit_transaction_bytes(&transaction.canonical_bytes())
            .unwrap();
    }

    /// A block that meets the target and is held nowhere yet, as a peer mines it.
    pub(crate) fn peer_block(&mut self, transactions: Vec<WireTransaction>) -> RawWorkPayload {
        let body = WorkBody::new(
            ParentSet::new(Vec::new()).unwrap(),
            transactions,
            self.limits(),
        )
        .unwrap();
        for nonce in 0_u32..4_096 {
            let header = self.header(&body, nonce);
            match self.engine.prepare_live_work(header.clone(), body.clone()) {
                Ok(_) => return RawWorkPayload { header, body },
                Err(CutEngineError::Pool(WorkPoolError::Registration(_))) => {}
                Err(error) => panic!("unexpected work admission error: {error}"),
            }
        }
        panic!("no nonce met the development target within the probe budget");
    }

    /// A header for `body` whose proof of work misses the target.
    fn forged_header(&mut self, body: &WorkBody) -> WorkHeader {
        for nonce in 0_u32..4_096 {
            let header = self.header(body, nonce);
            let (cache, anchor) = self.engine.prepare_live_header(&header).unwrap();
            if cache.verify(&header, anchor) == Err(TenQError::TargetNotMet) {
                return header;
            }
        }
        panic!("most nonces miss the target");
    }

    fn header(&self, body: &WorkBody, nonce: u32) -> WorkHeader {
        let anchor = self.engine.work_anchor().expect("a cut is installed");
        let rules = self.engine.chain().rules().genesis().execution_rules();
        let mut nonce_bytes = [0_u8; 32];
        nonce_bytes[..4].copy_from_slice(&nonce.to_be_bytes());
        WorkHeader::new(
            rules.chain_id(),
            anchor.work_ref(),
            body.parents_root(),
            body.payload_root(),
            u32::try_from(body.encode().len()).unwrap(),
            rules.work_mass().payload_mass(body).unwrap(),
            RewardLock::key_mldsa65([0x71; 40]).unwrap(),
            nonce_bytes,
            tag_extranonce(TEST_MINER_TAG, [0x33; 32]).unwrap(),
        )
        .unwrap()
    }

    pub(crate) fn host(
        self,
    ) -> (
        NodeHost,
        Arc<EngineLock<CutEngine>>,
        PathBuf,
        WorkBodyLimits,
    ) {
        let limits = self.limits();
        let shared = Arc::new(EngineLock::new(self.engine));
        (
            NodeHost::new(Arc::clone(&shared)),
            shared,
            self.path,
            limits,
        )
    }
}

fn close(host: NodeHost, shared: Arc<EngineLock<CutEngine>>, path: PathBuf) {
    drop((host, shared));
    let _ = std::fs::remove_dir_all(&path);
}

#[test]
fn a_compact_block_is_rebuilt_from_the_mempool_and_admitted() {
    let mut node = Node::funded("compact-from-mempool");
    let payment = node.payment();
    node.pool(&payment);
    let block = node.peer_block(vec![payment]);
    let (host, shared, path, _) = node.host();

    assert!(matches!(
        host.try_submit_live_work(CompactWork::of(&block).into()),
        LiveWorkAdmission::Accepted(Acceptance::Accepted)
    ));
    let held = shared.read().unwrap();
    let admitted = held.pool().get(block.header.block_id()).expect("held");
    assert_eq!(admitted.body.encode(), block.body.encode());
    drop(held);
    close(host, shared, path);
}

#[test]
fn a_missing_transaction_comes_from_the_sender_and_the_block_is_checked_in_full() {
    let mut node = Node::funded("compact-missing");
    let payment = node.payment();
    let block = node.peer_block(vec![payment.clone()]);
    let (host, shared, path, limits) = node.host();

    let LiveWorkAdmission::Incomplete(partial) =
        host.try_submit_live_work(CompactWork::of(&block).into())
    else {
        panic!("the mempool does not hold the payment");
    };
    assert_eq!(partial.missing(), vec![0]);
    assert!(
        shared
            .read()
            .unwrap()
            .pool()
            .get(block.header.block_id())
            .is_none(),
        "nothing is held before the block is whole"
    );

    let rebuilt = partial
        .complete_with(&[payment.canonical_bytes()], limits)
        .unwrap();
    assert!(matches!(
        host.try_submit_live_work(LiveWork::Full(rebuilt)),
        LiveWorkAdmission::Accepted(Acceptance::Accepted)
    ));
    close(host, shared, path);
}

#[test]
fn the_block_keeps_its_own_signatures_over_a_resigned_mempool_copy() {
    let mut node = Node::funded("compact-resigned");
    let payment = node.payment();
    let resigned = node.resigned(&payment);
    assert_eq!(resigned.transaction_id(), payment.transaction_id());
    assert_ne!(resigned.witness_id(), payment.witness_id());
    node.pool(&resigned);
    let block = node.peer_block(vec![payment.clone()]);
    let (host, shared, path, limits) = node.host();

    let LiveWorkAdmission::Incomplete(partial) =
        host.try_submit_live_work(CompactWork::of(&block).into())
    else {
        panic!("a copy with other signatures is not the block's transaction");
    };
    assert!(
        partial
            .clone()
            .complete_with(&[resigned.canonical_bytes()], limits)
            .is_err(),
        "the pooled copy cannot stand in for the block's own"
    );
    let rebuilt = partial
        .complete_with(&[payment.canonical_bytes()], limits)
        .unwrap();
    assert!(matches!(
        host.try_submit_live_work(LiveWork::Full(rebuilt)),
        LiveWorkAdmission::Accepted(Acceptance::Accepted)
    ));
    let held = shared.read().unwrap();
    let admitted = held.pool().get(block.header.block_id()).expect("held");
    assert_eq!(
        admitted.body.transactions()[0].witness_id(),
        payment.witness_id()
    );
    drop(held);
    close(host, shared, path);
}

#[test]
fn a_compact_block_without_valid_proof_of_work_asks_for_nothing() {
    let mut node = Node::funded("compact-forged");
    let payment = node.payment();
    let body = WorkBody::new(
        ParentSet::new(Vec::new()).unwrap(),
        vec![payment],
        node.limits(),
    )
    .unwrap();
    let forged = CompactWork::of(&RawWorkPayload {
        header: node.forged_header(&body),
        body,
    });
    assert_eq!(forged.check(), Ok(()));
    let (host, shared, path, _) = node.host();

    let LiveWorkAdmission::Rejected(error) = host.try_submit_live_work(forged.into()) else {
        panic!("a forged header is refused before any transaction is asked for");
    };
    assert!(is_peer_misconduct(&error), "{error}");
    close(host, shared, path);
}

#[test]
fn a_compact_block_for_another_chain_asks_for_nothing() {
    let node = Node::funded("compact-foreign-chain");
    let body = WorkBody::new(
        ParentSet::new(Vec::new()).unwrap(),
        vec![node.payment()],
        node.limits(),
    )
    .unwrap();
    let mut encoded = node.header(&body, 0).encode();
    encoded[0] ^= 1;
    let compact = CompactWork::of(&RawWorkPayload {
        header: WorkHeader::from_bytes(&encoded).unwrap(),
        body,
    });
    assert_eq!(compact.check(), Ok(()));
    let (host, shared, path, _) = node.host();

    let LiveWorkAdmission::Rejected(error) = host.try_submit_live_work(compact.into()) else {
        panic!("a foreign-chain header must not cause transaction downloads");
    };
    assert!(is_peer_misconduct(&error), "{error}");
    assert!(matches!(
        error,
        crate::p2p::host::HostError::Engine(CutEngineError::Pool(WorkPoolError::TenQ(
            TenQError::CacheContextMismatch
        )))
    ));
    close(host, shared, path);
}

#[test]
fn invalid_live_proof_is_rejected_without_waiting_for_the_engine_write_lock() {
    let mut node = Node::funded("raw-forged-read-lock");
    let body = WorkBody::new(
        ParentSet::new(Vec::new()).unwrap(),
        vec![node.payment()],
        node.limits(),
    )
    .unwrap();
    let raw = RawWorkPayload {
        header: node.forged_header(&body),
        body,
    };
    let (host, shared, path, _) = node.host();
    let held = shared.read().unwrap();

    let result = host.try_submit_live_work(LiveWork::Full(raw));
    drop(held);
    let LiveWorkAdmission::Rejected(error) = result else {
        panic!("invalid proof must be rejected before taking the engine write lock");
    };
    assert!(is_peer_misconduct(&error), "{error}");
    assert!(matches!(
        error,
        crate::p2p::host::HostError::Work(WorkPoolError::Registration(
            WorkRegistrationError::TenQ(TenQError::TargetNotMet)
        ))
    ));
    close(host, shared, path);
}

#[test]
fn invalid_mined_proof_is_rejected_without_waiting_for_the_engine_write_lock() {
    let mut node = Node::funded("mined-forged-read-lock");
    let body = WorkBody::new(
        ParentSet::new(Vec::new()).unwrap(),
        vec![node.payment()],
        node.limits(),
    )
    .unwrap();
    let header = node.forged_header(&body);
    let (host, shared, path, _) = node.host();
    let held = shared.read().unwrap();
    let deadline = std::time::Instant::now() + std::time::Duration::from_millis(100);

    let result = host.submit_mined_work(header, body, deadline);
    drop(held);
    assert!(matches!(
        result,
        Err(crate::p2p::host::HostError::Work(WorkPoolError::TenQ(
            TenQError::TargetNotMet
        )))
    ));
    close(host, shared, path);
}
