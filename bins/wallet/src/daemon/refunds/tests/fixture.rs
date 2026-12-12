use super::*;

pub(super) fn point() -> OutPoint {
    OutPoint {
        transaction_id: Hash384([77; 48]),
        output_index: 0,
    }
}
pub(super) fn descriptor(wallet: &Wallet) -> NativeLock {
    NativeLock::Htlc {
        claim: SpendLock::key_mldsa65([44; 40]).unwrap(),
        refund: wallet.lock(),
        hash: native_hash(&[42; 32]),
        refund_height: 2,
    }
}
pub(super) async fn harness(height: u64) -> Harness {
    Harness::with_wallet(|wallet| {
        let lock = descriptor(wallet).lock();
        Proofs::new(height, |_| {
            vec![UtxoRecord::new(point(), 100_000_000, lock, 1, UtxoSource::Regular).unwrap()]
        })
    })
    .await
}
pub(super) fn state(session: Session) -> State {
    let signing = session.wallet.gate();
    let (events, _) = tokio::sync::broadcast::channel(8);
    let (watch, _) = tokio::sync::mpsc::unbounded_channel();
    State {
        session: Arc::new(tokio::sync::Mutex::new(session)),
        events,
        watch,
        token: zeroize::Zeroizing::new("test-only".into()),
        live: std::sync::atomic::AtomicBool::new(false),
        started_at_millis: 0,
        auto: crate::daemon::auto::Auto::refund_fixture(),
        clients: Arc::new(tokio::sync::Semaphore::new(1)),
        poke: tokio::sync::Notify::new(),
        signing,
        refunds: Runtime::new(true),
        private_trust: crate::private_scan::Trust::default(),
        private_prover: None,
        private_accept_unreviewed: false,
        private_scan: tokio::sync::Mutex::new(()),
        status: crate::daemon::StatusCache::default(),
    }
}
pub(super) async fn enroll(
    session: &mut Session,
    operation: &OperationLock,
) -> SignedRefundWatchRecord {
    let descriptor = descriptor(session.wallet.get().unwrap());
    refund_watch::register(
        session,
        operation,
        refund_watch::RegisterParams {
            descriptor_hex: hex::encode(descriptor.canonical_bytes()),
            outpoint: refund_watch::point(&intent(session)),
            key_branch: "receive".into(),
            index: 0,
            max_fee_atoms: "1000000".into(),
        },
    )
    .await
    .unwrap();
    Store::load(session.vault_file()).unwrap().jobs[0].clone()
}
pub(super) fn intent(session: &Session) -> RefundWatchIntent {
    let trust = session.operations_trust().unwrap();
    let profile = trust.rules().at(2);
    RefundWatchIntent {
        network: session.network(),
        genesis_id: trust.verified_anchor().unwrap().head().cut_id(),
        chain_id: session.chain_id(),
        params_hash: profile.params_hash(),
        protocol_version: profile.execution_rules().protocol_version(),
        outpoint: point(),
        descriptor: descriptor(session.wallet.get().unwrap()),
        path: DerivationPath::DEFAULT,
        amount: 100_000_000,
        created_height: 1,
        max_fee: 1_000_000,
        nonce: [66; 32],
    }
}
pub(super) fn checkpoint(
    session: &Session,
    enrolled: &SignedRefundWatchRecord,
    attempt: u8,
    from: u64,
    until: u64,
    destination: Option<SpendLock>,
) -> SignedRefundWatchRecord {
    let intent = enrolled.intent();
    let rules = Rules::from_profile(
        session.operations_trust().unwrap().rules().at(from),
        from - 1,
    )
    .unwrap();
    let coin = NativeCoin {
        outpoint: intent.outpoint,
        amount: intent.amount,
        lock: intent.descriptor.lock(),
        created_height: intent.created_height,
        descriptor: intent.descriptor,
        branch: NativeBranch::Refund,
        preimage: vec![],
        path: intent.path,
    };
    let plan = build_native_sweep(
        &rules,
        &NativeSweepRequest {
            coins: &[coin],
            destination: destination.unwrap_or(intent.destination().unwrap()),
            policy: FeePolicy::PerMass(rules.minimum_fee_per_mass()),
            valid_from: from,
            valid_until: until,
            payload: vec![],
        },
    )
    .unwrap();
    let signed = sign_native_sweep(&rules, &plan, session.wallet.get().unwrap()).unwrap();
    session
        .wallet
        .get()
        .unwrap()
        .authorize_refund_watch(&RefundWatchRecord::Prepared {
            intent: intent.clone(),
            attempt,
            wire: signed.bytes,
        })
        .unwrap()
}
pub(super) fn remember(
    session: &mut Session,
    operation: &OperationLock,
    record: &SignedRefundWatchRecord,
) {
    let mut registry = Store::load(session.vault_file()).unwrap();
    registry.replace(record.clone()).unwrap();
    registry.save(operation).unwrap();
    session
        .remember(
            vec![refund_watch::authority::prepared(record).unwrap()],
            operation,
        )
        .unwrap();
}
