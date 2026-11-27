use super::*;

#[test]
fn public_profiles_issue_one_template_per_work_slot() {
    assert_eq!(
        allocation_interval(Network::Mainnet),
        Duration::from_millis(20)
    );
    assert_eq!(
        allocation_interval(Network::Testnet100),
        Duration::from_millis(10)
    );
}

#[test]
fn public_profiles_cover_each_cut_at_their_work_rate() {
    let mainnet = operating_work(Network::Mainnet).rate();
    let testnet100 = operating_work(Network::Testnet100).rate();
    assert_eq!(
        u64::from(mainnet.work_blocks_per_second())
            * u64::from(mainnet.target_cut_interval_millis())
            / 1_000,
        125
    );
    assert_eq!(
        u64::from(testnet100.work_blocks_per_second())
            * u64::from(testnet100.target_cut_interval_millis())
            / 1_000,
        150
    );
}

#[test]
fn cancelled_requests_do_not_reach_the_node() {
    let (reply, response) = oneshot::channel();
    drop(response);
    let mut pending = VecDeque::from([queued_request(reply)]);
    assert!(next_live_request(&mut pending).is_none());
}

#[test]
fn template_requests_apply_backpressure_before_node_work() {
    let (sender, _receiver) = mpsc::channel(TEMPLATE_QUEUE_CAPACITY);
    let mut responses = Vec::with_capacity(TEMPLATE_QUEUE_CAPACITY);
    for _ in 0..TEMPLATE_QUEUE_CAPACITY {
        let (reply, response) = oneshot::channel();
        assert!(sender.try_send(queued_request(reply)).is_ok());
        responses.push(response);
    }
    let (reply, _response) = oneshot::channel();
    assert!(matches!(
        sender.try_send(queued_request(reply)),
        Err(mpsc::error::TrySendError::Full(_))
    ));
    drop(responses);
}

fn queued_request(reply: oneshot::Sender<std::result::Result<Job, String>>) -> TemplateRequest {
    TemplateRequest {
        reply,
        _slot: Arc::new(Semaphore::new(1)).try_acquire_owned().unwrap(),
    }
}

fn allocator_queue() -> (TemplateAllocator, mpsc::Receiver<TemplateRequest>) {
    let (requests, receiver) = mpsc::channel(TEMPLATE_QUEUE_CAPACITY);
    let (_, status) = watch::channel(AllocatorStatus::Running);
    (
        TemplateAllocator {
            requests,
            request_slots: Arc::new(Semaphore::new(TEMPLATE_QUEUE_CAPACITY)),
            latest: Arc::new(RwLock::new(None)),
            filler: Filler::default(),
            registration_height: Arc::new(AtomicU64::new(1)),
            status,
        },
        receiver,
    )
}

#[test]
fn draining_the_template_channel_does_not_remove_backpressure() {
    let (allocator, mut channel) = allocator_queue();
    let mut pending = VecDeque::new();
    let mut clients = Vec::new();
    for _ in 0..TEMPLATE_QUEUE_CAPACITY {
        clients.push(allocator.request().unwrap());
        pending.push_back(channel.try_recv().unwrap());
    }
    assert!(
        channel.is_empty(),
        "the worker already drained the bounded channel"
    );
    assert!(
        allocator.request().is_err(),
        "pending node work still owns every slot, even through a node outage"
    );
    let active = pending.pop_front().unwrap();
    assert!(
        allocator.request().is_err(),
        "active node work owns its slot too"
    );
    drop(active);
    clients.push(allocator.request().unwrap());
    assert!(
        allocator.request().is_err(),
        "only the completed slot is reusable"
    );
}

#[test]
fn cancelled_template_waiters_release_pending_capacity_during_retry_backoff() {
    let (allocator, mut channel) = allocator_queue();
    let mut pending = VecDeque::new();
    let mut clients = Vec::new();
    for _ in 0..TEMPLATE_QUEUE_CAPACITY {
        clients.push(allocator.request().unwrap());
        pending.push_back(channel.try_recv().unwrap());
    }
    drop(clients);
    assert!(
        allocator.request().is_err(),
        "the queue has not swept them yet"
    );
    let retry_at = TokioInstant::now() + NODE_RETRY;
    assert!(next_ready_request(&mut pending, Some(retry_at)).is_none());
    assert!(
        pending.is_empty(),
        "retry backoff must not retain abandoned slots"
    );
    let mut fresh = Vec::new();
    for _ in 0..TEMPLATE_QUEUE_CAPACITY {
        fresh.push(allocator.request().unwrap());
    }
    assert!(allocator.request().is_err());
}
