use super::*;
#[derive(Default)]
struct Sink {
    resets: usize,
    rows: BTreeMap<OutPointDto, UtxoRecord>,
    writes: usize,
}
impl super::super::OutputSink for Sink {
    fn reset(&mut self) -> Result<(), AddressOutputsError> {
        self.resets += 1;
        self.rows.clear();
        Ok(())
    }
    fn put(&mut self, row: &UtxoRecord) -> Result<(), AddressOutputsError> {
        self.rows.insert(row.outpoint, row.clone());
        self.writes += 1;
        Ok(())
    }
    fn remove(&mut self, point: &OutPointDto) -> Result<(), AddressOutputsError> {
        self.rows.remove(point);
        Ok(())
    }
}
#[tokio::test]
async fn streamed_current_outputs_survive_world_latency_and_same_cut_receipt_spend() {
    let fake = Fake::new(20_000, 3, 40, 60);
    let (mut sink, mut budget) = (Sink::default(), 1_000_000);
    let height = super::super::read_into(
        &fake,
        &fake.address(),
        fake.lock(),
        Network::Development,
        &mut sink,
        &mut budget,
    )
    .await
    .unwrap();
    let chain = fake.chain.lock().unwrap();
    assert_eq!(height, chain.height);
    assert_eq!(sink.rows, chain.outputs);
    assert!(chain.height > 20);
}
#[tokio::test]
async fn a_stop_ends_a_walk_and_a_history_range_before_their_next_page() {
    let fake = Fake::new(3000, 0, 0, 0);
    let (mut sink, mut budget) = (Sink::default(), 1_000_000);
    crate::stop::STOP_FOR_TEST.with(|stop| stop.set(true));
    let walked = super::super::read_into(
        &fake,
        &fake.address(),
        fake.lock(),
        Network::Development,
        &mut sink,
        &mut budget,
    )
    .await;
    let first = sink.rows.len();
    let ranged =
        super::super::advance_into(&fake, &fake.address(), 0, 1, &mut sink, &mut budget).await;
    crate::stop::STOP_FOR_TEST.with(|stop| stop.set(false));
    assert!(
        matches!(walked, Err(AddressOutputsError::Stopped)),
        "{walked:?}"
    );
    assert!(
        matches!(ranged, Err(AddressOutputsError::Stopped)),
        "{ranged:?}"
    );
    assert!(
        first > 0 && first <= usize::from(MAX_UTXO_PAGE_LIMIT),
        "only the first page"
    );
    assert_eq!(sink.rows.len(), first, "nothing after the stop");
    assert_eq!(sink.resets, 1);
}
#[tokio::test]
async fn streamed_history_is_not_limited_to_the_old_sixty_four_page_vector() {
    let mut fake = Fake::new(3000, 0, 0, 0);
    fake.storm = 20_000;
    let (mut sink, mut budget) = (Sink::default(), 1_000_000);
    let height = super::super::read_into(
        &fake,
        &fake.address(),
        fake.lock(),
        Network::Development,
        &mut sink,
        &mut budget,
    )
    .await
    .unwrap();
    let chain = fake.chain.lock().unwrap();
    assert_eq!(height, chain.height);
    assert_eq!(sink.rows, chain.outputs);
    assert!(chain.events.len() > MAX_CATCH_UP_PAGES * 256);
}
struct Gap(Fake);
impl OutputSource for Gap {
    async fn page(
        &self,
        address: &str,
        cursor: Option<&str>,
        limit: u16,
    ) -> Result<UtxoPage, ServiceError> {
        self.0.page(address, cursor, limit).await
    }
    async fn moving_page(
        &self,
        address: &str,
        after: Option<&str>,
        limit: u16,
    ) -> Result<UtxoPage, ServiceError> {
        self.0.moving_page(address, after, limit).await
    }
    async fn events_range(
        &self,
        address: &str,
        after: u64,
        target: u64,
        cursor: Option<&str>,
        limit: u16,
    ) -> Result<AddressHistoryPage, ServiceError> {
        let mut page = self
            .0
            .events_range(address, after, target, cursor, limit)
            .await?;
        page.history_from = 1000;
        Ok(page)
    }
    async fn events(
        &self,
        address: &str,
        cursor: Option<&str>,
        limit: u16,
    ) -> Result<AddressHistoryPage, ServiceError> {
        let mut page = self.0.events(address, cursor, limit).await?;
        page.history_from = 1000;
        Ok(page)
    }
}
#[tokio::test]
async fn a_history_gap_or_explicit_work_budget_never_publishes_a_complete_scan() {
    let fake = Gap(Fake::new(3000, 1, 0, 0));
    let (mut sink, mut budget) = (Sink::default(), 100);
    assert!(matches!(
        super::super::read_into(
            &fake,
            &fake.0.address(),
            fake.0.lock(),
            Network::Development,
            &mut sink,
            &mut budget
        )
        .await,
        Err(AddressOutputsError::HistoryGap)
    ));
    let mut fake = Fake::new(3000, 0, 0, 0);
    fake.storm = 100;
    let mut budget = 1;
    assert!(matches!(
        super::super::read_into(
            &fake,
            &fake.address(),
            fake.lock(),
            Network::Development,
            &mut sink,
            &mut budget
        )
        .await,
        Err(AddressOutputsError::Budget)
    ));
}

#[tokio::test]
async fn a_cut_on_every_utxo_and_history_request_terminates_at_one_finite_target() {
    let mut fake = Fake::new(20_000, 1, 40, 60);
    fake.advance_on_history = true;
    let (mut sink, mut budget) = (Sink::default(), 1_000_000);
    let target = super::super::read_into(
        &fake,
        &fake.address(),
        fake.lock(),
        Network::Development,
        &mut sink,
        &mut budget,
    )
    .await
    .unwrap();
    let chain = fake.chain.lock().unwrap();
    assert_eq!(sink.rows, chain.at(target));
    assert!(
        target < chain.height,
        "history responses keep advancing while the selected range stays fixed"
    );
    assert!(
        fake.reads.load(Ordering::SeqCst) < 1000,
        "live keyset progress does not retry the same409cursor"
    );
}

// One pass exceeds the arrivals while two cannot: 256,000 / 3,000 > 50 > 256,000 / 6,000.
#[tokio::test]
async fn three_second_wan_pages_keep_up_with_fifty_rewards_per_second_without_a_second_pass() {
    let mut fake = Fake::new(4_000, 0, 125, 0);
    fake.request_millis = 3_000;
    fake.advance_on_history = true;
    let (mut sink, mut budget) = (Sink::default(), 1_000_000);
    let target = super::super::read_into(
        &fake,
        &fake.address(),
        fake.lock(),
        Network::Development,
        &mut sink,
        &mut budget,
    )
    .await
    .unwrap();
    let chain = fake.chain.lock().unwrap();
    assert_eq!(sink.rows, chain.at(target));
    assert_eq!(sink.resets, 1);
    assert!(
        fake.reads.load(Ordering::SeqCst) < 100,
        "base keys keep progressing instead of repeated full scans"
    );
    assert!(
        fake.elapsed_millis.load(Ordering::SeqCst) > 10_000,
        "virtual WAN time advances on every RPC"
    );
}
