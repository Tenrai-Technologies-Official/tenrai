use super::*;
use std::{
    ops::Bound,
    sync::{
        Mutex,
        atomic::{AtomicU64, AtomicUsize, Ordering},
    },
};
use tenrai_client_api::{ApiVersion, AtomAmount, Hash384Hex, UtxoPageAnchor, UtxoSource};
use tenrai_primitives::{Address, Hash384};

struct Chain {
    address: String,
    lock: SpendLock,
    height: u64,
    outputs: BTreeMap<OutPointDto, UtxoRecord>,
    initial: BTreeMap<OutPointDto, UtxoRecord>,
    events: Vec<AddressEvent>,
    seed: u64,
}

impl Chain {
    fn new(outputs: usize) -> Self {
        let lock = SpendLock::key_mldsa65([7; 40]).unwrap();
        let mut chain = Self {
            address: Address::new(lock).to_text(Network::Development.address_network()),
            lock,
            height: 10,
            outputs: BTreeMap::new(),
            initial: BTreeMap::new(),
            events: Vec::new(),
            seed: 1,
        };
        for _ in 0..outputs {
            let record = chain.fresh(5, false);
            chain.outputs.insert(record.outpoint, record);
        }
        chain.initial = chain.outputs.clone();
        chain
    }
    fn at(&self, height: u64) -> BTreeMap<OutPointDto, UtxoRecord> {
        let mut rows = self.initial.clone();
        let mut events = self
            .events
            .iter()
            .filter(|event| event.finalized_height <= height)
            .cloned()
            .collect::<Vec<_>>();
        events.sort_by_key(|event| {
            (
                event.finalized_height,
                event.kind == AddressEventKind::Spent,
                event.outpoint,
            )
        });
        for event in events {
            match event.kind {
                AddressEventKind::Received => {
                    rows.insert(event.outpoint, received(&event));
                }
                AddressEventKind::Spent => {
                    rows.remove(&event.outpoint);
                }
            }
        }
        rows
    }

    fn next(&mut self) -> u64 {
        self.seed = self.seed.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut value = self.seed;
        value = (value ^ (value >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        value = (value ^ (value >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        value ^ (value >> 31)
    }

    fn fresh(&mut self, height: u64, behind: bool) -> UtxoRecord {
        let mut id = [0_u8; 48];
        for chunk in id.chunks_mut(8) {
            chunk.copy_from_slice(&self.next().to_be_bytes());
        }
        if behind {
            id[0] = 0;
        }
        UtxoRecord {
            outpoint: OutPointDto {
                transaction_id: Hash384Hex::new(Hash384(id)),
                output_index: u32::try_from(self.next() % 4).unwrap(),
            },
            amount: AtomAmount::new(u128::from(self.next() % 1_000_000 + 1)),
            created_finalized_height: height,
            source: UtxoSource::WorkReward,
        }
    }

    fn anchor(&self) -> UtxoPageAnchor {
        let hash = |marker: u64| {
            let mut bytes = [0_u8; 48];
            bytes[..8].copy_from_slice(&marker.to_be_bytes());
            Hash384Hex::new(Hash384(bytes))
        };
        UtxoPageAnchor {
            height: self.height,
            cut_id: hash(self.height),
            state_root: hash(self.height + 1_000_000),
        }
    }

    fn event(kind: AddressEventKind, record: &UtxoRecord, height: u64) -> AddressEvent {
        AddressEvent {
            finalized_height: height,
            kind,
            outpoint: record.outpoint,
            amount: record.amount,
            source: record.source,
            transaction_id: None,
        }
    }

    /// Spends outputs spread over the whole address and receives new ones, `behind` the first
    /// page when asked; one more is received and spent in the same cut.
    fn cut(&mut self, received: usize, spent: usize, behind: bool) {
        self.height += 1;
        let height = self.height;
        for _ in 0..spent.min(self.outputs.len()) {
            let skip = (self.next() % u64::try_from(self.outputs.len()).unwrap()) as usize;
            let outpoint = *self.outputs.keys().nth(skip).unwrap();
            let record = self.outputs.remove(&outpoint).unwrap();
            self.events
                .push(Self::event(AddressEventKind::Spent, &record, height));
        }
        for _ in 0..received {
            let record = self.fresh(height, behind);
            self.events
                .push(Self::event(AddressEventKind::Received, &record, height));
            self.outputs.insert(record.outpoint, record);
        }
        let passing = self.fresh(height, false);
        self.events
            .push(Self::event(AddressEventKind::Spent, &passing, height));
        self.events
            .push(Self::event(AddressEventKind::Received, &passing, height));
    }
}

struct Fake {
    chain: Mutex<Chain>,
    every: usize,
    received: usize,
    spent: usize,
    reads: AtomicUsize,
    back_on_probe: bool,
    advance_on_history: bool,
    request_millis: u64,
    elapsed_millis: AtomicU64,
    storm: usize,
    walked: AtomicUsize,
}

impl Fake {
    fn new(outputs: usize, every: usize, received: usize, spent: usize) -> Self {
        Self {
            chain: Mutex::new(Chain::new(outputs)),
            every,
            received,
            spent,
            reads: AtomicUsize::new(0),
            back_on_probe: false,
            advance_on_history: false,
            request_millis: 0,
            elapsed_millis: AtomicU64::new(0),
            storm: 0,
            walked: AtomicUsize::new(0),
        }
    }

    fn address(&self) -> String {
        self.chain.lock().unwrap().address.clone()
    }

    fn lock(&self) -> SpendLock {
        self.chain.lock().unwrap().lock
    }
}

fn moved() -> ServiceError {
    ServiceError::Refused {
        status: 409,
        message: "the UTXO snapshot advanced; restart the scan".to_owned(),
        authenticated: true,
        retry_after: None,
        reason: None,
    }
}

impl OutputSource for Fake {
    async fn page(
        &self,
        address: &str,
        cursor: Option<&str>,
        limit: u16,
    ) -> Result<UtxoPage, ServiceError> {
        let read = self.reads.fetch_add(1, Ordering::SeqCst) + 1;
        let mut chain = self.chain.lock().unwrap();
        if self.request_millis > 0 {
            let before = self
                .elapsed_millis
                .fetch_add(self.request_millis, Ordering::SeqCst);
            for _ in before / 2500..(before + self.request_millis) / 2500 {
                chain.cut(self.received, self.spent, false);
            }
        } else if self.every > 0 && read.is_multiple_of(self.every) {
            chain.cut(self.received, self.spent, false);
        }
        if self.storm > 0 {
            if cursor.is_none() && limit > 1 {
                self.walked.store(0, Ordering::SeqCst);
            } else if self.walked.fetch_add(1, Ordering::SeqCst) == 0 {
                chain.cut(self.storm, 0, true);
            }
        }
        let mut anchor = chain.anchor();
        let after = match cursor {
            None => None,
            Some(text) if text.len() == 104 => Some(OutPointDto {
                transaction_id: Hash384Hex::new(Hash384::from_hex(&text[..96]).unwrap()),
                output_index: u32::from_str_radix(&text[96..], 16).unwrap(),
            }),
            Some(text) => {
                let cursor =
                    UtxoPageCursor::decode(&UtxoCursor::new(text.to_owned()).unwrap()).unwrap();
                if cursor.anchor() != anchor {
                    return Err(moved());
                }
                Some(cursor.after())
            }
        };
        if self.back_on_probe && cursor.is_none() && limit == 1 {
            anchor.height -= 2;
        }
        let start = after.map_or(Bound::Unbounded, Bound::Excluded);
        let mut utxos = chain
            .outputs
            .range((start, Bound::Unbounded))
            .map(|(_, record)| record.clone())
            .filter(|record| record.created_finalized_height <= anchor.height)
            .take(usize::from(limit) + 1)
            .collect::<Vec<_>>();
        let more = utxos.len() > usize::from(limit);
        utxos.truncate(usize::from(limit));
        let next_cursor = more.then(|| {
            UtxoPageCursor::new(chain.lock, anchor, utxos.last().unwrap().outpoint).encode()
        });
        Ok(UtxoPage {
            api_version: ApiVersion::V1,
            network: Network::Development,
            address: address.to_owned(),
            anchor,
            utxos,
            next_cursor,
        })
    }

    async fn moving_page(
        &self,
        address: &str,
        after: Option<&str>,
        limit: u16,
    ) -> Result<UtxoPage, ServiceError> {
        self.page(address, after, limit).await
    }
    async fn events_range(
        &self,
        address: &str,
        after: u64,
        target: u64,
        cursor: Option<&str>,
        limit: u16,
    ) -> Result<AddressHistoryPage, ServiceError> {
        let mut chain = self.chain.lock().unwrap();
        if self.advance_on_history {
            if self.request_millis > 0 {
                let before = self
                    .elapsed_millis
                    .fetch_add(self.request_millis, Ordering::SeqCst);
                for _ in before / 2500..(before + self.request_millis) / 2500 {
                    chain.cut(self.received, self.spent, false);
                }
            } else {
                chain.cut(self.received, self.spent, false);
            }
        }
        let mut events = chain
            .events
            .iter()
            .filter(|event| after < event.finalized_height && event.finalized_height <= target)
            .cloned()
            .collect::<Vec<_>>();
        events.sort_by_key(|event| {
            (
                event.finalized_height,
                event.kind == AddressEventKind::Spent,
                event.outpoint,
            )
        });
        let at = cursor.map_or(0, |value| value.parse::<usize>().unwrap());
        let end = (at + usize::from(limit)).min(events.len());
        Ok(AddressHistoryPage {
            api_version: ApiVersion::V1,
            address: address.into(),
            indexed_height: chain.height,
            history_from: 0,
            events: events[at..end].to_vec(),
            next_cursor: (end < events.len()).then(|| UtxoCursor::new(end.to_string()).unwrap()),
        })
    }

    async fn events(
        &self,
        address: &str,
        cursor: Option<&str>,
        limit: u16,
    ) -> Result<AddressHistoryPage, ServiceError> {
        let chain = self.chain.lock().unwrap();
        let before = cursor.map_or(chain.events.len(), |text| text.parse().unwrap());
        let start = before.saturating_sub(usize::from(limit));
        let events = chain.events[start..before]
            .iter()
            .rev()
            .cloned()
            .collect::<Vec<_>>();
        Ok(AddressHistoryPage {
            api_version: ApiVersion::V1,
            address: address.to_owned(),
            indexed_height: chain.height,
            history_from: 0,
            events,
            next_cursor: (start > 0).then(|| UtxoCursor::new(start.to_string()).unwrap()),
        })
    }
}

#[tokio::test]
async fn an_address_read_across_many_cuts_ends_exactly_at_the_newest_outputs() {
    let fake = Fake::new(20_000, 3, 40, 60);
    let read = read_all(&fake, &fake.address(), fake.lock(), Network::Development)
        .await
        .unwrap();
    let chain = fake.chain.lock().unwrap();
    assert!(chain.height > 20, "only {} cuts landed", chain.height - 10);
    assert!(read.complete);
    assert_eq!(read.height, chain.height);
    assert_eq!(read.records.len(), chain.outputs.len());
    assert!(read.records == chain.outputs);
}

#[tokio::test]
async fn a_quiet_address_reads_in_one_walk() {
    let fake = Fake::new(3_000, 0, 0, 0);
    let read = read_all(&fake, &fake.address(), fake.lock(), Network::Development)
        .await
        .unwrap();
    assert_eq!(read.records.len(), 3_000);
    assert_eq!(read.height, 10);
    assert_eq!(fake.reads.load(Ordering::SeqCst), 6);
}

#[tokio::test]
async fn an_address_that_changes_faster_than_it_reads_is_given_up() {
    let mut fake = Fake::new(3_000, 0, 0, 0);
    fake.storm = MAX_CATCH_UP_PAGES * 256 + 100;
    let error = read_all(&fake, &fake.address(), fake.lock(), Network::Development)
        .await
        .err()
        .unwrap();
    assert!(matches!(error, AddressOutputsError::Restless), "{error}");
}

#[tokio::test]
async fn a_snapshot_that_goes_back_is_refused() {
    let mut fake = Fake::new(3_000, 2, 1, 1);
    fake.back_on_probe = true;
    let error = read_all(&fake, &fake.address(), fake.lock(), Network::Development)
        .await
        .err()
        .unwrap();
    assert!(matches!(error, AddressOutputsError::Backwards), "{error}");
}

#[tokio::test]
async fn a_catch_up_returns_the_events_after_its_height_oldest_first() {
    let fake = Fake::new(100, 0, 0, 0);
    {
        let mut chain = fake.chain.lock().unwrap();
        for _ in 0..5 {
            chain.cut(300, 20, false);
        }
    }
    let (events, head) = events_since(&fake, &fake.address(), 12)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(head, 15);
    assert_eq!(events.len(), 3 * (300 + 20 + 2));
    assert!(events.iter().all(|event| event.finalized_height > 12));
    assert!(
        events
            .windows(2)
            .all(|pair| pair[0].finalized_height <= pair[1].finalized_height)
    );
    let passing = events
        .iter()
        .filter(|event| event.finalized_height == 13)
        .map(|event| event.kind)
        .collect::<Vec<_>>();
    assert_eq!(passing.first(), Some(&AddressEventKind::Received));
    assert_eq!(passing.last(), Some(&AddressEventKind::Spent));
}

#[tokio::test]
async fn a_catch_up_longer_than_its_pages_gives_way_to_a_full_read() {
    let fake = Fake::new(10, 0, 0, 0);
    fake.chain
        .lock()
        .unwrap()
        .cut(MAX_CATCH_UP_PAGES * 256, 0, false);
    assert!(
        events_since(&fake, &fake.address(), 10)
            .await
            .unwrap()
            .is_none()
    );
}

#[path = "streamed_tests.rs"]
mod streamed;
