use super::*;
use crate::p2p::wire::{
    BlockTransactions, MAX_LIVE_WORK_IDS, PeerMessage, WorkPositions, test_wire_limits,
};
use tenrai_primitives::SpendLock;
use tenrai_traidag::{
    MLDSA65_SIGNATURE_BYTES, OutPoint, RewardLock, TransactionBody, TransactionType, TxOutput,
    Witness,
};

pub(crate) fn limits() -> WorkBodyLimits {
    test_wire_limits().work_body()
}

/// A payment that spends `marker`'s coin; `signature` stands for one of many valid signatures.
pub(crate) fn transaction(marker: u8, signature: u8) -> WireTransaction {
    let transaction_limits = limits().transaction_limits;
    let body = TransactionBody::new(
        1,
        Hash384([1; 48]),
        Hash384([3; 48]),
        TransactionType::Payment,
        1,
        1,
        vec![OutPoint {
            transaction_id: Hash384([marker; 48]),
            output_index: 0,
        }],
        vec![TxOutput {
            amount: 1,
            lock: SpendLock::key_mldsa65([2; 40]).unwrap(),
        }],
        None,
        transaction_limits,
    )
    .unwrap();
    WireTransaction::new(
        body,
        vec![Witness::referenced([signature; MLDSA65_SIGNATURE_BYTES])],
        transaction_limits,
    )
    .unwrap()
}

pub(crate) fn block(transactions: Vec<WireTransaction>) -> RawWorkPayload {
    let parents = ParentSet::new(vec![Hash384([5; 48]), Hash384([6; 48])]).unwrap();
    let body = WorkBody::new(parents, transactions, limits()).unwrap();
    let header = WorkHeader::new(
        Hash384([1; 48]),
        Hash384([2; 48]),
        body.parents_root(),
        body.payload_root(),
        u32::try_from(body.encode().len()).unwrap(),
        0,
        RewardLock::key_mldsa65([7; 40]).unwrap(),
        [8; 32],
        [9; 32],
    )
    .unwrap();
    RawWorkPayload { header, body }
}

fn round_trip(message: &PeerMessage) -> Result<PeerMessage, tenrai_primitives::DecodeError> {
    PeerMessage::decode(&message.encode(), test_wire_limits())
}

#[test]
fn a_block_rebuilt_from_the_mempool_is_the_mined_block() {
    let transactions = vec![transaction(1, 4), transaction(2, 4)];
    let work = block(transactions.clone());
    let compact = CompactWork::of(&work);
    assert_eq!(compact.check(), Ok(()));

    let candidates = transactions.into_iter().map(Some).collect();
    let Ok(Rebuilt::Work(rebuilt)) = compact.with_candidates(candidates).rebuild(limits()) else {
        panic!("every transaction was at hand");
    };
    assert_eq!(rebuilt.header, work.header);
    assert_eq!(rebuilt.body.encode(), work.body.encode());
}

#[test]
fn a_mempool_copy_signed_differently_counts_as_missing() {
    let work = block(vec![transaction(1, 4), transaction(2, 4)]);
    let resigned = transaction(2, 5);
    assert_eq!(
        resigned.transaction_id(),
        work.body.transactions()[1].transaction_id()
    );

    let partial = CompactWork::of(&work).with_candidates(vec![
        Some(work.body.transactions()[0].clone()),
        Some(resigned),
    ]);
    assert_eq!(partial.missing(), vec![1]);
    assert!(matches!(partial.rebuild(limits()), Ok(Rebuilt::Missing(_))));
}

#[test]
fn a_list_other_than_the_header_commits_to_is_refused() {
    let work = block(vec![transaction(1, 4), transaction(2, 4)]);

    let mut reordered = CompactWork::of(&work);
    reordered.transactions.swap(0, 1);
    assert_eq!(reordered.check(), Err(CompactWorkError::Transactions));

    let mut shortened = CompactWork::of(&work);
    shortened.transactions.pop();
    assert_eq!(shortened.check(), Err(CompactWorkError::Transactions));

    let mut resigned = CompactWork::of(&work);
    resigned.transactions[1].witness_id = transaction(2, 5).witness_id();
    assert_eq!(resigned.check(), Err(CompactWorkError::Transactions));

    let mut orphaned = CompactWork::of(&work);
    orphaned.parents = ParentSet::new(vec![Hash384([5; 48])]).unwrap();
    assert_eq!(orphaned.check(), Err(CompactWorkError::Parents));
}

#[test]
fn the_sender_supplies_exactly_the_missing_positions() {
    let transactions = vec![transaction(1, 4), transaction(2, 4), transaction(3, 4)];
    let work = block(transactions.clone());
    let partial =
        || CompactWork::of(&work).with_candidates(vec![None, Some(transactions[1].clone()), None]);
    let answer = |indexes: &[usize]| {
        indexes
            .iter()
            .map(|index| transactions[*index].canonical_bytes())
            .collect::<Vec<_>>()
    };
    assert_eq!(partial().missing(), vec![0, 2]);

    let rebuilt = partial().complete_with(&answer(&[0, 2]), limits()).unwrap();
    assert_eq!(rebuilt.body.encode(), work.body.encode());

    assert!(matches!(
        partial().complete_with(&answer(&[2, 0]), limits()),
        Err(CompactWorkError::WrongTransaction)
    ));
    assert!(matches!(
        partial().complete_with(&answer(&[0]), limits()),
        Err(CompactWorkError::UnexpectedAnswer)
    ));
    assert!(matches!(
        partial().complete_with(&[vec![1, 2, 3], vec![4]], limits()),
        Err(CompactWorkError::WrongTransaction)
    ));
}

#[test]
fn compact_work_is_a_small_part_of_the_block() {
    let transactions = (1..=4).map(|marker| transaction(marker, 4)).collect();
    let work = block(transactions);
    let full = PeerMessage::Work(vec![work.clone()]).encode().len();
    let compact = PeerMessage::CompactWork(vec![CompactWork::of(&work)])
        .encode()
        .len();
    assert!(compact * 10 < full, "compact {compact} bytes, full {full}");
}

#[test]
fn compact_work_survives_the_wire_unchanged() {
    let first = CompactWork::of(&block(vec![transaction(1, 4), transaction(2, 4)]));
    let second = CompactWork::of(&block(Vec::new()));
    let message = PeerMessage::CompactWork(vec![first.clone(), second.clone()]);
    let Ok(PeerMessage::CompactWork(decoded)) = round_trip(&message) else {
        panic!("compact work decodes");
    };
    assert_eq!(decoded, vec![first, second]);

    let request = PeerMessage::GetCompactWork {
        ids: vec![Hash384([1; 48]), Hash384([2; 48])],
    };
    assert!(matches!(
        round_trip(&request),
        Ok(PeerMessage::GetCompactWork { ids }) if ids == vec![Hash384([1; 48]), Hash384([2; 48])]
    ));
}

#[test]
fn compact_work_naming_a_transaction_twice_is_refused() {
    let transaction = transaction(1, 4);
    let mut compact = CompactWork::of(&block(vec![transaction]));
    compact.transactions.push(compact.transactions[0]);
    assert!(round_trip(&PeerMessage::CompactWork(vec![compact])).is_err());
}

fn wanted(block: u8, indexes: Vec<u16>) -> WorkPositions {
    WorkPositions {
        block_id: Hash384([block; 48]),
        indexes,
    }
}

fn answer(block: u8, transactions: Vec<Vec<u8>>) -> BlockTransactions {
    BlockTransactions {
        block_id: Hash384([block; 48]),
        transactions,
    }
}

#[test]
fn a_transaction_request_names_each_block_and_position_once() {
    let request = PeerMessage::GetWorkTransactions;
    let two = vec![wanted(1, vec![0, 3]), wanted(2, vec![1])];
    assert!(matches!(
        round_trip(&request(two.clone())),
        Ok(PeerMessage::GetWorkTransactions(blocks)) if blocks == two
    ));
    assert!(round_trip(&request(Vec::new())).is_err());
    assert!(round_trip(&request(vec![wanted(1, Vec::new())])).is_err());
    assert!(round_trip(&request(vec![wanted(1, vec![3, 0])])).is_err());
    assert!(round_trip(&request(vec![wanted(1, vec![2, 2])])).is_err());
    let beyond = u16::try_from(limits().max_transactions).unwrap();
    assert!(round_trip(&request(vec![wanted(1, vec![beyond])])).is_err());
    assert!(round_trip(&request(vec![wanted(1, vec![0]), wanted(1, vec![1])])).is_err());
    let blocks = u8::try_from(MAX_LIVE_WORK_IDS).unwrap();
    let most = (0..blocks).map(|block| wanted(block, vec![0])).collect();
    assert!(round_trip(&request(most)).is_ok());
    let too_many = (0..=blocks).map(|block| wanted(block, vec![0])).collect();
    assert!(round_trip(&request(too_many)).is_err());
}

#[test]
fn block_transactions_stay_within_one_block_each() {
    let reply = PeerMessage::WorkTransactions;
    let one = transaction(1, 4).canonical_bytes();
    let two = vec![answer(1, vec![one.clone()]), answer(2, vec![one.clone()])];
    assert!(matches!(
        round_trip(&reply(two.clone())),
        Ok(PeerMessage::WorkTransactions(blocks)) if blocks == two
    ));
    assert!(round_trip(&reply(Vec::new())).is_err());
    assert!(round_trip(&reply(vec![answer(1, Vec::new())])).is_err());
    let twice = vec![answer(1, vec![one.clone()]), answer(1, vec![one.clone()])];
    assert!(round_trip(&reply(twice)).is_err());
    let count = usize::try_from(limits().max_transactions).unwrap() + 1;
    assert!(round_trip(&reply(vec![answer(1, vec![one; count])])).is_err());
    let largest = limits().transaction_limits.max_wire_bytes;
    let oversized = limits().max_body_bytes / largest + 1;
    let heavy = vec![vec![7; largest]; oversized];
    assert!(round_trip(&reply(vec![answer(1, heavy)])).is_err());
}
