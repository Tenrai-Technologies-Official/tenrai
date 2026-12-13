use super::*;

impl NodeAuthMessage {
    pub(in crate::p2p) fn encode(&self) -> Vec<u8> {
        let mut writer = Writer::default();
        match self {
            Self::Init(value) => {
                writer.u8(1);
                writer.bytes(value.public_key());
                writer.bytes(&value.nonce());
                writer.bytes(value.signature());
            }
            Self::Challenge(value) => {
                writer.u8(2);
                writer.bytes(value.public_key());
                writer.bytes(&value.initiator_nonce());
                writer.bytes(&value.responder_nonce());
                writer.bytes(value.signature());
            }
            Self::Finish(value) => {
                writer.u8(3);
                writer.bytes(&value.initiator_nonce());
                writer.bytes(&value.responder_nonce());
                writer.bytes(value.signature());
            }
            Self::Ack(value) => {
                writer.u8(4);
                writer.bytes(&value.initiator_nonce());
                writer.bytes(&value.responder_nonce());
                writer.bytes(value.signature());
            }
        }
        writer.finish()
    }

    pub(in crate::p2p) fn decode(bytes: &[u8]) -> Result<Self, DecodeError> {
        let mut reader = Reader::new(bytes);
        let message = match reader.u8()? {
            1 => Self::Init(NodeAuthInit::from_wire(
                reader.fixed()?,
                reader.fixed()?,
                reader.fixed()?,
            )),
            2 => Self::Challenge(NodeAuthChallenge::from_wire(
                reader.fixed()?,
                reader.fixed()?,
                reader.fixed()?,
                reader.fixed()?,
            )),
            3 => Self::Finish(NodeAuthFinish::from_wire(
                reader.fixed()?,
                reader.fixed()?,
                reader.fixed()?,
            )),
            4 => Self::Ack(NodeAuthAck::from_wire(
                reader.fixed()?,
                reader.fixed()?,
                reader.fixed()?,
            )),
            _ => return Err(DecodeError::InvalidField("node auth message tag")),
        };
        if !reader.is_empty() {
            return Err(DecodeError::TrailingBytes);
        }
        Ok(message)
    }
}

impl PeerMessage {
    pub(in crate::p2p) const REJECT_TAG: u8 = 10;

    pub(in crate::p2p) fn expected_response_tag(&self) -> Option<u8> {
        let tag = match self {
            Self::Hello(_) => 1,
            Self::GetCuts { .. } => 3,
            Self::GetWork { .. } => 6,
            Self::Ping(_) => 8,
            Self::Cut(_)
            | Self::CutInventory(_)
            | Self::WorkInventory(_)
            | Self::TransactionInventory(_)
            | Self::PrivateInventory(_)
            | Self::SnapshotBridgeVotes(_) => 9,
            Self::GetPeers => 12,
            Self::GetTransactions { .. } => 17,
            Self::GetCompactWork { .. } => 19,
            Self::GetWorkTransactions(_) => 21,
            Self::GetSnapshotBridge { .. } => 24,
            Self::GetPrivateItems { .. } => 27,
            _ => return None,
        };
        Some(tag)
    }

    /// The encoded size ceiling after reading only a frame's tag. Keep full frames on the
    /// lanes and in the directions that carry cut announcements or bodies.
    pub(in crate::p2p) fn frame_limit(
        tag: u8,
        lane: PeerLane,
        request: bool,
        limits: WireLimits,
    ) -> Option<usize> {
        const HASH: usize = size_of::<Hash384>();
        const COUNT: usize = size_of::<u16>();
        const TAG: usize = size_of::<u8>();
        const HEIGHT: usize = size_of::<u64>();
        let hash_list = |maximum| TAG + COUNT + maximum * HASH;
        let private_ids = |maximum| TAG + COUNT + maximum * Tsp2ItemId::BYTES;
        let maximum = match (lane, request, tag) {
            (PeerLane::Sync, _, 1) => {
                // Version, chain, finalized position, history floor, storage, catch-up and rules.
                TAG + COUNT + HASH + HEIGHT + HASH + HEIGHT + 4 + 1 + HASH + HEIGHT + COUNT
            }
            (PeerLane::Sync, true, 2) => TAG + HEIGHT + HASH + COUNT,
            (PeerLane::Sync, true, 5) => hash_list(MAX_WORK_IDS),
            (PeerLane::Sync, true, 7) | (PeerLane::Sync, false, 8) => TAG + HEIGHT,
            (PeerLane::Sync, true, 11) | (PeerLane::Relay, false, 9) => TAG,
            (_, false, Self::REJECT_TAG) => TAG + 1,
            (PeerLane::Sync, false, 12) => {
                TAG + COUNT
                    + MAX_PEER_ADVERTISEMENTS
                        * (COUNT
                            + MAX_PEER_ID_BYTES
                            + NODE_ID_BYTES
                            + COUNT
                            + MAX_PEER_ADDRESSES * (COUNT + MAX_MULTIADDR_BYTES))
            }
            (PeerLane::Relay, true, 13) => hash_list(MAX_CUT_INVENTORY_IDS),
            (PeerLane::Relay, true, 14) => hash_list(MAX_WORK_INVENTORY_IDS),
            (PeerLane::Relay, true, 15) => hash_list(MAX_TRANSACTION_INVENTORY_IDS),
            (PeerLane::Relay, true, 16) => hash_list(MAX_TRANSACTION_FETCH_IDS),
            (PeerLane::Relay, true, 18) => hash_list(MAX_LIVE_WORK_IDS),
            (PeerLane::Relay, true, 20) => {
                let positions = limits.max_work_transactions().min(usize::from(u16::MAX));
                TAG + COUNT + MAX_LIVE_WORK_IDS * (HASH + COUNT + positions * COUNT)
            }
            (PeerLane::Relay, true, 22) => TAG + size_of::<u32>() + MAX_SNAPSHOT_BRIDGE_VOTE_BYTES,
            (PeerLane::Relay, true, 23) => TAG + FINALIZED_HEAD_RECORD_BYTES,
            (PeerLane::Relay, true, 25) => private_ids(MAX_PRIVATE_INVENTORY_IDS),
            (_, true, 26) => private_ids(MAX_PRIVATE_FETCH_IDS),
            (PeerLane::Relay, false, 17) => MAX_TRANSACTION_RESPONSE_BYTES,
            (PeerLane::Relay, false, 24) => TAG + 1 + size_of::<u32>() + MAX_SNAPSHOT_BRIDGE_BYTES,
            (PeerLane::Sync, false, 3) | (PeerLane::Relay, true, 4) => MAX_FRAME_BYTES,
            (PeerLane::Sync, false, 6) | (PeerLane::Relay, false, 19 | 21) | (_, false, 27) => {
                MAX_WORK_FRAME_BYTES
            }
            _ => return None,
        };
        Some(maximum.min(MAX_FRAME_BYTES))
    }

    pub(in crate::p2p) fn encode(&self) -> Vec<u8> {
        let mut writer = Writer::default();
        match self {
            Self::Hello(value) => {
                writer.u8(1);
                writer.u16(value.version);
                put_id(&mut writer, value.chain_id);
                writer.u64(value.height);
                put_id(&mut writer, value.tip);
                writer.u64(value.history_floor);
                encode_storage_capability(&mut writer, value.storage);
                writer.u8(u8::from(value.catching_up));
                put_id(&mut writer, value.rules.digest);
                writer.u64(value.rules.last_height);
                writer.u16(value.rules.last_version);
            }
            Self::GetCuts {
                from_height,
                from_cut_id,
                maximum,
            } => {
                writer.u8(2);
                writer.u64(*from_height);
                put_id(&mut writer, *from_cut_id);
                writer.u16(*maximum);
            }
            Self::Cuts { cuts } => {
                writer.u8(3);
                let count = cuts.len().min(usize::from(MAX_CUTS));
                writer.u16(count as u16);
                for cut in cuts.iter().take(count) {
                    encode_cut(&mut writer, cut);
                }
            }
            Self::Cut(cut) => {
                writer.u8(4);
                encode_cut(&mut writer, cut);
            }
            Self::GetWork { ids } => {
                writer.u8(5);
                encode_content_ids(&mut writer, ids, MAX_WORK_IDS);
            }
            Self::Work(items) => {
                writer.u8(6);
                encode_work(&mut writer, items);
            }
            Self::Ping(value) => {
                writer.u8(7);
                writer.u64(*value);
            }
            Self::Pong(value) => {
                writer.u8(8);
                writer.u64(*value);
            }
            Self::Ack => writer.u8(9),
            Self::Reject(code) => {
                writer.u8(Self::REJECT_TAG);
                writer.u8(*code);
            }
            Self::GetPeers => writer.u8(11),
            Self::Peers(peers) => {
                writer.u8(12);
                encode_peer_advertisements(&mut writer, peers);
            }
            Self::CutInventory(ids) => {
                writer.u8(13);
                encode_content_ids(&mut writer, ids, MAX_CUT_INVENTORY_IDS);
            }
            Self::WorkInventory(ids) => {
                writer.u8(14);
                encode_content_ids(&mut writer, ids, MAX_WORK_INVENTORY_IDS);
            }
            Self::TransactionInventory(ids) => {
                writer.u8(15);
                encode_content_ids(&mut writer, ids, MAX_TRANSACTION_INVENTORY_IDS);
            }
            Self::GetTransactions { ids } => {
                writer.u8(16);
                encode_content_ids(&mut writer, ids, MAX_TRANSACTION_FETCH_IDS);
            }
            Self::Transactions(transactions) => {
                writer.u8(17);
                encode_transactions(&mut writer, transactions);
            }
            Self::GetCompactWork { ids } => {
                writer.u8(18);
                encode_content_ids(&mut writer, ids, MAX_LIVE_WORK_IDS);
            }
            Self::CompactWork(items) => {
                writer.u8(19);
                encode_compact_work(&mut writer, items);
            }
            Self::GetWorkTransactions(blocks) => {
                writer.u8(20);
                writer.u16(blocks.len() as u16);
                for wanted in blocks {
                    put_id(&mut writer, wanted.block_id);
                    writer.u16(wanted.indexes.len() as u16);
                    for index in &wanted.indexes {
                        writer.u16(*index);
                    }
                }
            }
            Self::WorkTransactions(blocks) => {
                writer.u8(21);
                writer.u16(blocks.len() as u16);
                for answer in blocks {
                    put_id(&mut writer, answer.block_id);
                    writer.u16(answer.transactions.len() as u16);
                    for raw in &answer.transactions {
                        writer.u32(raw.len() as u32);
                        writer.bytes(raw);
                    }
                }
            }
            Self::SnapshotBridgeVotes(votes) => {
                writer.u8(22);
                let encoded = votes.encode();
                writer.u32(encoded.len() as u32);
                writer.bytes(&encoded);
            }
            Self::GetSnapshotBridge { source } => {
                writer.u8(23);
                writer.bytes(&source.encode());
            }
            Self::PrivateInventory(ids) => {
                writer.u8(25);
                encode_item_ids(&mut writer, ids);
            }
            Self::GetPrivateItems { ids } => {
                writer.u8(26);
                encode_item_ids(&mut writer, ids);
            }
            Self::PrivateItems(items) => {
                writer.u8(27);
                writer.u16(items.len() as u16);
                for item in items {
                    writer.bytes(&item.id.encode());
                    writer.u32(item.bytes.len() as u32);
                    writer.bytes(&item.bytes);
                }
            }
            Self::SnapshotBridge(bridge) => {
                writer.u8(24);
                match bridge {
                    None => writer.u8(0),
                    Some(bytes) => {
                        writer.u8(1);
                        writer.u32(bytes.len() as u32);
                        writer.bytes(bytes);
                    }
                }
            }
        }
        writer.finish()
    }

    pub(in crate::p2p) fn decode(bytes: &[u8], limits: WireLimits) -> Result<Self, DecodeError> {
        let mut reader = Reader::new(bytes);
        let message = match reader.u8()? {
            1 => {
                let version = reader.u16()?;
                let chain_id = take_id(&mut reader)?;
                let height = reader.u64()?;
                let tip = take_id(&mut reader)?;
                let history_floor = reader.u64()?;
                let storage = decode_storage_capability(&mut reader)?;
                let catching_up = match reader.u8()? {
                    0 => false,
                    1 => true,
                    _ => return Err(DecodeError::InvalidField("catch-up status")),
                };
                if !storage.is_consistent_for_history(height, history_floor) {
                    return Err(DecodeError::InvalidField("history floor"));
                }
                let rules = RulesAnnouncement {
                    digest: take_id(&mut reader)?,
                    last_height: reader.u64()?,
                    last_version: reader.u16()?,
                };
                Self::Hello(Hello {
                    version,
                    chain_id,
                    height,
                    tip,
                    history_floor,
                    storage,
                    catching_up,
                    rules,
                })
            }
            2 => Self::GetCuts {
                from_height: reader.u64()?,
                from_cut_id: take_id(&mut reader)?,
                maximum: bounded_count(reader.u16()?, MAX_CUTS)?,
            },
            3 => {
                let count = bounded_count(reader.u16()?, MAX_CUTS)?;
                let mut cuts = Vec::with_capacity(usize::from(count));
                for _ in 0..count {
                    cuts.push(decode_cut(&mut reader, limits)?);
                }
                Self::Cuts { cuts }
            }
            4 => Self::Cut(Box::new(decode_cut(&mut reader, limits)?)),
            5 => Self::GetWork {
                ids: decode_content_ids(&mut reader, MAX_WORK_IDS, true)?,
            },
            6 => Self::Work(decode_work(&mut reader, limits)?),
            7 => Self::Ping(reader.u64()?),
            8 => Self::Pong(reader.u64()?),
            9 => Self::Ack,
            Self::REJECT_TAG => Self::Reject(reader.u8()?),
            11 => Self::GetPeers,
            12 => Self::Peers(decode_peer_advertisements(&mut reader)?),
            13 => Self::CutInventory(decode_content_ids(
                &mut reader,
                MAX_CUT_INVENTORY_IDS,
                true,
            )?),
            14 => Self::WorkInventory(decode_content_ids(
                &mut reader,
                MAX_WORK_INVENTORY_IDS,
                true,
            )?),
            15 => Self::TransactionInventory(decode_content_ids(
                &mut reader,
                MAX_TRANSACTION_INVENTORY_IDS,
                true,
            )?),
            16 => Self::GetTransactions {
                ids: decode_content_ids(&mut reader, MAX_TRANSACTION_FETCH_IDS, true)?,
            },
            17 => Self::Transactions(decode_transactions(
                &mut reader,
                limits.transaction_max_wire_bytes,
            )?),
            18 => Self::GetCompactWork {
                ids: decode_content_ids(&mut reader, MAX_LIVE_WORK_IDS, true)?,
            },
            19 => Self::CompactWork(decode_compact_work(&mut reader, limits)?),
            20 => Self::GetWorkTransactions(decode_work_batch(&mut reader, |reader| {
                let block_id = take_id(reader)?;
                let indexes = decode_work_positions(reader, limits)?;
                Ok((block_id, WorkPositions { block_id, indexes }))
            })?),
            21 => Self::WorkTransactions(decode_work_batch(&mut reader, |reader| {
                let block_id = take_id(reader)?;
                let transactions = decode_work_transactions(reader, limits)?;
                Ok((
                    block_id,
                    BlockTransactions {
                        block_id,
                        transactions,
                    },
                ))
            })?),
            22 => {
                let length = reader.u32()? as usize;
                if length > MAX_SNAPSHOT_BRIDGE_VOTE_BYTES {
                    return Err(DecodeError::InvalidField("snapshot bridge votes length"));
                }
                let votes = SnapshotBridgeCertificate::decode(
                    reader.bytes(length)?,
                    limits.max_availability_signers,
                )
                .map_err(|_| DecodeError::InvalidField("snapshot bridge votes"))?;
                Self::SnapshotBridgeVotes(Box::new(votes))
            }
            23 => Self::GetSnapshotBridge {
                source: FinalizedHead::decode_record(
                    &reader.fixed::<FINALIZED_HEAD_RECORD_BYTES>()?,
                )
                .map_err(|_| DecodeError::InvalidField("snapshot bridge source"))?
                .into_head(),
            },
            24 => Self::SnapshotBridge(match reader.u8()? {
                0 => None,
                1 => {
                    let length = reader.u32()? as usize;
                    if length == 0 || length > MAX_SNAPSHOT_BRIDGE_BYTES {
                        return Err(DecodeError::InvalidField("snapshot bridge length"));
                    }
                    Some(reader.bytes(length)?.to_vec())
                }
                _ => return Err(DecodeError::InvalidField("snapshot bridge presence")),
            }),
            25 => Self::PrivateInventory(decode_item_ids(&mut reader, MAX_PRIVATE_INVENTORY_IDS)?),
            26 => Self::GetPrivateItems {
                ids: decode_item_ids(&mut reader, MAX_PRIVATE_FETCH_IDS)?,
            },
            27 => {
                let count = usize::from(reader.u16()?);
                if count > MAX_PRIVATE_FETCH_IDS {
                    return Err(DecodeError::LengthLimit);
                }
                let mut items = Vec::with_capacity(count);
                for _ in 0..count {
                    let id = decode_item_id(&mut reader)?;
                    let length = reader.u32()? as usize;
                    if length == 0 || length > MAX_PRIVATE_ITEMS_BYTES {
                        return Err(DecodeError::LengthLimit);
                    }
                    items.push(PrivateItem {
                        id,
                        bytes: reader.bytes(length)?.to_vec(),
                    });
                }
                Self::PrivateItems(items)
            }
            _ => return Err(DecodeError::InvalidField("peer message tag")),
        };
        if !reader.is_empty() {
            return Err(DecodeError::TrailingBytes);
        }
        Ok(message)
    }
}

pub(super) fn put_id(writer: &mut Writer, id: Hash384) {
    writer.bytes(id.as_bytes());
}

pub(super) fn take_id(reader: &mut Reader<'_>) -> Result<Hash384, DecodeError> {
    Ok(Hash384(reader.fixed()?))
}

fn encode_storage_capability(writer: &mut Writer, storage: StorageCapability) {
    let mode = match storage.mode {
        StorageMode::Full => 0,
        StorageMode::Archive => 1,
        StorageMode::Pruned => 2,
    };
    writer.u8(mode);
    writer.u16(storage.prune_days.unwrap_or(0));
    writer.u8(u8::from(storage.archive_capable));
}

fn decode_storage_capability(reader: &mut Reader<'_>) -> Result<StorageCapability, DecodeError> {
    let mode = match reader.u8()? {
        0 => StorageMode::Full,
        1 => StorageMode::Archive,
        2 => StorageMode::Pruned,
        _ => return Err(DecodeError::InvalidField("storage mode")),
    };
    let prune_days = match reader.u16()? {
        0 => None,
        days => Some(days),
    };
    let archive_capable = match reader.u8()? {
        0 => false,
        1 => true,
        _ => return Err(DecodeError::InvalidField("history capability")),
    };
    Ok(StorageCapability {
        mode,
        prune_days,
        archive_capable,
    })
}

fn encode_item_ids(writer: &mut Writer, ids: &[Tsp2ItemId]) {
    writer.u16(ids.len() as u16);
    for id in ids {
        writer.bytes(&id.encode());
    }
}

fn decode_item_id(reader: &mut Reader<'_>) -> Result<Tsp2ItemId, DecodeError> {
    Tsp2ItemId::from_bytes(&reader.fixed::<{ Tsp2ItemId::BYTES }>()?)
        .ok_or(DecodeError::InvalidField("private item identifier"))
}

/// A list without entries, or that names one item twice, is refused.
fn decode_item_ids(
    reader: &mut Reader<'_>,
    maximum: usize,
) -> Result<Vec<Tsp2ItemId>, DecodeError> {
    let count = usize::from(reader.u16()?);
    if count == 0 || count > maximum {
        return Err(DecodeError::LengthLimit);
    }
    let mut ids = Vec::with_capacity(count);
    let mut seen = BTreeSet::new();
    for _ in 0..count {
        let id = decode_item_id(reader)?;
        if !seen.insert(id) {
            return Err(DecodeError::InvalidField("duplicate private item"));
        }
        ids.push(id);
    }
    Ok(ids)
}

fn encode_cut(writer: &mut Writer, cut: &CutAnnouncement) {
    writer.bytes(&cut.candidate.commitment().encode());
    writer.bytes(&cut.candidate.state().encode());
    let certificate = cut.certificate.encode();
    writer.u32(certificate.len() as u32);
    writer.bytes(&certificate);
    let parent_precommit_receipt = cut.parent_precommit_receipt.encode();
    assert!(
        u32::try_from(parent_precommit_receipt.len()).is_ok(),
        "parent precommit receipt exceeds the wire length field"
    );
    assert_eq!(
        cut.candidate.commitment().parent_precommit_receipt_id(),
        cut.parent_precommit_receipt.id(),
        "parent precommit receipt does not match the cut candidate"
    );
    writer.u32(parent_precommit_receipt.len() as u32);
    writer.bytes(&parent_precommit_receipt);
    let transition_proof = cut
        .transition_proof
        .encode()
        .expect("cut announcements carry a bounded canonical transition proof");
    writer.u32(transition_proof.len() as u32);
    writer.bytes(&transition_proof);
    assert!(
        cut.registrations.len() <= MAX_CUT_REGISTRATIONS,
        "cut registrations exceed the wire bound"
    );

    let mut seen = BTreeSet::new();
    for block_id in &cut.registrations {
        assert_ne!(*block_id, Hash384::ZERO, "cut registration ID is zero");
        assert!(
            seen.insert(*block_id),
            "cut registrations contain a duplicate ID"
        );
    }
    let receipt = cut.availability_receipt.encode();
    assert!(
        u32::try_from(receipt.len()).is_ok(),
        "availability receipt exceeds the wire length field"
    );
    assert_eq!(
        cut.candidate.commitment().availability_outcome_id(),
        cut.availability_receipt.outcome().id(),
        "availability receipt does not match the cut candidate"
    );
    for descriptor in cut.availability_receipt.outcome().descriptors() {
        assert_ne!(
            descriptor.block_id(),
            Hash384::ZERO,
            "cut availability admission ID is zero"
        );
    }

    writer.u16(cut.registrations.len() as u16);
    for block_id in &cut.registrations {
        put_id(writer, *block_id);
    }
    writer.u32(receipt.len() as u32);
    writer.bytes(&receipt);
    let private = private_section(cut);
    writer.u16(private.len() as u16);
    writer.bytes(&private);
}
