use super::*;

/// Runs one bridge step; a node without bridges has nothing to do.
pub(super) fn snapshot_bridge_step(
    node: &NodeHost,
    step: impl FnOnce(&SnapshotBridgeHub, &ChainStore) -> Result<BridgeStep, SnapshotBridgeRelayError>,
) -> Result<BridgeStep, SnapshotBridgeRelayError> {
    let Some(hub) = node.snapshot_bridges() else {
        return Ok(BridgeStep::default());
    };
    step(hub, &node.chain_store()?)
}

pub(super) fn snapshot_bridge_response(
    node: &NodeHost,
    source: FinalizedHead,
) -> Result<PeerMessage, ResponseError> {
    SnapshotBridgeHub::served(&node.chain_store()?, source)
        .map(PeerMessage::SnapshotBridge)
        .map_err(|error| ResponseError::Unavailable(error.to_string()))
}

pub(super) fn submit_live_cut(
    node: &NodeHost,
    cut: CutAnnouncement,
    mode: CutApplyMode,
    ticket: Option<CutPlanTicket>,
) -> Result<LiveCutOutcome, HostError> {
    if mode == CutApplyMode::Relay {
        let head = node.head()?;
        let candidate = &cut.candidate;
        let position = announcement_position(
            head.height(),
            head.cut_id(),
            candidate.commitment().height(),
            candidate.commitment().previous_cut_id(),
        );
        if position == Position::Ahead {
            let ahead = node.check_ahead_cut(&cut).unwrap_or(AheadCut::Unchecked);
            return Ok(LiveCutOutcome::Ahead(ahead));
        }
        if position == Position::Stale
            && candidate.commitment().height() == head.height()
            && candidate.id() == head.cut_id()
        {
            return Ok(LiveCutOutcome::Applied(Acceptance::Known));
        }
    }
    match ticket {
        Some(ticket) if mode.is_sync() => node
            .submit_owned_sync_cut(cut, ticket.owner)
            .map(LiveCutOutcome::Applied),
        Some(_) => Err(HostError::Engine(
            crate::chain::engine::CutEngineError::Follow(
                crate::chain::follow::FollowError::StagingContext,
            ),
        )),
        None => node.submit_cut(cut).map(LiveCutOutcome::Applied),
    }
}

pub(super) fn submit_live_transactions(
    node: &NodeHost,
    requested: Vec<Hash384>,
    transactions: Vec<Vec<u8>>,
) -> Result<LiveTransactionsOutcome, HostError> {
    let started = Instant::now();
    let mut received = Vec::with_capacity(transactions.len());
    let mut candidates = Vec::with_capacity(transactions.len());
    for raw in transactions {
        let candidate = node.decode_transaction_candidate(&raw)?;
        let transaction_id = candidate.transaction_id();
        received.push(transaction_id);
        candidates.push((transaction_id, candidate));
    }
    let missing = missing_requested_transactions(&requested, &received)
        .ok_or(HostError::MalformedTransaction)?;
    let (ids, candidates): (Vec<_>, Vec<_>) = candidates.into_iter().unzip();
    let results = ids
        .into_iter()
        .zip(node.submit_transaction_candidates(candidates)?)
        .collect();
    Ok(LiveTransactionsOutcome {
        missing,
        results,
        took: started.elapsed(),
    })
}

pub(super) fn missing_requested_transactions(
    requested: &[Hash384],
    received: &[Hash384],
) -> Option<Vec<Hash384>> {
    let mut seen = Vec::with_capacity(received.len());
    for transaction_id in received {
        if !requested.contains(transaction_id) || seen.contains(transaction_id) {
            return None;
        }
        seen.push(*transaction_id);
    }
    Some(
        requested
            .iter()
            .copied()
            .filter(|transaction_id| !seen.contains(transaction_id))
            .collect(),
    )
}

pub(super) fn cuts_response(
    node: &NodeHost,
    from_height: u64,
    from_cut_id: Hash384,
    maximum: u16,
) -> Result<PeerMessage, ResponseError> {
    if from_height == 0 || maximum == 0 || maximum > MAX_CUTS {
        return Err(ResponseError::Unavailable(
            "cut request is out of bounds".into(),
        ));
    }
    // This runs on the bounded blocking history worker. Waiting for a current
    // install avoids starving every retry on the swarm's concurrent status reads.
    let retained = node
        .cuts_from(from_height, usize::from(maximum))
        .map_err(ResponseError::from)?;
    let profile = node.rules().map_err(ResponseError::from)?.at(from_height);
    let frame_bytes = if profile.committee_limits().max_active_validators <= 64 {
        crate::p2p::wire::MAX_WORK_FRAME_BYTES
    } else {
        MAX_FRAME_BYTES
    };
    let mut cuts = CutRangeBuilder::new(frame_bytes);
    for cut in retained {
        if cuts.is_empty() && cut.candidate.commitment().previous_cut_id() != from_cut_id {
            return Err(ResponseError::Unavailable(
                "peer asked from a cut this node does not have".into(),
            ));
        }
        match cuts.try_push(cut) {
            CutRangePush::Added => {}
            CutRangePush::Full => break,
            CutRangePush::Oversized => {
                return Err(ResponseError::Unavailable(
                    "certified cut exceeds the sync response frame".into(),
                ));
            }
            CutRangePush::Invalid => {
                return Err(ResponseError::Unavailable(
                    "stored certified cut is not wire encodable".into(),
                ));
            }
        }
    }
    Ok(PeerMessage::Cuts {
        cuts: cuts.finish(),
    })
}

pub(super) fn work_response(
    node: &NodeHost,
    ids: Vec<Hash384>,
    historical: bool,
) -> Result<PeerMessage, ResponseError> {
    if ids.is_empty() || ids.len() > MAX_WORK_IDS {
        return Err(ResponseError::Unavailable(
            "work request is out of bounds".into(),
        ));
    }
    let held = if historical {
        node.serve_works(&ids)
    } else {
        node.works(&ids)
    }
    .map_err(ResponseError::from)?;
    // Answer with what is held instead of failing the whole batch.
    let mut items = Vec::with_capacity(ids.len());
    for (id, work) in ids.into_iter().zip(held) {
        let Some(work) = work else {
            continue;
        };
        if work.header.block_id() != id {
            return Err(ResponseError::Unavailable(
                "work pool returned the wrong identifier".into(),
            ));
        }
        items.push(work);
    }
    if items.is_empty() {
        return Err(ResponseError::Unavailable(
            "requested work is unavailable".into(),
        ));
    }
    Ok(PeerMessage::Work(items))
}

pub(super) fn compact_work_response(
    node: &NodeHost,
    ids: Vec<Hash384>,
) -> Result<PeerMessage, ResponseError> {
    if ids.is_empty() || ids.len() > MAX_LIVE_WORK_IDS {
        return Err(ResponseError::Unavailable(
            "compact work request is out of bounds".into(),
        ));
    }
    let held = node.works(&ids).map_err(ResponseError::from)?;
    let mut items = Vec::with_capacity(ids.len());
    for (id, work) in ids.into_iter().zip(held) {
        let Some(work) = work else {
            continue;
        };
        if work.header.block_id() != id {
            return Err(ResponseError::Unavailable(
                "work pool returned the wrong identifier".into(),
            ));
        }
        items.push(CompactWork::of(&work));
    }
    if items.is_empty() {
        return Err(ResponseError::Unavailable(
            "requested work is unavailable".into(),
        ));
    }
    Ok(PeerMessage::CompactWork(items))
}

/// Answers every requested block this node still holds; the asker fetches the rest elsewhere.
pub(super) fn work_transactions_response(
    node: &NodeHost,
    blocks: &[WorkPositions],
) -> Result<PeerMessage, ResponseError> {
    let ids = blocks
        .iter()
        .map(|wanted| wanted.block_id)
        .collect::<Vec<_>>();
    let held = node.works(&ids).map_err(ResponseError::from)?;
    let mut answers = Vec::with_capacity(blocks.len());
    for (wanted, work) in blocks.iter().zip(held) {
        let Some(work) = work.filter(|work| work.header.block_id() == wanted.block_id) else {
            continue;
        };
        let held = work.body.transactions();
        let transactions = wanted
            .indexes
            .iter()
            .map(|index| {
                held.get(usize::from(*index))
                    .map(tenrai_traidag::WireTransaction::canonical_bytes)
            })
            .collect::<Option<Vec<_>>>()
            .ok_or_else(|| {
                ResponseError::Unavailable(
                    "the block has no transaction at a requested position".into(),
                )
            })?;
        answers.push(BlockTransactions {
            block_id: wanted.block_id,
            transactions,
        });
    }
    if answers.is_empty() {
        return Err(ResponseError::Unavailable(
            "requested work is unavailable".into(),
        ));
    }
    Ok(PeerMessage::WorkTransactions(answers))
}

/// Looks at the pool once for the whole request; one out of bounds is refused before that.
/// What the node holds of the items a peer asked for, as much as one frame takes.
pub(super) fn private_items_response(
    node: &NodeHost,
    ids: &[tenrai_traidag::tsp2::cut_items::Tsp2ItemId],
) -> Result<PeerMessage, ResponseError> {
    let items = node
        .private_items(ids, crate::p2p::wire::MAX_PRIVATE_ITEMS_BYTES)
        .map_err(ResponseError::from)?;
    Ok(PeerMessage::PrivateItems(
        items
            .into_iter()
            .map(|(id, bytes)| crate::p2p::wire::PrivateItem { id, bytes })
            .collect(),
    ))
}

pub(super) fn transactions_response(
    node: &NodeHost,
    ids: Vec<Hash384>,
) -> Result<PeerMessage, ResponseError> {
    let held = if ids.is_empty() || ids.len() > MAX_TRANSACTION_FETCH_IDS {
        Vec::new()
    } else {
        node.transactions_bytes(&ids).map_err(ResponseError::from)?
    };
    let held = ids
        .iter()
        .copied()
        .zip(held)
        .collect::<std::collections::HashMap<_, _>>();
    held_transactions(ids, |id| Ok(held.get(&id).cloned().flatten()))
}

/// Answers every requested transaction this node still holds; the asker fetches the rest
/// elsewhere. Cuts take transactions out of the pool all the time, so one that just left must
/// not cost the others.
pub(super) fn held_transactions(
    ids: Vec<Hash384>,
    lookup: impl Fn(Hash384) -> Result<Option<Vec<u8>>, HostError>,
) -> Result<PeerMessage, ResponseError> {
    if ids.is_empty() || ids.len() > MAX_TRANSACTION_FETCH_IDS {
        return Err(ResponseError::Unavailable(
            "transaction request is out of bounds".into(),
        ));
    }
    let mut transactions = Vec::with_capacity(ids.len());
    for id in ids {
        if let Some(raw) = lookup(id).map_err(ResponseError::from)? {
            transactions.push(raw);
        }
    }
    if transactions.is_empty() {
        return Err(ResponseError::Unavailable(
            "requested transaction is unavailable".into(),
        ));
    }
    Ok(PeerMessage::Transactions(transactions))
}
