use super::*;

/// The private items of a cut, nothing at all for the cuts that run none.
pub(super) fn private_section(cut: &CutAnnouncement) -> Vec<u8> {
    if cut.private.is_empty() {
        Vec::new()
    } else {
        cut.private.encode()
    }
}

pub(super) fn cut_announcement_encoded_bytes(cut: &CutAnnouncement) -> Option<usize> {
    let certificate_bytes = cut.certificate.encode().len();
    let parent_precommit_receipt_bytes = cut.parent_precommit_receipt.encode().len();
    let transition_proof_bytes = cut.transition_proof.encode().ok()?.len();
    let receipt_bytes = cut.availability_receipt.encode().len();
    let registrations = cut.registrations.len();
    if registrations > MAX_CUT_REGISTRATIONS
        || u16::try_from(registrations).is_err()
        || u32::try_from(certificate_bytes).is_err()
        || u32::try_from(parent_precommit_receipt_bytes).is_err()
        || u32::try_from(transition_proof_bytes).is_err()
        || u32::try_from(receipt_bytes).is_err()
    {
        return None;
    }
    CUT_COMMITMENT_BYTES
        .checked_add(STATE_COMMITMENT_BYTES)?
        .checked_add(size_of::<u32>())?
        .checked_add(certificate_bytes)?
        .checked_add(size_of::<u32>())?
        .checked_add(parent_precommit_receipt_bytes)?
        .checked_add(size_of::<u32>())?
        .checked_add(transition_proof_bytes)?
        .checked_add(size_of::<u16>())?
        .checked_add(registrations.checked_mul(size_of::<Hash384>())?)?
        .checked_add(size_of::<u32>())?
        .checked_add(receipt_bytes)?
        .checked_add(size_of::<u16>())?
        .checked_add(private_section(cut).len())
}

pub(super) fn decode_cut(
    reader: &mut Reader<'_>,
    limits: WireLimits,
) -> Result<CutAnnouncement, DecodeError> {
    let commitment = CutCommitment::from_bytes(reader.bytes(CUT_COMMITMENT_BYTES)?)
        .map_err(|_| DecodeError::InvalidField("cut commitment"))?;
    let state = StateCommitment::from_bytes(reader.bytes(STATE_COMMITMENT_BYTES)?)
        .map_err(|_| DecodeError::InvalidField("state commitment"))?;
    let candidate = CutCandidate::new(commitment, state)
        .map_err(|_| DecodeError::InvalidField("cut candidate"))?;

    let length = usize::try_from(reader.u32()?).map_err(|_| DecodeError::LengthLimit)?;
    if length == 0 || length > MAX_CERTIFICATE_BYTES {
        return Err(DecodeError::LengthLimit);
    }
    let certificate =
        Certificate::from_bytes(reader.bytes(length)?, limits.max_availability_signers)
            .map_err(|_| DecodeError::InvalidField("cut certificate"))?;

    let length = usize::try_from(reader.u32()?).map_err(|_| DecodeError::LengthLimit)?;
    if length > limits.max_parent_precommit_receipt_bytes {
        return Err(DecodeError::LengthLimit);
    }
    let parent_precommit_receipt =
        ParentPrecommitReceipt::from_bytes(reader.bytes(length)?, limits.max_availability_signers)
            .map_err(|_| DecodeError::InvalidField("parent precommit receipt"))?;
    if candidate.commitment().parent_precommit_receipt_id() != parent_precommit_receipt.id() {
        return Err(DecodeError::InvalidField(
            "parent precommit receipt does not match cut candidate",
        ));
    }

    let length = usize::try_from(reader.u32()?).map_err(|_| DecodeError::LengthLimit)?;
    if length > MAX_CUT_TRANSITION_PROOF_BYTES {
        return Err(DecodeError::LengthLimit);
    }
    let transition_proof = CutTransitionProof::from_bytes(reader.bytes(length)?)
        .map_err(|_| DecodeError::InvalidField("cut transition proof"))?;

    let registration_count = usize::from(reader.u16()?);
    if registration_count > MAX_CUT_REGISTRATIONS {
        return Err(DecodeError::LengthLimit);
    }
    let mut registrations = Vec::with_capacity(registration_count);
    let mut seen = BTreeSet::new();
    for _ in 0..registration_count {
        let block_id = take_id(reader)?;
        if block_id == Hash384::ZERO {
            return Err(DecodeError::InvalidField("zero work registration"));
        }
        if !seen.insert(block_id) {
            return Err(DecodeError::InvalidField("duplicate work registration"));
        }
        registrations.push(block_id);
    }

    let receipt_length = usize::try_from(reader.u32()?).map_err(|_| DecodeError::LengthLimit)?;
    if receipt_length == 0 || receipt_length > limits.max_availability_receipt_bytes {
        return Err(DecodeError::LengthLimit);
    }
    let availability_receipt = AvailabilityReceipt::from_bytes(
        reader.bytes(receipt_length)?,
        limits.availability_batch,
        limits.max_availability_signers,
    )
    .map_err(|_| DecodeError::InvalidField("availability receipt"))?;
    validate_receipt_candidate(&candidate, &availability_receipt)?;
    let private_length = usize::from(reader.u16()?);
    if private_length > TSP2_CUT_ITEMS_MAX_BYTES {
        return Err(DecodeError::LengthLimit);
    }
    let private = if private_length == 0 {
        Tsp2CutItems::default()
    } else {
        let items = Tsp2CutItems::from_bytes(reader.bytes(private_length)?)
            .map_err(|_| DecodeError::InvalidField("private cut items"))?;
        if items.is_empty() {
            return Err(DecodeError::InvalidField("empty private cut items"));
        }
        items
    };
    Ok(CutAnnouncement {
        candidate,
        certificate,
        parent_precommit_receipt,
        transition_proof,
        registrations,
        availability_receipt,
        private,
    })
}

fn validate_receipt_candidate(
    candidate: &CutCandidate,
    receipt: &AvailabilityReceipt,
) -> Result<(), DecodeError> {
    let commitment = candidate.commitment();
    let context = receipt.outcome().context();
    if commitment.chain_id() != context.chain_id()
        || commitment.protocol_version() != context.protocol_version()
        || commitment.params_hash() != context.params_hash()
        || commitment.validator_set_id() != context.validator_set_id()
        || commitment.height() != context.target_height()
        || commitment.previous_cut_id() != context.predecessor_cut_id()
        || commitment.availability_outcome_id() != receipt.outcome().id()
    {
        return Err(DecodeError::InvalidField(
            "availability receipt does not match cut candidate",
        ));
    }
    Ok(())
}

pub(super) fn encode_work(writer: &mut Writer, items: &[RawWorkPayload]) {
    let mut encoded: Vec<(&WorkHeader, Vec<u8>)> =
        Vec::with_capacity(items.len().min(MAX_WORK_RESPONSE_ITEMS));
    for work in items {
        if encoded.len() == MAX_WORK_RESPONSE_ITEMS {
            break;
        }
        let block_id = work.header.block_id();
        let body = work.body.encode();
        if body.len() > MAX_WORK_BODY_BYTES
            || encoded
                .iter()
                .any(|(header, _)| header.block_id() == block_id)
        {
            continue;
        }
        encoded.push((&work.header, body));
    }
    writer.u16(encoded.len() as u16);
    for (header, _) in &encoded {
        writer.bytes(&header.encode());
    }
    for (_, body) in &encoded {
        writer.u32(body.len() as u32);
        writer.bytes(body);
    }
}

pub(super) fn decode_work(
    reader: &mut Reader<'_>,
    limits: WireLimits,
) -> Result<Vec<RawWorkPayload>, DecodeError> {
    let count = usize::from(reader.u16()?);
    if count == 0 || count > MAX_WORK_RESPONSE_ITEMS {
        return Err(DecodeError::LengthLimit);
    }
    let mut headers = Vec::with_capacity(count);
    for _ in 0..count {
        let header = WorkHeader::from_bytes(reader.bytes(WORK_HEADER_BYTES)?)
            .map_err(|_| DecodeError::InvalidField("work header"))?;
        if headers
            .iter()
            .any(|known: &WorkHeader| known.block_id() == header.block_id())
        {
            return Err(DecodeError::InvalidField("duplicate work block"));
        }
        headers.push(header);
    }
    let mut items = Vec::with_capacity(count);
    for header in headers {
        let length = usize::try_from(reader.u32()?).map_err(|_| DecodeError::LengthLimit)?;
        if length > MAX_WORK_BODY_BYTES {
            return Err(DecodeError::LengthLimit);
        }
        if u32::try_from(length).ok() != Some(header.payload_length()) {
            return Err(DecodeError::InvalidField("work payload length"));
        }
        let body = WorkBody::from_bytes(reader.bytes(length)?, limits.work_body)
            .map_err(|_| DecodeError::InvalidField("work body"))?;
        items.push(RawWorkPayload { header, body });
    }
    Ok(items)
}

pub(super) fn encode_compact_work(writer: &mut Writer, items: &[CompactWork]) {
    let mut encoded: Vec<(Hash384, &CompactWork)> =
        Vec::with_capacity(items.len().min(MAX_LIVE_WORK_IDS));
    for work in items {
        if encoded.len() == MAX_LIVE_WORK_IDS {
            break;
        }
        let block_id = work.block_id();
        if encoded.iter().all(|(known, _)| *known != block_id) {
            encoded.push((block_id, work));
        }
    }
    writer.u16(encoded.len() as u16);
    for (_, work) in encoded {
        writer.bytes(&work.header.encode());
        let parents = work.parents.ids();
        writer.u8(parents.len() as u8);
        for parent in parents {
            put_id(writer, *parent);
        }
        writer.u16(work.transactions.len() as u16);
        for listed in &work.transactions {
            put_id(writer, listed.transaction_id);
            put_id(writer, listed.witness_id);
        }
    }
}

pub(super) fn decode_compact_work(
    reader: &mut Reader<'_>,
    limits: WireLimits,
) -> Result<Vec<CompactWork>, DecodeError> {
    let count = usize::from(reader.u16()?);
    if count == 0 || count > MAX_LIVE_WORK_IDS {
        return Err(DecodeError::LengthLimit);
    }
    let mut block_ids = Vec::with_capacity(count);
    let mut items = Vec::with_capacity(count);
    for _ in 0..count {
        let header = WorkHeader::from_bytes(reader.bytes(WORK_HEADER_BYTES)?)
            .map_err(|_| DecodeError::InvalidField("work header"))?;
        let block_id = header.block_id();
        if block_ids.contains(&block_id) {
            return Err(DecodeError::InvalidField("duplicate work block"));
        }
        block_ids.push(block_id);
        let parent_count = usize::from(reader.u8()?);
        if parent_count > MAX_PARENTS {
            return Err(DecodeError::LengthLimit);
        }
        let mut parents = Vec::with_capacity(parent_count);
        for _ in 0..parent_count {
            parents.push(take_id(reader)?);
        }
        let parents =
            ParentSet::new(parents).map_err(|_| DecodeError::InvalidField("work parents"))?;
        let transaction_count = usize::from(reader.u16()?);
        if transaction_count > limits.max_work_transactions() {
            return Err(DecodeError::LengthLimit);
        }
        let mut transactions: Vec<CompactTransaction> = Vec::with_capacity(transaction_count);
        for _ in 0..transaction_count {
            let listed = CompactTransaction {
                transaction_id: take_id(reader)?,
                witness_id: take_id(reader)?,
            };
            if transactions
                .iter()
                .any(|known| known.transaction_id == listed.transaction_id)
            {
                return Err(DecodeError::InvalidField("duplicate work transaction"));
            }
            transactions.push(listed);
        }
        items.push(CompactWork {
            header,
            parents,
            transactions,
        });
    }
    Ok(items)
}

/// A request or answer names each block once, and no more blocks than one live fetch carries.
pub(super) fn decode_work_batch<'a, T>(
    reader: &mut Reader<'a>,
    mut item: impl FnMut(&mut Reader<'a>) -> Result<(Hash384, T), DecodeError>,
) -> Result<Vec<T>, DecodeError> {
    let count = usize::from(reader.u16()?);
    if count == 0 || count > MAX_LIVE_WORK_IDS {
        return Err(DecodeError::LengthLimit);
    }
    let mut blocks = Vec::with_capacity(count);
    let mut items = Vec::with_capacity(count);
    for _ in 0..count {
        let (block_id, decoded) = item(reader)?;
        if blocks.contains(&block_id) {
            return Err(DecodeError::InvalidField("work transaction blocks"));
        }
        blocks.push(block_id);
        items.push(decoded);
    }
    Ok(items)
}

/// Positions rise strictly, so a request names each transaction once.
pub(super) fn decode_work_positions(
    reader: &mut Reader<'_>,
    limits: WireLimits,
) -> Result<Vec<u16>, DecodeError> {
    let count = usize::from(reader.u16()?);
    let maximum = limits.max_work_transactions();
    if count == 0 || count > maximum {
        return Err(DecodeError::LengthLimit);
    }
    let mut indexes: Vec<u16> = Vec::with_capacity(count);
    for _ in 0..count {
        let index = reader.u16()?;
        if usize::from(index) >= maximum || indexes.last().is_some_and(|last| *last >= index) {
            return Err(DecodeError::InvalidField("work transaction positions"));
        }
        indexes.push(index);
    }
    Ok(indexes)
}

pub(super) fn decode_work_transactions(
    reader: &mut Reader<'_>,
    limits: WireLimits,
) -> Result<Vec<Vec<u8>>, DecodeError> {
    let count = usize::from(reader.u16()?);
    if count == 0 || count > limits.max_work_transactions() {
        return Err(DecodeError::LengthLimit);
    }
    let mut transactions = Vec::with_capacity(count);
    let mut total = 0_usize;
    for _ in 0..count {
        let length = usize::try_from(reader.u32()?).map_err(|_| DecodeError::LengthLimit)?;
        total = total.checked_add(length).ok_or(DecodeError::LengthLimit)?;
        if length == 0
            || length > limits.transaction_max_wire_bytes
            || total > limits.work_body.max_body_bytes
        {
            return Err(DecodeError::LengthLimit);
        }
        transactions.push(reader.bytes(length)?.to_vec());
    }
    Ok(transactions)
}

pub(super) fn encode_content_ids(writer: &mut Writer, ids: &[Hash384], maximum: usize) {
    let mut bounded = Vec::with_capacity(ids.len().min(maximum));
    for id in ids {
        if bounded.len() == maximum {
            break;
        }
        if !bounded.contains(id) {
            bounded.push(*id);
        }
    }
    writer.u16(bounded.len() as u16);
    for id in bounded {
        put_id(writer, id);
    }
}

pub(super) fn decode_content_ids(
    reader: &mut Reader<'_>,
    maximum: usize,
    require_non_empty: bool,
) -> Result<Vec<Hash384>, DecodeError> {
    let count = usize::from(reader.u16()?);
    if count > maximum || (require_non_empty && count == 0) {
        return Err(DecodeError::LengthLimit);
    }
    let mut ids = Vec::with_capacity(count);
    for _ in 0..count {
        let id = take_id(reader)?;
        if ids.contains(&id) {
            return Err(DecodeError::InvalidField("duplicate content ID"));
        }
        ids.push(id);
    }
    Ok(ids)
}

pub(super) fn encode_transactions(writer: &mut Writer, transactions: &[Vec<u8>]) {
    let mut encoded: Vec<&Vec<u8>> = Vec::with_capacity(MAX_TRANSACTION_RESPONSE_ITEMS);
    for raw in transactions {
        if encoded.len() == MAX_TRANSACTION_RESPONSE_ITEMS {
            break;
        }
        if raw.is_empty() || raw.len() > MAX_TRANSACTION_BYTES || encoded.contains(&raw) {
            continue;
        }
        encoded.push(raw);
    }
    writer.u16(encoded.len() as u16);
    for raw in encoded {
        writer.u32(raw.len() as u32);
        writer.bytes(raw);
    }
}

pub(super) fn decode_transactions(
    reader: &mut Reader<'_>,
    maximum_wire_bytes: usize,
) -> Result<Vec<Vec<u8>>, DecodeError> {
    let count = usize::from(reader.u16()?);
    if count > MAX_TRANSACTION_RESPONSE_ITEMS {
        return Err(DecodeError::LengthLimit);
    }
    let mut transactions: Vec<Vec<u8>> = Vec::with_capacity(count);
    for _ in 0..count {
        let length = usize::try_from(reader.u32()?).map_err(|_| DecodeError::LengthLimit)?;
        if length == 0 || length > maximum_wire_bytes {
            return Err(DecodeError::LengthLimit);
        }
        let raw = reader.bytes(length)?.to_vec();
        if transactions.contains(&raw) {
            return Err(DecodeError::InvalidField("duplicate transaction"));
        }
        transactions.push(raw);
    }
    Ok(transactions)
}

pub(super) fn bounded_count(value: u16, maximum: u16) -> Result<u16, DecodeError> {
    if value > maximum {
        return Err(DecodeError::LengthLimit);
    }
    Ok(value)
}

pub(super) fn encode_peer_advertisements(writer: &mut Writer, peers: &[PeerAdvertisement]) {
    let bounded = peers.len().min(MAX_PEER_ADVERTISEMENTS);
    writer.u16(bounded as u16);
    for peer in peers.iter().take(bounded) {
        let id = peer.peer_id.to_bytes();
        writer.u16(id.len() as u16);
        writer.bytes(&id);
        writer.bytes(peer.node_identity.as_bytes());
        let addresses = peer.addresses.len().min(MAX_PEER_ADDRESSES);
        writer.u16(addresses as u16);
        for address in peer.addresses.iter().take(addresses) {
            let raw = address.to_vec();
            writer.u16(raw.len() as u16);
            writer.bytes(&raw);
        }
    }
}

pub(super) fn decode_peer_advertisements(
    reader: &mut Reader<'_>,
) -> Result<Vec<PeerAdvertisement>, DecodeError> {
    let count = usize::from(reader.u16()?);
    if count > MAX_PEER_ADVERTISEMENTS {
        return Err(DecodeError::LengthLimit);
    }
    let mut peers = Vec::with_capacity(count);
    for _ in 0..count {
        let id_length = usize::from(reader.u16()?);
        if id_length == 0 || id_length > MAX_PEER_ID_BYTES {
            return Err(DecodeError::LengthLimit);
        }
        let peer_id = PeerId::from_bytes(reader.bytes(id_length)?)
            .map_err(|_| DecodeError::InvalidField("peer ID"))?;
        let node_identity = NodeIdentityId::from_bytes(reader.fixed::<NODE_ID_BYTES>()?);
        let address_count = usize::from(reader.u16()?);
        if address_count > MAX_PEER_ADDRESSES {
            return Err(DecodeError::LengthLimit);
        }
        let mut addresses = Vec::with_capacity(address_count);
        for _ in 0..address_count {
            let length = usize::from(reader.u16()?);
            if length == 0 || length > MAX_MULTIADDR_BYTES {
                return Err(DecodeError::LengthLimit);
            }
            let address = Multiaddr::try_from(reader.bytes(length)?.to_vec())
                .map_err(|_| DecodeError::InvalidField("peer address"))?;
            if !addresses.contains(&address) {
                addresses.push(address);
            }
        }
        peers.push(PeerAdvertisement {
            peer_id,
            node_identity,
            addresses,
        });
    }
    Ok(peers)
}

#[cfg(test)]
pub(crate) fn test_wire_limits() -> WireLimits {
    let (rules, _) = crate::chain::engine::tests::manifest()
        .build()
        .expect("the development manifest builds");
    WireLimits::for_rules(rules)
}

pub(in crate::p2p) fn decode_error(error: DecodeError) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, error.to_string())
}
