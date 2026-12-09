use super::*;
mod item_execution;
mod registration_execution;
mod statement_execution;
pub use registration_execution::RegistrationExecutionVerifier;
pub use statement_execution::StatementExecutionVerifier;
mod utxo_presence;

impl Service {
    pub async fn history(
        &self,
        address: &str,
        cursor: Option<&str>,
        limit: u16,
    ) -> Result<AddressHistoryPage, ServiceError> {
        self.get(
            &format!("/v1/address/{address}/history"),
            &paged(limit, cursor),
        )
        .await
    }

    pub async fn changes(
        &self,
        addresses: &[String],
        after_height: u64,
    ) -> Result<AddressChanges, ServiceError> {
        let request = AddressChangesRequest {
            api_version: ApiVersion::V1,
            addresses: addresses.to_vec(),
            after_height,
        };
        self.post("/v1/address/changes", &request).await
    }

    pub async fn pending(&self, addresses: &[String]) -> Result<PendingPayments, ServiceError> {
        self.post("/v1/mempool/pending", &batch(addresses)).await
    }

    pub async fn registered_key_addresses(
        &self,
        addresses: &[String],
    ) -> Result<BTreeSet<String>, ServiceError> {
        if addresses.is_empty() {
            return Ok(BTreeSet::new());
        }
        Ok(self.registered_key_availability(addresses).await?.addresses)
    }

    /// Returns registered key addresses and the finalized state that admitted them.
    pub async fn registered_key_availability(
        &self,
        addresses: &[String],
    ) -> Result<RegisteredKeyAvailability, ServiceError> {
        let requested = addresses
            .iter()
            .cloned()
            .collect::<BTreeSet<_>>()
            .into_iter()
            .collect::<Vec<_>>();
        if requested.is_empty() {
            return Err(ServiceError::Document(
                "key registration availability needs at least one address".to_owned(),
            ));
        }
        let mut registered = BTreeSet::new();
        let mut admission_anchor = None;
        for addresses in requested.chunks(MAX_ADDRESS_BATCH) {
            let answer: KeyReferenceBatch =
                self.post("/v1/keys/registered", &batch(addresses)).await?;
            merge_registered_key_addresses(
                addresses.iter().cloned().collect(),
                answer,
                &mut admission_anchor,
                &mut registered,
            )?;
        }
        let admission_anchor = admission_anchor.ok_or_else(|| {
            ServiceError::Document(
                "the service did not return a key registration admission anchor".to_owned(),
            )
        })?;
        Ok(RegisteredKeyAvailability {
            admission_anchor,
            addresses: registered,
        })
    }

    pub async fn private_status(&self) -> Result<PrivateTransferStatus, ServiceError> {
        self.get("/v1/private/status", &[]).await
    }

    pub async fn private_anchor(&self) -> Result<PrivateAnchor, ServiceError> {
        self.get("/v1/private/anchor", &[]).await
    }

    /// The bridge that continues from the epoch end `after`, which the caller verified.
    pub async fn finality_bridge(&self, after: &[u8]) -> Result<FinalityBridge, ServiceError> {
        // As many epoch ends as the node puts in one answer, so a verifier that starts from Genesis
        // crosses a long chain within the bridges of one poll.
        let query = [
            ("after", hex::encode(after)),
            (
                "max_links",
                tenrai_traidag::MAX_CERTIFIED_SNAPSHOT_BRIDGE_LINKS.to_string(),
            ),
        ];
        self.get("/v1/finality/bridge", &query).await
    }

    /// The proof that the cut at `height` is final, for the caller to verify.
    pub async fn finalized_cut_proof(
        &self,
        height: u64,
    ) -> Result<FinalizedCutProofAnswer, ServiceError> {
        self.get(&format!("/v1/finality/cuts/{height}"), &[]).await
    }

    pub async fn private_notes(
        &self,
        from: u64,
        limit: u16,
    ) -> Result<PrivateNotePage, ServiceError> {
        let query = [("from", from.to_string()), ("limit", limit.to_string())];
        self.get("/v1/private/notes", &query).await
    }

    /// The next spends from `from_height` up to `at_height`, proven on top of `root`.
    pub async fn private_nullifier_update(
        &self,
        from_height: u64,
        at_height: u64,
        root: Hash384,
    ) -> Result<PrivateNullifierUpdate, ServiceError> {
        let query = [
            ("from_height", from_height.to_string()),
            ("at_height", at_height.to_string()),
            ("root", hex::encode(root.as_bytes())),
        ];
        self.get("/v1/private/nullifier-updates", &query).await
    }

    pub async fn private_records(
        &self,
        from: u64,
        limit: u16,
    ) -> Result<PrivateRecordPage, ServiceError> {
        let query = [("from", from.to_string()), ("limit", limit.to_string())];
        self.get("/v1/private/records", &query).await
    }

    pub async fn private_nullifiers(
        &self,
        from_height: u64,
        limit: u16,
    ) -> Result<PrivateNullifierPage, ServiceError> {
        let query = [
            ("from_height", from_height.to_string()),
            ("limit", limit.to_string()),
        ];
        self.get("/v1/private/nullifiers", &query).await
    }

    /// Public key-sorted nullifiers at a fixed certified height, without account-specific queries.
    pub async fn private_nullifier_keys(
        &self,
        at_height: u64,
        after: Option<Hash384>,
        limit: u16,
    ) -> Result<PrivateNullifierKeyPage, ServiceError> {
        let mut query = vec![
            ("at_height", at_height.to_string()),
            ("limit", limit.to_string()),
        ];
        if let Some(after) = after {
            query.push(("after", hex::encode(after.as_bytes())));
        }
        self.get("/v1/private/nullifier-keys", &query).await
    }

    pub async fn private_statement(
        &self,
        digest: Hash384,
    ) -> Result<PrivateStatement, ServiceError> {
        self.get(
            &format!("/v1/private/statements/{}", hex::encode(digest.as_bytes())),
            &[],
        )
        .await
    }

    /// Pools a private item at `route`: `registrations`, `transfers`, `enters` or `exits`. The
    /// node verifies it before the receipt.
    pub async fn submit_private(
        &self,
        route: &str,
        bytes: &[u8],
    ) -> Result<PrivateSubmissionReceipt, ServiceError> {
        let request = PrivateSubmission {
            bytes: hex::encode(bytes),
        };
        self.post(&format!("/v1/private/{route}"), &request).await
    }

    pub async fn submit(&self, bytes: &[u8]) -> Result<TransactionSubmissionReceipt, ServiceError> {
        let request = TransactionSubmissionRequest {
            api_version: ApiVersion::V1,
            wire_hex: hex::encode(bytes),
        };
        self.post("/v1/transactions", &request).await
    }

    /// One attempt; for a caller that sends again later anyway.
    pub async fn submit_once(
        &self,
        bytes: &[u8],
    ) -> Result<TransactionSubmissionReceipt, ServiceError> {
        let request = TransactionSubmissionRequest {
            api_version: ApiVersion::V1,
            wire_hex: hex::encode(bytes),
        };
        let body = serde_json::to_vec(&request)
            .map_err(|error| ServiceError::Document(error.to_string()))?;
        self.attempt(Method::POST, "/v1/transactions", &[], Some(body), true)
            .await
    }

    /// Resends exactly the object whose inputs the pending wallet reserved. Private funding
    /// travels with its owner authorization, never through the ordinary transaction endpoint.
    pub async fn submit_signed_object_once(
        &self,
        sent: &crate::Sent,
    ) -> Result<Hash384, ServiceError> {
        sent.request_artifact()
            .map_err(|error| ServiceError::Document(error.to_string()))?;
        let frame = sent
            .registration_frame()
            .map_err(|error| ServiceError::Document(error.to_string()))?;
        if let Some(frame) = frame {
            let request = PrivateSubmission {
                bytes: hex::encode(&sent.wire),
            };
            let body = serde_json::to_vec(&request)
                .map_err(|error| ServiceError::Document(error.to_string()))?;
            let receipt: PrivateSubmissionReceipt = self
                .attempt(
                    Method::POST,
                    "/v1/private/registrations",
                    &[],
                    Some(body),
                    true,
                )
                .await?;
            if receipt.id != hex::encode(frame.id().as_bytes()) {
                return Err(ServiceError::Document(
                    "the service acknowledged another private registration".to_owned(),
                ));
            }
            return Ok(sent.transaction_id);
        }
        let receipt = self.submit_once(&sent.wire).await?;
        if receipt.transaction_id.hash() != sent.transaction_id {
            return Err(ServiceError::Document(
                "the service acknowledged another pending transaction".to_owned(),
            ));
        }
        Ok(sent.transaction_id)
    }

    pub async fn status(&self, transaction: Hash384) -> Result<TransactionStatus, ServiceError> {
        self.get(
            &format!(
                "/v1/transactions/{}/status",
                Hash384Hex::new(transaction).to_hex()
            ),
            &[],
        )
        .await
    }

    pub async fn transaction(&self, transaction: Hash384) -> Result<TransactionView, ServiceError> {
        self.get(
            &format!("/v1/transactions/{}", Hash384Hex::new(transaction).to_hex()),
            &[],
        )
        .await
    }

    pub async fn statuses(
        &self,
        transactions: &[Hash384],
    ) -> Result<TransactionStatusBatch, ServiceError> {
        let mut batch = TransactionStatusBatch {
            api_version: ApiVersion::V1,
            statuses: Vec::new(),
            unknown: Vec::new(),
        };
        for chunk in transactions.chunks(MAX_STATUS_BATCH) {
            let request = TransactionStatusBatchRequest {
                api_version: ApiVersion::V1,
                transaction_ids: chunk.iter().copied().map(Hash384Hex::new).collect(),
            };
            let answer: TransactionStatusBatch =
                self.post("/v1/transactions/status", &request).await?;
            batch.statuses.extend(answer.statuses);
            batch.unknown.extend(answer.unknown);
        }
        Ok(batch)
    }

    pub async fn positions(&self, addresses: &[String]) -> Result<StakePositionList, ServiceError> {
        self.positions_page(addresses, None).await
    }

    pub async fn positions_page(
        &self,
        addresses: &[String],
        cursor: Option<&str>,
    ) -> Result<StakePositionList, ServiceError> {
        self.post_with_query(
            "/v1/staking/positions",
            &paged(MAX_STAKE_POSITION_PAGE_LIMIT, cursor),
            &batch(addresses),
        )
        .await
    }

    pub async fn validators(&self, cursor: Option<&str>) -> Result<ValidatorList, ServiceError> {
        self.get("/v1/staking/validators", &paged(256, cursor))
            .await
    }

    pub async fn epoch(&self) -> Result<EpochInfo, ServiceError> {
        self.get("/v1/chain/epoch", &[]).await
    }

    pub async fn unbonding(&self, address: &str) -> Result<UnbondingPositions, ServiceError> {
        self.get(&format!("/v1/address/{address}/unbonding"), &[])
            .await
    }

    pub async fn validator(&self, validator: Hash384) -> Result<ValidatorDetail, ServiceError> {
        self.get(
            &format!(
                "/v1/staking/validators/{}",
                Hash384Hex::new(validator).to_hex()
            ),
            &[],
        )
        .await
    }

    pub async fn staking_estimate(&self, amount: u128) -> Result<StakingEstimate, ServiceError> {
        self.get(
            "/v1/economics/estimate/staking",
            &[("amount", amount.to_string())],
        )
        .await
    }
}

pub(super) fn verify_finalized_utxo_response(
    trust: &Trust,
    request: &FinalizedUtxoProofRequest,
    response: &FinalizedUtxoProofResponse,
) -> Result<Vec<tenrai_traidag::UtxoRecord>, ServiceError> {
    response
        .validate_for(request)
        .map_err(|error| ServiceError::Document(error.to_string()))?;
    if response.network != trust.network || response.chain_id.hash() != trust.chain_id {
        return Err(ServiceError::Document(
            "the finalized proof belongs to another chain".to_owned(),
        ));
    }
    response
        .proofs
        .iter()
        .map(|membership| {
            tenrai_traidag::verify_finalized_utxo_membership(
                request.anchor.state_root.hash(),
                request.anchor.height,
                response.state_commitment.as_bytes(),
                tenrai_traidag::OutPoint {
                    transaction_id: membership.outpoint.transaction_id.hash(),
                    output_index: membership.outpoint.output_index,
                },
                membership.record.as_bytes(),
                &membership.proof.decode(),
            )
            .map_err(|error| {
                ServiceError::Document(format!("invalid finalized output proof: {error}"))
            })
        })
        .collect()
}

/// The backoff, or longer when the service asked for it; `None` when it asked for too long.
pub(super) fn pause(error: &ServiceError, backoff: Duration) -> Option<Duration> {
    let wait = error
        .retry_after()
        .map_or(backoff, |asked| asked.max(backoff));
    (wait <= MAX_RETRY_AFTER).then_some(wait)
}

/// tenrai-api names the pause in milliseconds in the body; proxies send whole seconds.
pub(super) fn retry_after(
    document: Option<&serde_json::Value>,
    headers: &HeaderMap,
) -> Option<Duration> {
    document
        .and_then(|value| value["retry_after_millis"].as_u64())
        .map(Duration::from_millis)
        .or_else(|| {
            headers
                .get("retry-after")
                .and_then(|value| value.to_str().ok())
                .and_then(|value| value.trim().parse::<u64>().ok())
                .map(Duration::from_secs)
        })
}

/// A reason this wallet does not know reads as none, so the refusal stays an unknown outcome.
pub(super) fn refusal_reason(document: Option<&serde_json::Value>) -> Option<ApiErrorReason> {
    document
        .and_then(|value| value.get("reason"))
        .and_then(|reason| ApiErrorReason::deserialize(reason).ok())
}

pub(super) fn is_loopback_host(host: &str) -> bool {
    let host = host.trim_start_matches('[').trim_end_matches(']');
    host.eq_ignore_ascii_case("localhost")
        || host
            .parse::<IpAddr>()
            .is_ok_and(|address| address.is_loopback())
}

pub(super) fn batch(addresses: &[String]) -> AddressBatchRequest {
    AddressBatchRequest {
        api_version: ApiVersion::V1,
        addresses: addresses.to_vec(),
    }
}

pub(super) fn merge_registered_key_addresses(
    mut expected: BTreeSet<String>,
    answer: KeyReferenceBatch,
    admission_anchor: &mut Option<AdmissionAnchor>,
    registered: &mut BTreeSet<String>,
) -> Result<(), ServiceError> {
    if let Some(existing) = admission_anchor {
        if existing != &answer.admission_anchor {
            return Err(ServiceError::Document(
                "key registration batches used different admission anchors".to_owned(),
            ));
        }
    } else {
        *admission_anchor = Some(answer.admission_anchor.clone());
    }
    let registrations = answer.registrations;
    if registrations.len() != expected.len() {
        return Err(ServiceError::Document(
            "the service returned an inconsistent key registration batch".to_owned(),
        ));
    }
    for registration in registrations {
        if !expected.remove(&registration.address) {
            return Err(ServiceError::Document(
                "the service returned an inconsistent key registration batch".to_owned(),
            ));
        }
        if registration.usable_at_admission_anchor {
            registered.insert(registration.address);
        }
    }
    if expected.is_empty() {
        Ok(())
    } else {
        Err(ServiceError::Document(
            "the service returned an inconsistent key registration batch".to_owned(),
        ))
    }
}

pub(super) fn paged(limit: u16, cursor: Option<&str>) -> Vec<(&'static str, String)> {
    let mut query = vec![("limit", limit.to_string())];
    if let Some(cursor) = cursor {
        query.push(("cursor", cursor.to_owned()));
    }
    query
}

pub(super) async fn read_bounded(mut response: Response) -> Result<Vec<u8>, ServiceError> {
    if response
        .content_length()
        .is_some_and(|length| length > MAX_RESPONSE_BYTES as u64)
    {
        return Err(ServiceError::TooLarge);
    }
    let mut bytes = Vec::new();
    while let Some(chunk) = response
        .chunk()
        .await
        .map_err(|error| ServiceError::Unreachable(error.to_string()))?
    {
        if bytes.len() + chunk.len() > MAX_RESPONSE_BYTES {
            return Err(ServiceError::TooLarge);
        }
        bytes.extend_from_slice(&chunk);
    }
    Ok(bytes)
}

pub(crate) struct Answer<'a> {
    pub(crate) method: &'a str,
    pub(crate) url: &'a Url,
    pub(crate) request: &'a [u8],
    pub(crate) status: u16,
    pub(crate) body: &'a [u8],
    pub(crate) headers: &'a HeaderMap,
}

pub(crate) fn verify_answer(
    trust: &Trust,
    base: &Url,
    answer: &Answer<'_>,
    nonce: [u8; REQUEST_NONCE_BYTES],
) -> Result<(), ServiceError> {
    let header = |name: &'static str| {
        answer
            .headers
            .get(name)
            .and_then(|value| value.to_str().ok())
            .ok_or(ServiceError::Unsigned(name))
    };
    let echoed = hex::decode(header(HEADER_NONCE)?).map_err(|_| ServiceError::Signature)?;
    if echoed != nonce {
        return Err(ServiceError::Signature);
    }
    let identity = hex::decode(header(HEADER_IDENTITY)?).map_err(|_| ServiceError::Signature)?;
    if identity != trust.identity {
        return Err(ServiceError::Stranger);
    }
    let tip_height = header(HEADER_HEIGHT)?
        .parse::<u64>()
        .map_err(|_| ServiceError::Signature)?;
    let signature: [u8; ML_DSA65_SIGNATURE_BYTES] = hex::decode(header(HEADER_SIGNATURE)?)
        .ok()
        .and_then(|bytes| bytes.try_into().ok())
        .ok_or(ServiceError::Signature)?;
    let query = answer
        .url
        .query()
        .map(|query| format!("?{query}"))
        .unwrap_or_default();
    let path = answer.url.path();
    let prefix = base.path().trim_end_matches('/');
    let stripped = (!prefix.is_empty())
        .then(|| path.strip_prefix(prefix))
        .flatten()
        .map(|rest| format!("{rest}{query}"));
    // Proxies may strip the base path, so both targets are tried.
    for target in std::iter::once(format!("{path}{query}")).chain(stripped) {
        let envelope = ResponseEnvelope {
            chain_id: trust.chain_id,
            method: answer.method,
            target: &target,
            request_digest: body_digest(answer.request),
            status: answer.status,
            response_digest: body_digest(answer.body),
            identity: trust.identity,
            nonce,
            tip_height,
        };
        if verify(&trust.public_key, &envelope, &signature).is_ok() {
            return Ok(());
        }
    }
    Err(ServiceError::Signature)
}
