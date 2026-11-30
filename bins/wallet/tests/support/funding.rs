use super::*;

impl Shared {
    fn funded_record(&self, address: &str) -> Option<UtxoRecord> {
        let funding = self
            .funded
            .iter()
            .chain(&self.additional_funding)
            .find(|funding| funding.address == address)?;
        Some(UtxoRecord {
            outpoint: OutPointDto {
                transaction_id: Hash384Hex::new(funding.transaction_id),
                output_index: funding.output_index,
            },
            amount: AtomAmount::new(funding.amount),
            created_finalized_height: funding.created_finalized_height,
            source: funding.source,
        })
    }

    fn funded_records(&self, address: &str) -> Vec<UtxoRecord> {
        let mut records = self
            .funded
            .iter()
            .chain(&self.additional_funding)
            .filter(|funding| funding.address == address)
            .map(|funding| UtxoRecord {
                outpoint: OutPointDto {
                    transaction_id: Hash384Hex::new(funding.transaction_id),
                    output_index: funding.output_index,
                },
                amount: AtomAmount::new(funding.amount),
                created_finalized_height: funding.created_finalized_height,
                source: funding.source,
            })
            .collect::<Vec<_>>();
        records.sort_by_key(|record| record.outpoint);
        records
    }

    pub(super) fn answer(&self, method: &str, path: &str, body: &[u8]) -> (StatusCode, Value) {
        let batch = || {
            serde_json::from_slice::<AddressBatchRequest>(body)
                .map(|request| request.addresses)
                .unwrap_or_default()
        };
        match (method, path) {
            ("GET", "/v1/node/identity") => json(NodeIdentity {
                api_version: ApiVersion::V1,
                network: self.manifest.network,
                chain_id: self.manifest.chain_id,
                identity: NodeIdentityHex::from_bytes(*self.signer.identity()),
                public_key: Mldsa65PublicKeyHex::from_bytes(*self.signer.public_key()),
                key_scheme: NodeKeyScheme::Mldsa65,
            }),
            ("GET", "/v1/node/info") => json(NodeInfo {
                api_version: ApiVersion::V1,
                network: self.manifest.network,
                chain_id: self.manifest.chain_id,
                protocol_version: self.manifest.protocol_version,
                params_hash: self.manifest.params_hash,
                node_version: "test".to_owned(),
                identity: NodeIdentityHex::from_bytes(
                    self.node_identity.unwrap_or(*self.signer.identity()),
                ),
                storage_mode: StorageModeName::Full,
                history_floor: 0,
                address_index_height: Some(self.manifest.finalized.height),
                finalized: self.manifest.finalized,
                started_at_millis: 1,
            }),
            ("GET", "/v1/node/sync") => {
                let left = self.behind_reads.load(Ordering::SeqCst);
                if left > 0 && left < u64::MAX {
                    self.behind_reads.store(left - 1, Ordering::SeqCst);
                }
                let behind_by = if left > 0 { 500 } else { 0 };
                json(SyncStatus {
                    api_version: ApiVersion::V1,
                    synced: left == 0,
                    finalized_height: self.manifest.finalized.height,
                    best_peer_height: Some(self.manifest.finalized.height + behind_by),
                    behind_by,
                    peers: 3,
                })
            }
            ("GET", "/v1/transactions/manifest") => json(self.manifest.clone()),
            ("GET", "/v1/fees/estimate") => json(FeeEstimate {
                api_version: ApiVersion::V1,
                finalized_height: self.manifest.finalized.height,
                minimum_fee_per_mass: self.manifest.minimum_fee_per_mass,
                max_transaction_mass: self.manifest.max_transaction_mass,
                pooled_mass: 0,
                suggestions: [
                    (FeePriority::Minimum, 1),
                    (FeePriority::Normal, 2),
                    (FeePriority::Priority, 5),
                ]
                .into_iter()
                .map(|(priority, rate)| FeeSuggestion {
                    priority,
                    fee_per_mass: AtomAmount::new(rate),
                    mass_ahead: 0,
                })
                .collect(),
            }),
            ("POST", "/v1/address/changes") => {
                let request: AddressChangesRequest = serde_json::from_slice(body).unwrap();
                let changes = request
                    .addresses
                    .iter()
                    .filter(|_| {
                        self.funded.as_ref().is_some_and(|funding| {
                            request.after_height < funding.created_finalized_height
                        })
                    })
                    .filter_map(|address| {
                        self.funded_record(address).map(|record| AddressChange {
                            address: address.clone(),
                            finalized_height: record.created_finalized_height,
                            balance: record.amount,
                            received: vec![record],
                            spent: Vec::new(),
                            utxos: 1,
                        })
                    })
                    .collect();
                json(AddressChanges {
                    api_version: ApiVersion::V1,
                    after_height: request.after_height,
                    indexed_height: HEIGHT,
                    changes,
                    resync: Vec::new(),
                })
            }
            ("POST", "/v1/address/balances") => json(AddressBalances {
                api_version: ApiVersion::V1,
                indexed_height: HEIGHT,
                balances: batch()
                    .into_iter()
                    .map(|address| {
                        let record = self.funded_record(&address);
                        BalanceEntry {
                            balance: record
                                .as_ref()
                                .map_or(AtomAmount::new(0), |record| record.amount),
                            utxos: u64::from(record.is_some()),
                            address,
                        }
                    })
                    .collect(),
            }),
            ("POST", "/v1/address/utxos") => json(AddressUtxoBatch {
                api_version: ApiVersion::V1,
                indexed_height: HEIGHT,
                addresses: batch()
                    .into_iter()
                    .map(|address| AddressUtxos {
                        utxos: self.funded_record(&address).into_iter().collect(),
                        address,
                        truncated: false,
                    })
                    .collect(),
            }),
            ("GET", page) if page.starts_with("/v1/address/") && page.ends_with("/utxos") => {
                let address = page
                    .trim_start_matches("/v1/address/")
                    .trim_end_matches("/utxos")
                    .to_owned();
                json(UtxoPage {
                    api_version: ApiVersion::V1,
                    network: self.manifest.network,
                    address: address.clone(),
                    anchor: UtxoPageAnchor {
                        height: self.manifest.finalized.height,
                        cut_id: self.manifest.finalized.cut_id,
                        state_root: self.manifest.finalized.state_root,
                    },
                    utxos: self.funded_records(&address),
                    next_cursor: None,
                })
            }
            ("POST", "/v1/mempool/pending") => {
                let wanted = batch();
                let entries = self
                    .pending
                    .lock()
                    .unwrap()
                    .iter()
                    .filter(|entry| wanted.contains(&entry.address))
                    .cloned()
                    .collect();
                json(PendingPayments {
                    api_version: ApiVersion::V1,
                    finalized_height: HEIGHT,
                    entries,
                })
            }
            ("POST", "/v1/keys/registered") => match &self.admission_anchor {
                Some(admission_anchor) => json(KeyReferenceBatch {
                    api_version: ApiVersion::V1,
                    admission_anchor: admission_anchor.clone(),
                    registrations: batch()
                        .into_iter()
                        .map(|address| KeyReference {
                            usable_at_admission_anchor: self
                                .registered_addresses
                                .contains(&address),
                            address,
                        })
                        .collect(),
                }),
                None => refuse(
                    StatusCode::NOT_FOUND,
                    ApiErrorCode::NotFound,
                    "no key registration view is configured",
                ),
            },
            ("POST", "/v1/staking/positions") => json(StakePositionList {
                api_version: ApiVersion::V1,
                finalized_height: HEIGHT,
                positions: Vec::new(),
                next_cursor: None,
            }),
            ("POST", "/v1/transactions/status") => {
                let request: TransactionStatusBatchRequest = serde_json::from_slice(body).unwrap();
                let pooled = self.pooled.lock().unwrap().clone();
                let (known, unknown) = request
                    .transaction_ids
                    .into_iter()
                    .partition::<Vec<_>, _>(|id| pooled.contains(&id.hash()));
                json(TransactionStatusBatch {
                    api_version: ApiVersion::V1,
                    statuses: known.into_iter().map(processing).collect(),
                    unknown,
                })
            }
            ("POST", "/v1/transactions") => self.submit(body),
            ("GET", status)
                if status.starts_with("/v1/transactions/") && status.ends_with("/status") =>
            {
                let id = &status[17..status.len() - 7];
                match Hash384::from_hex(id) {
                    Ok(hash) if self.pooled.lock().unwrap().contains(&hash) => {
                        json(processing(Hash384Hex::new(hash)))
                    }
                    _ => self
                        .funding_view(id)
                        .map_or_else(unknown_transaction, |view| json(view.status)),
                }
            }
            ("GET", view) if view.starts_with("/v1/transactions/") => self
                .funding_view(&view[17..])
                .map_or_else(unknown_transaction, json),
            ("GET", history)
                if history.starts_with("/v1/address/") && history.ends_with("/history") =>
            {
                let address = history
                    .trim_start_matches("/v1/address/")
                    .trim_end_matches("/history")
                    .to_owned();
                let events = self
                    .funded_record(&address)
                    .map(|record| AddressEvent {
                        finalized_height: record.created_finalized_height,
                        kind: AddressEventKind::Received,
                        outpoint: record.outpoint,
                        amount: record.amount,
                        source: record.source,
                        transaction_id: None,
                    })
                    .into_iter()
                    .collect();
                json(AddressHistoryPage {
                    api_version: ApiVersion::V1,
                    address,
                    indexed_height: HEIGHT,
                    history_from: 0,
                    events,
                    next_cursor: None,
                })
            }
            _ => refuse(
                StatusCode::NOT_FOUND,
                ApiErrorCode::NotFound,
                "no such route",
            ),
        }
    }

    fn funding_view(&self, id: &str) -> Option<TransactionView> {
        let funding = self.funded.clone()?;
        if id != funding.transaction_id.to_hex() || self.hide_transactions.load(Ordering::Relaxed) {
            return None;
        }
        let spent = funding.amount + 1_000;
        Some(TransactionView {
            api_version: ApiVersion::V1,
            transaction_id: Hash384Hex::new(funding.transaction_id),
            witness_id: Hash384Hex::new(Hash384([0x5c; 48])),
            kind: TransactionKind::Payment,
            protocol_version: 1,
            rules_hash: Hash384Hex::new(Hash384([0x32; 48])),
            valid_from_height: funding.created_finalized_height.saturating_sub(2),
            valid_until_height: funding.created_finalized_height + 100,
            inputs: vec![InputView {
                transaction_id: Hash384Hex::new(Hash384([0x5b; 48])),
                output_index: 0,
                spends: Some(SpentOutput {
                    address: FUNDING_SENDER.to_owned(),
                    lock: "ab".repeat(48),
                    amount: AtomAmount::new(spent),
                    source: UtxoSource::Regular,
                    created_finalized_height: 3,
                    block_id: None,
                }),
            }],
            outputs: vec![OutputView {
                index: funding.output_index,
                amount: AtomAmount::new(funding.amount),
                address: funding.address,
                lock: "cd".repeat(48),
            }],
            payload_hex: Some(hex::encode(FUNDING_PAYLOAD)),
            operation: None,
            witnesses: 1,
            authorizations: Vec::new(),
            wire_bytes: 6_000,
            mass: 7_000,
            input_total: Some(AtomAmount::new(spent)),
            output_total: AtomAmount::new(funding.amount),
            fee: Some(AtomAmount::new(1_000)),
            wire_hex: String::new(),
            status: TransactionStatus {
                api_version: ApiVersion::V1,
                transaction_id: Hash384Hex::new(funding.transaction_id),
                lifecycle: TransactionLifecycle::Finalized,
                observed_work: Some(ObservedWork {
                    block_id: Hash384Hex::new(WORK),
                }),
                registered_cut: Some(cut(funding.created_finalized_height)),
                finalized_cut: Some(cut(funding.created_finalized_height)),
                failure: None,
            },
            block_id: Some(Hash384Hex::new(WORK)),
            confirmations: HEIGHT.saturating_sub(funding.created_finalized_height) + 1,
            work_confirmations: Some(WORK_CONFIRMATIONS),
            finalized_at_millis: Some(1),
        })
    }

    pub(super) fn submit(&self, body: &[u8]) -> (StatusCode, Value) {
        if self
            .busy_submissions
            .fetch_update(Ordering::SeqCst, Ordering::SeqCst, |left| {
                left.checked_sub(1)
            })
            .is_ok()
        {
            return refuse(
                StatusCode::SERVICE_UNAVAILABLE,
                ApiErrorCode::Unavailable,
                "the node is busy; retry shortly",
            );
        }
        let request: TransactionSubmissionRequest = serde_json::from_slice(body).unwrap();
        let limits = self.manifest.wire_limits().unwrap();
        let Ok(transaction) = request.decode_wire(limits) else {
            return refuse(
                StatusCode::BAD_REQUEST,
                ApiErrorCode::InvalidRequest,
                "not a canonical transaction",
            );
        };
        if let Some(reason) = *self.conflict.lock().unwrap() {
            let refusal = ApiError::new(ApiErrorCode::Conflict, "refused".to_owned())
                .unwrap()
                .with_reason(reason)
                .unwrap();
            return (StatusCode::CONFLICT, serde_json::to_value(refusal).unwrap());
        }
        let mut anchors = Vec::with_capacity(transaction.body().inputs().len());
        for input in transaction.body().inputs() {
            let Some(funding) = self
                .funded
                .iter()
                .chain(self.additional_funding.iter())
                .find(|funding| {
                    input.transaction_id == funding.transaction_id
                        && input.output_index == funding.output_index
                })
            else {
                return refuse(
                    StatusCode::BAD_REQUEST,
                    ApiErrorCode::InvalidRequest,
                    "the inputs are not authorized",
                );
            };
            let lock = Address::parse_for_network(&funding.address, AddressNetwork::Development)
                .unwrap()
                .lock();
            anchors.push(AnchorInput {
                amount: funding.amount,
                lock,
            });
        }
        let authorized = if self.registered_keys.0.is_empty() {
            verify_input_authorizations(&transaction, &anchors)
        } else {
            verify_input_authorizations_with_resolver(&transaction, &anchors, &self.registered_keys)
        };
        if authorized.is_err() {
            return refuse(
                StatusCode::BAD_REQUEST,
                ApiErrorCode::InvalidRequest,
                "the inputs are not authorized",
            );
        }
        self.submitted
            .lock()
            .unwrap()
            .push(transaction.canonical_bytes());
        self.pooled
            .lock()
            .unwrap()
            .push(transaction.transaction_id());
        json(TransactionSubmissionReceipt {
            api_version: ApiVersion::V1,
            transaction_id: Hash384Hex::new(transaction.transaction_id()),
            lifecycle: TransactionLifecycle::Processing,
        })
    }
}

pub fn manifest() -> TransactionManifest {
    let mut manifest = TransactionManifest {
        api_version: ApiVersion::V1,
        network: Network::Development,
        chain_id: Hash384Hex::new(CHAIN),
        protocol_version: 1,
        params_hash: Hash384Hex::new(Hash384([0x31; 48])),
        ledger_rules_hash: Hash384Hex::new(Hash384([0x32; 48])),
        finalized: cut(HEIGHT),
        transaction_limits: TransactionLimitsDto {
            max_wire_bytes: 46 * 1024,
            max_inputs: 8,
            max_outputs: 8,
            max_operation_bytes: 10_000,
            max_witnesses: 10,
            max_signature_checks: 10,
        },
        transaction_mass_rules: TransactionMassRulesDto {
            wire_byte_mass: 1,
            input_mass: 2,
            output_mass: 3,
            witness_mass: 4,
            operation_byte_mass: 5,
            payload_byte_mass: 6,
        },
        minimum_fee_per_mass: AtomAmount::new(1),
        max_transaction_mass: 200_000,
        max_transparent_payload_bytes: MAX_TRANSPARENT_PAYLOAD_BYTES as u32,
        max_validity_cuts: MAX_TRANSACTION_VALIDITY_CUTS,
    };
    manifest.ledger_rules_hash =
        Hash384Hex::new(Rules::expected_ledger_rules_hash(&manifest).unwrap());
    manifest
}
