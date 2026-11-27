use super::*;

/// Seals seed entropy into the wallet file the command-line wallet also uses.
#[wasm_bindgen(js_name = sealWalletFile)]
pub fn seal_wallet_file(entropy: &[u8], password: &[u8]) -> Result<Vec<u8>, JsError> {
    vault::seal(entropy, password).map_err(js_error)
}

#[wasm_bindgen(js_name = openWalletFile)]
pub fn open_wallet_file(sealed: &[u8], password: &[u8]) -> Result<Vec<u8>, JsError> {
    vault::open(sealed, password).map_err(js_error)
}

#[wasm_bindgen(js_name = WalletRoot)]
pub struct JsWalletRoot(
    pub(super) tenrai_auth::WalletRoot,
    pub(super) wallet_finality::Shared,
);

#[wasm_bindgen(js_class = WalletRoot)]
impl JsWalletRoot {
    #[wasm_bindgen(constructor)]
    pub fn new(entropy: &[u8], passphrase: &str) -> Result<JsWalletRoot, JsError> {
        hd::wallet_root(entropy, passphrase)
            .map(|root| JsWalletRoot(root, wallet_finality::Shared::default()))
            .map_err(js_error)
    }

    /// Encrypts one local record under this wallet and the requested network's trusted genesis.
    #[wasm_bindgen(js_name = sealStoreRecord)]
    pub fn seal_store_record(
        &self,
        network: &str,
        manifest: Option<String>,
        account: u32,
        record_id: &str,
        plaintext: Vec<u8>,
    ) -> Result<Vec<u8>, JsError> {
        let plaintext = zeroize::Zeroizing::new(plaintext);
        store_record::seal(
            &self.0,
            network,
            manifest.as_deref(),
            account,
            record_id,
            &plaintext,
        )
        .map_err(js_error)
    }

    /// Authenticates the exact record id and returns its plaintext; no key leaves this root.
    #[wasm_bindgen(js_name = openStoreRecord)]
    pub fn open_store_record(
        &self,
        network: &str,
        manifest: Option<String>,
        account: u32,
        record_id: &str,
        sealed: &[u8],
    ) -> Result<js_sys::Uint8Array, JsError> {
        store_record::open(
            &self.0,
            network,
            manifest.as_deref(),
            account,
            record_id,
            sealed,
        )
        .map(|plaintext| js_sys::Uint8Array::from(plaintext.as_slice()))
        .map_err(js_error)
    }

    #[wasm_bindgen(js_name = fingerprint)]
    pub fn fingerprint(&self) -> Result<String, JsError> {
        hd::wallet_fingerprint(&self.0).map_err(js_error)
    }

    #[wasm_bindgen(js_name = derivePublicKey)]
    pub fn derive_public_key(
        &self,
        account: &str,
        branch: &str,
        index: &str,
    ) -> Result<Vec<u8>, JsError> {
        hd::derive_wallet_public_key(&self.0, account, branch, index)
            .map(|key| key.to_bytes().to_vec())
            .map_err(js_error)
    }

    /// `purpose` is `spend`, `operation`, `possession`, or `validator`.
    #[wasm_bindgen(js_name = sign)]
    pub fn sign(
        &self,
        account: &str,
        branch: &str,
        index: &str,
        message: &[u8],
        purpose: &str,
    ) -> Result<Vec<u8>, JsError> {
        self.1.all_ready().map_err(js_error)?;
        let purpose = hd::SigningPurpose::parse(purpose).map_err(js_error)?;
        hd::sign_wallet_authorization(&self.0, account, branch, index, message, purpose)
            .map_err(js_error)
    }

    /// Answers an address proof request with the key at this path.
    #[wasm_bindgen(js_name = proveAddress)]
    pub fn prove_address(
        &self,
        account: &str,
        branch: &str,
        index: &str,
        request: &str,
        now: &str,
    ) -> Result<String, JsError> {
        address_proof::prove(&self.0, (account, branch, index), request, now).map_err(js_error)
    }

    /// Signs the announced key's proof for a Register or Rotate operation.
    #[wasm_bindgen(js_name = signPossession)]
    pub fn sign_possession(
        &self,
        account: &str,
        branch: &str,
        index: &str,
        body_wire: &[u8],
        manifest: &str,
    ) -> Result<Vec<u8>, JsError> {
        let context = context(manifest)?;
        let body = build::decode_body(body_wire, &context).map_err(js_error)?;
        hd::sign_possession(&self.0, account, branch, index, &body).map_err(js_error)
    }

    /// The Messenger ID other wallets see in this wallet's chat requests.
    #[wasm_bindgen(js_name = messengerId)]
    pub fn messenger_id(&self) -> Result<String, JsError> {
        messenger::id(&self.0).map_err(js_error)
    }

    /// A chat request as payload hex, sent with one atom; anyone can read the note.
    #[wasm_bindgen(js_name = messengerRequest)]
    pub fn messenger_request(&self, note: &str) -> Result<String, JsError> {
        messenger::request(&self.0, note).map_err(js_error)
    }

    /// Accepts the request in transaction `request`; the transaction must spend a coin of the
    /// address that request went to, or the requester ignores it.
    #[wasm_bindgen(js_name = messengerAccept)]
    pub fn messenger_accept(
        &self,
        request: &str,
        request_payload_hex: &str,
        text: &str,
    ) -> Result<String, JsError> {
        messenger::accept(&self.0, request, request_payload_hex, text).map_err(js_error)
    }

    /// A message as payload hex in a chat object from `messengerChats`.
    #[wasm_bindgen(js_name = messengerMessage)]
    pub fn messenger_message(&self, chat: &str, text: &str) -> Result<String, JsError> {
        messenger::message(&self.0, chat, text).map_err(js_error)
    }

    /// Chats as JSON from `[{transaction, payload_hex, sent, inputs, to, height, time}]`; texts
    /// still need the display check before they are shown.
    #[wasm_bindgen(js_name = messengerChats)]
    pub fn messenger_chats(&self, observed: &str) -> Result<String, JsError> {
        messenger::chats(&self.0, observed).map_err(js_error)
    }
}

/// The longest note, accept text and message text in bytes, as JSON.
#[wasm_bindgen(js_name = messengerLimits)]
pub fn messenger_limits() -> String {
    messenger::limits()
}

/// Messenger frames belong in a chat and are never shown as a payload.
#[wasm_bindgen(js_name = isMessengerPayload)]
pub fn is_messenger_payload(payload_hex: &str) -> bool {
    messenger::is_messenger(payload_hex)
}

#[wasm_bindgen(js_name = serviceIdentityForPublicKey)]
pub fn service_identity_for_public_key(public_key: &[u8]) -> Result<Vec<u8>, JsError> {
    let public_key: [u8; tenrai_auth::ML_DSA65_PUBLIC_KEY_BYTES] = public_key
        .try_into()
        .map_err(|_| JsError::new("service public key has an invalid length"))?;
    Ok(tenrai_auth::api_envelope::node_identity(&public_key).to_vec())
}

#[wasm_bindgen(js_name = verifyServiceResponse)]
#[allow(clippy::too_many_arguments)]
pub fn verify_service_response(
    public_key: &[u8],
    chain_id_hex: &str,
    method: &str,
    target: &str,
    request_body: &[u8],
    status: u16,
    response_body: &[u8],
    identity: &[u8],
    nonce: &[u8],
    tip_height: &str,
    signature: &[u8],
) -> Result<(), JsError> {
    let public_key: [u8; tenrai_auth::ML_DSA65_PUBLIC_KEY_BYTES] = public_key
        .try_into()
        .map_err(|_| JsError::new("service public key has an invalid length"))?;
    let identity: [u8; tenrai_auth::api_envelope::NODE_IDENTITY_BYTES] = identity
        .try_into()
        .map_err(|_| JsError::new("service identity has an invalid length"))?;
    let nonce: [u8; tenrai_auth::api_envelope::REQUEST_NONCE_BYTES] = nonce
        .try_into()
        .map_err(|_| JsError::new("request nonce has an invalid length"))?;
    let signature: [u8; tenrai_auth::ML_DSA65_SIGNATURE_BYTES] = signature
        .try_into()
        .map_err(|_| JsError::new("service signature has an invalid length"))?;
    let chain_id = tenrai_client_api::Hash384Hex::parse(chain_id_hex)
        .map_err(|_| JsError::new("chain ID is not 48 bytes of lowercase hex"))?
        .hash();
    let tip_height: u64 = tip_height
        .parse()
        .map_err(|_| JsError::new("tip height is not a canonical integer"))?;

    let envelope = tenrai_auth::api_envelope::ResponseEnvelope {
        chain_id,
        method,
        target,
        request_digest: tenrai_auth::api_envelope::body_digest(request_body),
        status,
        response_digest: tenrai_auth::api_envelope::body_digest(response_body),
        identity,
        nonce,
        tip_height,
    };
    tenrai_auth::api_envelope::verify(&public_key, &envelope, &signature)
        .map_err(|_| JsError::new("service response signature is invalid"))
}

/// A wallet's private notes, verified from its own trust root. It says what it needs from a node
/// and takes the answers as they come; see `crates/traidag/src/tsp2/wallet/scan_refresh.rs`.
#[wasm_bindgen(js_name = PrivateScan)]
pub struct JsPrivateScan(pub(super) private_scan::PrivateScan);

#[wasm_bindgen(js_class = PrivateScan)]
impl JsPrivateScan {
    /// `network` is the network's name. A test network names its genesis with `manifest`; mainnet
    /// has its trust root in this build and refuses any other. `sealed` and `mark` are what the
    /// last visit left.
    #[wasm_bindgen(constructor)]
    pub fn new(
        root: &JsWalletRoot,
        network: &str,
        manifest: Option<String>,
        account: u32,
        sealed: Option<Vec<u8>>,
        mark: Option<Vec<u8>>,
    ) -> Result<JsPrivateScan, JsError> {
        private_scan::PrivateScan::open(
            &root.0,
            network,
            manifest.as_deref(),
            account,
            sealed.as_deref(),
            mark.as_deref(),
        )
        .and_then(|mut scan| {
            scan.attach_shared(root.1.clone())?;
            Ok(JsPrivateScan(scan))
        })
        .map_err(js_error)
    }

    #[wasm_bindgen(js_name = privateAddress)]
    pub fn private_address(&self) -> String {
        self.0.private_address()
    }

    /// Whether saved bytes were given that did not open, so that everything is read again.
    pub fn damaged(&self) -> bool {
        self.0.damaged()
    }

    /// The cut the mark names when the saved state is older than it.
    #[wasm_bindgen(js_name = rolledBackFrom)]
    pub fn rolled_back_from(&self) -> Option<u64> {
        self.0.rolled_back()
    }

    pub fn start(&mut self, rescan: bool) -> Result<(), JsError> {
        self.0.start(rescan).map_err(js_error)
    }

    #[wasm_bindgen(js_name = startHeadOnly)]
    pub fn start_head_only(&mut self) {
        self.0.start_head_only();
    }

    /// What the refresh needs next, as JSON with a `kind`; `done` when it is finished.
    // The page asks for each step of a refresh by this name.
    #[allow(clippy::should_implement_trait)]
    pub fn next(&mut self) -> Result<String, JsError> {
        self.0.next().map_err(js_error)
    }

    #[wasm_bindgen(js_name = takeAnchor)]
    pub fn take_anchor(&mut self, answer: &str) -> Result<(), JsError> {
        self.0.take_anchor(answer).map_err(js_error)
    }

    #[wasm_bindgen(js_name = takeBridge)]
    pub fn take_bridge(&mut self, answer: &str) -> Result<(), JsError> {
        self.0.take_bridge(answer).map_err(js_error)
    }

    #[wasm_bindgen(js_name = takeCutProof)]
    pub fn take_cut_proof(&mut self, answer: &str) -> Result<(), JsError> {
        self.0.take_cut_proof(answer).map_err(js_error)
    }

    #[wasm_bindgen(js_name = takeNotes)]
    pub fn take_notes(&mut self, answer: &str) -> Result<(), JsError> {
        self.0.take_notes(answer).map_err(js_error)
    }

    #[wasm_bindgen(js_name = takeSpendProof)]
    pub fn take_spend_proof(&mut self, answer: &str) -> Result<(), JsError> {
        self.0.take_spend_proof(answer).map_err(js_error)
    }

    /// The node cannot prove the spends from there; every row must do.
    #[wasm_bindgen(js_name = notesRefused)]
    pub fn notes_refused(&mut self) -> Result<(), JsError> {
        self.0.notes_refused().map_err(js_error)
    }

    #[wasm_bindgen(js_name = spendProofRefused)]
    pub fn spend_proof_refused(&mut self) -> Result<(), JsError> {
        self.0.spend_proof_refused().map_err(js_error)
    }

    /// The node holds no rows from the start; its proofs must do.
    #[wasm_bindgen(js_name = spendKeysRefused)]
    pub fn spend_keys_refused(&mut self) -> Result<(), JsError> {
        self.0.spend_keys_refused().map_err(js_error)
    }

    #[wasm_bindgen(js_name = takeSpendKeys)]
    pub fn take_spend_keys(&mut self, answer: &str) -> Result<(), JsError> {
        self.0.take_spend_keys(answer).map_err(js_error)
    }

    #[wasm_bindgen(js_name=checkpointWritten)]
    pub fn checkpoint_written(&mut self) -> Result<(), JsError> {
        self.0.checkpoint_written().map_err(js_error)
    }
    #[wasm_bindgen(js_name=beginSelection)]
    pub fn begin_selection(&mut self, amount: &str, reserved: &str) -> Result<(), JsError> {
        self.0.begin_selection(amount, reserved).map_err(js_error)
    }
    #[wasm_bindgen(js_name=beginSources)]
    pub fn begin_sources(&mut self, leaves: &str, checking: bool) -> Result<(), JsError> {
        self.0.begin_sources(leaves, checking).map_err(js_error)
    }
    #[wasm_bindgen(js_name=beginNotePage)]
    pub fn begin_note_page(&mut self, after: Option<String>, limit: u16) -> Result<(), JsError> {
        self.0
            .begin_note_page(after.as_deref(), limit)
            .map_err(js_error)
    }
    #[wasm_bindgen(js_name=inventoryNext)]
    pub fn inventory_next(&mut self) -> Result<String, JsError> {
        self.0.inventory_next().map_err(js_error)
    }
    #[wasm_bindgen(js_name=inventoryResult)]
    pub fn inventory_result(&self) -> Result<String, JsError> {
        self.0.inventory_result().map_err(js_error)
    }
    #[wasm_bindgen(js_name=takeInventoryRead)]
    pub fn take_inventory_read(&mut self, id: &str, bytes: &[u8]) -> Result<(), JsError> {
        self.0.take_inventory_read(id, bytes).map_err(js_error)
    }
    #[wasm_bindgen(js_name=inventoryWriteBytes)]
    pub fn inventory_write_bytes(&self, id: &str) -> Result<Vec<u8>, JsError> {
        self.0.inventory_write_bytes(id).map_err(js_error)
    }
    #[wasm_bindgen(js_name=inventoryWritten)]
    pub fn inventory_written(&mut self, id: &str) -> Result<(), JsError> {
        self.0.inventory_written(id).map_err(js_error)
    }
    #[wasm_bindgen(js_name=scratchGeneration)]
    pub fn scratch_generation(&self) -> Option<String> {
        self.0.scratch_generation()
    }
    #[wasm_bindgen(js_name=inventoryRoots)]
    pub fn inventory_roots(&self) -> Result<String, JsError> {
        self.0.inventory_roots().map_err(js_error)
    }
    #[wasm_bindgen(js_name=inventoryChildren)]
    pub fn inventory_children(
        &self,
        tree: u8,
        generation: &str,
        id: &str,
        bytes: &[u8],
    ) -> Result<String, JsError> {
        self.0
            .inventory_children(tree, generation, id, bytes)
            .map_err(js_error)
    }

    #[wasm_bindgen(js_name = takeLocalRead)]
    pub fn take_local_read(&mut self, sealed: &[u8]) -> Result<(), JsError> {
        self.0.take_local_read(sealed).map_err(js_error)
    }

    #[wasm_bindgen(js_name = localWriteBytes)]
    pub fn local_write_bytes(&mut self) -> Result<Vec<u8>, JsError> {
        self.0.local_write_bytes().map_err(js_error)
    }

    #[wasm_bindgen(js_name = localWritten)]
    pub fn local_written(&mut self) -> Result<(), JsError> {
        self.0.local_written().map_err(js_error)
    }

    /// The balance and notes as JSON, only once a refresh ended at a verified cut.
    pub fn summary(&self) -> Result<String, JsError> {
        self.0.summary().map_err(js_error)
    }

    /// The exact finalized head of a completed, verified refresh, as JSON.
    #[wasm_bindgen(js_name = verifiedHead)]
    pub fn verified_head(&self) -> Result<String, JsError> {
        self.0.verified_head().map_err(js_error)
    }

    /// Authenticated public registration head; this carries no private balance or note claim.
    #[wasm_bindgen(js_name = registrationVerifiedHead)]
    pub fn registration_verified_head(&self) -> Result<String, JsError> {
        self.0.registration_verified_head().map_err(js_error)
    }

    #[wasm_bindgen(js_name = registrationProofRequest)]
    pub fn registration_proof_request(&mut self, height: u64) -> Result<String, JsError> {
        self.0.registration_proof_request(height).map_err(js_error)
    }

    #[wasm_bindgen(js_name = takeRegistrationBridge)]
    pub fn take_registration_bridge(&mut self, answer: &str) -> Result<(), JsError> {
        self.0.take_registration_bridge(answer).map_err(js_error)
    }

    /// Canonical public identity and reservations of the original statement frame, as JSON.
    #[wasm_bindgen(js_name = statementFrameInfo)]
    pub fn statement_frame_info(&self, frame_hex: &str) -> Result<String, JsError> {
        self.0.statement_frame_info(frame_hex).map_err(js_error)
    }

    /// Whether an expired frame's exact nullifiers still belong to these verified unspent leaves.
    #[wasm_bindgen(js_name = statementSourcesUnspent)]
    pub fn statement_sources_unspent(
        &self,
        frame_hex: &str,
        sources: &str,
    ) -> Result<bool, JsError> {
        self.0
            .statement_sources_unspent(frame_hex, sources)
            .map_err(js_error)
    }

    /// The next bounded bridge request for an execution receipt at `height`, or `ready`.
    #[wasm_bindgen(js_name = statementProofRequest)]
    pub fn statement_proof_request(&mut self, height: u64) -> Result<String, JsError> {
        self.0.statement_proof_request(height).map_err(js_error)
    }

    #[wasm_bindgen(js_name = takeStatementBridge)]
    pub fn take_statement_bridge(&mut self, answer: &str) -> Result<(), JsError> {
        self.0.take_statement_bridge(answer).map_err(js_error)
    }

    /// Authenticates exact ENTER, TRANSFER or EXIT execution against a certified cut.
    #[wasm_bindgen(js_name = verifyStatementExecution)]
    pub fn verify_statement_execution(
        &self,
        frame_hex: &str,
        digest: &str,
        class: &str,
        proof_answer: &str,
        cut_view: &str,
        private_items: &str,
    ) -> Result<String, JsError> {
        self.0
            .verify_statement_execution(
                frame_hex,
                digest,
                class,
                proof_answer,
                cut_view,
                private_items,
            )
            .map_err(js_error)
    }

    /// Authenticate the exact paid registration frame in a genuinely certified private batch.
    #[wasm_bindgen(js_name = verifyRegistrationExecution)]
    pub fn verify_registration_execution(
        &self,
        frame_hex: &str,
        metadata: &str,
        proof_answer: &str,
        cut_view: &str,
        private_items: &str,
    ) -> Result<String, JsError> {
        self.0
            .verify_registration_execution(
                frame_hex,
                metadata,
                proof_answer,
                cut_view,
                private_items,
            )
            .map_err(js_error)
    }

    pub fn seal(&mut self) -> Result<Vec<u8>, JsError> {
        self.0.seal().map_err(js_error)
    }

    pub fn mark(&self) -> Vec<u8> {
        self.0.mark()
    }

    /// Where the record log goes on from, for `takeRecords`; nothing once the verified cut's log is
    /// read.
    #[wasm_bindgen(js_name = beginRecords)]
    pub fn begin_records(&mut self, addresses: &str) -> Result<(), JsError> {
        self.0.begin_records(addresses).map_err(js_error)
    }

    #[wasm_bindgen(js_name = recordsFrom)]
    pub fn records_from(&self) -> Result<Option<u64>, JsError> {
        self.0.records_from().map_err(js_error)
    }

    #[wasm_bindgen(js_name = takeRecords)]
    pub fn take_records(&mut self, answer: &str) -> Result<(), JsError> {
        self.0.take_records(answer).map_err(js_error)
    }

    /// Whether the account of `address`, or this wallet's without one, is registered at the verified
    /// cut.
    pub fn registered(&self, address: Option<String>) -> Result<bool, JsError> {
        self.0.registered(address.as_deref()).map_err(js_error)
    }

    /// Seals the statements on their way under this account's key, for a store that keeps them as it
    /// gets them.
    #[wasm_bindgen(js_name = sealSends)]
    pub fn seal_sends(&self, plaintext: &[u8]) -> Vec<u8> {
        self.0.seal_sends(plaintext)
    }

    #[wasm_bindgen(js_name = openSends)]
    pub fn open_sends(&self, sealed: &[u8]) -> Result<Vec<u8>, JsError> {
        self.0.open_sends(sealed).map_err(js_error)
    }

    /// Export this owner's non-spending authorization for a funded self or sponsored registration.
    pub fn registration(&self) -> Result<Vec<u8>, JsError> {
        self.0.registration().map_err(js_error)
    }

    /// Verify a public owner authorization and select its owner address before registry lookup.
    #[wasm_bindgen(js_name = authorizationOwner)]
    pub fn authorization_owner(&self, authorization_hex: &str) -> Result<String, JsError> {
        self.0
            .authorization_owner(authorization_hex)
            .map_err(js_error)
    }

    /// Validate a restored complete frame against its stored signed input amounts and fee cap.
    #[wasm_bindgen(js_name = registrationFrameInfo)]
    pub fn registration_frame_info(
        &self,
        frame_hex: &str,
        metadata: &str,
    ) -> Result<String, JsError> {
        self.0
            .registration_frame_info(frame_hex, metadata)
            .map_err(js_error)
    }

    /// Exact fee/change quote for selected sponsor coins. No funding inputs are signed.
    #[wasm_bindgen(js_name = planRegistration)]
    pub fn plan_registration(
        &self,
        root: &JsWalletRoot,
        manifest: &str,
        request: &str,
    ) -> Result<String, JsError> {
        self.0
            .plan_registration(&root.0, &context(manifest)?, request)
            .map_err(js_error)
    }

    /// Sign an explicitly fee-capped registration; persist the frame and input reservations
    /// before publishing it to `/v1/private/registrations`.
    #[wasm_bindgen(js_name = prepareRegistration)]
    pub fn prepare_registration(
        &self,
        root: &JsWalletRoot,
        manifest: &str,
        request: &str,
    ) -> Result<JsPreparedRegistration, JsError> {
        self.0
            .prepare_registration(&root.0, &context(manifest)?, request)
            .map(JsPreparedRegistration)
            .map_err(js_error)
    }

    /// An ENTER of the coins `request` names, signed with `root`: JSON with `coins`, `amount` and
    /// optionally `to`. What the coins hold beyond the amount and the fee becomes a note of this
    /// wallet.
    #[wasm_bindgen(js_name = prepareEnter)]
    pub fn prepare_enter(
        &mut self,
        root: &JsWalletRoot,
        manifest: &str,
        request: &str,
    ) -> Result<JsPreparedStatement, JsError> {
        let context = context(manifest)?;
        self.0
            .prepare_enter(&root.0, &context, request)
            .map(JsPreparedStatement)
            .map_err(js_error)
    }

    /// A transfer: JSON with `to`, `amount` and `reserved`.
    #[wasm_bindgen(js_name = prepareTransfer)]
    pub fn prepare_transfer(&mut self, request: &str) -> Result<JsPreparedStatement, JsError> {
        self.0
            .prepare_transfer(request)
            .map(JsPreparedStatement)
            .map_err(js_error)
    }

    /// An EXIT: JSON with `to` and the leaves of one or two `notes`.
    #[wasm_bindgen(js_name = prepareExit)]
    pub fn prepare_exit(&mut self, request: &str) -> Result<JsPreparedStatement, JsError> {
        self.0
            .prepare_exit(request)
            .map(JsPreparedStatement)
            .map_err(js_error)
    }
}

/// A paid registration, with complete signed funding and no private proof.
#[wasm_bindgen(js_name = PreparedRegistration)]
pub struct JsPreparedRegistration(pub(super) private_send::PreparedRegistration);

#[wasm_bindgen(js_class = PreparedRegistration)]
impl JsPreparedRegistration {
    pub fn summary(&self) -> String {
        self.0.summary().to_owned()
    }
    pub fn frame(&self) -> Vec<u8> {
        self.0.frame()
    }
}

/// One private statement ready for the local prover. `free` wipes its prover input.
#[wasm_bindgen(js_name = PreparedStatement)]
pub struct JsPreparedStatement(pub(super) private_send::PreparedStatement);

#[wasm_bindgen(js_class = PreparedStatement)]
impl JsPreparedStatement {
    /// What the statement does, as JSON: `kind`, `route`, `digest`, the amounts in atoms, its anchor
    /// and last valid height, the notes or coins it spends.
    pub fn summary(&self) -> String {
        self.0.summary().to_owned()
    }

    /// The bytes for the local prover. They hold secrets of the notes: they stay on this device, and
    /// the worker that gets them wipes them.
    #[wasm_bindgen(js_name = proverInput)]
    pub fn prover_input(&self) -> js_sys::Uint8Array {
        js_sys::Uint8Array::from(self.0.prover_input().as_bytes())
    }

    /// The frame a node admits, once the proof holds under the pinned key of the statement's circuit.
    pub fn frame(&self, proof: &[u8]) -> Result<Vec<u8>, JsError> {
        self.0.frame(proof).map_err(js_error)
    }
}

/// What this build's prover and verifier run, as JSON, to compare with a node's private status: the
/// digests, the fee, the smallest note and how long a statement stays valid.
#[wasm_bindgen(js_name = privateRules)]
pub fn private_rules() -> Result<String, JsError> {
    private_send::rules().map_err(js_error)
}

/// Which coins an ENTER of `amount` atoms spends, as JSON: `inputs` (indices into the JSON list
/// `amounts`), `rest_atoms` and the values of its `notes`, or a `problem`.
#[wasm_bindgen(js_name = planPrivateEnter)]
pub fn plan_private_enter(amount: &str, to_itself: bool, amounts: &str) -> Result<String, JsError> {
    private_send::plan_enter(amount, to_itself, amounts).map_err(js_error)
}

pub(super) fn context(manifest: &str) -> Result<Context, JsError> {
    Context::parse(manifest).map_err(js_error)
}

pub(super) fn js_error(error: ApiError) -> JsError {
    JsError::new(&error.to_string())
}
