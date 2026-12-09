//! Registration execution authenticates its complete frame ID in the certified private batch.
use super::*;

#[derive(Deserialize)]
struct RegistrationIdentity {
    digest: Hash384Hex,
    class: String,
    frame_id: Hash384Hex,
    valid_from_height: u64,
    valid_until_height: u64,
}

impl PrivateScan {
    /// A head-only refresh authenticates this exact public head without claiming that notes or
    /// nullifiers were scanned. The full private-balance guard intentionally stays separate.
    fn registration_head(&self) -> Result<FinalizedHead, ApiError> {
        self.shared_not_halted()?;
        let refresh = self
            .refresh
            .as_ref()
            .ok_or_else(|| refused("no registration refresh is running"))?;
        if !refresh.is_complete() {
            return Err(refused("the registration head is not verified yet"));
        }
        let head = self
            .served_head
            .ok_or_else(|| refused("the registration head is missing"))?;
        if head.height() < self.shared_floor() {
            return Err(refused(
                "the public money head is behind already verified wallet finality",
            ));
        }
        if head.height() > MAX_SAFE_JS_INTEGER
            || head.chain_id() != self.state.finality().rules().chain_id()
            || refresh.anchor().is_none_or(|anchor| {
                anchor.height() != head.height() || anchor.rules_hash() != head.params_hash()
            })
        {
            return Err(refused(
                "the completed refresh does not authenticate this registration head",
            ));
        }
        Ok(head)
    }

    pub(crate) fn registration_verified_head(&self) -> Result<String, ApiError> {
        let head = self.registration_head()?;
        serde_json::to_string(&VerifiedHeadJson {
            network: self.state.finality().rules().network().as_str().to_owned(),
            chain_id: head.chain_id().to_hex(),
            protocol_version: head.protocol_version(),
            params_hash: head.params_hash().to_hex(),
            finalized: FinalizedCut {
                height: head.height(),
                cut_id: head.cut_id().into(),
                state_root: head.state_root().into(),
                validator_set_id: head.validator_set_id().into(),
            },
        })
        .map_err(|_| ApiError::Response)
    }

    pub(crate) fn registration_proof_request(&mut self, height: u64) -> Result<String, ApiError> {
        if self
            .registration_context
            .is_none_or(|context| context.height != height)
        {
            let checkpoint = self.registration_head()?;
            if height == 0 || height > checkpoint.height() {
                return Err(refused(
                    "the registration cut is outside verified public history",
                ));
            }
            let current = *self.state.finality();
            let finality = if height <= current.anchor().head().height() {
                FinalityTracker::from_trust_root(self.trust_root)
                    .map_err(|error| refused(&error.to_string()))?
            } else {
                current
            };
            self.registration_context = Some(StatementContext {
                checkpoint,
                height,
                finality,
            });
        }
        let context = self
            .registration_context
            .as_ref()
            .ok_or(ApiError::Response)?;
        let request = if context.needs_bridge()? {
            ProofRequest::Bridge {
                after: hex::encode(context.finality.anchor().head().encode()),
                max_links: tenrai_traidag::MAX_CERTIFIED_SNAPSHOT_BRIDGE_LINKS,
            }
        } else {
            ProofRequest::Ready
        };
        serde_json::to_string(&request).map_err(|_| ApiError::Response)
    }

    pub(crate) fn take_registration_bridge(&mut self, answer: &str) -> Result<(), ApiError> {
        let context = self
            .registration_context
            .as_mut()
            .ok_or_else(|| refused("no registration proof was requested"))?;
        // This immutable historical checkpoint was authenticated when the context was created.
        // Forward status refresh, including a failed request, cannot erase its verified progress.
        if context.checkpoint.chain_id() != self.account.chain_id() {
            return Err(refused(
                "the registration proof context belongs to another chain",
            ));
        }
        context.take_bridge(answer)?;
        let head = context.finality.anchor().head();
        self.observe_shared(head)
    }

    /// Funding status is only a locator. Release reservations only after authenticating the
    /// exact complete frame ID in the private execution committed by the genuine cut quorum.
    pub(crate) fn verify_registration_execution(
        &self,
        frame_hex: &str,
        metadata: &str,
        proof_answer: &str,
        cut_view: &str,
        private_items: &str,
    ) -> Result<String, ApiError> {
        let context = self
            .registration_context
            .as_ref()
            .ok_or_else(|| refused("no execution proof was requested"))?;
        if context.checkpoint.chain_id() != self.account.chain_id() {
            return Err(refused("the execution context is stale"));
        }
        let identity = self.registration_frame_info(frame_hex, metadata)?;
        let identity: RegistrationIdentity = parse_json(&identity, MAX_ITEMS_JSON_BYTES)?;
        if identity.class != "private_register"
            || context.height < identity.valid_from_height
            || context.height > identity.valid_until_height
            || identity.valid_from_height > MAX_SAFE_JS_INTEGER
            || identity.valid_until_height > MAX_SAFE_JS_INTEGER
        {
            return Err(refused(
                "the certified height lies outside the original registration's validity",
            ));
        }
        context.verify_item(
            Tsp2ItemId::Registration(identity.frame_id.hash()),
            &identity.digest.to_hex(),
            "private_register",
            proof_answer,
            cut_view,
            private_items,
            |head| self.observe_shared(head),
        )
    }
}
