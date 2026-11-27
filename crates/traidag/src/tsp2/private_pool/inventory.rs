use super::*;

impl Tsp2PrivatePool {
    /// Everything the pool holds, as a node announces it to its peers.
    pub fn inventory(&self) -> Vec<Tsp2ItemId> {
        let statement = |class, digest: &Hash384| {
            Tsp2ItemId::Statement(Tsp2StatementId {
                class,
                digest: *digest,
            })
        };
        self.transfers
            .keys()
            .map(|digest| statement(Tsp2StatementClass::Transfer, digest))
            .chain(
                self.enters
                    .keys()
                    .map(|digest| statement(Tsp2StatementClass::Enter, digest)),
            )
            .chain(
                self.exits
                    .keys()
                    .map(|digest| statement(Tsp2StatementClass::Exit, digest)),
            )
            .chain(
                self.registration_ids
                    .keys()
                    .map(|id| Tsp2ItemId::Registration(*id)),
            )
            .collect()
    }

    /// Whether the pool holds this item.
    pub fn holds(&self, id: Tsp2ItemId) -> bool {
        match id {
            Tsp2ItemId::Statement(statement) => self.contains(statement.digest),
            Tsp2ItemId::Registration(id) => self.registration_ids.contains_key(&id),
        }
    }

    /// Makes room for a statement a certified cut or a proposal names: drops the pooled statements
    /// that spend one of its nullifiers or inputs, then the oldest until `bytes` more fit. Another
    /// statement of the same notes must not keep a node from following the chain.
    pub fn evict_for(&mut self, nullifiers: &[Tsp2NoteNullifier], inputs: &[OutPoint], bytes: u64) {
        self.remove_spent(nullifiers.iter().copied());
        self.remove_spending(inputs.iter().copied());
        while self.check_budget(bytes).is_err() {
            let Some(oldest) = self.oldest_statement() else {
                break;
            };
            self.remove(oldest);
        }
    }

    pub(super) fn oldest_statement(&self) -> Option<Hash384> {
        self.transfers
            .iter()
            .map(|(digest, pooled)| (pooled.sequence, *digest))
            .chain(
                self.enters
                    .iter()
                    .map(|(digest, pooled)| (pooled.sequence, *digest)),
            )
            .chain(
                self.exits
                    .iter()
                    .map(|(digest, pooled)| (pooled.sequence, *digest)),
            )
            .chain(
                self.registrations
                    .values()
                    .map(|pooled| (pooled.sequence, pooled.statement.id())),
            )
            .min()
            .map(|(_, digest)| digest)
    }

    /// The canonical bytes of one pooled statement, as peers fetch them.
    pub fn statement_bytes(&self, id: Tsp2StatementId) -> Option<Vec<u8>> {
        match id.class {
            Tsp2StatementClass::Transfer => self
                .get(id.digest)
                .map(Tsp2AdmittedTransfer::artifact_bytes),
            Tsp2StatementClass::Enter => self.enter(id.digest).map(Tsp2AdmittedEnter::frame_bytes),
            Tsp2StatementClass::Exit => self.exit(id.digest).map(Tsp2AdmittedExit::frame_bytes),
        }
    }

    /// The signed bytes of one pooled registration, as peers fetch them.
    pub fn registration_bytes(&self, id: Hash384) -> Option<Vec<u8>> {
        let owner = self.registration_ids.get(&id)?;
        self.registrations
            .get(owner)
            .map(|pooled| pooled.statement.encode())
    }

    /// Admits one transfer once every cheap check and then its proof passed.
    ///
    /// `finalized` is the node's current permanent nullifier set, which may be
    /// newer than the instance's admission anchor.
    pub(crate) fn admit<R: Tsp2NullifierSetNodeReader>(
        &mut self,
        verifier: &Tsp2Verifier,
        instance: Tsp2VerifierInstance,
        frame: Tsp2ArtifactFrame,
        finalized: &Tsp2NullifierSet,
        reader: &R,
    ) -> Result<Hash384, Tsp2PoolError> {
        self.check_room(&instance, &frame, finalized, reader)?;
        let proof = VerifiedTsp2Proof::verify_cached(verifier, &instance, &frame, &mut self.cache)?;
        Ok(self.insert(Tsp2AdmittedTransfer::new(instance, frame, proof)?))
    }

    /// [`Self::admit`] with a capability the test minted for the instance.
    #[cfg(test)]
    pub(crate) fn admit_verified<R: Tsp2NullifierSetNodeReader>(
        &mut self,
        instance: Tsp2VerifierInstance,
        frame: Tsp2ArtifactFrame,
        finalized: &Tsp2NullifierSet,
        reader: &R,
        proof: VerifiedTsp2Proof,
    ) -> Result<Hash384, Tsp2PoolError> {
        self.check_room(&instance, &frame, finalized, reader)?;
        Ok(self.insert(Tsp2AdmittedTransfer::new(instance, frame, proof)?))
    }

    fn check_room<R: Tsp2NullifierSetNodeReader>(
        &self,
        instance: &Tsp2VerifierInstance,
        frame: &Tsp2ArtifactFrame,
        finalized: &Tsp2NullifierSet,
        reader: &R,
    ) -> Result<(), Tsp2PoolError> {
        if self.contains(instance.statement_digest()) {
            return Err(Tsp2PoolError::Known);
        }
        self.check_nullifiers(
            &instance.relation().statement().nullifiers(),
            finalized,
            reader,
        )?;
        self.check_budget(frame.canonical_len())
    }

    pub(super) fn check_nullifiers<R: Tsp2NullifierSetNodeReader>(
        &self,
        nullifiers: &[Tsp2NoteNullifier],
        finalized: &Tsp2NullifierSet,
        reader: &R,
    ) -> Result<(), Tsp2PoolError> {
        for nullifier in nullifiers {
            if self.spenders.contains_key(nullifier) {
                return Err(Tsp2PoolError::SpentInPool);
            }
            if finalized.contains(reader, *nullifier)? {
                return Err(Tsp2PoolError::SpentFinal);
            }
        }
        Ok(())
    }

    pub(super) fn check_budget(&self, bytes: u64) -> Result<(), Tsp2PoolError> {
        if self.len() >= self.limits.max_statements
            || self.bytes.saturating_add(bytes) > self.limits.max_bytes
        {
            return Err(Tsp2PoolError::Full);
        }
        Ok(())
    }

    pub(super) fn next(&mut self) -> u64 {
        let sequence = self.next_sequence;
        self.next_sequence += 1;
        sequence
    }

    pub(super) fn insert(&mut self, transfer: Tsp2AdmittedTransfer) -> Hash384 {
        let digest = transfer.statement_digest();
        for nullifier in transfer.nullifiers() {
            self.spenders.insert(nullifier, digest);
        }
        let bytes = transfer.wire_len();
        self.bytes += bytes;
        let sequence = self.next();
        self.transfers.insert(
            digest,
            Pooled {
                statement: transfer,
                sequence,
                bytes,
            },
        );
        digest
    }

    /// Drops one statement of any class; false if it was not pooled.
    pub fn remove(&mut self, statement_digest: Hash384) -> bool {
        if let Some(pooled) = self.transfers.remove(&statement_digest) {
            for nullifier in pooled.statement.nullifiers() {
                self.spenders.remove(&nullifier);
            }
            self.bytes -= pooled.bytes;
            return true;
        }
        if let Some(pooled) = self.enters.remove(&statement_digest) {
            for input in pooled.statement.inputs() {
                self.enter_inputs.remove(input);
            }
            self.bytes -= pooled.bytes;
            return true;
        }
        if let Some(pooled) = self.exits.remove(&statement_digest) {
            for nullifier in pooled.statement.nullifiers() {
                self.spenders.remove(nullifier);
            }
            self.bytes -= pooled.bytes;
            return true;
        }
        if let Some(owner) = self.registration_ids.get(&statement_digest).copied() {
            return self.remove_registered([owner]) == 1;
        }
        false
    }

    /// Drops every pooled statement that spends one of the nullifiers a
    /// finalized cut made permanent, and returns how many left.
    pub fn remove_spent(
        &mut self,
        nullifiers: impl IntoIterator<Item = Tsp2NoteNullifier>,
    ) -> usize {
        let spenders: Vec<Hash384> = nullifiers
            .into_iter()
            .filter_map(|nullifier| self.spenders.get(&nullifier).copied())
            .collect();
        spenders
            .into_iter()
            .filter(|digest| self.remove(*digest))
            .count()
    }

    /// Drops every pooled ENTER that spends one of the transparent outputs a finalized cut
    /// consumed, and returns how many left.
    pub fn remove_spending(&mut self, outpoints: impl IntoIterator<Item = OutPoint>) -> usize {
        let enters: Vec<Hash384> = outpoints
            .into_iter()
            .filter_map(|outpoint| self.enter_inputs.get(&outpoint).copied())
            .collect();
        enters
            .into_iter()
            .filter(|digest| self.remove(*digest))
            .count()
    }

    /// Drops the registrations of owners a finalized cut registered, and returns how many left.
    pub fn remove_registered(&mut self, owners: impl IntoIterator<Item = SpendLock>) -> usize {
        owners
            .into_iter()
            .filter(|owner| match self.registrations.remove(owner) {
                Some(pooled) => {
                    self.registration_ids.remove(&pooled.statement.id());
                    for input in pooled.statement.inputs() {
                        self.enter_inputs.remove(input);
                    }
                    self.bytes -= pooled.bytes;
                    true
                }
                None => false,
            })
            .count()
    }

    /// Drops every item made under other rules than `rules`, which no later cut can run, and
    /// returns how many left. A registration names the parameters only, a statement both.
    pub fn remove_other_rules(&mut self, rules: crate::RuleSetId) -> usize {
        let statements: Vec<Hash384> = self
            .transfers
            .iter()
            .filter(|(_, pooled)| pooled.statement.rules() != rules)
            .map(|(digest, _)| *digest)
            .chain(
                self.enters
                    .iter()
                    .filter(|(_, pooled)| pooled.statement.statement().prefix().rules() != rules)
                    .map(|(digest, _)| *digest),
            )
            .chain(
                self.exits
                    .iter()
                    .filter(|(_, pooled)| pooled.statement.statement().prefix().rules() != rules)
                    .map(|(digest, _)| *digest),
            )
            .collect();
        let owners: Vec<SpendLock> = self
            .registrations
            .iter()
            .filter(|(_, pooled)| pooled.statement.rules_hash() != rules.params_hash)
            .map(|(owner, _)| *owner)
            .collect();
        let statements = statements
            .into_iter()
            .filter(|digest| self.remove(*digest))
            .count();
        statements + self.remove_registered(owners)
    }

    /// Drops every statement whose validity window ends before `height`.
    pub fn remove_expired(&mut self, height: u64) -> usize {
        let expired: Vec<Hash384> = self
            .transfers
            .iter()
            .filter(|(_, pooled)| pooled.statement.valid_until_height() < height)
            .map(|(digest, _)| *digest)
            .chain(
                self.enters
                    .iter()
                    .filter(|(_, pooled)| {
                        pooled.statement.statement().prefix().valid_until_height < height
                    })
                    .map(|(digest, _)| *digest),
            )
            .chain(
                self.exits
                    .iter()
                    .filter(|(_, pooled)| {
                        pooled.statement.statement().prefix().valid_until_height < height
                    })
                    .map(|(digest, _)| *digest),
            )
            .collect();
        let owners: Vec<SpendLock> = self
            .registrations
            .iter()
            .filter(|(_, pooled)| pooled.statement.valid_until_height() < height)
            .map(|(owner, _)| *owner)
            .collect();
        let statements = expired
            .into_iter()
            .filter(|digest| self.remove(*digest))
            .count();
        statements + self.remove_registered(owners)
    }

    /// The pooled transfers in statement-digest order, bound to their capsules
    /// for `PreparedTsp2PrivateBatch`.
    #[cfg(test)]
    pub(crate) fn verified_transfers(
        &self,
    ) -> Result<Vec<Tsp2VerifiedTransferWithOutputCapsules<'_>>, Tsp2PreparedBatchError> {
        self.transfers
            .values()
            .map(|pooled| pooled.statement.bound_for_tests())
            .collect()
    }

    /// The pooled statements of every class.
    pub fn len(&self) -> usize {
        self.transfers.len() + self.enters.len() + self.exits.len()
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    pub fn registrations(&self) -> usize {
        self.registrations.len()
    }

    /// Every transparent output a pooled ENTER or funded registration spends.
    pub fn enter_inputs(&self) -> impl Iterator<Item = OutPoint> + '_ {
        self.enter_inputs.keys().copied()
    }

    pub fn bytes(&self) -> u64 {
        self.bytes
    }
}

pub(super) fn any_final<R: Tsp2NullifierSetNodeReader>(
    set: &Tsp2NullifierSet,
    reader: &R,
    nullifiers: &[Tsp2NoteNullifier],
) -> Result<bool, Tsp2PoolError> {
    for nullifier in nullifiers {
        if set.contains(reader, *nullifier)? {
            return Ok(true);
        }
    }
    Ok(false)
}
