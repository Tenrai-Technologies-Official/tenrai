use super::PaymentError;
use crate::{
    AnchorInput, AuthorizationError, KeyRegistry, KeyRegistryError, KeyRegistryNodeReader,
    KeyRegistryRecord, Mldsa65KeyResolver, WireTransaction,
    verify_input_authorizations_with_resolver,
};
use std::collections::BTreeMap;
use tenrai_primitives::{MLDSA65_PUBLIC_KEY_BYTES, SpendLock};

/// Verifies anchored input witnesses and returns keys first seen by effective spends.
pub(crate) fn verify_anchored_input_authorizations<K: KeyRegistryNodeReader>(
    transaction: &WireTransaction,
    anchor_inputs: &[AnchorInput],
    key_registry: &KeyRegistry,
    reader: &K,
) -> Result<Vec<KeyRegistryRecord>, PaymentError> {
    let mut resolver = AnchoredKeyResolver::default();
    let mut pending = BTreeMap::new();

    for (witness, input) in transaction
        .witnesses()
        .iter()
        .zip(anchor_inputs)
        .take(transaction.body().inputs().len())
    {
        match witness.inline_public_key() {
            Some(public_key) => {
                stage_inline_key(
                    *public_key,
                    Some(input.lock),
                    key_registry,
                    reader,
                    &mut pending,
                )?;
            }
            None if witness.threshold_inline_descriptor().is_some() => {
                let descriptor = witness
                    .threshold_inline_descriptor()
                    .expect("matched threshold descriptor");
                for public_key in descriptor.members() {
                    stage_inline_key(*public_key, None, key_registry, reader, &mut pending)?;
                }
            }
            None if witness.threshold_referenced_members().is_some() => {
                let (_, member_locks) = witness
                    .threshold_referenced_members()
                    .expect("matched threshold members");
                for member_lock in member_locks {
                    let record = key_registry
                        .get(reader, *member_lock)?
                        .ok_or(AuthorizationError::ReferencedKeyUnavailable)?;
                    resolver.insert(record);
                }
            }
            None => {
                let record = key_registry
                    .get(reader, input.lock)?
                    .ok_or(AuthorizationError::ReferencedKeyUnavailable)?;
                resolver.insert(record);
            }
        }
    }
    verify_input_authorizations_with_resolver(transaction, anchor_inputs, &resolver)?;
    Ok(pending.into_values().collect())
}

fn stage_inline_key<K: KeyRegistryNodeReader>(
    public_key: [u8; MLDSA65_PUBLIC_KEY_BYTES],
    expected_lock: Option<SpendLock>,
    key_registry: &KeyRegistry,
    reader: &K,
    pending: &mut BTreeMap<SpendLock, KeyRegistryRecord>,
) -> Result<(), PaymentError> {
    let record = KeyRegistryRecord::new(public_key);
    if let Some(lock) = expected_lock {
        match key_registry.get(reader, lock)? {
            Some(existing) if existing != record => {
                return Err(KeyRegistryError::KeyConflict.into());
            }
            Some(_) | None => {}
        }
    }
    match key_registry.get(reader, record.lock())? {
        Some(existing) if existing != record => Err(KeyRegistryError::KeyConflict.into()),
        Some(_) => Ok(()),
        None => match pending.entry(record.lock()) {
            std::collections::btree_map::Entry::Vacant(entry) => {
                entry.insert(record);
                Ok(())
            }
            std::collections::btree_map::Entry::Occupied(entry)
                if entry.get().public_key() == record.public_key() =>
            {
                Ok(())
            }
            std::collections::btree_map::Entry::Occupied(_) => {
                Err(KeyRegistryError::KeyConflict.into())
            }
        },
    }
}

#[derive(Default)]
struct AnchoredKeyResolver {
    records: BTreeMap<SpendLock, [u8; MLDSA65_PUBLIC_KEY_BYTES]>,
}

impl AnchoredKeyResolver {
    fn insert(&mut self, record: KeyRegistryRecord) {
        self.records.insert(record.lock(), *record.public_key());
    }
}

impl Mldsa65KeyResolver for AnchoredKeyResolver {
    fn resolve_mldsa65_public_key(
        &self,
        lock: SpendLock,
    ) -> Option<[u8; MLDSA65_PUBLIC_KEY_BYTES]> {
        self.records.get(&lock).copied()
    }
}
