//! Address rows and their checked aggregate change together; failed updates publish neither.
use super::AccountError;
use std::collections::BTreeMap;
#[derive(Clone, Default)]
pub(super) struct CheckedTotals {
    rows: BTreeMap<String, (u128, u64)>,
    atoms: u128,
    outputs: u64,
}
impl CheckedTotals {
    pub fn clear(&mut self) {
        self.rows.clear();
        self.atoms = 0;
        self.outputs = 0;
    }
    pub fn get(&self, address: &str) -> Option<&(u128, u64)> {
        self.rows.get(address)
    }
    pub const fn total(&self) -> u128 {
        self.atoms
    }
    pub const fn outputs(&self) -> u64 {
        self.outputs
    }
    pub fn validate(&self, address: &str, value: (u128, u64)) -> Result<(), AccountError> {
        if (value.0 == 0) != (value.1 == 0) || value.0 < u128::from(value.1) {
            return Err(AccountError::Arithmetic);
        }
        let old = self.rows.get(address).copied().unwrap_or_default();
        self.atoms
            .checked_sub(old.0)
            .and_then(|total| total.checked_add(value.0))
            .ok_or(AccountError::Arithmetic)?;
        self.outputs
            .checked_sub(old.1)
            .and_then(|total| total.checked_add(value.1))
            .ok_or(AccountError::Arithmetic)?;
        Ok(())
    }
    pub fn insert(&mut self, address: String, value: (u128, u64)) -> Result<(), AccountError> {
        if (value.0 == 0) != (value.1 == 0) || value.0 < u128::from(value.1) {
            return Err(AccountError::Arithmetic);
        }
        let old = self.rows.get(&address).copied().unwrap_or_default();
        let atoms = self
            .atoms
            .checked_sub(old.0)
            .and_then(|total| total.checked_add(value.0))
            .ok_or(AccountError::Arithmetic)?;
        let outputs = self
            .outputs
            .checked_sub(old.1)
            .and_then(|total| total.checked_add(value.1))
            .ok_or(AccountError::Arithmetic)?;
        self.rows.insert(address, value);
        self.atoms = atoms;
        self.outputs = outputs;
        Ok(())
    }
    #[cfg(test)]
    pub fn remove(&mut self, address: &str) -> Result<(), AccountError> {
        if self.rows.contains_key(address) {
            self.insert(address.to_owned(), (0, 0))?;
            self.rows.remove(address);
        }
        Ok(())
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn a_poisoned_global_sum_does_not_wrap_or_publish_a_partial_row() {
        let mut totals = CheckedTotals::default();
        totals.insert("first".into(), (u128::MAX, 1)).unwrap();
        assert!(totals.insert("second".into(), (1, 1)).is_err());
        assert_eq!(totals.total(), u128::MAX);
        assert_eq!(totals.outputs(), 1);
        assert!(totals.get("second").is_none());
        totals.remove("first").unwrap();
        assert_eq!(totals.total(), 0);
        totals
            .insert("first".into(), (u128::from(u64::MAX), u64::MAX))
            .unwrap();
        assert!(totals.insert("second".into(), (1, 1)).is_err());
        assert_eq!(totals.total(), u128::from(u64::MAX));
        assert_eq!(totals.outputs(), u64::MAX);
        assert!(totals.insert("first".into(), (0, 1)).is_err());
        assert_eq!(totals.get("first"), Some(&(u128::from(u64::MAX), u64::MAX)));
    }
}
