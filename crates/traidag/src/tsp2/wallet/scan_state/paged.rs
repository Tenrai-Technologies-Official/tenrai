//! Only the bounded proving window is mirrored in the finality metadata carrier.
use super::super::inventory_state::Tsp2PagedInventory;
use super::*;
impl Tsp2ScanState {
    pub(in crate::tsp2::wallet) fn install_inventory_view(
        &mut self,
        inventory: &Tsp2PagedInventory,
    ) -> Result<(), Tsp2WalletError> {
        self.notes = Tsp2WalletNotes::from_tree_state(inventory.tree.clone())?;
        self.checked_height = inventory.verified_height();
        self.nullifier_root = inventory.nullifier_root;
        self.next_spend_height = inventory.verified_height().saturating_add(1);
        Ok(())
    }
}
