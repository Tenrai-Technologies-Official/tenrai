//! Read only authenticated selected-source presence from the completed private inventory.
use super::*;
use tenrai_traidag::tsp2::wallet::{
    Tsp2InventoryCommand, Tsp2InventoryOperation, Tsp2InventoryTree, tsp2_inventory_note_value,
};
impl Scan {
    pub(crate) async fn private_sources_present(
        &mut self,
        account: &Tsp2WalletAccount,
        anchor: &Tsp2WalletAnchor,
        leaves: &[u64],
    ) -> Result<Vec<bool>> {
        ensure!(
            !leaves.is_empty() && leaves.len() <= 2 && self.state.inventory().matches(anchor),
            "private source closure requires the complete certified inventory at this exact head"
        );
        let mut present = Vec::with_capacity(leaves.len());
        for leaf in leaves {
            let inventory = self.state.inventory();
            let operation = Tsp2InventoryOperation::new(
                inventory.binding(),
                Tsp2InventoryTree::Notes,
                inventory.root(Tsp2InventoryTree::Notes),
                Tsp2InventoryCommand::Get {
                    key: leaf.to_be_bytes().to_vec(),
                },
            )?;
            let rows = self.local_operation(account, operation).await?;
            ensure!(
                rows.len() <= 1,
                "private source query returned duplicate cells"
            );
            if let Some(row) = rows.first() {
                ensure!(
                    tsp2_inventory_note_value(row)?.0 == *leaf,
                    "private source coordinate differs from its inventory key"
                );
            }
            present.push(!rows.is_empty());
        }
        Ok(present)
    }
}
