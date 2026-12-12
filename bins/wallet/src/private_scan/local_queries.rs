//! Bounded local queries; no private source coordinate leaves this process.
use super::*;
use tenrai_traidag::tsp2::wallet::{
    Tsp2InventoryCell, Tsp2InventoryCommand, Tsp2InventoryOperation, Tsp2InventoryRequest,
    Tsp2InventorySelection, Tsp2InventorySourceWindow, Tsp2InventoryTree, Tsp2SelectionProblem,
    tsp2_inventory_note_commitment, tsp2_inventory_note_value,
};
pub(crate) struct LocalNotePage {
    pub(crate) notes: Vec<(u64, u128, Hash384)>,
    pub(crate) next_note: Option<u64>,
}
impl Scan {
    pub(crate) const fn balance_atoms(&self) -> u128 {
        self.state.inventory().balance_atoms()
    }
    pub(crate) const fn note_count(&self) -> u64 {
        self.state.inventory().note_count()
    }
    pub(crate) fn note_cursor(&self) -> u128 {
        self.state.inventory().next_leaf_index()
    }
    pub(super) async fn local_operation(
        &mut self,
        account: &Tsp2WalletAccount,
        mut operation: Tsp2InventoryOperation,
    ) -> Result<Vec<Tsp2InventoryCell>> {
        while let Some(request) = operation.next(account, &mut OsRng)? {
            match request {
                Tsp2InventoryRequest::Read { id } => {
                    operation.take_read(account, id, &self.inventory.read(id)?)?;
                }
                Tsp2InventoryRequest::Write { .. } => {
                    bail!("a read-only local query attempted a write")
                }
            }
            tokio::task::yield_now().await;
        }
        Ok(operation.finish()?.cells)
    }
    pub(crate) async fn note_page(
        &mut self,
        account: &Tsp2WalletAccount,
        after: Option<u64>,
        limit: u16,
    ) -> Result<LocalNotePage> {
        ensure!(
            (1..=128).contains(&limit),
            "private note page limit must be between 1 and 128"
        );
        let state = self.state.inventory();
        let operation = Tsp2InventoryOperation::new(
            state.binding(),
            Tsp2InventoryTree::Notes,
            state.root(Tsp2InventoryTree::Notes),
            Tsp2InventoryCommand::Range {
                after: after.map(|leaf| leaf.to_be_bytes().to_vec()),
                reverse: false,
                limit: usize::from(limit),
            },
        )?;
        let cells = self.local_operation(account, operation).await?;
        let notes = cells
            .iter()
            .map(|cell| {
                let (leaf, value) = tsp2_inventory_note_value(cell)?;
                Ok((leaf, value, tsp2_inventory_note_commitment(cell)?))
            })
            .collect::<Result<Vec<_>>>()?;
        let next_note = if notes.len() == usize::from(limit) {
            notes.last().map(|note| note.0)
        } else {
            None
        };
        Ok(LocalNotePage { notes, next_note })
    }
    pub(crate) async fn select_transfer(
        &mut self,
        account: &Tsp2WalletAccount,
        needed: u128,
        reserved: &[u64],
    ) -> Result<[u64; 2]> {
        let mut selection = Tsp2InventorySelection::new(self.state.inventory(), needed, reserved)?;
        while let Some(request) = selection.next(account, &mut OsRng)? {
            match request {
                Tsp2InventoryRequest::Read { id } => {
                    selection.take_read(account, id, &self.inventory.read(id)?)?
                }
                Tsp2InventoryRequest::Write { .. } => {
                    bail!("read-only selection attempted a write")
                }
            }
            tokio::task::yield_now().await;
        }
        match selection.finish()? {
            Ok((sources, _)) => Ok(sources),
            Err(Tsp2SelectionProblem::TooFewNotes) => {
                bail!("a private transfer needs two free notes")
            }
            Err(_) => {
                bail!("no pair of free private notes covers the amount, fee and minimum change")
            }
        }
    }
    pub(crate) async fn load_sources(
        &mut self,
        account: &Tsp2WalletAccount,
        anchor: &Tsp2WalletAnchor,
        leaves: &[u64],
    ) -> Result<()> {
        let mut window =
            Tsp2InventorySourceWindow::checking(self.state.inventory(), anchor, leaves)?;
        while let Some(request) = window.next(account, &mut OsRng)? {
            match request {
                Tsp2InventoryRequest::Read { id } => {
                    window.take_read(account, id, &self.inventory.read(id)?)?
                }
                Tsp2InventoryRequest::Write { .. } => {
                    bail!("read-only source lookup attempted a write")
                }
            }
            tokio::task::yield_now().await;
        }
        let notes = window.finish()?;
        for leaf in leaves {
            if notes.note(*leaf).is_none() {
                bail!("this wallet holds no unspent note at leaf {leaf}");
            }
        }
        self.state.install_source_window(notes)?;
        Ok(())
    }
}
