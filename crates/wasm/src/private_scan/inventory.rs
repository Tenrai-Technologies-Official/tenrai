//! Bounded local storage protocol for selection, source witnesses and note listing.
use super::*;
use crate::text::{canonical_u128, lower_hex};
use serde_json::json;
use tenrai_primitives::Hash384;
use tenrai_traidag::tsp2::wallet::{
    Tsp2InventoryBinding, Tsp2InventoryCommand, Tsp2InventoryOperation, Tsp2InventorySelection,
    Tsp2InventorySourceWindow, Tsp2InventoryTree, tsp2_inventory_note_commitment,
    tsp2_inventory_note_value, tsp2_inventory_page_children,
};

#[expect(clippy::large_enum_variant, reason = "one query a call from the page")]
pub(super) enum Query {
    Selection(Tsp2InventorySelection),
    Sources(Tsp2InventorySourceWindow),
    Page {
        operation: Tsp2InventoryOperation,
        limit: usize,
    },
    Result(String),
}
impl PrivateScan {
    pub(crate) fn begin_selection(&mut self, amount: &str, reserved: &str) -> Result<(), ApiError> {
        self.verified_anchor()?;
        let amount = canonical_u128(amount, "amount")?;
        let needed = amount
            .checked_add(tenrai_traidag::tsp2::profile::Tsp2Profile::release().transfer_fee_atoms())
            .ok_or(ApiError::Value)?;
        let reserved: Vec<u64> = parse_json(reserved, 16 * 1024)?;
        self.inventory_query = Some(Query::Selection(
            Tsp2InventorySelection::new(self.state.inventory(), needed, &reserved)
                .map_err(scan_error)?,
        ));
        Ok(())
    }
    pub(crate) fn begin_sources(&mut self, leaves: &str, checking: bool) -> Result<(), ApiError> {
        let anchor = self.verified_anchor()?;
        let leaves: Vec<u64> = parse_json(leaves, 1024)?;
        let window = if checking {
            Tsp2InventorySourceWindow::checking(self.state.inventory(), anchor, &leaves)
        } else {
            Tsp2InventorySourceWindow::new(self.state.inventory(), anchor, &leaves)
        }
        .map_err(scan_error)?;
        self.inventory_query = Some(Query::Sources(window));
        Ok(())
    }
    pub(crate) fn begin_note_page(
        &mut self,
        after: Option<&str>,
        limit: u16,
    ) -> Result<(), ApiError> {
        self.verified_anchor()?;
        if limit == 0 || limit > 128 {
            return Err(ApiError::Field("limit"));
        }
        let after = after
            .map(|text| {
                let leaf: u64 = text.parse().map_err(|_| ApiError::Field("after"))?;
                if leaf.to_string() != text {
                    return Err(ApiError::Field("after"));
                }
                Ok(leaf.to_be_bytes().to_vec())
            })
            .transpose()?;
        let inventory = self.state.inventory();
        self.inventory_query = Some(Query::Page {
            operation: Tsp2InventoryOperation::new(
                inventory.binding(),
                Tsp2InventoryTree::Notes,
                inventory.root(Tsp2InventoryTree::Notes),
                Tsp2InventoryCommand::Range {
                    after,
                    reverse: false,
                    limit: usize::from(limit),
                },
            )
            .map_err(scan_error)?,
            limit: usize::from(limit),
        });
        Ok(())
    }
    pub(crate) fn inventory_next(&mut self) -> Result<String, ApiError> {
        let query = self
            .inventory_query
            .as_mut()
            .ok_or(ApiError::Field("local query"))?;
        let request = match query {
            Query::Selection(selection) => selection.next(&self.account, &mut OsRng),
            Query::Sources(window) => window.next(&self.account, &mut OsRng),
            Query::Page { operation, .. } => operation.next(&self.account, &mut OsRng),
            Query::Result(_) => return Ok(json!({"kind":"done"}).to_string()),
        }
        .map_err(scan_error)?;
        if let Some(request) = request {
            return match request {
                Tsp2InventoryRequest::Read { id } => Ok(
                    json!({"kind":"inventory_read","id":hex::encode(id.as_bytes())}).to_string(),
                ),
                Tsp2InventoryRequest::Write { .. } => Err(ApiError::PrivateScan(
                    "a read-only local query attempted a write".to_owned(),
                )),
            };
        }
        let query = self
            .inventory_query
            .take()
            .ok_or(ApiError::Field("local query"))?;
        let result = match query {
            Query::Selection(selection) => match selection.finish().map_err(scan_error)? {
                Ok((sources, change)) => {
                    json!({"kind":"transfer","sources":sources,"change_atoms":change.to_string()})
                        .to_string()
                }
                Err(problem) => json!({"kind":"problem","problem":problem.name()}).to_string(),
            },
            Query::Sources(window) => {
                self.state
                    .install_source_window(window.finish().map_err(scan_error)?)
                    .map_err(scan_error)?;
                json!({"kind":"sources_ready"}).to_string()
            }
            Query::Page { operation, limit } => {
                let cells = operation.finish().map_err(scan_error)?.cells;
                let notes = cells
                    .iter()
                    .map(|cell| {
                        let (note, value) = tsp2_inventory_note_value(cell).map_err(scan_error)?;
                        if note > 9_007_199_254_740_991 {
                            return Err(ApiError::Field("note"));
                        }
                        Ok(NoteJson {
                            note,
                            value_atoms: value.to_string(),
                            note_commitment: hex::encode(
                                tsp2_inventory_note_commitment(cell)
                                    .map_err(scan_error)?
                                    .as_bytes(),
                            ),
                        })
                    })
                    .collect::<Result<Vec<_>, ApiError>>()?;
                let next = if notes.len() == limit {
                    notes.last().map(|note| note.note)
                } else {
                    None
                };
                json!({"notes":notes,"next_note":next}).to_string()
            }
            Query::Result(result) => result,
        };
        self.inventory_query = Some(Query::Result(result));
        Ok(json!({"kind":"done"}).to_string())
    }
    pub(crate) fn inventory_result(&self) -> Result<String, ApiError> {
        match &self.inventory_query {
            Some(Query::Result(result)) => Ok(result.clone()),
            _ => Err(ApiError::Field("local query")),
        }
    }
    pub(crate) fn take_inventory_read(&mut self, id: &str, bytes: &[u8]) -> Result<(), ApiError> {
        let id = Hash384(lower_hex(id, "id")?);
        if let Some(query) = self.inventory_query.as_mut() {
            return match query {
                Query::Selection(selection) => selection.take_read(&self.account, id, bytes),
                Query::Sources(window) => window.take_read(&self.account, id, bytes),
                Query::Page { operation, .. } => operation.take_read(&self.account, id, bytes),
                Query::Result(_) => return Err(ApiError::Field("local query")),
            }
            .map_err(scan_error);
        }
        self.paged
            .as_mut()
            .ok_or(ApiError::Field("refresh"))?
            .take_read(&self.account, id, bytes)
            .map_err(scan_error)
    }
    pub(crate) fn inventory_write_bytes(&self, id: &str) -> Result<Vec<u8>, ApiError> {
        let id = Hash384(lower_hex(id, "id")?);
        Ok(self
            .paged
            .as_ref()
            .ok_or(ApiError::Field("refresh"))?
            .write_bytes(id)
            .map_err(scan_error)?
            .to_vec())
    }
    pub(crate) fn inventory_written(&mut self, id: &str) -> Result<(), ApiError> {
        let id = Hash384(lower_hex(id, "id")?);
        self.paged
            .as_mut()
            .ok_or(ApiError::Field("refresh"))?
            .written(id)
            .map_err(scan_error)
    }
    pub(crate) fn scratch_generation(&self) -> Option<String> {
        self.paged
            .as_ref()
            .and_then(|paged| paged.scratch_generation())
            .map(|generation| hex::encode(generation.as_bytes()))
    }
    pub(crate) fn inventory_roots(&self) -> Result<String, ApiError> {
        let mut states = vec![self.state.inventory()];
        if let Some(paged) = &self.paged {
            states.push(paged.working_inventory());
            if let Some(base) = paged.proof_base() {
                states.push(base);
            }
        }
        let mut roots = std::collections::BTreeSet::new();
        let mut notes = 0_u128;
        for state in states {
            notes = notes
                .checked_add(u128::from(state.note_count()))
                .ok_or(ApiError::Value)?;
            for (tree, id) in state.object_roots() {
                roots.insert((tree as u8, state.binding().generation(), id));
            }
        }
        let roots:Vec<_>=roots.into_iter().map(|(tree,generation,id)|json!({
            "tree":tree,"generation":hex::encode(generation.as_bytes()),"id":hex::encode(id.as_bytes()),
        })).collect();
        let budget = 4_194_304_u128
            .checked_add(notes.checked_mul(24_576).ok_or(ApiError::Value)?)
            .ok_or(ApiError::Value)?;
        Ok(json!({"roots":roots,"sealed_byte_budget":budget.to_string()}).to_string())
    }
    pub(crate) fn inventory_children(
        &self,
        tree: u8,
        generation: &str,
        id: &str,
        bytes: &[u8],
    ) -> Result<String, ApiError> {
        let tree = match tree {
            1 => Tsp2InventoryTree::Notes,
            2 => Tsp2InventoryTree::Nullifiers,
            3 => Tsp2InventoryTree::Values,
            4 => Tsp2InventoryTree::Witnesses,
            _ => return Err(ApiError::Field("tree")),
        };
        let generation = Hash384(lower_hex(generation, "generation")?);
        let id = Hash384(lower_hex(id, "id")?);
        let children = tsp2_inventory_page_children(
            Tsp2InventoryBinding::from_generation(generation),
            &self.account,
            tree,
            id,
            bytes,
        )
        .map_err(scan_error)?;
        serde_json::to_string(
            &children
                .into_iter()
                .map(|id| hex::encode(id.as_bytes()))
                .collect::<Vec<_>>(),
        )
        .map_err(|_| ApiError::Response)
    }
}
