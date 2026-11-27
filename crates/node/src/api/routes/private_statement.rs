//! One private statement by its digest, as anyone may see it: its class, the cut that ran it, its
//! size, its fee and what it spent and created in public; and the private items a cut ran. Nothing
//! private: neither the amounts a transfer moved, nor its owners, nor who paid whom.

use super::{
    error::Failure,
    ledger_view::{Depth, spent_output},
    private_submit_routes::refused,
    spends,
    state::ApiState,
    transaction_routes::parse_id,
};
use crate::chain::api_limits::RpcLane;
use crate::chain::engine::CutEngine;
use axum::{
    Json,
    extract::{Path, Query, State},
};
use serde::Deserialize;
use tenrai_client_api::{
    ApiVersion, AtomAmount, Hash384Hex, InputView, OutPointDto, PrivateCutItems,
    PrivateCutStatement, PrivateStatement, PrivateStatementDetails, PrivateStatementList,
    PrivateStatementNote, PrivateStatementRow,
};
use tenrai_primitives::{Address, AddressNetwork, Hash384};
use tenrai_traidag::tsp2::chain::Tsp2ParsedArtifact;
use tenrai_traidag::tsp2::class_frame::{Tsp2EnterFrame, Tsp2ExitFrame};
use tenrai_traidag::tsp2::cut_items::{Tsp2CutItems, Tsp2StatementClass, Tsp2StatementId};
use tenrai_traidag::tsp2::profile::Tsp2Profile;
use tenrai_traidag::{OutPoint, PaymentRules};

const DEFAULT_LIST_ROWS: usize = 25;
const MAX_LIST_ROWS: usize = 100;
/// Cuts one page reads at most; cuts of registrations alone add no row, so the next page goes on.
const MAX_LIST_CUTS: usize = 256;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct StatementPageQuery {
    before: Option<u64>,
    limit: Option<usize>,
}

pub(crate) async fn statement(
    State(state): State<ApiState>,
    Path(digest): Path<String>,
) -> Result<Json<PrivateStatement>, Failure> {
    let permit = state.admit(RpcLane::StateQuery).await?;
    let digest = parse_id(&digest)?;
    let network = state.feed.address_network();
    let mut found = state
        .with_engine(|engine| {
            let head = engine
                .chain()
                .finalized_head()
                .map_err(|_| Failure::internal())?
                .height();
            let depth = Depth::of(&state, head);
            let placed = |ran| {
                let (confirmations, work) = depth.below(ran);
                (confirmations, work, depth.finalized_at(ran))
            };
            view(engine, digest, network, placed)?.ok_or(Failure::not_found(
                "this node knows no private statement with this digest",
            ))
        })
        .await?;
    // Release this slot before resolving inputs, which also use the StateQuery lane.
    drop(permit);
    name_the_spent(&state, &mut found, network).await?;
    Ok(Json(found))
}

/// What an ENTER's inputs were: the cut that ran it recorded them, a pooled one's are unspent. Left
/// open where the address index has not reached that cut yet.
async fn name_the_spent(
    state: &ApiState,
    statement: &mut PrivateStatement,
    network: AddressNetwork,
) -> Result<(), Failure> {
    let Some(details) = statement
        .details
        .as_mut()
        .filter(|details| !details.spent.is_empty())
    else {
        return Ok(());
    };
    let inputs: Vec<OutPoint> = details
        .spent
        .iter()
        .map(|input| OutPoint {
            transaction_id: input.transaction_id.hash(),
            output_index: input.output_index,
        })
        .collect();
    let in_cut = match statement.height {
        Some(height) => match spends::spent_in(state, height).await {
            Ok(spent) => Some(spent),
            Err(_) => return Ok(()),
        },
        None => None,
    };
    let named = inputs.clone();
    let spent = state
        .query(move |chain| {
            let records = match in_cut {
                Some(spent) => spent
                    .into_values()
                    .flatten()
                    .filter(|(outpoint, _)| named.contains(outpoint))
                    .collect(),
                None => spends::unspent(&chain, &named)?,
            };
            Ok(spends::attribute(&chain, records))
        })
        .await?;
    for (input, outpoint) in details.spent.iter_mut().zip(&inputs) {
        input.spends = spent
            .get(outpoint)
            .map(|spent| spent_output(spent, network));
    }
    Ok(())
}

/// The private statements of the newest cuts below `before`, with the waiting ones on the first page.
pub(crate) async fn statements(
    State(state): State<ApiState>,
    Query(query): Query<StatementPageQuery>,
) -> Result<Json<PrivateStatementList>, Failure> {
    let limit = query
        .limit
        .unwrap_or(DEFAULT_LIST_ROWS)
        .clamp(1, MAX_LIST_ROWS);
    let waiting = match query.before {
        Some(_) => Vec::new(),
        None => {
            state
                .with_engine(|engine| Ok(engine.private_waiting_statements()))
                .await?
        }
    };
    let head = state.snapshot()?.head.height();
    let depth = Depth::of(&state, head);
    let before = query.before.unwrap_or(u64::MAX).min(head.saturating_add(1));
    state
        .query(move |chain| {
            let lists = chain
                .store()
                .tsp2_cut_items_before(before, MAX_LIST_CUTS + 1)
                .map_err(|_| Failure::internal())?;
            let placed = |height| {
                (
                    depth.below(Some(height)).0,
                    depth.finalized_at(Some(height)),
                )
            };
            Ok(statement_page(&waiting, &lists, before, limit, placed))
        })
        .await
        .map(Json)
}

/// The rows of one page: the waiting statements, then whole cuts below `before` until `limit` is
/// reached. `next_before` names where the next page begins when `lists` holds more than this one shows.
fn statement_page(
    waiting: &[Tsp2StatementId],
    lists: &[(u64, Tsp2CutItems)],
    before: u64,
    limit: usize,
    placed: impl Fn(u64) -> (u64, Option<u64>),
) -> PrivateStatementList {
    let mut statements: Vec<PrivateStatementRow> = waiting
        .iter()
        .take(limit)
        .map(|id| PrivateStatementRow {
            class: class_name(id.class).to_owned(),
            digest: hex(id.digest),
            height: None,
            confirmations: 0,
            finalized_at_millis: None,
        })
        .collect();
    let mut next_before = None;
    let mut read = before;
    for (position, (height, items)) in lists.iter().enumerate() {
        if statements.len() >= limit || position == MAX_LIST_CUTS {
            next_before = Some(read);
            break;
        }
        let (confirmations, finalized_at_millis) = placed(*height);
        statements.extend(
            items
                .statements()
                .iter()
                .map(|statement| PrivateStatementRow {
                    class: class_name(statement.class).to_owned(),
                    digest: hex(statement.digest),
                    height: Some(*height),
                    confirmations,
                    finalized_at_millis,
                }),
        );
        read = *height;
    }
    PrivateStatementList {
        api_version: ApiVersion::V1,
        statements,
        next_before,
    }
}

/// The statement `digest` names as this node holds it: run by a finalized cut, or pooled.
pub(crate) fn view(
    engine: &CutEngine,
    digest: Hash384Hex,
    network: AddressNetwork,
    placed: impl FnOnce(Option<u64>) -> (u64, Option<u64>, Option<u64>),
) -> Result<Option<PrivateStatement>, Failure> {
    let Some(record) = engine.private_statement(digest.hash()).map_err(refused)? else {
        return Ok(None);
    };
    // A pooled statement runs under the rules of the next cut.
    let height = match record.cut {
        Some((height, _)) => height,
        None => {
            engine
                .chain()
                .finalized_head()
                .map_err(|_| Failure::internal())?
                .height()
                + 1
        }
    };
    let details = match &record.bytes {
        Some(bytes) => Some(details(engine, record.id.class, height, bytes, network)?),
        None => None,
    };
    let ran = record.cut.map(|(height, _)| height);
    let (confirmations, work_confirmations, finalized_at_millis) = placed(ran);
    Ok(Some(PrivateStatement {
        api_version: ApiVersion::V1,
        class: class_name(record.id.class).to_owned(),
        digest,
        height: ran,
        cut_id: record.cut.map(|(_, cut_id)| Hash384Hex::new(cut_id)),
        confirmations,
        work_confirmations,
        finalized_at_millis,
        details,
    }))
}

/// The private items the finalized cut at `height` ran; 404 where this node does not hold that
/// cut's history, as below the snapshot it started from or the body floor of a pruned node.
pub(crate) async fn cut_items(
    State(state): State<ApiState>,
    Path(height): Path<u64>,
) -> Result<Json<PrivateCutItems>, Failure> {
    state
        .query(move |chain| {
            let head = chain
                .finalized_head()
                .map_err(|_| Failure::internal())?
                .height();
            let floor = chain
                .store()
                .retained_compact_history_floor(chain.genesis())
                .map_err(|_| Failure::internal())?;
            if height > head || height < floor {
                return Err(Failure::not_held(
                    "this node does not hold the private item metadata of this cut",
                ));
            }
            let items = chain
                .store()
                .retained_tsp2_cut_items(height, chain.rules())
                .map_err(|_| Failure::unavailable("the private item metadata is unavailable"))?;
            Ok(PrivateCutItems {
                api_version: ApiVersion::V1,
                height,
                registrations: items.registrations().iter().copied().map(hex).collect(),
                statements: items
                    .statements()
                    .iter()
                    .map(|statement| PrivateCutStatement {
                        class: class_name(statement.class).to_owned(),
                        digest: hex(statement.digest),
                    })
                    .collect(),
            })
        })
        .await
        .map(Json)
}

const fn class_name(class: Tsp2StatementClass) -> &'static str {
    match class {
        Tsp2StatementClass::Transfer => "transfer",
        Tsp2StatementClass::Enter => "enter",
        Tsp2StatementClass::Exit => "exit",
    }
}

fn hex(hash: Hash384) -> Hash384Hex {
    Hash384Hex::new(hash)
}

fn outpoint(outpoint: OutPoint) -> OutPointDto {
    OutPointDto {
        transaction_id: hex(outpoint.transaction_id),
        output_index: outpoint.output_index,
    }
}

/// Reads the statement's bytes under the rules of the cut at `height`, as that cut ran it.
fn details(
    engine: &CutEngine,
    class: Tsp2StatementClass,
    height: u64,
    bytes: &[u8],
    network: AddressNetwork,
) -> Result<PrivateStatementDetails, Failure> {
    let rules = engine.chain().rules().at(height);
    let profile = rules
        .tsp2_parameters()
        .private_profile()
        .unwrap_or_else(Tsp2Profile::release);
    let mut details = PrivateStatementDetails {
        bytes: bytes.len() as u64,
        proof_bytes: 0,
        fee: AtomAmount::new(0),
        anchor_height: 0,
        valid_from_height: 0,
        valid_until_height: 0,
        nullifiers: Vec::new(),
        notes: Vec::new(),
        spent: Vec::new(),
        entered: None,
        created: None,
        address: None,
        exited: None,
    };
    match class {
        Tsp2StatementClass::Transfer => {
            let artifact =
                Tsp2ParsedArtifact::parse(bytes, profile).map_err(|_| Failure::internal())?;
            details.proof_bytes = artifact.proof_len();
            details.fee = AtomAmount::new(artifact.fee_atoms());
            details.anchor_height = artifact.anchor_height();
            details.valid_from_height = artifact.valid_from_height();
            details.valid_until_height = artifact.valid_until_height();
            details.nullifiers = artifact
                .nullifiers()
                .iter()
                .map(|nullifier| hex(nullifier.as_hash384()))
                .collect();
            details.notes = artifact
                .outputs()
                .iter()
                .map(|(commitment, capsule_digest)| PrivateStatementNote {
                    commitment: hex(*commitment),
                    capsule_digest: hex(*capsule_digest),
                })
                .collect();
        }
        Tsp2StatementClass::Enter => {
            let payments = PaymentRules::from_execution_rules(rules.execution_rules());
            let frame = Tsp2EnterFrame::from_canonical_bytes(
                bytes,
                profile.max_proof_bytes(),
                payments.ledger().transaction_limits(),
            )
            .map_err(|_| Failure::internal())?;
            let statement = frame.statement();
            let prefix = statement.prefix();
            details.proof_bytes = frame.proof().len() as u64;
            details.fee = AtomAmount::new(prefix.fee_atoms);
            details.anchor_height = prefix.anchor.height();
            details.valid_from_height = prefix.valid_from_height;
            details.valid_until_height = prefix.valid_until_height;
            details.notes = statement
                .outputs()
                .iter()
                .map(|output| PrivateStatementNote {
                    commitment: hex(output.note_commitment()),
                    capsule_digest: hex(output.capsule_digest()),
                })
                .collect();
            details.spent = frame
                .inputs()
                .body()
                .inputs()
                .iter()
                .map(|input| InputView {
                    transaction_id: hex(input.transaction_id),
                    output_index: input.output_index,
                    spends: None,
                })
                .collect();
            details.entered = Some(AtomAmount::new(statement.entered_atoms()));
        }
        Tsp2StatementClass::Exit => {
            let frame = Tsp2ExitFrame::from_canonical_bytes(bytes, profile.max_proof_bytes())
                .map_err(|_| Failure::internal())?;
            let statement = frame.statement();
            let prefix = statement.prefix();
            details.proof_bytes = frame.proof().len() as u64;
            details.fee = AtomAmount::new(prefix.fee_atoms);
            details.anchor_height = prefix.anchor.height();
            details.valid_from_height = prefix.valid_from_height;
            details.valid_until_height = prefix.valid_until_height;
            details.nullifiers = statement
                .nullifiers()
                .iter()
                .map(|nullifier| hex(nullifier.as_hash384()))
                .collect();
            details.created = Some(outpoint(OutPoint {
                transaction_id: statement.digest(),
                output_index: 0,
            }));
            details.address = Some(Address::new(statement.destination()).to_text(network));
            details.exited = Some(AtomAmount::new(statement.amount_atoms()));
        }
    }
    Ok(details)
}

#[cfg(test)]
#[path = "../tests/private_statement_routes.rs"]
mod tests;
