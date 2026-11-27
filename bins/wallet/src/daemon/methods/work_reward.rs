use super::*;
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct WorkRewardParams {
    block: String,
    #[serde(default)]
    reward_lock: Option<String>,
    #[serde(default)]
    reward_address: Option<String>,
    #[serde(default)]
    minimum_height: u64,
}
pub(super) async fn work_reward_evidence(
    state: &State,
    params: WorkRewardParams,
) -> Result<Doc, Fault> {
    let mut session = state.session.lock().await;
    Session::validate_work_reward_request(
        &params.block,
        params.reward_lock.as_deref(),
        params.reward_address.as_deref(),
        session.network(),
    )
    .map_err(Fault::invalid)?;
    session
        .work_reward_evidence(
            &params.block,
            params.reward_lock.as_deref(),
            params.reward_address.as_deref(),
            params.minimum_height,
        )
        .await
        .map_err(Fault::from)
}
