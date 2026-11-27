//! Explicit test ownership lets network regressions drain the actual transport task.
use super::*;
impl StagedTailClient {
    pub(crate) fn spawn_owned_for_test(
        chain_id: Hash384,
        genesis_id: Hash384,
        rules: RuleSchedule,
        local_hello: TailHello,
        host_key: libp2p::identity::Keypair,
        node_identity: MlDsa65KeygenSeed,
        peers: Vec<SwarmPeer>,
    ) -> io::Result<(Self, tokio::task::JoinHandle<()>)> {
        local_hello.validate_for(chain_id, genesis_id, rules)?;
        let runner = runner::Runner::new(
            chain_id,
            genesis_id,
            rules,
            local_hello,
            host_key,
            node_identity,
            peers,
        )?;
        let (commands, receiver) = mpsc::channel(MAX_STAGED_TAIL_COMMANDS);
        let task = tokio::spawn(async move {
            runner
                .run(receiver)
                .await
                .expect("owned staged-tail test transport");
        });
        Ok((Self { commands }, task))
    }
}
