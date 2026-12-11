//! Finality store timings and RocksDB counters for measurement builds.

#[derive(Default)]
pub(super) struct StoreCosts {
    #[cfg(feature = "measurement")]
    calls: Vec<(&'static str, tenrai_traidag_storage::StepCost)>,
}

impl StoreCosts {
    pub(super) fn measure<T>(&mut self, name: &'static str, call: impl FnOnce() -> T) -> T {
        #[cfg(feature = "measurement")]
        {
            let probe = tenrai_traidag_storage::StepProbe::start();
            let result = call();
            self.calls.push((name, probe.finish()));
            result
        }
        #[cfg(not(feature = "measurement"))]
        {
            let _ = name;
            call()
        }
    }

    /// Logs the step if any store call meets the optional duration threshold.
    pub(super) fn log(self, step: &'static str, height: u64, at_least: std::time::Duration) {
        #[cfg(feature = "measurement")]
        if self.calls.iter().any(|(_, cost)| cost.wall() >= at_least) {
            let calls = self
                .calls
                .iter()
                .map(|(name, cost)| format!("{name}[{cost}]"))
                .collect::<Vec<_>>()
                .join(" ");
            tracing::debug!(
                target: "tenrai_node::finality_timing",
                step,
                height,
                %calls,
                "finality store calls"
            );
        }
        #[cfg(not(feature = "measurement"))]
        let _ = (self, step, height, at_least);
    }
}
