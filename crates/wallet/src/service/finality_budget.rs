//! One wallet poll shares a wall-clock ceiling across all artifacts; the bridges it takes are
//! bounded by that time and by the epoch ends that really lie ahead.
use super::ServiceError;
use std::{future::Future, time::Duration};
#[derive(Clone)]
pub struct FinalityPollBudget {
    deadline: tokio::time::Instant,
}
impl Default for FinalityPollBudget {
    fn default() -> Self {
        Self::lasting(Duration::from_secs(20))
    }
}
impl FinalityPollBudget {
    pub fn remaining(&self) -> Duration {
        self.deadline
            .saturating_duration_since(tokio::time::Instant::now())
    }
    pub fn expired(&self) -> bool {
        tokio::time::Instant::now() >= self.deadline
    }
    /// A poll that lasts `time`. Its bridges are bounded by that time alone: each must move the
    /// verified anchor on, so their number never exceeds the epoch ends that really lie ahead.
    pub fn lasting(time: Duration) -> Self {
        Self {
            deadline: tokio::time::Instant::now() + time,
        }
    }
    pub(super) fn take_bridge(&mut self) -> bool {
        !self.expired()
    }
    pub(super) async fn run<T>(
        &self,
        future: impl Future<Output = Result<T, ServiceError>>,
    ) -> Result<T, ServiceError> {
        if self.expired() {
            return Err(ServiceError::Document(
                "the bounded finality poll deadline expired".into(),
            ));
        }
        tokio::time::timeout_at(self.deadline, future)
            .await
            .map_err(|_| {
                ServiceError::Document(
                    "the bounded finality poll deadline expired; retry with retained progress"
                        .into(),
                )
            })?
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn a_poll_takes_bridges_until_its_time_is_up_not_up_to_a_count() {
        let mut budget = FinalityPollBudget::default();
        for _ in 0..10_000 {
            assert!(budget.take_bridge());
        }
        let mut expired = FinalityPollBudget::lasting(Duration::ZERO);
        assert!(!expired.take_bridge());
    }
    #[tokio::test]
    async fn an_expired_poll_does_not_even_poll_another_remote_future() {
        let budget = FinalityPollBudget::lasting(Duration::ZERO);
        let result: Result<(), ServiceError> = budget
            .run(async { panic!("expired work was polled") })
            .await;
        assert!(result.is_err());
    }
}
