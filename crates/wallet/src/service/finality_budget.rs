//! One wallet poll shares a bridge-work and wall-clock ceiling across all artifacts.
use super::ServiceError;
use std::{future::Future, time::Duration};
pub struct FinalityPollBudget {
    bridges: usize,
    deadline: tokio::time::Instant,
}
impl Default for FinalityPollBudget {
    fn default() -> Self {
        Self {
            bridges: 8,
            deadline: tokio::time::Instant::now() + Duration::from_secs(20),
        }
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
    pub(super) fn take_bridge(&mut self) -> bool {
        if self.expired() || self.bridges == 0 {
            return false;
        }
        self.bridges -= 1;
        true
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
    fn one_shared_poll_has_exactly_eight_bridge_slots() {
        let mut budget = FinalityPollBudget::default();
        for _ in 0..8 {
            assert!(budget.take_bridge());
        }
        assert!(!budget.take_bridge());
    }
    #[tokio::test]
    async fn an_expired_poll_does_not_even_poll_another_remote_future() {
        let budget = FinalityPollBudget {
            bridges: 8,
            deadline: tokio::time::Instant::now(),
        };
        let result: Result<(), ServiceError> = budget
            .run(async { panic!("expired work was polled") })
            .await;
        assert!(result.is_err());
    }
}
